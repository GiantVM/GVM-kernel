// SPDX-License-Identifier: GPL-2.0
#include "gvm-ops.h"
#include <kvm/arm_psci.h>
#include "vgic/vgic.h"

#include "irq-link.h"

static int gvm_arm_apply(struct kvm *kvm, const struct kvm_gvm_arm_event *event)
{
	const struct kvm_gvm_arm_event e = *event;
	struct kvm_vcpu *vcpu;

	if (!kvm->arch.local_cpu_num || !irqchip_in_kernel(kvm))
		return -EINVAL;
	vcpu = kvm_get_vcpu_by_id(kvm, e.source);
	if (!vcpu)
		return -EINVAL;

	switch (e.kind) {
	case KVM_GVM_ARM_SGI:
		vgic_v3_dispatch_sgi(vcpu, e.value, e.flags);
		return 0;
	case KVM_GVM_ARM_CPU_ON:
		vcpu = kvm_get_vcpu_by_id(kvm, e.target);
		if (!vcpu || !gvm_cpu_local(&kvm->arch, e.target))
			return -EINVAL;
		return kvm_psci_start_cpu(vcpu, e.address, e.value, e.flags);
	case KVM_GVM_ARM_DIST:
		return kvm_dsm_vgic_mmio_write(kvm, e.address, e.flags, e.value);
	case KVM_GVM_ARM_SPI:
		if (e.target < VGIC_NR_PRIVATE_IRQS)
			return -EINVAL;
		return kvm_vgic_inject_irq(kvm, 0, e.target, !!e.value, NULL);
	case KVM_GVM_ARM_TLBI:
		kvm_flush_remote_tlbs(kvm);
		return 0;
	default:
		return -EINVAL;
	}
}

bool gvm_arch_irq_vcpu_valid(struct kvm_vcpu *vcpu, u32 index, u32 per_node)
{
	return irqchip_in_kernel(vcpu->kvm) && vcpu->vcpu_id == index &&
	       per_node == vcpu->kvm->arch.local_cpu_num;
}

/* CPU_ON and TLBI must complete before the initiating vCPU resumes.
 * One outstanding call per peer, with replies on the ordered TX queue.
 */
static bool needs_reply(u32 kind)
{
	return kind == KVM_GVM_ARM_CPU_ON || kind == KVM_GVM_ARM_TLBI;
}

int gvm_irq_receive(struct irq_peer *p, struct irq_msg *m)
{
	struct kvm *kvm = p->kvm;
	const struct kvm_gvm_arm_event *e = &m->event;
	int idx, ret;

	if (m->reply) {
		if (!needs_reply(e->kind))
			return -EINVAL;
		p->io_result = m->status;
		complete(&p->done);
		return 0;
	}
	if (e->kind != KVM_GVM_ARM_SPI &&
	    gvm_irq_owner(kvm->arch.gvm_irqs, e->source) != p->id)
		return -EINVAL;
	idx = srcu_read_lock(&kvm->srcu);
	ret = gvm_arm_apply(kvm, e);
	srcu_read_unlock(&kvm->srcu, idx);
	if (!needs_reply(e->kind))
		return ret;
	m->reply = 1;
	m->status = ret;
	return gvm_irq_enqueue(p, m);
}

static int gic_call(struct irq_peer *p, struct irq_msg *m)
{
	int ret;

	mutex_lock(&p->rpc);
	reinit_completion(&p->done);
	ret = gvm_irq_enqueue(p, m);
	if (!ret && !wait_for_completion_timeout(&p->done, 30 * HZ)) {
		gvm_irq_fail(p);
		ret = -ETIMEDOUT;
	}
	if (!ret)
		ret = READ_ONCE(p->failed) ? -EIO : p->io_result;
	mutex_unlock(&p->rpc);
	return ret;
}

int gvm_arm_send(struct kvm *kvm, const struct kvm_gvm_arm_event *event)
{
	struct gvm_irq_router *r = smp_load_acquire(&kvm->arch.gvm_irqs);
	struct irq_msg m = { .event = *event };
	unsigned int i;
	int ret;

	if (event->kind == KVM_GVM_ARM_CPU_ON &&
	    gvm_irq_owner(r, event->target) >= DSM_MAX_INSTANCES)
		return -EINVAL;
	for (i = 0; i < kvm->arch.gvm->cluster_iplist_len; i++) {
		if (i == kvm->arch.dsm_id)
			continue;
		if (event->kind == KVM_GVM_ARM_CPU_ON &&
		    i != gvm_irq_owner(r, event->target))
			continue;
		ret = needs_reply(event->kind) ? gic_call(&r->peer[i], &m) :
						 gvm_irq_enqueue(&r->peer[i], &m);
		if (ret)
			return ret;
	}
	return 0;
}
