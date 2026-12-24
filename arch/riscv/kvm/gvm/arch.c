// SPDX-License-Identifier: GPL-2.0
#include "gvm-ops.h"
#include "irq-link.h"

long gvm_arch_ioctl(struct kvm *kvm, unsigned int ioctl, unsigned long arg)
{
	if (ioctl == KVM_GVM_RISCV_COUNTER_OFFSET) {
		u64 offset;

		if (!READ_ONCE(kvm->arch.dsm_enabled))
			return -EINVAL;
		if (copy_from_user(&offset, (void __user *)arg, sizeof(offset)))
			return -EFAULT;
		/* QEMU rendezvous stops local harts before changing the offset. */
		WRITE_ONCE(kvm->arch.timer.time_delta, -offset);
		return 0;
	}
	return kvm_vm_ioctl_dsm(kvm, ioctl, arg);
}

bool gvm_arch_irq_vcpu_valid(struct kvm_vcpu *vcpu, u32 index, u32 per_node)
{
	return vcpu->vcpu_id == index && !irqchip_in_kernel(vcpu->kvm);
}

int gvm_irq_receive(struct irq_peer *p, struct irq_msg *m)
{
	struct kvm *kvm = p->kvm;
	struct kvm_vcpu *vcpu;
	int idx;

	if (m->reply) {
		gvm_irq_complete(p, m->status, 0);
		return 0;
	}
	idx = srcu_read_lock(&kvm->srcu);
	vcpu = kvm_get_vcpu_by_id(kvm, m->event.target);
	if (!vcpu || gvm_irq_owner(kvm->arch.gvm_irqs, m->event.target) != kvm->arch.dsm_id)
		m->status = -EINVAL;
	else
		m->status = gvm_riscv_apply(vcpu, &m->event);
	srcu_read_unlock(&kvm->srcu, idx);
	m->reply = 1;
	return gvm_irq_reply(p, m);
}

static int riscv_send(struct kvm *kvm, struct gvm_riscv_event *e)
{
	struct gvm_irq_router *r = smp_load_acquire(&kvm->arch.gvm_irqs);
	struct irq_msg m = { .event = *e };

	if (!r)
		return -ENOTCONN;
	return gvm_irq_call(r, gvm_irq_owner(r, e->target), &m, 30 * HZ, NULL);
}

void gvm_arch_init(struct kvm_gvm_ops *ops)
{
	ops->arch.send = riscv_send;
}
