// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include "gvm-ops.h"
#include <asm/sbi.h>
#include "irq-link.h"

bool gvm_riscv_remote(struct kvm_vcpu *vcpu)
{
	struct kvm_arch *a = &vcpu->kvm->arch;
	struct gvm_irq_router *r = smp_load_acquire(&a->gvm_irqs);

	return r && gvm_irq_owner(r, vcpu->vcpu_id) != a->dsm_id;
}

int gvm_riscv_send(struct kvm *kvm, u32 target, u32 kind, u64 arg, u64 opaque)
{
	struct gvm_riscv_event e = {
		.kind = kind, .target = target, .arg = arg, .opaque = opaque,
	};

	if (kind == GVM_HART_START)
		e.time_delta = READ_ONCE(kvm->arch.timer.time_delta);

	return kvm->arch.gvm_ops->arch.send(kvm, &e);
}

int gvm_riscv_fence(struct kvm *kvm, unsigned long base, unsigned long mask,
		    bool instruction)
{
	struct kvm_vcpu *target;
	unsigned long i;
	u32 kind = instruction ? GVM_FENCE_I : GVM_SFENCE;

	if (!READ_ONCE(kvm->arch.gvm_irqs))
		return 0;

	/* Local KVM handles the original range. Flush the full guest TLB
	 * on each requested remote hart and wait for its acknowledgement.
	 */
	kvm_for_each_vcpu(i, target, kvm) {
		unsigned long bit = target->vcpu_id - base;
		int ret;

		if (base != -1UL && (bit >= BITS_PER_LONG || !(mask & BIT(bit))))
			continue;
		if (!gvm_riscv_remote(target))
			continue;
		ret = gvm_riscv_send(kvm, target->vcpu_id, kind, 0, 0);
		if (ret)
			return ret;
	}
	return 0;
}

int gvm_riscv_apply(struct kvm_vcpu *vcpu, const struct gvm_riscv_event *e)
{
	struct kvm *kvm = vcpu->kvm;
	int ret = 0;

	switch (e->kind) {
	case GVM_HART_START:
		mutex_lock(&kvm->lock);
		/* SHM peers use the same host timebase. Align the secondary VM
		 * before its first hart runs and restores htimedelta.
		 */
		if (gvm_uses_shm(kvm) && kvm->arch.dsm_id && !kvm->arch.gvm_clock_set) {
			WRITE_ONCE(kvm->arch.timer.time_delta, e->time_delta);
			kvm->arch.gvm_clock_set = true;
		}
		ret = kvm_riscv_hart_start(vcpu, e->arg, e->opaque);
		mutex_unlock(&kvm->lock);
		return ret;
	case GVM_HART_STATUS:
		return READ_ONCE(vcpu->arch.power_off) ?
		       SBI_HSM_STATE_STOPPED : SBI_HSM_STATE_STARTED;
	case GVM_IPI:
		return kvm_riscv_vcpu_set_interrupt(vcpu, IRQ_VS_SOFT);
	case GVM_EXTERNAL:
		return e->arg ? kvm_riscv_vcpu_set_interrupt(vcpu, IRQ_VS_EXT) :
				kvm_riscv_vcpu_unset_interrupt(vcpu, IRQ_VS_EXT);
	case GVM_FENCE_I:
		kvm_riscv_fence_i(kvm, vcpu->vcpu_id, 1);
		return 0;
	case GVM_SFENCE:
		kvm_riscv_hfence_vvma_all(kvm, vcpu->vcpu_id, 1);
		return 0;
	default:
		return -EINVAL;
	}
}
EXPORT_SYMBOL_NS_GPL(gvm_riscv_apply, KVM_GVM);
