// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) 2021 Western Digital Corporation or its affiliates.
 *
 * Authors:
 *     Atish Patra <atish.patra@wdc.com>
 */

#include <linux/errno.h>
#include <linux/err.h>
#include <linux/kvm_host.h>
#include "gvm-arch-irq.h"
#include <asm/sbi.h>
#include <asm/kvm_vcpu_sbi.h>

int kvm_riscv_hart_start(struct kvm_vcpu *target, unsigned long addr, unsigned long opaque)
{
	struct kvm_cpu_context *reset = &target->arch.guest_reset_context;

	lockdep_assert_held(&target->kvm->lock);
	if (!target->arch.power_off)
		return SBI_ERR_ALREADY_AVAILABLE;

	reset->sepc = addr;
	reset->a0 = target->vcpu_id;
	reset->a1 = opaque;
	kvm_make_request(KVM_REQ_VCPU_RESET, target);
	kvm_riscv_vcpu_power_on(target);
	return 0;
}

static int kvm_sbi_hsm_vcpu_start(struct kvm_vcpu *vcpu)
{
	struct kvm_cpu_context *cp = &vcpu->arch.guest_context;
	struct kvm_vcpu *target = kvm_get_vcpu_by_id(vcpu->kvm, cp->a0);

	if (!target)
		return SBI_ERR_INVALID_PARAM;
	return kvm_riscv_hart_start(target, cp->a1, cp->a2);
}

static int kvm_sbi_hsm_vcpu_stop(struct kvm_vcpu *vcpu)
{
	if (vcpu->arch.power_off)
		return SBI_ERR_FAILURE;

	kvm_riscv_vcpu_power_off(vcpu);

	return 0;
}

static int kvm_sbi_hsm_vcpu_get_status(struct kvm_vcpu *vcpu)
{
	struct kvm_cpu_context *cp = &vcpu->arch.guest_context;
	unsigned long target_vcpuid = cp->a0;
	struct kvm_vcpu *target_vcpu;

	target_vcpu = kvm_get_vcpu_by_id(vcpu->kvm, target_vcpuid);
	if (!target_vcpu)
		return SBI_ERR_INVALID_PARAM;
	if (!target_vcpu->arch.power_off)
		return SBI_HSM_STATE_STARTED;
	else if (vcpu->stat.generic.blocking)
		return SBI_HSM_STATE_SUSPENDED;
	else
		return SBI_HSM_STATE_STOPPED;
}

static int kvm_sbi_ext_hsm_handler(struct kvm_vcpu *vcpu, struct kvm_run *run,
				   struct kvm_vcpu_sbi_return *retdata)
{
	int ret = 0;
	struct kvm_cpu_context *cp = &vcpu->arch.guest_context;
	struct kvm *kvm = vcpu->kvm;
	unsigned long funcid = cp->a6;

	if ((funcid == SBI_EXT_HSM_HART_START || funcid == SBI_EXT_HSM_HART_STATUS) &&
	    cp->a0 < KVM_MAX_VCPUS && READ_ONCE(kvm->arch.gvm_irqs)) {
		struct kvm_vcpu *target = kvm_get_vcpu_by_id(kvm, cp->a0);

		if (target && gvm_riscv_remote(target)) {
			bool start = funcid == SBI_EXT_HSM_HART_START;

			ret = gvm_riscv_send(kvm, cp->a0, start ? GVM_HART_START :
					     GVM_HART_STATUS, cp->a1, cp->a2);
			if (!start && ret >= 0)
				retdata->out_val = ret;
			retdata->err_val = ret < 0 ? ret : 0;
			return 0;
		}
	}

	switch (funcid) {
	case SBI_EXT_HSM_HART_START:
		mutex_lock(&kvm->lock);
		ret = kvm_sbi_hsm_vcpu_start(vcpu);
		mutex_unlock(&kvm->lock);
		break;
	case SBI_EXT_HSM_HART_STOP:
		ret = kvm_sbi_hsm_vcpu_stop(vcpu);
		break;
	case SBI_EXT_HSM_HART_STATUS:
		ret = kvm_sbi_hsm_vcpu_get_status(vcpu);
		if (ret >= 0) {
			retdata->out_val = ret;
			retdata->err_val = 0;
		}
		return 0;
	case SBI_EXT_HSM_HART_SUSPEND:
		switch (cp->a0) {
		case SBI_HSM_SUSPEND_RET_DEFAULT:
			kvm_riscv_vcpu_wfi(vcpu);
			break;
		case SBI_HSM_SUSPEND_NON_RET_DEFAULT:
			ret = SBI_ERR_NOT_SUPPORTED;
			break;
		default:
			ret = SBI_ERR_INVALID_PARAM;
		}
		break;
	default:
		ret = SBI_ERR_NOT_SUPPORTED;
	}

	retdata->err_val = ret;

	return 0;
}

const struct kvm_vcpu_sbi_extension vcpu_sbi_ext_hsm = {
	.extid_start = SBI_EXT_HSM,
	.extid_end = SBI_EXT_HSM,
	.handler = kvm_sbi_ext_hsm_handler,
};
