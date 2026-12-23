// SPDX-License-Identifier: GPL-2.0
#include "gvm-ops.h"
#include "x86.h"
#include "lapic.h"

/*
 * DSM owners share a time origin, not a memory page. Install each new
 * slope at the current point on the previous line. Bound phase recovery
 * to 50 ppm over a one-second horizon. Never step the running VM.
 */
int gvm_set_tsc(struct kvm *kvm, void __user *argp)
{
	struct kvm_arch *ka = &kvm->arch;
	struct kvm_gvm_tsc sample;
	unsigned long flags;
	u64 now, ratio, guest, target;
	s64 error, ppb;

	if (!READ_ONCE(ka->dsm_enabled) || !kvm_gvm_tsc_khz())
		return -EOPNOTSUPP;
	if (copy_from_user(&sample, argp, sizeof(sample)))
		return -EFAULT;
	if (!tsc_khz || sample.khz != tsc_khz ||
	    sample.rate_ppb < -200000 || sample.rate_ppb > 200000)
		return -EINVAL;

	ppb = sample.rate_ppb;
	ratio = mul_u64_u32_div(kvm_caps.default_tsc_scaling_ratio,
				NSEC_PER_SEC + ppb, NSEC_PER_SEC);
	raw_spin_lock_irqsave(&ka->tsc_write_lock, flags);
	now = rdtsc_ordered();
	if (now - sample.host_tsc > (u64)tsc_khz * 2000) {
		raw_spin_unlock_irqrestore(&ka->tsc_write_lock, flags);
		return -ESTALE;
	}
	target = sample.guest_tsc + kvm_scale_tsc(now - sample.host_tsc, ratio);
	guest = target;
	if (ka->gvm_tsc_generation) {
		guest = kvm_scale_tsc(now, ka->gvm_tsc_ratio) + ka->gvm_tsc_offset;
		error = clamp_t(s64, target - guest, -(s64)tsc_khz, (s64)tsc_khz);
		ppb += clamp_t(s64, div_s64(error * 1000000, tsc_khz),
			       -50000, 50000);
		ratio = mul_u64_u32_div(kvm_caps.default_tsc_scaling_ratio,
					NSEC_PER_SEC + ppb, NSEC_PER_SEC);
	}
	if (!ratio || ratio >= kvm_caps.max_tsc_scaling_ratio) {
		raw_spin_unlock_irqrestore(&ka->tsc_write_lock, flags);
		return -ERANGE;
	}
	ka->gvm_tsc_ratio = ratio;
	ka->gvm_tsc_offset = guest - kvm_scale_tsc(now, ratio);
	WRITE_ONCE(ka->gvm_tsc_generation, ka->gvm_tsc_generation + 1);
	raw_spin_unlock_irqrestore(&ka->tsc_write_lock, flags);
	/* Running vCPUs must leave guest mode. Sleeping ones catch up at entry. */
	kvm_make_all_cpus_request(kvm, KVM_REQ_GVM_TSC);
	return 0;
}
