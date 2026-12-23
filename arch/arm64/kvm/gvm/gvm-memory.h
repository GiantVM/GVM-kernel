/* SPDX-License-Identifier: GPL-2.0 */
static inline bool gvm_in_smm(struct kvm_vcpu *vcpu)
{
	return false;
}

static inline bool gvm_uses_shm(struct kvm *kvm)
{
	return false;
}

static inline bool kvm_gvm_active(struct kvm *kvm)
{
	return READ_ONCE(kvm->arch.dsm_enabled);
}
