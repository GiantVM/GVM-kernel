/* SPDX-License-Identifier: GPL-2.0 */
#ifndef KVM_X86_GVM_SHM_H
#define KVM_X86_GVM_SHM_H
#include <linux/kvm_host.h>

static inline bool kvm_gvm_active(struct kvm *kvm)
{
	return kvm->arch.dsm_enabled || READ_ONCE(kvm->arch.gvm_shm);
}

int kvm_gvm_shm_enable(struct kvm *kvm, const struct kvm_gvm_shm *p);
void kvm_gvm_shm_leave(struct kvm *kvm);
#endif
