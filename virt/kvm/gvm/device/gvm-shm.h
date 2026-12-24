/* SPDX-License-Identifier: GPL-2.0 */
#ifndef KVM_GVM_SHM_H
#define KVM_GVM_SHM_H
#include <linux/kvm_host.h>

#if defined(CONFIG_ARM64) || defined(CONFIG_RISCV)
#include "gvm-types.h"
#define gvm_shm_slot(vm) ((vm)->arch.gvm->shm_group)
#else
#define gvm_shm_slot(vm) ((vm)->arch.gvm_shm)
#endif

static inline bool gvm_uses_shm(struct kvm *kvm)
{
	return kvm->arch.gvm && READ_ONCE(gvm_shm_slot(kvm));
}

static inline bool kvm_gvm_active(struct kvm *kvm)
{
	return kvm->arch.dsm_enabled || gvm_uses_shm(kvm);
}

int kvm_gvm_shm_enable(struct kvm *kvm, const struct kvm_gvm_shm *p);
void kvm_gvm_shm_leave(struct kvm *kvm);
#endif
