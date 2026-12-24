// SPDX-License-Identifier: GPL-2.0
#ifndef KVM_RISCV_GVM_IRQ_H
#define KVM_RISCV_GVM_IRQ_H
#include "gvm-shm.h"

enum gvm_riscv_kind {
	GVM_HART_START, GVM_HART_STATUS, GVM_IPI, GVM_FENCE_I,
	GVM_SFENCE, GVM_EXTERNAL,
};

struct gvm_riscv_event {
	u32 kind, target;
	u64 arg, opaque, time_delta;
};

struct gvm_arch_ops {
	int (*send)(struct kvm *, struct gvm_riscv_event *);
};

static inline bool gvm_arch_irq_split(struct kvm *kvm)
{
	return false;
}

int kvm_riscv_hart_start(struct kvm_vcpu *target, unsigned long addr, unsigned long opaque);
bool gvm_riscv_remote(struct kvm_vcpu *vcpu);
int gvm_riscv_send(struct kvm *kvm, u32 target, u32 kind, u64 arg, u64 opaque);
int gvm_riscv_fence(struct kvm *kvm, unsigned long base, unsigned long mask,
		    bool instruction);
int gvm_riscv_apply(struct kvm_vcpu *vcpu, const struct gvm_riscv_event *e);
#endif
