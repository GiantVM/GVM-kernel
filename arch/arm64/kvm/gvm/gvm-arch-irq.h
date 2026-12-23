/* SPDX-License-Identifier: GPL-2.0 */
#ifndef KVM_ARM_GVM_IRQ_H
#define KVM_ARM_GVM_IRQ_H
int gvm_arm_send(struct kvm *kvm, const struct kvm_gvm_arm_event *event);

struct gvm_arch_ops {
	typeof(&gvm_arm_send) send_event;
};

static inline void gvm_arch_destroy(struct kvm *kvm) {}

static inline bool gvm_arch_setup_ioctl(unsigned int cmd)
{
	return false;
}

void kvm_gvm_forward(struct kvm_vcpu *vcpu, u32 kind, u32 target,
		     u64 addr, u64 value, u32 flags);
int kvm_gvm_send_event(struct kvm *kvm, const struct kvm_gvm_arm_event *event);
#endif
