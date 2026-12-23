// SPDX-License-Identifier: GPL-2.0
#include "gvm-ops.h"
#include <kvm/arm_psci.h>
#include "vgic/vgic.h"

void gvm_arm_forward(struct kvm_vcpu *vcpu, u32 kind, u32 target,
		     u64 addr, u64 value, u32 flags)
{
	vcpu->arch.gvm_event = (struct kvm_gvm_arm_event) {
		.kind = kind, .source = vcpu->vcpu_id, .target = target,
		.address = addr, .value = value, .flags = flags,
	};
	kvm_make_request(KVM_REQ_GVM_FORWARD, vcpu);
}

static int gvm_arm_inject(struct kvm *kvm, void __user *argp)
{
	struct kvm_gvm_arm_event e;
	struct kvm_vcpu *vcpu;

	if (!kvm->arch.local_cpu_num || !irqchip_in_kernel(kvm))
		return -EINVAL;
	if (copy_from_user(&e, argp, sizeof(e)))
		return -EFAULT;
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

long gvm_arch_ioctl(struct kvm *kvm, unsigned int ioctl, unsigned long arg)
{
	void __user *argp = (void __user *)arg;

	switch (ioctl) {
	case KVM_GVM_ARM_INJECT:
		return gvm_arm_inject(kvm, argp);
	case KVM_GVM_ARM_LOCAL_CPUS: {
		u32 count;
		int ret = -EINVAL;

		if (get_user(count, (u32 __user *)argp))
			return -EFAULT;
		mutex_lock(&kvm->lock);
		if (kvm->arch.dsm_enabled && !kvm->created_vcpus &&
		    !kvm->arch.local_cpu_num && count &&
		    count <= KVM_MAX_VCPUS / kvm->arch.gvm->cluster_iplist_len) {
			kvm->arch.local_cpu_num = count;
			ret = 0;
		}
		mutex_unlock(&kvm->lock);
		return ret;
	}
	default:
		return kvm_vm_ioctl_dsm(kvm, ioctl, arg);
	}
}
