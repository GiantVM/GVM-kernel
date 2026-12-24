// SPDX-License-Identifier: GPL-2.0
#include "gvm-ops.h"

long gvm_arch_ioctl(struct kvm *kvm, unsigned int ioctl, unsigned long arg)
{
	void __user *argp = (void __user *)arg;

	switch (ioctl) {
	case KVM_GVM_ARM_LOCAL_CPUS: {
		u32 count, nodes;
		int ret = -EINVAL;

		if (get_user(count, (u32 __user *)argp))
			return -EFAULT;
		mutex_lock(&kvm->lock);
		nodes = gvm_uses_shm(kvm) ? 2 : kvm->arch.gvm->cluster_iplist_len;
		if (kvm_gvm_active(kvm) && nodes && !kvm->created_vcpus &&
		    !kvm->arch.local_cpu_num && count &&
		    count <= KVM_MAX_VCPUS / nodes) {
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

void gvm_arch_init(struct kvm_gvm_ops *ops)
{
	ops->arch.send_event = gvm_arm_send;
}
