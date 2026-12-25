// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include "gvm-ops.h"

static int gvm_create(struct kvm *kvm)
{
	struct kvm_gvm *gvm = kzalloc(sizeof(*gvm), GFP_KERNEL);

	if (!gvm)
		return -ENOMEM;
	mutex_init(&gvm->dsm_lock);
	mutex_init(&gvm->apply_lock);
	init_llist_head(&gvm->apply_pending);
	kvm->arch.gvm = gvm;
	return 0;
}

static void gvm_stop(struct kvm *kvm)
{
	gvm_notify_stop(kvm);
	gvm_irq_stop(kvm);
	kvm_dsm_stop(kvm);
}

static void gvm_destroy(struct kvm *kvm)
{
	gvm_notify_free(kvm);
	gvm_irq_free(kvm);
	kvm_gvm_shm_leave(kvm);
	kvm_dsm_free(kvm);
	kfree(kvm->arch.gvm);
	kvm->arch.gvm = NULL;
}

static long gvm_ioctl(struct kvm *kvm, unsigned int ioctl, unsigned long arg)
{
	void __user *argp = (void __user *)arg;
	int r;

	switch (ioctl) {
	case KVM_GVM_SHM_ENABLE: {
		struct kvm_gvm_shm p;

		if (copy_from_user(&p, argp, sizeof(p)))
			return -EFAULT;
		mutex_lock(&kvm->arch.gvm->dsm_lock);
		r = kvm_gvm_shm_enable(kvm, &p);
		mutex_unlock(&kvm->arch.gvm->dsm_lock);
		return r;
	}
	case KVM_GVM_NOTIFY_LINKS:
		mutex_lock(&kvm->arch.gvm->dsm_lock);
		r = gvm_notify_attach(kvm, argp);
		mutex_unlock(&kvm->arch.gvm->dsm_lock);
		break;
	case KVM_GVM_IOEVENTFD:
		r = gvm_notify_export(kvm, argp);
		break;
	case KVM_GVM_IRQ_RDMA_LINKS:
	case KVM_GVM_IRQ_LINKS:
		mutex_lock(&kvm->arch.gvm->dsm_lock);
		r = gvm_irq_attach(kvm, argp, ioctl == KVM_GVM_IRQ_RDMA_LINKS);
		mutex_unlock(&kvm->arch.gvm->dsm_lock);
		return r;
	default:
		return gvm_arch_ioctl(kvm, ioctl, arg);
	}
	return r;
}

static struct kvm_gvm_ops gvm_ops __ro_after_init = {
	.owner = THIS_MODULE,
	.ioctl = gvm_ioctl,
	.create = gvm_create,
	.stop = gvm_stop,
	.destroy = gvm_destroy,
	.vcpu_acquire_page = kvm_dsm_vcpu_acquire_page,
	.vcpu_release_page = kvm_dsm_vcpu_release_page,
	.acquire = kvm_dsm_acquire,
	.vcpu_acquire = kvm_dsm_vcpu_acquire,
	.release = kvm_dsm_release,
	.vcpu_release = kvm_dsm_vcpu_release,
	.prepare_memslot = kvm_dsm_prepare_memslot,
};

static int __init gvm_init(void)
{
	gvm_ops.caps = kvm_dsm_transports() | KVM_GVM_CAP_SHM | KVM_GVM_CAP_SHM_IRQ;
	gvm_arch_init(&gvm_ops);
	return kvm_gvm_register(&gvm_ops);
}

static void __exit gvm_exit(void)
{
	kvm_gvm_unregister(&gvm_ops);
}

module_init(gvm_init);
module_exit(gvm_exit);
MODULE_IMPORT_NS(KVM_GVM);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("GiantVM distributed KVM support");
