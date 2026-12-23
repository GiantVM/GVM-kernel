// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include "gvm-ops.h"

static int gvm_create(struct kvm *kvm)
{
	struct kvm_gvm *gvm = kzalloc(sizeof(*gvm), GFP_KERNEL);

	if (!gvm)
		return -ENOMEM;
	mutex_init(&gvm->dsm_lock);
	kvm->arch.gvm = gvm;
	return 0;
}

static void gvm_stop(struct kvm *kvm)
{
#ifdef CONFIG_X86
	gvm_notify_stop(kvm);
	gvm_irq_stop(kvm);
#else
	kvm_dsm_stop(kvm);
#endif
}

static void gvm_destroy(struct kvm *kvm)
{
#ifdef CONFIG_X86
	gvm_notify_free(kvm);
	gvm_irq_free(kvm);
	kvm_gvm_shm_leave(kvm);
#endif
	kvm_dsm_free(kvm);
	kfree(kvm->arch.gvm);
	kvm->arch.gvm = NULL;
}

static struct kvm_gvm_ops gvm_ops __ro_after_init = {
	.owner = THIS_MODULE,
	.ioctl = gvm_arch_ioctl,
#ifdef CONFIG_X86
	.ipi_targets_local = gvm_ipi_targets_local,
#else
	.forward = gvm_arm_forward,
#endif
	.create = gvm_create,
	.stop = gvm_stop,
	.destroy = gvm_destroy,
	.vcpu_acquire_page = kvm_dsm_vcpu_acquire_page,
	.vcpu_release_page = kvm_dsm_vcpu_release_page,
	.acquire = kvm_dsm_acquire,
	.vcpu_acquire = kvm_dsm_vcpu_acquire,
	.release = kvm_dsm_release,
	.vcpu_release = kvm_dsm_vcpu_release,
	.register_memslot_hva = kvm_dsm_register_memslot_hva,
	.add_memslot = kvm_dsm_add_memslot,
	.remove_memslot = kvm_dsm_remove_memslot,
#ifdef CONFIG_X86
	.irq_apic_base = gvm_irq_apic_base,
	.irq_apic_write = gvm_irq_apic_write,
	.irq_remote = gvm_irq_remote,
	.irq_send = gvm_irq_send,
	.irq_eoi = gvm_irq_eoi,
	.irq_bus_read = gvm_irq_bus_read,
	.irq_bus_write = gvm_irq_bus_write,
#endif
};

static int __init gvm_init(void)
{
	gvm_ops.caps = kvm_dsm_transports();
#ifdef CONFIG_X86
	gvm_ops.caps |= KVM_GVM_CAP_SHM;
#endif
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
