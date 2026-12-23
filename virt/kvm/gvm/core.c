// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include "gvm-ops.h"

static DEFINE_MUTEX(provider_lock);
static const struct kvm_gvm_ops *provider;

int kvm_gvm_register(const struct kvm_gvm_ops *ops)
{
	int ret = 0;

	mutex_lock(&provider_lock);
	if (provider)
		ret = -EBUSY;
	else
		provider = ops;
	mutex_unlock(&provider_lock);
	return ret;
}
EXPORT_SYMBOL_NS_GPL(kvm_gvm_register, KVM_GVM);

void kvm_gvm_unregister(const struct kvm_gvm_ops *ops)
{
	mutex_lock(&provider_lock);
	if (!WARN_ON(provider != ops))
		provider = NULL;
	mutex_unlock(&provider_lock);
}
EXPORT_SYMBOL_NS_GPL(kvm_gvm_unregister, KVM_GVM);

u32 kvm_gvm_caps(void)
{
	u32 caps = 0;

	mutex_lock(&provider_lock);
	if (provider && try_module_get(provider->owner)) {
		caps = provider->caps;
		module_put(provider->owner);
	}
	mutex_unlock(&provider_lock);
	return caps;
}

/* Only a GVM setup ioctl binds a VM. Hold one reference until teardown,
 * including partial initialization. No registry lock on the vCPU path.
 */
long kvm_gvm_ioctl(struct kvm *kvm, unsigned int ioctl, unsigned long arg)
{
	const struct kvm_gvm_ops *ops = smp_load_acquire(&kvm->arch.gvm_ops);

	if (!ops) {
		switch (ioctl) {
		case KVM_DSM_SET_TRANSPORT:
		case KVM_DSM_ENABLE:
			break;
		default:
			if (!gvm_arch_setup_ioctl(ioctl))
				return -EOPNOTSUPP;
		}
		mutex_lock(&provider_lock);
		ops = kvm->arch.gvm_ops;
		if (!ops && provider && try_module_get(provider->owner)) {
			int ret;

			ops = provider;
			ret = ops->create(kvm);
			if (ret) {
				module_put(ops->owner);
				mutex_unlock(&provider_lock);
				return ret;
			}
			smp_store_release(&kvm->arch.gvm_ops, ops);
		}
		mutex_unlock(&provider_lock);
		if (!ops)
			return -EOPNOTSUPP;
	}
	return ops->ioctl(kvm, ioctl, arg);
}

void kvm_gvm_stop(struct kvm *kvm)
{
	const struct kvm_gvm_ops *ops = smp_load_acquire(&kvm->arch.gvm_ops);

	if (ops)
		ops->stop(kvm);
}

void kvm_gvm_destroy(struct kvm *kvm)
{
	const struct kvm_gvm_ops *ops = kvm->arch.gvm_ops;

	if (ops) {
		ops->destroy(kvm);
		WRITE_ONCE(kvm->arch.gvm_ops, NULL);
		module_put(ops->owner);
	}
}

int kvm_gvm_vcpu_acquire_page(struct kvm_vcpu *vcpu,
		struct kvm_memory_slot **slot, gfn_t gfn, bool write)
{
	const struct kvm_gvm_ops *ops = smp_load_acquire(&vcpu->kvm->arch.gvm_ops);

	if (ops)
		return ops->vcpu_acquire_page(vcpu, slot, gfn, write);
	if (slot)
		*slot = kvm_vcpu_gfn_to_memslot(vcpu, gfn);
	return ACC_ALL;
}

void kvm_gvm_vcpu_release_page(struct kvm_vcpu *vcpu,
		struct kvm_memory_slot *slot, gfn_t gfn)
{
	const struct kvm_gvm_ops *ops = smp_load_acquire(&vcpu->kvm->arch.gvm_ops);

	if (ops)
		ops->vcpu_release_page(vcpu, slot, gfn);
}

int kvm_gvm_acquire(struct kvm *kvm, struct kvm_memslots **slots, gpa_t gpa,
		unsigned long len, bool write)
{
	const struct kvm_gvm_ops *ops = smp_load_acquire(&kvm->arch.gvm_ops);

	if (ops)
		return ops->acquire(kvm, slots, gpa, len, write);
	if (slots)
		*slots = __kvm_memslots(kvm, 0);
	return ACC_ALL;
}

int kvm_gvm_vcpu_acquire(struct kvm_vcpu *vcpu, struct kvm_memslots **slots,
		gpa_t gpa, unsigned long len, bool write)
{
	const struct kvm_gvm_ops *ops = smp_load_acquire(&vcpu->kvm->arch.gvm_ops);

	if (ops)
		return ops->vcpu_acquire(vcpu, slots, gpa, len, write);
	if (slots)
		*slots = kvm_vcpu_memslots(vcpu);
	return ACC_ALL;
}

void kvm_gvm_release(struct kvm *kvm, struct kvm_memslots *slot, gpa_t gpa,
		unsigned long len)
{
	const struct kvm_gvm_ops *ops = smp_load_acquire(&kvm->arch.gvm_ops);

	if (ops)
		ops->release(kvm, slot, gpa, len);
}

void kvm_gvm_vcpu_release(struct kvm_vcpu *vcpu, struct kvm_memslots *slots,
		gpa_t gpa, unsigned long len)
{
	const struct kvm_gvm_ops *ops = smp_load_acquire(&vcpu->kvm->arch.gvm_ops);

	if (ops)
		ops->vcpu_release(vcpu, slots, gpa, len);
}

int kvm_gvm_register_memslot_hva(struct kvm *kvm, struct kvm_memory_slot *slot,
		unsigned long npages)
{
	const struct kvm_gvm_ops *ops = smp_load_acquire(&kvm->arch.gvm_ops);

	if (ops)
		return ops->register_memslot_hva(kvm, slot, npages);
	return 0;
}

int kvm_gvm_add_memslot(struct kvm *kvm, struct kvm_memory_slot *slot,
		int as_id)
{
	const struct kvm_gvm_ops *ops = smp_load_acquire(&kvm->arch.gvm_ops);

	if (ops)
		return ops->add_memslot(kvm, slot, as_id);
	return 0;
}

void kvm_gvm_remove_memslot(struct kvm *kvm, struct kvm_memory_slot *slot)
{
	const struct kvm_gvm_ops *ops = smp_load_acquire(&kvm->arch.gvm_ops);

	if (ops)
		ops->remove_memslot(kvm, slot);
}

/* Private interface between the paired KVM and GiantVM builds. */
EXPORT_SYMBOL_NS_GPL(kvm_io_bus_register_dev, KVM_GVM);
EXPORT_SYMBOL_NS_GPL(kvm_io_bus_unregister_dev, KVM_GVM);
EXPORT_SYMBOL_NS_GPL(__kvm_read_guest_page, KVM_GVM);
EXPORT_SYMBOL_NS_GPL(__kvm_write_guest_page, KVM_GVM);
EXPORT_SYMBOL_NS_GPL(kvm_kvzalloc, KVM_GVM);
EXPORT_SYMBOL_NS_GPL(kvm_vcpu_gfn_to_memslot, KVM_GVM);
