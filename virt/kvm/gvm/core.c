// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include "gvm-ops.h"
#ifdef CONFIG_X86
#include "mmu.h"
#include "x86.h"
#include "lapic.h"
#include "ioapic.h"
#else
#include <kvm/arm_psci.h>
#include "vgic/vgic.h"
#endif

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
#ifdef CONFIG_X86
		case KVM_GVM_SHM_ENABLE:
#endif
			break;
		default:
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

#ifdef CONFIG_X86

bool kvm_gvm_ipi_targets_local(struct kvm_lapic *src, u64 icr)
{
	const struct kvm_gvm_ops *ops = smp_load_acquire(&src->vcpu->kvm->arch.gvm_ops);

	return ops && ops->ipi_targets_local(src, icr);
}

void kvm_gvm_irq_apic_base(struct kvm_vcpu *v, u64 base)
{
	const struct kvm_gvm_ops *ops = smp_load_acquire(&v->kvm->arch.gvm_ops);

	if (ops)
		ops->irq_apic_base(v, base);
}

void kvm_gvm_irq_apic_write(struct kvm_vcpu *v, u32 reg, u32 val)
{
	const struct kvm_gvm_ops *ops = smp_load_acquire(&v->kvm->arch.gvm_ops);

	if (ops)
		ops->irq_apic_write(v, reg, val);
}

bool kvm_gvm_irq_remote(struct kvm_vcpu *v)
{
	const struct kvm_gvm_ops *ops = smp_load_acquire(&v->kvm->arch.gvm_ops);

	if (ops)
		return ops->irq_remote(v);
	return false;
}

int kvm_gvm_irq_send(struct kvm_vcpu *v, const struct kvm_lapic_irq *irq,
		 struct dest_map *map)
{
	const struct kvm_gvm_ops *ops = smp_load_acquire(&v->kvm->arch.gvm_ops);

	if (ops)
		return ops->irq_send(v, irq, map);
	return 0;
}

bool kvm_gvm_irq_eoi(struct kvm_vcpu *v, int vector, bool level)
{
	const struct kvm_gvm_ops *ops = smp_load_acquire(&v->kvm->arch.gvm_ops);

	if (ops)
		return ops->irq_eoi(v, vector, level);
	return false;
}

int kvm_gvm_irq_bus_read(struct kvm_vcpu *v, enum kvm_bus bus, gpa_t addr,
		     int len, void *val)
{
	const struct kvm_gvm_ops *ops = smp_load_acquire(&v->kvm->arch.gvm_ops);

	if (ops)
		return ops->irq_bus_read(v, bus, addr, len, val);
	return kvm_io_bus_read(v, bus, addr, len, val);
}

int kvm_gvm_irq_bus_write(struct kvm_vcpu *v, enum kvm_bus bus, gpa_t addr,
		      int len, const void *val)
{
	const struct kvm_gvm_ops *ops = smp_load_acquire(&v->kvm->arch.gvm_ops);

	if (ops)
		return ops->irq_bus_write(v, bus, addr, len, val);
	return kvm_io_bus_write(v, bus, addr, len, val);
}
#endif

/* Private interface between the paired KVM and GiantVM builds. */
EXPORT_SYMBOL_NS_GPL(__kvm_read_guest_page, KVM_GVM);
EXPORT_SYMBOL_NS_GPL(__kvm_write_guest_page, KVM_GVM);
EXPORT_SYMBOL_NS_GPL(kvm_kvzalloc, KVM_GVM);
EXPORT_SYMBOL_NS_GPL(kvm_vcpu_gfn_to_memslot, KVM_GVM);
#ifdef CONFIG_X86
EXPORT_SYMBOL_NS_GPL(kvm_apic_map_get_dest_lapic, KVM_GVM);
EXPORT_SYMBOL_NS_GPL(kvm_apic_set_irq, KVM_GVM);
EXPORT_SYMBOL_NS_GPL(kvm_io_bus_read, KVM_GVM);
EXPORT_SYMBOL_NS_GPL(kvm_io_bus_register_dev, KVM_GVM);
EXPORT_SYMBOL_NS_GPL(kvm_io_bus_unregister_dev, KVM_GVM);
EXPORT_SYMBOL_NS_GPL(kvm_ioapic_update_eoi, KVM_GVM);
EXPORT_SYMBOL_NS_GPL(kvm_scale_tsc, KVM_GVM);
EXPORT_SYMBOL_NS_GPL(kvm_set_apic_base, KVM_GVM);
EXPORT_SYMBOL_NS_GPL(kvm_x2apic_icr_write, KVM_GVM);
#else
EXPORT_SYMBOL_NS_GPL(kvm_dsm_vgic_mmio_write, KVM_GVM);
EXPORT_SYMBOL_NS_GPL(vgic_v3_dispatch_sgi, KVM_GVM);
EXPORT_SYMBOL_NS_GPL(kvm_psci_start_cpu, KVM_GVM);
EXPORT_SYMBOL_NS_GPL(kvm_vgic_inject_irq, KVM_GVM);
#endif
