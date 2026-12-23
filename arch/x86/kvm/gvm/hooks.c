// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include "gvm-ops.h"
#include "mmu.h"
#include "x86.h"
#include "lapic.h"
#include "ioapic.h"

bool kvm_gvm_ipi_targets_local(struct kvm_lapic *src, u64 icr)
{
	const struct kvm_gvm_ops *ops = smp_load_acquire(&src->vcpu->kvm->arch.gvm_ops);

	return ops && ops->arch.ipi_targets_local(src, icr);
}

void kvm_gvm_irq_apic_base(struct kvm_vcpu *v, u64 base)
{
	const struct kvm_gvm_ops *ops = smp_load_acquire(&v->kvm->arch.gvm_ops);

	if (ops)
		ops->arch.irq_apic_base(v, base);
}

void kvm_gvm_irq_apic_write(struct kvm_vcpu *v, u32 reg, u32 val)
{
	const struct kvm_gvm_ops *ops = smp_load_acquire(&v->kvm->arch.gvm_ops);

	if (ops)
		ops->arch.irq_apic_write(v, reg, val);
}

bool kvm_gvm_irq_remote(struct kvm_vcpu *v)
{
	const struct kvm_gvm_ops *ops = smp_load_acquire(&v->kvm->arch.gvm_ops);

	if (ops)
		return ops->arch.irq_remote(v);
	return false;
}

int kvm_gvm_irq_send(struct kvm_vcpu *v, const struct kvm_lapic_irq *irq,
		 struct dest_map *map)
{
	const struct kvm_gvm_ops *ops = smp_load_acquire(&v->kvm->arch.gvm_ops);

	if (ops)
		return ops->arch.irq_send(v, irq, map);
	return 0;
}

bool kvm_gvm_irq_eoi(struct kvm_vcpu *v, int vector, bool level)
{
	const struct kvm_gvm_ops *ops = smp_load_acquire(&v->kvm->arch.gvm_ops);

	if (ops)
		return ops->arch.irq_eoi(v, vector, level);
	return false;
}

int kvm_gvm_irq_bus_read(struct kvm_vcpu *v, enum kvm_bus bus, gpa_t addr,
		     int len, void *val)
{
	const struct kvm_gvm_ops *ops = smp_load_acquire(&v->kvm->arch.gvm_ops);

	if (ops)
		return ops->arch.irq_bus_read(v, bus, addr, len, val);
	return kvm_io_bus_read(v, bus, addr, len, val);
}

int kvm_gvm_irq_bus_write(struct kvm_vcpu *v, enum kvm_bus bus, gpa_t addr,
		      int len, const void *val)
{
	const struct kvm_gvm_ops *ops = smp_load_acquire(&v->kvm->arch.gvm_ops);

	if (ops)
		return ops->arch.irq_bus_write(v, bus, addr, len, val);
	return kvm_io_bus_write(v, bus, addr, len, val);
}

EXPORT_SYMBOL_NS_GPL(kvm_apic_map_get_dest_lapic, KVM_GVM);
EXPORT_SYMBOL_NS_GPL(kvm_apic_set_irq, KVM_GVM);
EXPORT_SYMBOL_NS_GPL(kvm_io_bus_read, KVM_GVM);
EXPORT_SYMBOL_NS_GPL(kvm_ioapic_update_eoi, KVM_GVM);
EXPORT_SYMBOL_NS_GPL(kvm_scale_tsc, KVM_GVM);
EXPORT_SYMBOL_NS_GPL(kvm_set_apic_base, KVM_GVM);
EXPORT_SYMBOL_NS_GPL(kvm_x2apic_icr_write, KVM_GVM);
