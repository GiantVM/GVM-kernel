/* SPDX-License-Identifier: GPL-2.0 */
#ifndef KVM_GVM_OPS_H
#define KVM_GVM_OPS_H
#include "dsm.h"
#ifdef CONFIG_X86
#include "gvm-irq.h"
#include "gvm-shm.h"
#include "gvm-ioeventfd.h"
#endif

bool kvm_gvm_restrict(struct kvm *kvm, struct kvm_memory_slot *slot,
		      gfn_t gfn, bool readonly);
long gvm_arch_ioctl(struct kvm *kvm, unsigned int ioctl, unsigned long arg);

#ifdef CONFIG_X86
unsigned int kvm_gvm_tsc_khz(void);
bool gvm_ipi_targets_local(struct kvm_lapic *src, u64 icr);
bool kvm_apic_map_get_dest_lapic(struct kvm *kvm, struct kvm_lapic **src,
				struct kvm_lapic_irq *irq, struct kvm_apic_map *map,
				struct kvm_lapic ***dst, unsigned long *bitmap);
#else
void gvm_arm_forward(struct kvm_vcpu *vcpu, u32 kind, u32 target,
		     u64 addr, u64 value, u32 flags);
#endif

struct kvm_gvm_ops {
	struct module *owner;
	u32 caps;
#ifdef CONFIG_X86
	typeof(&gvm_ipi_targets_local) ipi_targets_local;
#else
	typeof(&gvm_arm_forward) forward;
#endif
	int (*create)(struct kvm *kvm);
	typeof(&gvm_arch_ioctl) ioctl;
	void (*stop)(struct kvm *kvm);
	void (*destroy)(struct kvm *kvm);
	typeof(&kvm_dsm_vcpu_acquire_page) vcpu_acquire_page;
	typeof(&kvm_dsm_vcpu_release_page) vcpu_release_page;
	typeof(&kvm_dsm_acquire) acquire;
	typeof(&kvm_dsm_vcpu_acquire) vcpu_acquire;
	typeof(&kvm_dsm_release) release;
	typeof(&kvm_dsm_vcpu_release) vcpu_release;
	typeof(&kvm_dsm_register_memslot_hva) register_memslot_hva;
	typeof(&kvm_dsm_add_memslot) add_memslot;
	typeof(&kvm_dsm_remove_memslot) remove_memslot;
#ifdef CONFIG_X86
	typeof(&gvm_irq_apic_base) irq_apic_base;
	typeof(&gvm_irq_apic_write) irq_apic_write;
	typeof(&gvm_irq_remote) irq_remote;
	typeof(&gvm_irq_send) irq_send;
	typeof(&gvm_irq_eoi) irq_eoi;
	typeof(&gvm_irq_bus_read) irq_bus_read;
	typeof(&gvm_irq_bus_write) irq_bus_write;
#endif
};

#ifdef CONFIG_ARM64
static inline void kvm_gvm_forward(struct kvm_vcpu *vcpu, u32 kind, u32 target,
				   u64 addr, u64 value, u32 flags)
{
	const struct kvm_gvm_ops *ops = smp_load_acquire(&vcpu->kvm->arch.gvm_ops);

	if (ops)
		ops->forward(vcpu, kind, target, addr, value, flags);
}
#endif

int kvm_gvm_register(const struct kvm_gvm_ops *ops);
void kvm_gvm_unregister(const struct kvm_gvm_ops *ops);
u32 kvm_gvm_caps(void);
long kvm_gvm_ioctl(struct kvm *kvm, unsigned int ioctl, unsigned long arg);
void kvm_gvm_stop(struct kvm *kvm);
void kvm_gvm_destroy(struct kvm *kvm);
int kvm_gvm_vcpu_acquire_page(struct kvm_vcpu *vcpu,
		struct kvm_memory_slot **slot, gfn_t gfn, bool write);
void kvm_gvm_vcpu_release_page(struct kvm_vcpu *vcpu,
		struct kvm_memory_slot *slot, gfn_t gfn);
int kvm_gvm_acquire(struct kvm *kvm, struct kvm_memslots **slots, gpa_t gpa,
		unsigned long len, bool write);
int kvm_gvm_vcpu_acquire(struct kvm_vcpu *vcpu, struct kvm_memslots **slots,
		gpa_t gpa, unsigned long len, bool write);
void kvm_gvm_release(struct kvm *kvm, struct kvm_memslots *slot, gpa_t gpa,
		unsigned long len);
void kvm_gvm_vcpu_release(struct kvm_vcpu *vcpu, struct kvm_memslots *slots,
		gpa_t gpa, unsigned long len);
int kvm_gvm_register_memslot_hva(struct kvm *kvm, struct kvm_memory_slot *slot,
		unsigned long npages);
int kvm_gvm_add_memslot(struct kvm *kvm, struct kvm_memory_slot *slot,
		int as_id);
void kvm_gvm_remove_memslot(struct kvm *kvm, struct kvm_memory_slot *slot);
#ifdef CONFIG_X86
void kvm_gvm_irq_apic_base(struct kvm_vcpu *v, u64 base);
void kvm_gvm_irq_apic_write(struct kvm_vcpu *v, u32 reg, u32 val);
bool kvm_gvm_irq_remote(struct kvm_vcpu *v);
int kvm_gvm_irq_send(struct kvm_vcpu *v, const struct kvm_lapic_irq *irq,
		 struct dest_map *map);
bool kvm_gvm_irq_eoi(struct kvm_vcpu *v, int vector, bool level);
int kvm_gvm_irq_bus_read(struct kvm_vcpu *v, enum kvm_bus bus, gpa_t addr,
		     int len, void *val);
int kvm_gvm_irq_bus_write(struct kvm_vcpu *v, enum kvm_bus bus, gpa_t addr,
		      int len, const void *val);
#endif
#endif
