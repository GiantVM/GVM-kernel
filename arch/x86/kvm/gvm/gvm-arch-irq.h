/* SPDX-License-Identifier: GPL-2.0 */
#ifndef KVM_X86_GVM_IRQ_H
#define KVM_X86_GVM_IRQ_H
#include <linux/kvm_host.h>
struct dest_map;
int gvm_set_tsc(struct kvm *kvm, void __user *argp);
void gvm_irq_apic_base(struct kvm_vcpu *v, u64 base);
void gvm_irq_apic_write(struct kvm_vcpu *v, u32 reg, u32 val);
bool gvm_irq_remote(struct kvm_vcpu *v);
int gvm_irq_send(struct kvm_vcpu *v, const struct kvm_lapic_irq *irq,
		 struct dest_map *map);
bool gvm_irq_eoi(struct kvm_vcpu *v, int vector, bool level);
int gvm_irq_bus_read(struct kvm_vcpu *v, enum kvm_bus bus, gpa_t addr,
		     int len, void *val);
int gvm_irq_bus_write(struct kvm_vcpu *v, enum kvm_bus bus, gpa_t addr,
		      int len, const void *val);
#include "gvm-shm.h"

unsigned int kvm_gvm_tsc_khz(void);
bool gvm_ipi_targets_local(struct kvm_lapic *src, u64 icr);
bool kvm_apic_map_get_dest_lapic(struct kvm *kvm, struct kvm_lapic **src,
				struct kvm_lapic_irq *irq, struct kvm_apic_map *map,
				struct kvm_lapic ***dst, unsigned long *bitmap);
struct gvm_arch_ops {
	typeof(&gvm_ipi_targets_local) ipi_targets_local;
	typeof(&gvm_irq_apic_base) irq_apic_base;
	typeof(&gvm_irq_apic_write) irq_apic_write;
	typeof(&gvm_irq_remote) irq_remote;
	typeof(&gvm_irq_send) irq_send;
	typeof(&gvm_irq_eoi) irq_eoi;
	typeof(&gvm_irq_bus_read) irq_bus_read;
	typeof(&gvm_irq_bus_write) irq_bus_write;
};

void gvm_arch_destroy(struct kvm *kvm);
static inline bool gvm_arch_setup_ioctl(unsigned int cmd)
{
	return cmd == KVM_GVM_SHM_ENABLE;
}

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
