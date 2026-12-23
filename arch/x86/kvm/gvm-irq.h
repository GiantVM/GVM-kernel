/* SPDX-License-Identifier: GPL-2.0 */
#ifndef KVM_X86_GVM_IRQ_H
#define KVM_X86_GVM_IRQ_H
#include <linux/kvm_host.h>
struct dest_map;
int gvm_irq_attach(struct kvm *kvm, void __user *arg, bool rdma);
void gvm_irq_stop(struct kvm *kvm);
void gvm_irq_free(struct kvm *kvm);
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
#endif
