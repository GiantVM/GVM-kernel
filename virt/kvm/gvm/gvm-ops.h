/* SPDX-License-Identifier: GPL-2.0 */
#ifndef KVM_GVM_OPS_H
#define KVM_GVM_OPS_H
#include "dsm.h"
#include "gvm-irq.h"
#include "gvm-ioeventfd.h"

bool kvm_gvm_restrict(struct kvm *kvm, struct kvm_memory_slot *slot,
		      gfn_t gfn, bool readonly);
long gvm_arch_ioctl(struct kvm *kvm, unsigned int ioctl, unsigned long arg);

struct kvm_gvm_ops {
	struct module *owner;
	u32 caps;
	struct gvm_arch_ops arch;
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
};

void gvm_arch_init(struct kvm_gvm_ops *ops);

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
#endif
