/* SPDX-License-Identifier: GPL-2.0 */
#ifndef KVM_X86_GVM_TIME_H
#define KVM_X86_GVM_TIME_H
#include <linux/kvm_host.h>

/* Little-endian x86 hosts. One registered page per dedicated connection.
 * A slot is invalidated before update and its sequence is published last. */
#define GVM_TIME_SLOTS 32
struct gvm_time_slot {
	u64 sequence, jiffies, valid, reserved[5];
} __aligned(64);
#define GVM_COARSE_SLOTS 16
struct gvm_coarse_slot {
	u64 sequence, seconds, nanoseconds, valid, reserved[4];
} __aligned(64);
struct gvm_time_publication {
	u64 latest, reserved[7];
	struct gvm_time_slot slots[GVM_TIME_SLOTS];
	u64 coarse_latest, coarse_reserved[7];
	struct gvm_coarse_slot coarse_slots[GVM_COARSE_SLOTS];
} __aligned(64);

/* Offset 128 in the existing reserved 4KiB coarse page. Indexed by x2APIC
 * ID, not by the guest logical CPU number. Covers the 336-vCPU topology.
 * UINT64_MAX marks an unregistered/scaled/nested vCPU (guest uses MMIO).
 * Offsets are written by their own vCPU immediately before guest entry. */
#define GVM_PVTIME_OFFSET 128
#define GVM_PVTIME_VCPUS 448
struct gvm_pvtime_page {
    u64 sequence, tsc_base, ns_base, mult, valid, generation, period_ns, reserved;
    u64 tsc_offset[GVM_PVTIME_VCPUS];
};
struct gvm_time_net;
#ifdef CONFIG_KVM_DSM
bool kvm_gvm_shm_enabled(struct kvm *kvm);
int kvm_gvm_shm_enable(struct kvm *kvm, const struct kvm_gvm_shm *p);
int kvm_gvm_time_data_update(struct kvm *kvm, const struct kvm_gvm_time_data *v);
int kvm_gvm_pvtime_update(struct kvm *kvm, const struct kvm_gvm_pvtime *p);
void kvm_gvm_pvtime_vcpu(struct kvm_vcpu *vcpu);
int kvm_gvm_time_alloc(struct kvm *kvm);
void kvm_gvm_time_free(struct kvm *kvm);
int kvm_gvm_time_start(struct kvm *kvm);
long kvm_gvm_time_read(struct kvm *kvm, u64 *value);
long kvm_gvm_time_update(struct kvm *kvm, u64 value, bool valid);
bool kvm_gvm_coarse_page(struct kvm *kvm, gfn_t gfn);
int kvm_gvm_coarse_page_level(struct kvm *kvm, gfn_t gfn);
kvm_pfn_t kvm_gvm_coarse_page_pfn(struct kvm *kvm, gfn_t gfn);
long kvm_gvm_coarse_page_receive(struct kvm *kvm, u64 op,
 u64 sec, u64 nsec, bool valid);
long kvm_gvm_coarse_read(struct kvm *kvm, u64 *sec, u64 *nsec);
long kvm_gvm_coarse_update(struct kvm *kvm, u64 sec, u64 nsec, bool valid);
long kvm_gvm_coarse_hypercall(struct kvm_vcpu *vcpu, u64 op, u64 sec, u64 nsec);
#ifdef CONFIG_KVM_DSM_RDMA
int gvm_coarse_page_net_start(struct kvm *kvm, int owner, struct gvm_time_net **out);
int gvm_time_net_start(struct kvm *kvm, struct gvm_time_net **out);
void gvm_time_net_stop(struct gvm_time_net *net);
struct gvm_time_publication *gvm_time_net_publication(struct gvm_time_net *net);
long gvm_time_net_call(struct gvm_time_net *net, unsigned int cpu, u64 op, u64 value, u64 *result);
long gvm_coarse_net_call(struct gvm_time_net *net, unsigned int cpu, u64 op,
 u64 sec, u64 nsec, u64 *seconds, u64 *nanoseconds);
#else
static inline int gvm_coarse_page_net_start(struct kvm *k, int owner, struct gvm_time_net **o) { return -EOPNOTSUPP; }
static inline int gvm_time_net_start(struct kvm *kvm, struct gvm_time_net **out) { return -EOPNOTSUPP; }
static inline void gvm_time_net_stop(struct gvm_time_net *net) {}
static inline struct gvm_time_publication *gvm_time_net_publication(struct gvm_time_net *net) { return NULL; }
static inline long gvm_time_net_call(struct gvm_time_net *net, unsigned int cpu, u64 op, u64 value, u64 *result) { return -EOPNOTSUPP; }
static inline long gvm_coarse_net_call(struct gvm_time_net *n, unsigned int c,
 u64 o, u64 s, u64 ns, u64 *r, u64 *rn) { return -EOPNOTSUPP; }
#endif
long kvm_gvm_time_hypercall(struct kvm_vcpu *vcpu, u64 op, u64 value);
#else
static inline int kvm_gvm_time_data_update(struct kvm *k, const struct kvm_gvm_time_data *v) { return -EOPNOTSUPP; }
static inline int kvm_gvm_pvtime_update(struct kvm *k, const struct kvm_gvm_pvtime *p) { return -EOPNOTSUPP; }
static inline void kvm_gvm_pvtime_vcpu(struct kvm_vcpu *v) {}
static inline bool kvm_gvm_coarse_page(struct kvm *k, gfn_t g) { return false; }
static inline int kvm_gvm_coarse_page_level(struct kvm *k, gfn_t g) { return 3; }
static inline kvm_pfn_t kvm_gvm_coarse_page_pfn(struct kvm *k, gfn_t g) { return KVM_PFN_ERR_FAULT; }
static inline bool kvm_gvm_shm_enabled(struct kvm *kvm) { return false; }
static inline long kvm_gvm_coarse_hypercall(struct kvm_vcpu *v, u64 o, u64 s, u64 n)
{
	return -EOPNOTSUPP;
}
static inline long kvm_gvm_time_hypercall(struct kvm_vcpu *vcpu, u64 op, u64 value)
{
	return -EOPNOTSUPP;
}
#endif
#endif
