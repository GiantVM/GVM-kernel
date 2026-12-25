// SPDX-License-Identifier: GPL-2.0
#ifndef KVM_GVM_TYPES_H
#define KVM_GVM_TYPES_H

#define IVY_KVM_DSM

#include <linux/llist.h>
#include <linux/mutex.h>

/* The immutable per-VM ops table owns the concrete TCP/RDMA type. */
typedef void kconnection_t;
struct kvm_network_ops;

/*
 * copyset is actually uint16_t. Hacking here is used for compatibility with
 * bitmap ops in linux kernel.
 */
typedef unsigned long copyset_t;

typedef uint32_t version_t;
typedef uint32_t timestamp_t;

#define KVM_DSM_W_SHARED

#define DSM_MAX_INSTANCES 16

/* Per-message transport metadata. */
typedef struct tx_add {
#ifdef IVY_KVM_DSM
	/* Nodes indicated by inv_copyset should be sent INV messages upon write
	 * fault. It's also used to transfer the complete copyset upon read fault. */
	uint16_t inv_copyset;
	/* Pages with different versions MAY have different data. */
	uint16_t version;
#endif
	/* Match concurrent replies on a shared connection. */
	uint16_t txid;
} tx_add_t;

struct kvm_dsm_info {
#ifdef IVY_KVM_DSM
	unsigned state;
	DECLARE_BITMAP(copyset, DSM_MAX_INSTANCES);
	struct mutex fast_path_lock;
	atomic_t fast_path_locked;
#endif
	atomic_t pinned_read;
	atomic_t pinned_write;
	struct mutex lock;

#ifdef IVY_KVM_DSM
	version_t version;
#endif
};

typedef struct {
	u64 value;
} kvm_dsm_rmap_t;

struct kvm_dsm_memory_slot {
	hfn_t base_vfn;
	unsigned long npages;
	kvm_dsm_rmap_t *rmap;
	/* Recover DSM state when a GFN is remapped to a different HVA. */
	kvm_dsm_rmap_t *backup_rmap;
	struct mutex *rmap_lock;
	struct kvm_dsm_info *vfn_dsm_state;
};

struct kvm_dsm_memslots {
	struct kvm_dsm_memory_slot memslots[SHRT_MAX];
	atomic_t lru_slot;
	int used_slots;
};

/* Allocated only for VMs bound to the provider. */
struct kvm_gvm {
	u32 dsm_transport;
	const struct kvm_network_ops *dsm_network_ops;
	struct kvm_dsm_memslots *dsm_hvaslots;
	struct mutex dsm_lock;

	struct mutex conn_init_lock;

	/* Pending access-right changes and the lock of their combiner. */
	struct llist_head apply_pending;
	struct mutex apply_lock;

	struct task_struct *dsm_thread;
	kconnection_t **dsm_conn_socks;
	bool dsm_stopped;

	u32 cluster_iplist_len;
	char **cluster_iplist;
	struct gvm_notify *gvm_notify;
	struct gvm_irq_pair *shm_irqs;
#if defined(CONFIG_ARM64) || defined(CONFIG_RISCV)
	struct gvm_shm_group *shm_group;
#endif
};
#endif
