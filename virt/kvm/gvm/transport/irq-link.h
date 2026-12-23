/* SPDX-License-Identifier: GPL-2.0 */
#ifndef KVM_GVM_IRQ_LINK_H
#define KVM_GVM_IRQ_LINK_H
#include <linux/kfifo.h>
#include <linux/kvm_host.h>
#include "gvm-types.h"
#include "irq-message.h"

struct irq_peer {
	struct kvm *kvm;
	struct socket *sock;
	struct gvm_irq_rdma *rdma;
	u64 sent, received, base_updates;
	struct task_struct *tx, *rx;
	spinlock_t lock;
	wait_queue_head_t wait;
	DECLARE_KFIFO_PTR(queue, struct irq_msg);
	struct mutex rpc;
	struct completion done;
	u64 reply;
	int id;
	int io_result;
	bool failed, stopping;
};

struct gvm_irq_router {
	struct irq_peer peer[DSM_MAX_INSTANCES];
	struct gvm_irq_arch arch;
	/* Indexed by KVM vCPU ID, which can be sparse on x86. */
	u8 owner[KVM_MAX_VCPU_IDS];
};

void gvm_irq_fail(struct irq_peer *p);
int gvm_irq_enqueue(struct irq_peer *p, struct irq_msg *m);
int gvm_irq_receive(struct irq_peer *p, struct irq_msg *m);
bool gvm_arch_irq_vcpu_valid(struct kvm_vcpu *vcpu, u32 index, u32 per_node);

static inline u8 gvm_irq_owner(const struct gvm_irq_router *r, u32 id)
{
	return id < KVM_MAX_VCPU_IDS ? r->owner[id] : U8_MAX;
}
#endif
