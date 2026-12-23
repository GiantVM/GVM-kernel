/* SPDX-License-Identifier: GPL-2.0 */
#ifndef KVM_GVM_IRQ_LINK_H
#define KVM_GVM_IRQ_LINK_H
#include <linux/kfifo.h>
#include <linux/kvm_host.h>
#include "gvm-types.h"
#include "irq-message.h"
#include "channel.h"

struct gvm_irq_fifo {
	spinlock_t lock;
	wait_queue_head_t wait;
	DECLARE_KFIFO_PTR(queue, struct irq_msg);
	bool closed;
};

/* SHM owns both directions until the last VM leaves the shared session. */
struct gvm_irq_pair {
	struct gvm_irq_fifo to[2];
	struct mutex lock;
	u32 cpus;
	u32 *ids;
};

int gvm_irq_fifo_init(struct gvm_irq_fifo *q);

struct irq_peer {
	struct kvm *kvm;
	struct gvm_channel channel;
	struct task_struct *tx, *rx;
	struct gvm_irq_fifo tx_fifo;
	struct gvm_irq_fifo *out, *in;
	struct mutex rpc;
	struct completion done;
	u64 reply;
	int id;
	int rpc_status;
	bool failed, stopping;
};

struct gvm_irq_router {
	struct irq_peer peer[DSM_MAX_INSTANCES];
	u32 nodes, local;
	struct gvm_irq_arch arch;
	/* Indexed by KVM vCPU ID, which can be sparse on x86. */
	u8 owner[KVM_MAX_VCPU_IDS];
};

int gvm_irq_unicast(struct gvm_irq_router *r, u32 node, struct irq_msg *m);
int gvm_irq_broadcast(struct gvm_irq_router *r, struct irq_msg *m,
		      unsigned long timeout);
int gvm_irq_call(struct gvm_irq_router *r, u32 node, struct irq_msg *m,
		 unsigned long timeout, u64 *reply);
int gvm_irq_reply(struct irq_peer *p, struct irq_msg *m);
void gvm_irq_complete(struct irq_peer *p, int status, u64 data);
int gvm_irq_receive(struct irq_peer *p, struct irq_msg *m);
bool gvm_arch_irq_vcpu_valid(struct kvm_vcpu *vcpu, u32 index, u32 per_node);

static inline u8 gvm_irq_owner(const struct gvm_irq_router *r, u32 id)
{
	return id < KVM_MAX_VCPU_IDS ? r->owner[id] : U8_MAX;
}
#endif
