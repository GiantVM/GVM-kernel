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
};

void gvm_irq_fail(struct irq_peer *p);
int gvm_irq_enqueue(struct irq_peer *p, struct irq_msg *m);
int gvm_irq_receive(struct irq_peer *p, struct irq_msg *m);
int gvm_irq_validate(struct kvm *kvm, struct gvm_irq_router *r, u32 *ids, u32 cpus);
#endif
