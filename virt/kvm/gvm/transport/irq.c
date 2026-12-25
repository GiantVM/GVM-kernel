// SPDX-License-Identifier: GPL-2.0
/* Ordered kernel control streams shared by APIC and GIC. */
#include <linux/kvm_host.h>
#include "gvm-types.h"
#include <linux/kthread.h>
#include <linux/kfifo.h>
#include <linux/net.h>
#include <linux/tcp.h>
#include <net/sock.h>
#include "channel.h"
#include "irq-link.h"
#include "gvm-irq.h"

int gvm_irq_fifo_init(struct gvm_irq_fifo *q)
{
	spin_lock_init(&q->lock);
	init_waitqueue_head(&q->wait);
	return kfifo_alloc(&q->queue, 4096, GFP_KERNEL);
}

static void gvm_irq_fail(struct irq_peer *p)
{
	WRITE_ONCE(p->failed, true);
	complete_all(&p->done);
	if (p->in)
		wake_up(&p->in->wait);
	else
		wake_up(&p->out->wait);
}

static int gvm_irq_enqueue(struct irq_peer *p, struct irq_msg *m)
{
	struct gvm_irq_fifo *q = p->out;

	if (READ_ONCE(p->stopping) || READ_ONCE(q->closed))
		return -ESHUTDOWN;
	if (READ_ONCE(p->failed))
		return -EIO;
	if (!kfifo_in_spinlocked(&q->queue, m, 1, &q->lock)) {
		pr_err_ratelimited("kvm-gvm: IRQ queue to node %d full\n", p->id);
		gvm_irq_fail(p);
		return -EIO;
	}
	wake_up(&q->wait);
	return 0;
}

/* Enqueue only: callers may hold an APIC or VGIC spinlock. */
int gvm_irq_unicast(struct gvm_irq_router *r, u32 node, struct irq_msg *m)
{
	if (node >= r->nodes || node == r->local)
		return -EINVAL;
	return gvm_irq_enqueue(&r->peer[node], m);
}

/* Reply on the ordered TX queue without taking the outbound RPC mutex. */
int gvm_irq_reply(struct irq_peer *p, struct irq_msg *m)
{
	return gvm_irq_enqueue(p, m);
}

void gvm_irq_complete(struct irq_peer *p, int status, u64 data)
{
	p->reply = data;
	p->rpc_status = status;
	complete(&p->done);
}

/* One outstanding call per peer. A timeout retires the link, so a late
 * response can never complete a later call. Copy data before unlocking.
 */
int gvm_irq_call(struct gvm_irq_router *r, u32 node, struct irq_msg *m,
		 unsigned long timeout, u64 *reply)
{
	struct irq_peer *p;
	int ret;

	if (node >= r->nodes || node == r->local || !timeout)
		return -EINVAL;
	p = &r->peer[node];
	mutex_lock(&p->rpc);
	reinit_completion(&p->done);
	ret = gvm_irq_enqueue(p, m);
	if (!ret && !wait_for_completion_timeout(&p->done, timeout)) {
		pr_err_ratelimited("kvm-gvm: IRQ RPC to node %d timed out\n", p->id);
		gvm_irq_fail(p);
		ret = -ETIMEDOUT;
	}
	if (!ret)
		ret = READ_ONCE(p->failed) ? -EIO : p->rpc_status;
	if (!ret && reply)
		*reply = p->reply;
	mutex_unlock(&p->rpc);
	return ret;
}

/* A zero timeout is asynchronous. Only acknowledged broadcasts may sleep. */
int gvm_irq_broadcast(struct gvm_irq_router *r, struct irq_msg *m,
		      unsigned long timeout)
{
	int err = 0;
	u32 node;

	for (node = 0; node < r->nodes; node++) {
		int ret;

		if (node == r->local)
			continue;
		ret = timeout ? gvm_irq_call(r, node, m, timeout, NULL) :
				gvm_irq_unicast(r, node, m);
		if (ret && timeout)
			return ret;
		if (!err)
			err = ret;
	}
	return err;
}

static int irq_worker(void *arg)
{
	struct irq_peer *p = arg;
	bool tx = current == p->tx;
	struct gvm_irq_fifo *q = tx ? p->out : p->in;
	struct irq_msg m;
	int ret = 0;

	while (!kthread_should_stop() && !READ_ONCE(p->stopping)) {
		if (q) {
			/* An idle VM may leave the IRQ FIFO empty indefinitely. */
			wait_event_idle(q->wait, kthread_should_stop() ||
					READ_ONCE(q->closed) || READ_ONCE(p->failed) ||
					!kfifo_is_empty(&q->queue));
			if (kthread_should_stop() || READ_ONCE(p->failed) || READ_ONCE(q->closed))
				break;
			if (!kfifo_out_spinlocked(&q->queue, &m, 1, &q->lock))
				continue;
		}
		/* SHM producers enqueue directly on this receiver's FIFO. */
		if (!p->in) {
			ret = gvm_channel_transfer(&p->channel, &m, sizeof(m), tx);
			if (ret)
				break;
		}
		if (!tx) {
			ret = gvm_irq_receive(p, &m);
			if (ret)
				break;
		}
	}
	if (!READ_ONCE(p->stopping)) {
		if (ret && ret != -EPIPE && ret != -ECONNRESET)
			pr_warn("kvm-gvm: IRQ link %d error %d\n", p->id, ret);
		gvm_irq_fail(p);
		if ((tx || p->in) && !READ_ONCE(p->stopping)) {
			pr_info("kvm-gvm: IRQ link to node %d closed\n", p->id);
			kvm_vm_dead(p->kvm);
		}
	}
	return 0;
}

static void release_links(struct gvm_irq_router *r)
{
	int i;

	for (i = 0; i < DSM_MAX_INSTANCES; i++) {
		struct irq_peer *p = &r->peer[i];

		WRITE_ONCE(p->stopping, true);
		if (p->tx || p->in)
			gvm_irq_fail(p);
		if (p->rx || p->tx)
			gvm_channel_stop(&p->channel);
	}
	for (i = 0; i < DSM_MAX_INSTANCES; i++) {
		struct irq_peer *p = &r->peer[i];

		if (p->rx) {
			kthread_stop(p->rx);
			put_task_struct(p->rx);
		}
		if (p->tx) {
			kthread_stop(p->tx);
			put_task_struct(p->tx);
		}
		gvm_channel_release(&p->channel);
		kfifo_free(&p->tx_fifo.queue);
	}
}

void gvm_irq_stop(struct kvm *kvm)
{
	if (kvm->arch.gvm_irqs)
		release_links(kvm->arch.gvm_irqs);
}

void gvm_irq_free(struct kvm *kvm)
{
	kvfree(kvm->arch.gvm_irqs);
}

static int make_worker(struct irq_peer *p, struct task_struct **worker,
		       const char *name)
{
	struct task_struct *t = kthread_create(irq_worker, p, "gvm-%s/%d", name, p->id);

	if (IS_ERR(t))
		return PTR_ERR(t);
	get_task_struct(t);
	*worker = t;
	return 0;
}

/* The ordered ID list is partitioned by CPU index, not by hardware ID. */
static int gvm_irq_build_topology(struct kvm *kvm, struct gvm_irq_router *r,
				  const u32 *ids, u32 cpus, u32 nodes)
{
	u32 i, per_node = cpus / nodes;

	memset(r->owner, U8_MAX, sizeof(r->owner));
	for (i = 0; i < cpus; i++) {
		struct kvm_vcpu *vcpu;
		u32 id = ids[i];

		if (id >= KVM_MAX_VCPU_IDS || r->owner[id] != U8_MAX)
			return -EINVAL;
		vcpu = kvm_get_vcpu_by_id(kvm, id);
		if (!vcpu || !gvm_arch_irq_vcpu_valid(vcpu, i, per_node))
			return -EINVAL;
		r->owner[id] = i / per_node;
	}
	return 0;
}

int gvm_irq_attach(struct kvm *kvm, void __user *arg, bool rdma)
{
	struct gvm_irq_pair *pair = kvm->arch.gvm->shm_irqs;
	struct kvm_gvm_irq_links cfg;
	struct gvm_irq_router *r;
	int fds[DSM_MAX_INSTANCES], i, ret;
	struct kvm_vcpu *vcpu;
	unsigned long idx;
	u32 *ids;

	if (rdma && kvm->arch.gvm->dsm_transport != KVM_DSM_TRANSPORT_RDMA)
		return -EINVAL;
	if (copy_from_user(&cfg, arg, sizeof(cfg)))
		return -EFAULT;
	if (pair) {
		if (rdma || cfg.fds || cfg.nodes != 2)
			return -EINVAL;
	} else if (!kvm->arch.dsm_enabled ||
		   cfg.nodes != kvm->arch.gvm->cluster_iplist_len) {
		return -EINVAL;
	}
	if (kvm->arch.gvm_irqs ||
	    cfg.nodes < 2 || cfg.nodes > DSM_MAX_INSTANCES ||
	    kvm->arch.dsm_id >= cfg.nodes ||
	    !cfg.cpus || cfg.cpus > KVM_MAX_VCPUS || cfg.cpus % cfg.nodes ||
	    cfg.cpus != atomic_read(&kvm->online_vcpus))
		return -EINVAL;
	if (!pair && copy_from_user(fds, u64_to_user_ptr(cfg.fds), cfg.nodes * sizeof(int)))
		return -EFAULT;
	ids = memdup_user(u64_to_user_ptr(cfg.apic_ids), cfg.cpus * sizeof(*ids));
	if (IS_ERR(ids))
		return PTR_ERR(ids);
	r = kvzalloc(sizeof(*r), GFP_KERNEL);
	if (!r) {
		kfree(ids);
		return -ENOMEM;
	}
	r->nodes = cfg.nodes;
	r->local = kvm->arch.dsm_id;
	ret = gvm_irq_build_topology(kvm, r, ids, cfg.cpus, cfg.nodes);
	if (ret)
		goto fail;
	for (i = 0; i < cfg.nodes; i++) {
		struct irq_peer *p = &r->peer[i];

		if (i == kvm->arch.dsm_id)
			continue;
		p->id = i;
		p->kvm = kvm;
		mutex_init(&p->rpc);
		init_completion(&p->done);
		if (pair) {
			size_t bytes = cfg.cpus * sizeof(*ids);

			mutex_lock(&pair->lock);
			if (!pair->ids) {
				pair->ids = kmemdup(ids, bytes, GFP_KERNEL);
				pair->cpus = cfg.cpus;
				if (!pair->ids)
					ret = -ENOMEM;
			} else if (pair->cpus != cfg.cpus ||
				   memcmp(pair->ids, ids, bytes)) {
				ret = -EINVAL;
			}
			mutex_unlock(&pair->lock);
			if (ret)
				goto fail;
			p->out = &pair->to[i];
			p->in = &pair->to[r->local];
		} else {
			p->out = &p->tx_fifo;
			ret = gvm_channel_open(&p->channel, fds[i], rdma,
					       r->local < i, sizeof(struct irq_msg));
			if (!ret)
				ret = gvm_irq_fifo_init(p->out);
			if (!ret)
				ret = make_worker(p, &p->tx, "irq-tx");
		}
		if (!ret)
			ret = make_worker(p, &p->rx, "irq-rx");
		if (ret)
			goto fail;
	}
	kfree(ids);
	/* Publish the initialized queues and owner map before any producer runs. */
	smp_store_release(&kvm->arch.gvm_irqs, r);
	/* vCPUs owned by other nodes are only placeholders on this host. */
	kvm_for_each_vcpu(idx, vcpu, kvm)
		if (r->owner[vcpu->vcpu_id] != r->local)
			WRITE_ONCE(vcpu->gvm_remote, true);
	for (i = 0; i < cfg.nodes; i++) {
		if (i != kvm->arch.dsm_id) {
			wake_up_process(r->peer[i].rx);
			if (r->peer[i].tx)
				wake_up_process(r->peer[i].tx);
		}
	}
	return 0;
fail:
	release_links(r);
	kvfree(r);
	kfree(ids);
	return ret;
}
