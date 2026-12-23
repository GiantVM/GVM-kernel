// SPDX-License-Identifier: GPL-2.0
/* Ordered kernel control streams shared by APIC and GIC. */
#include <linux/kvm_host.h>
#include "gvm-types.h"
#include <linux/kthread.h>
#include <linux/kfifo.h>
#include <linux/net.h>
#include <linux/tcp.h>
#include <net/sock.h>
#include "gvm-irq-rdma.h"
#include "irq-link.h"
#include "gvm-irq.h"

void gvm_irq_fail(struct irq_peer *p)
{
	WRITE_ONCE(p->failed, true);
	complete_all(&p->done);
	wake_up(&p->wait);
}

int gvm_irq_enqueue(struct irq_peer *p, struct irq_msg *m)
{
	if (READ_ONCE(p->stopping))
		return -ESHUTDOWN;
	if ((!p->sock && !p->rdma) || READ_ONCE(p->failed) ||
	    !kfifo_in_spinlocked(&p->queue, m, 1, &p->lock)) {
		gvm_irq_fail(p);
		return -EIO;
	}
	wake_up(&p->wait);
	return 0;
}

static int transfer(struct irq_peer *p, struct irq_msg *m, bool tx)
{
	struct kvec v = { .iov_base = m, .iov_len = sizeof(*m) };

	if (p->rdma)
		return gvm_irq_rdma_transfer(p->rdma, m, sizeof(*m), tx);

	while (v.iov_len) {
		struct msghdr h = { .msg_flags = MSG_NOSIGNAL };
		int n = tx ? kernel_sendmsg(p->sock, &h, &v, 1, v.iov_len) :
			     kernel_recvmsg(p->sock, &h, &v, 1, v.iov_len, 0);

		if (n <= 0)
			return n ? n : -EPIPE;
		v.iov_base += n;
		v.iov_len -= n;
	}
	return 0;
}

static int irq_worker(void *arg)
{
	struct irq_peer *p = arg;
	bool tx = current == p->tx;
	struct irq_msg m;
	int ret = 0;

	while (!kthread_should_stop() && !READ_ONCE(p->stopping)) {
		if (tx) {
			wait_event(p->wait, kthread_should_stop() ||
				   READ_ONCE(p->failed) || !kfifo_is_empty(&p->queue));
			if (kthread_should_stop() || READ_ONCE(p->failed))
				break;
			if (!kfifo_out_spinlocked(&p->queue, &m, 1, &p->lock))
				continue;
		}
		ret = transfer(p, &m, tx);
		if (ret)
			break;
		if (tx) {
			p->sent++;
		} else {
			p->received++;
			ret = gvm_irq_receive(p, &m);
			if (ret)
				break;
		}
	}
	if (!READ_ONCE(p->stopping)) {
		if (ret && ret != -EPIPE && ret != -ECONNRESET)
			pr_warn("kvm-gvm: IRQ link %d error %d\n", p->id, ret);
		gvm_irq_fail(p);
		if (tx && !READ_ONCE(p->stopping)) {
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
		if (p->tx)
			gvm_irq_fail(p);
		if (p->rdma)
			gvm_irq_rdma_stop(p->rdma);
		if (p->sock && (p->rx || p->tx))
			kernel_sock_shutdown(p->sock, SHUT_RDWR);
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
		if (p->sock)
			sockfd_put(p->sock);
		if (p->rdma)
			gvm_irq_rdma_free(p->rdma);
		if (p->sent || p->received)
			pr_info("kvm-gvm: IRQ peer=%d transport=%s sent=%llu received=%llu\n",
				p->id, p->rdma ? "rdma" : "tcp", p->sent, p->received);
		if (p->base_updates)
			pr_info("kvm-gvm: APIC base peer=%d applied=%llu\n",
				p->id, p->base_updates);
		kfifo_free(&p->queue);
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
	struct kvm_gvm_irq_links cfg;
	struct gvm_irq_router *r;
	int fds[DSM_MAX_INSTANCES], i, ret;
	u32 *ids;

	if (rdma && kvm->arch.gvm->dsm_transport != KVM_DSM_TRANSPORT_RDMA)
		return -EINVAL;
	if (copy_from_user(&cfg, arg, sizeof(cfg)))
		return -EFAULT;
	if (!kvm->arch.dsm_enabled || kvm->arch.gvm_irqs ||
	    cfg.nodes != kvm->arch.gvm->cluster_iplist_len ||
	    cfg.nodes < 2 || cfg.nodes > DSM_MAX_INSTANCES ||
	    kvm->arch.dsm_id >= cfg.nodes ||
	    !cfg.cpus || cfg.cpus > KVM_MAX_VCPUS || cfg.cpus % cfg.nodes ||
	    cfg.cpus != atomic_read(&kvm->online_vcpus))
		return -EINVAL;
	if (copy_from_user(fds, u64_to_user_ptr(cfg.fds), cfg.nodes * sizeof(int)))
		return -EFAULT;
	ids = memdup_user(u64_to_user_ptr(cfg.apic_ids), cfg.cpus * sizeof(*ids));
	if (IS_ERR(ids))
		return PTR_ERR(ids);
	r = kvzalloc(sizeof(*r), GFP_KERNEL);
	if (!r) {
		kfree(ids);
		return -ENOMEM;
	}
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
		spin_lock_init(&p->lock);
		init_waitqueue_head(&p->wait);
		p->sock = sockfd_lookup(fds[i], &ret);
		if (!p->sock)
			goto fail;
		ret = -EINVAL;
		if (p->sock->type != SOCK_STREAM || !p->sock->sk ||
		    p->sock->sk->sk_family != AF_INET ||
		    p->sock->sk->sk_protocol != IPPROTO_TCP ||
		    READ_ONCE(p->sock->sk->sk_state) != TCP_ESTABLISHED)
			goto fail;
		if (rdma) {
			struct gvm_irq_rdma *link;

			link = gvm_irq_rdma_open(p->sock, kvm->arch.dsm_id < i,
						 sizeof(struct irq_msg));
			if (IS_ERR(link)) {
				ret = PTR_ERR(link);
				goto fail;
			}
			p->rdma = link;
			sockfd_put(p->sock);
			p->sock = NULL;
		}
		ret = kfifo_alloc(&p->queue, 4096, GFP_KERNEL);
		if (ret)
			goto fail;
		ret = make_worker(p, &p->tx, "irq-tx");
		if (!ret)
			ret = make_worker(p, &p->rx, "irq-rx");
		if (ret)
			goto fail;
	}
	kfree(ids);
	/* Publish the initialized queues and owner map before any producer runs. */
	smp_store_release(&kvm->arch.gvm_irqs, r);
	for (i = 0; i < cfg.nodes; i++) {
		if (i != kvm->arch.dsm_id) {
			wake_up_process(r->peer[i].rx);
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
