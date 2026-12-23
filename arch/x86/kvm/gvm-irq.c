// SPDX-License-Identifier: GPL-2.0
/* GiantVM x86 interrupt routing. No sleeping or socket I/O under APIC locks. */
#include <linux/kvm_host.h>
#include "gvm-types.h"
#include <linux/kthread.h>
#include <linux/kfifo.h>
#include <linux/net.h>
#include <linux/tcp.h>
#include <net/sock.h>
#include "irq.h"
#include "lapic.h"
#include "ioapic.h"
#include "gvm-irq.h"
#include "gvm-irq-rdma.h"

enum { INJECT = 1, EOI, IO_READ, IO_WRITE, IO_REPLY, APIC_STATE, APIC_BASE_UPDATE };
struct irq_msg {
	u32 type, id;
	u16 mode;
	u8 vector, level, trigger, rtc, bus, len;
	u64 addr, data;
};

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
	u8 owner[KVM_MAX_VCPU_IDS];
	struct irq_peer peer[DSM_MAX_INSTANCES];
	unsigned long eoi[KVM_MAX_VCPUS][BITS_TO_LONGS(256)];
};

bool gvm_irq_remote(struct kvm_vcpu *v)
{
	/* Pair with publication of the immutable owner map in gvm_irq_attach(). */
	struct gvm_irq_router *r = smp_load_acquire(&v->kvm->arch.gvm_irqs);

	return r && r->owner[v->vcpu_id] < DSM_MAX_INSTANCES &&
	       r->owner[v->vcpu_id] != v->kvm->arch.dsm_id;
}

static void fail_link(struct irq_peer *p)
{
	WRITE_ONCE(p->failed, true);
	complete_all(&p->done);
	wake_up(&p->wait);
}

static int enqueue(struct irq_peer *p, struct irq_msg *m)
{
	if (READ_ONCE(p->stopping))
		return -ESHUTDOWN;
	if ((!p->sock && !p->rdma) || READ_ONCE(p->failed) ||
	    !kfifo_in_spinlocked(&p->queue, m, 1, &p->lock)) {
		fail_link(p);
		return -EIO;
	}
	wake_up(&p->wait);
	return 0;
}

static bool routing_reg(u64 reg)
{
	return reg == APIC_ID || reg == APIC_LDR || reg == APIC_DFR ||
	       reg == APIC_SPIV;
}

/* Keep mode changes ordered with the other LAPIC routing registers. */
static void replicate_apic(struct kvm_vcpu *v, struct irq_msg *m)
{
	struct gvm_irq_router *r = smp_load_acquire(&v->kvm->arch.gvm_irqs);
	int i;

	if (!r || gvm_irq_remote(v))
		return;
	for (i = 0; i < v->kvm->arch.gvm->cluster_iplist_len; i++)
		if (i != v->kvm->arch.dsm_id)
			enqueue(&r->peer[i], m);
}

void gvm_irq_apic_write(struct kvm_vcpu *v, u32 reg, u32 val)
{
	struct irq_msg m = { .type = APIC_STATE, .id = v->vcpu_id,
			     .addr = reg, .data = val };

	if (routing_reg(reg))
		replicate_apic(v, &m);
}

void gvm_irq_apic_base(struct kvm_vcpu *v, u64 base)
{
	struct irq_msg m = { .type = APIC_BASE_UPDATE, .id = v->vcpu_id,
			     .data = base };

	replicate_apic(v, &m);
}

/* Only the owner can update its parked copy. Acquire the vCPU mutex
 * outside SRCU, as in the vCPU ioctl path. Mode changes may touch VMCS.
 */
static int apply_apic_base(struct irq_peer *p, const struct irq_msg *m)
{
	struct kvm *kvm = p->kvm;
	struct msr_data msr = { .index = MSR_IA32_APICBASE, .data = m->data };
	struct kvm_vcpu *v;
	int ret;

	if (m->id >= KVM_MAX_VCPU_IDS || kvm->arch.gvm_irqs->owner[m->id] != p->id)
		return -EINVAL;
	v = kvm_get_vcpu_by_id(kvm, m->id);
	if (!v || !lapic_in_kernel(v))
		return -EINVAL;
	mutex_lock(&v->mutex);
	if (READ_ONCE(v->arch.gvm_runs_here)) {
		mutex_unlock(&v->mutex);
		return -EINVAL;
	}
	vcpu_load(v);
	kvm_vcpu_srcu_read_lock(v);
	ret = kvm_set_apic_base(v, &msr);
	kvm_vcpu_srcu_read_unlock(v);
	vcpu_put(v);
	mutex_unlock(&v->mutex);
	if (!ret)
		p->base_updates++;
	return ret ? -EINVAL : 0;
}

int gvm_irq_send(struct kvm_vcpu *v, const struct kvm_lapic_irq *irq,
		 struct dest_map *map)
{
	struct gvm_irq_router *r = v->kvm->arch.gvm_irqs;
	struct irq_msg m = {
		.type = INJECT, .id = v->vcpu_id, .mode = irq->delivery_mode,
		.vector = irq->vector, .level = irq->level,
		.trigger = !!irq->trig_mode, .rtc = !!map,
	};

	/* KVM_HC_KICK_CPU uses APIC_DM_REMRD for PV unhalt. */
	if (m.mode == APIC_DM_EXTINT ||
	    enqueue(&r->peer[r->owner[m.id]], &m))
		return 0;
	if (map) {
		__set_bit(m.id, map->map);
		map->vectors[m.id] = m.vector;
	}
	return 1;
}

/* Owner zero maintains the full in-kernel IOAPIC, including remote IRR. */
bool gvm_irq_eoi(struct kvm_vcpu *v, int vector, bool level)
{
	/* Pair with publication of the immutable owner map in gvm_irq_attach(). */
	struct gvm_irq_router *r = smp_load_acquire(&v->kvm->arch.gvm_irqs);
	struct irq_msg m = { .type = EOI, .id = v->vcpu_id, .vector = vector };

	if (!r || !v->kvm->arch.dsm_id || !ioapic_in_kernel(v->kvm) ||
	    !test_and_clear_bit(vector, r->eoi[v->vcpu_idx]))
		return false;
	m.trigger = level;
	enqueue(&r->peer[0], &m);
	return true;
}

static bool chip_access(u8 bus, u64 a, int n)
{
	if (bus == KVM_MMIO_BUS)
		return (n == 1 || n == 2 || n == 4 || n == 8) &&
		       a >= IOAPIC_DEFAULT_BASE_ADDRESS &&
		       a < IOAPIC_DEFAULT_BASE_ADDRESS + IOAPIC_MEM_LENGTH &&
		       !(a & 15);
	return bus == KVM_PIO_BUS && n == 1 &&
	       (a == 0x20 || a == 0x21 || a == 0xa0 || a == 0xa1 ||
		a == 0x4d0 || a == 0x4d1 || (a >= 0x40 && a <= 0x43) || a == 0x61);
}

static int chip_io(struct kvm_vcpu *v, enum kvm_bus bus, gpa_t a, int n,
		   void *val, bool write)
{
	/* Pair with publication of the immutable owner map in gvm_irq_attach(). */
	struct gvm_irq_router *r = smp_load_acquire(&v->kvm->arch.gvm_irqs);
	struct irq_msg m = { .type = write ? IO_WRITE : IO_READ, .addr = a,
			     .len = n, .bus = bus, .id = v->vcpu_id };
	struct irq_peer *p;
	int ret;

	if (!r || !v->kvm->arch.dsm_id || !ioapic_in_kernel(v->kvm) ||
	    !chip_access(bus, a, n))
		return write ? kvm_io_bus_write(v, bus, a, n, val) :
			       kvm_io_bus_read(v, bus, a, n, val);
	p = &r->peer[0];
	if (write)
		memcpy(&m.data, val, n);
	mutex_lock(&p->rpc);
	reinit_completion(&p->done);
	ret = enqueue(p, &m);
	if (!ret && (!wait_for_completion_timeout(&p->done, 5 * HZ) ||
		     READ_ONCE(p->failed))) {
		fail_link(p);
		ret = -EIO;
	}
	if (!ret)
		ret = p->io_result;
	if (!ret && !write)
		memcpy(val, &p->reply, n);
	mutex_unlock(&p->rpc);
	return ret;
}

int gvm_irq_bus_read(struct kvm_vcpu *v, enum kvm_bus bus, gpa_t a,
		     int n, void *val)
{
	return chip_io(v, bus, a, n, val, false);
}

int gvm_irq_bus_write(struct kvm_vcpu *v, enum kvm_bus bus, gpa_t a,
		      int n, const void *val)
{
	return chip_io(v, bus, a, n, (void *)val, true);
}

static int receive_irq(struct irq_peer *p, struct irq_msg *m)
{
	struct kvm *kvm = p->kvm;
	struct gvm_irq_router *r = kvm->arch.gvm_irqs;
	struct kvm_vcpu *v;
	struct kvm_lapic_irq irq = {
		.delivery_mode = m->mode, .vector = m->vector,
		.level = !!m->level, .trig_mode = m->trigger ? APIC_INT_LEVELTRIG : 0,
	};
	int owner, ret;

	if (m->id >= KVM_MAX_VCPU_IDS)
		return -EINVAL;
	v = kvm_get_vcpu_by_id(kvm, m->id);
	if (!v || !lapic_in_kernel(v))
		return -EINVAL;
	owner = r->owner[m->id];
	if (m->type == APIC_STATE) {
		if (owner != p->id || !routing_reg(m->addr))
			return -EINVAL;
		kvm_lapic_reg_write_remote(v->arch.apic, m->addr, m->data, 0);
		return 0;
	}
	if (m->type == INJECT) {
		if (owner != kvm->arch.dsm_id || (m->mode & ~APIC_MODE_MASK) ||
		    m->mode == APIC_DM_EXTINT)
			return -EINVAL;
		if ((m->mode == APIC_DM_FIXED || m->mode == APIC_DM_LOWEST) &&
		    m->vector < 16)
			return 0;
		if (ioapic_in_kernel(kvm) && !p->id && (m->rtc || m->trigger))
			set_bit(m->vector, r->eoi[v->vcpu_idx]);
		kvm_apic_set_irq(v, &irq, NULL);
		return 0;
	}
	if (!ioapic_in_kernel(kvm))
		return -EINVAL;
	if (m->type == IO_REPLY && !p->id && owner == kvm->arch.dsm_id) {
		p->reply = m->data;
		p->io_result = m->level ? -EOPNOTSUPP : 0;
		complete(&p->done);
		return 0;
	}
	if (kvm->arch.dsm_id || owner != p->id)
		return -EINVAL;
	if (m->type == EOI) {
		kvm_ioapic_update_eoi(v, m->vector, m->trigger ?
				       IOAPIC_LEVEL_TRIG : IOAPIC_EDGE_TRIG);
		return 0;
	}
	if (!chip_access(m->bus, m->addr, m->len))
		return -EINVAL;
	if (m->type == IO_READ)
		ret = kvm_io_bus_read(v, m->bus, m->addr, m->len, &m->data);
	else if (m->type == IO_WRITE)
		ret = kvm_io_bus_write(v, m->bus, m->addr, m->len, &m->data);
	else
		return -EINVAL;
	m->level = !!ret;
	m->type = IO_REPLY;
	return enqueue(p, m);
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
	int idx, ret = 0;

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
			if (m.type == APIC_BASE_UPDATE) {
				ret = apply_apic_base(p, &m);
				if (ret)
					break;
				continue;
			}
			idx = srcu_read_lock(&p->kvm->srcu);
			ret = receive_irq(p, &m);
			srcu_read_unlock(&p->kvm->srcu, idx);
			if (ret)
				break;
		}
	}
	if (!READ_ONCE(p->stopping)) {
		if (ret && ret != -EPIPE && ret != -ECONNRESET)
			pr_warn("kvm-gvm: IRQ link %d error %d\n", p->id, ret);
		fail_link(p);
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
	    kvm->arch.dsm_id >= cfg.nodes || !irqchip_in_kernel(kvm) ||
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
	memset(r->owner, 0xff, sizeof(r->owner));
	ret = -EINVAL;
	for (i = 0; i < cfg.cpus; i++) {
		struct kvm_vcpu *v;

		if (ids[i] >= KVM_MAX_VCPU_IDS || r->owner[ids[i]] != 0xff ||
		    ids[i] >= kvm->arch.max_vcpu_ids)
			goto fail;
		v = kvm_get_vcpu_by_id(kvm, ids[i]);
		if (!v || !lapic_in_kernel(v) || READ_ONCE(v->arch.gvm_runs_here))
			goto fail;
		r->owner[ids[i]] = i / (cfg.cpus / cfg.nodes);
	}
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
