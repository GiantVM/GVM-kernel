// SPDX-License-Identifier: GPL-2.0
/* Cross-owner virtqueue notifications. No guest memory access on this path. */
#include <linux/eventfd.h>
#include <linux/kthread.h>
#include <linux/kvm_host.h>
#include "gvm-types.h"
#include <linux/net.h>
#include <net/sock.h>
#include <kvm/iodev.h>
#include "gvm-ioeventfd.h"
#include "gvm-irq-rdma.h"

#define ROUTES 4096
#define MATCH KVM_IOEVENTFD_FLAG_DATAMATCH
#define PIO KVM_IOEVENTFD_FLAG_PIO
#define REMOVE KVM_IOEVENTFD_FLAG_DEASSIGN

enum { ROUTE_ADD = 1, ROUTE_DEL, ROUTE_ACK, ROUTE_KICK };

/* One fixed-size record on both transports. No file descriptors on the wire. */
struct notice {
	u64 addr, data;
	u32 type, slot, generation, flags, len, reserved;
};

struct notify_peer;
struct remote_route {
	struct kvm_io_device dev;
	struct notify_peer *peer;
	struct notice key;
	u64 pending;
};

struct local_route {
	struct eventfd_ctx *ctx;
	struct notice key;
};

struct notify_peer {
	struct kvm *kvm;
	struct socket *sock;
	struct gvm_irq_rdma *rdma;
	struct task_struct *tx, *rx;
	int id;
	bool stopping, failed;
	wait_queue_head_t wait;
	spinlock_t lock;
	/* One pending kick per slot plus one command and one ACK. */
	struct notice ring[ROUTES + 3];
	unsigned int head, tail;
	struct remote_route routes[ROUTES];
	struct completion ack;
	struct notice expected;
	u64 sent, received, packets, added, removed;
};

struct gvm_notify {
	struct mutex control;
	spinlock_t targets;
	u32 generation;
	struct local_route local[ROUTES];
	struct notify_peer *peer[DSM_MAX_INSTANCES];
};

static void broken(struct notify_peer *p)
{
	if (READ_ONCE(p->stopping))
		return;
	WRITE_ONCE(p->failed, true);
	complete_all(&p->ack);
	wake_up(&p->wait);
	kvm_vm_dead(p->kvm);
}

/* Called with the TX lock. Control is serialized in each direction. */
static bool push(struct notify_peer *p, const struct notice *m)
{
	unsigned int next = (p->head + 1) % ARRAY_SIZE(p->ring);

	if (next == p->tail || READ_ONCE(p->failed) || READ_ONCE(p->stopping))
		return false;
	p->ring[p->head] = *m;
	WRITE_ONCE(p->head, next);
	return true;
}

static bool queue_control(struct notify_peer *p, const struct notice *m)
{
	bool ok;

	spin_lock(&p->lock);
	ok = push(p, m);
	spin_unlock(&p->lock);
	wake_up(&p->wait);
	return ok;
}

static int remote_write(struct kvm_vcpu *vcpu, struct kvm_io_device *dev,
			gpa_t addr, int len, const void *data)
{
	struct remote_route *r = container_of(dev, struct remote_route, dev);
	struct notify_peer *p = r->peer;
	struct notice kick = {
		.type = ROUTE_KICK, .slot = r->key.slot,
		.generation = r->key.generation,
	};
	u64 value = 0;
	bool ok = true, first;

	if (addr != r->key.addr || (r->key.len && r->key.len != len))
		return -EOPNOTSUPP;
	if (r->key.flags & MATCH) {
		memcpy(&value, data, len);
		if (value != r->key.data)
			return -EOPNOTSUPP;
	}

	spin_lock(&p->lock);
	first = !r->pending;
	if (first)
		ok = push(p, &kick);
	if (likely(ok && r->pending != U64_MAX))
		r->pending++;
	else
		ok = false;
	spin_unlock(&p->lock);
	if (unlikely(!ok))
		broken(p);
	else if (first)
		wake_up(&p->wait);
	return 0;
}

/* Storage is owned by the peer until after kvm_io_bus_destroy(). */
static const struct kvm_io_device_ops remote_ops = { .write = remote_write };

static bool valid_key(const struct notice *m)
{
	return !(m->flags & ~(MATCH | PIO)) &&
	       (m->len == 1 || m->len == 2 || m->len == 4 ||
		(!(m->flags & PIO) && (m->len == 8 ||
		 (!m->len && !(m->flags & MATCH))))) &&
	       m->addr <= U64_MAX - m->len &&
	       (!(m->flags & PIO) || m->addr + m->len <= 65536);
}

static int change_bus(struct remote_route *r, enum kvm_bus idx, bool add)
{
	struct kvm *kvm = r->peer->kvm;
	struct kvm_io_bus *bus = kvm_get_bus(kvm, idx);
	struct notice *key = &r->key;
	int ret, i;

	if (!bus)
		return -ENOMEM;
	if (add) {
		for (i = 0; i < bus->dev_count; i++) {
			struct kvm_io_range *range = &bus->range[i];
			struct remote_route *other;

			if (range->addr != key->addr)
				continue;
			if (range->dev->ops != &remote_ops)
				return -EEXIST;
			other = container_of(range->dev, struct remote_route, dev);
			if (other->peer != r->peer || !(key->flags & MATCH) ||
			    !(other->key.flags & MATCH) || key->data == other->key.data)
				return -EEXIST;
		}
		ret = kvm_io_bus_register_dev(kvm, idx, key->addr, key->len, &r->dev);
	} else {
		ret = kvm_io_bus_unregister_dev(kvm, idx, &r->dev);
	}
	if (!ret)
		kvm_get_bus(kvm, idx)->ioeventfd_count += add ? 1 : -1;
	return ret;
}

static int change_route(struct notify_peer *p, struct notice *m)
{
	struct remote_route *r = &p->routes[m->slot];
	enum kvm_bus idx = (m->flags & PIO) ? KVM_PIO_BUS : KVM_MMIO_BUS;
	bool add = m->type == ROUTE_ADD;
	int ret;

	if (!valid_key(m))
		return -EINVAL;
	if (add) {
		if (r->peer)
			return -EEXIST;
		r->peer = p;
		r->key = *m;
		kvm_iodevice_init(&r->dev, &remote_ops);
	} else if (!r->peer || r->key.generation != m->generation ||
		   r->key.addr != m->addr || r->key.len != m->len ||
		   r->key.flags != m->flags || r->key.data != m->data) {
		return -ESTALE;
	}

	mutex_lock(&p->kvm->slots_lock);
	ret = change_bus(r, idx, add);
	if (!ret && !m->len)
		ret = change_bus(r, KVM_FAST_MMIO_BUS, add);
	mutex_unlock(&p->kvm->slots_lock);
	if (ret)
		return ret;
	if (add) {
		p->added++;
	} else {
		/* Bus removal waited for SRCU readers. All old kicks precede
		 * this ACK in the FIFO, and the slot cannot be reused until
		 * the owner has consumed the ACK.
		 */
		r->peer = NULL;
		p->removed++;
	}
	m->type = ROUTE_ACK;
	return queue_control(p, m) ? 0 : -EIO;
}

static int receive(struct notify_peer *p, struct notice *m)
{
	struct gvm_notify *n = p->kvm->arch.gvm->gvm_notify;
	struct local_route *r;
	int ret = 0;

	if (m->slot >= ROUTES || !m->generation || m->reserved)
		return -EINVAL;
	switch (m->type) {
	case ROUTE_ADD:
	case ROUTE_DEL:
		return change_route(p, m);
	case ROUTE_ACK:
		spin_lock(&p->lock);
		if (p->expected.generation != m->generation ||
		    p->expected.slot != m->slot)
			ret = -ESTALE;
		else {
			p->expected.generation = 0;
			complete(&p->ack);
		}
		spin_unlock(&p->lock);
		return ret;
	case ROUTE_KICK:
		r = &n->local[m->slot];
		spin_lock(&n->targets);
		if (!m->data || !r->ctx || r->key.generation != m->generation ||
		    eventfd_signal(r->ctx, m->data) != m->data)
			ret = -ESTALE;
		else
			p->received += m->data;
		spin_unlock(&n->targets);
		return ret;
	default:
		return -EINVAL;
	}
}

static int transfer(struct notify_peer *p, struct notice *m, bool tx)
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

static int worker(void *arg)
{
	struct notify_peer *p = arg;
	bool tx = current == p->tx;
	struct notice m;
	int ret = 0;

	while (!kthread_should_stop() && !READ_ONCE(p->stopping) &&
	       !READ_ONCE(p->failed)) {
		if (tx) {
			wait_event(p->wait, kthread_should_stop() ||
				   READ_ONCE(p->stopping) || READ_ONCE(p->failed) ||
				   READ_ONCE(p->head) != p->tail);
			if (kthread_should_stop() || READ_ONCE(p->stopping) ||
			    READ_ONCE(p->failed))
				break;
			spin_lock(&p->lock);
			m = p->ring[p->tail];
			p->tail = (p->tail + 1) % ARRAY_SIZE(p->ring);
			if (m.type == ROUTE_KICK) {
				m.data = p->routes[m.slot].pending;
				p->routes[m.slot].pending = 0;
			}
			spin_unlock(&p->lock);
		}
		ret = transfer(p, &m, tx);
		if (ret)
			break;
		if (!tx) {
			ret = receive(p, &m);
			if (ret)
				break;
		} else if (m.type == ROUTE_KICK) {
			p->sent += m.data;
			p->packets++;
		}
	}
	if (ret && !READ_ONCE(p->stopping)) {
		pr_info("kvm-gvm: notify peer=%d closed (%d)\n", p->id, ret);
		broken(p);
	}
	return 0;
}

/* Local ioeventfd registration remains owned by KVM_IOEVENTFD. Keep a
 * separate reference until all peers have revoked and drained the route.
 */
static int publish(struct gvm_notify *n, struct notice *key)
{
	int i;

	for (i = 0; i < DSM_MAX_INSTANCES; i++) {
		struct notify_peer *p = n->peer[i];

		if (!p)
			continue;
		spin_lock(&p->lock);
		reinit_completion(&p->ack);
		p->expected = *key;
		spin_unlock(&p->lock);
		if (!queue_control(p, key) ||
		    !wait_for_completion_timeout(&p->ack, 10 * HZ) ||
		    READ_ONCE(p->failed)) {
			broken(p);
			return -EIO;
		}
	}
	return 0;
}

int gvm_notify_export(struct kvm *kvm, void __user *arg)
{
	struct gvm_notify *n = smp_load_acquire(&kvm->arch.gvm->gvm_notify);
	struct kvm_ioeventfd a;
	struct eventfd_ctx *ctx;
	struct local_route *r;
	struct notice key;
	int i, slot = -1, ret;
	bool add;

	if (!n)
		return -ENODEV;
	if (copy_from_user(&a, arg, sizeof(a)))
		return -EFAULT;
	add = !(a.flags & REMOVE);
	key = (struct notice) {
		.type = add ? ROUTE_ADD : ROUTE_DEL, .flags = a.flags & ~REMOVE,
		.addr = a.addr, .len = a.len, .data = a.datamatch,
	};
	if (!valid_key(&key))
		return -EINVAL;
	ctx = eventfd_ctx_fdget(a.fd);
	if (IS_ERR(ctx))
		return PTR_ERR(ctx);
	mutex_lock(&n->control);
	for (i = 0; i < ROUTES; i++) {
		r = &n->local[i];
		if (!r->ctx) {
			if (add && slot < 0)
				slot = i;
			continue;
		}
		if (r->key.addr == key.addr && r->key.len == key.len &&
		    r->key.data == key.data && r->key.flags == key.flags) {
			if (add || r->ctx != ctx) {
				ret = -EEXIST;
				goto out;
			}
			slot = i;
			break;
		}
	}
	if (slot < 0) {
		ret = add ? -ENOSPC : -ENOENT;
		goto out;
	}
	r = &n->local[slot];
	key.slot = slot;
	if (add) {
		if (n->generation == U32_MAX) {
			ret = -EOVERFLOW;
			goto out;
		}
		key.generation = ++n->generation;
		spin_lock(&n->targets);
		r->key = key;
		r->ctx = ctx;
		spin_unlock(&n->targets);
		ctx = NULL;
	} else {
		key.generation = r->key.generation;
	}
	ret = publish(n, &key);
	if (!ret && !add) {
		spin_lock(&n->targets);
		r->ctx = NULL;
		spin_unlock(&n->targets);
		eventfd_ctx_put(ctx);
	}
out:
	mutex_unlock(&n->control);
	if (ctx)
		eventfd_ctx_put(ctx);
	return ret;
}

static void stop_peers(struct gvm_notify *n)
{
	int i;

	if (!n)
		return;
	for (i = 0; i < DSM_MAX_INSTANCES; i++) {
		struct notify_peer *p = n->peer[i];

		if (!p)
			continue;
		WRITE_ONCE(p->stopping, true);
		if (p->rdma)
			gvm_irq_rdma_stop(p->rdma);
		if (p->sock && (p->rx || p->tx))
			kernel_sock_shutdown(p->sock, SHUT_RDWR);
	}
	for (i = 0; i < DSM_MAX_INSTANCES; i++) {
		struct notify_peer *p = n->peer[i];

		if (!p)
			continue;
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
		pr_info("kvm-gvm: notify peer=%d transport=%s added=%llu removed=%llu sent=%llu received=%llu packets=%llu\n",
			i, p->rdma ? "rdma" : "tcp", p->added, p->removed,
			p->sent, p->received, p->packets);
	}
}

static void free_peers(struct gvm_notify *n)
{
	int i;

	if (!n)
		return;
	for (i = 0; i < ROUTES; i++)
		if (n->local[i].ctx)
			eventfd_ctx_put(n->local[i].ctx);
	for (i = 0; i < DSM_MAX_INSTANCES; i++)
		kvfree(n->peer[i]);
	kvfree(n);
}

void gvm_notify_stop(struct kvm *kvm)
{
	stop_peers(kvm->arch.gvm->gvm_notify);
}

void gvm_notify_free(struct kvm *kvm)
{
	free_peers(kvm->arch.gvm->gvm_notify);
	kvm->arch.gvm->gvm_notify = NULL;
}

static int make_worker(struct notify_peer *p, bool tx)
{
	struct task_struct *t;

	t = kthread_create(worker, p, "gvm-kick-%s/%d", tx ? "tx" : "rx", p->id);
	if (IS_ERR(t))
		return PTR_ERR(t);
	get_task_struct(t);
	if (tx)
		p->tx = t;
	else
		p->rx = t;
	return 0;
}

int gvm_notify_attach(struct kvm *kvm, void __user *arg)
{
	struct kvm_gvm_irq_links cfg;
	struct gvm_notify *n;
	int fds[DSM_MAX_INSTANCES], i, ret;

	if (copy_from_user(&cfg, arg, sizeof(cfg)))
		return -EFAULT;
	if (!kvm->arch.gvm_irqs || kvm->arch.gvm->gvm_notify ||
	    cfg.nodes != kvm->arch.gvm->cluster_iplist_len ||
	    cfg.nodes < 2 || cfg.nodes > DSM_MAX_INSTANCES)
		return -EINVAL;
	if (copy_from_user(fds, u64_to_user_ptr(cfg.fds), cfg.nodes * sizeof(int)))
		return -EFAULT;

	n = kvzalloc(sizeof(*n), GFP_KERNEL_ACCOUNT);
	if (!n)
		return -ENOMEM;
	mutex_init(&n->control);
	spin_lock_init(&n->targets);
	for (i = 0; i < cfg.nodes; i++) {
		struct notify_peer *p;

		if (i == kvm->arch.dsm_id)
			continue;
		ret = -ENOMEM;
		p = kvzalloc(sizeof(*p), GFP_KERNEL_ACCOUNT);
		if (!p)
			goto fail;
		n->peer[i] = p;
		p->id = i;
		p->kvm = kvm;
		init_completion(&p->ack);
		init_waitqueue_head(&p->wait);
		spin_lock_init(&p->lock);
		p->sock = sockfd_lookup(fds[i], &ret);
		if (!p->sock)
			goto fail;
		ret = -EINVAL;
		if (p->sock->type != SOCK_STREAM || !p->sock->sk ||
		    p->sock->sk->sk_family != AF_INET ||
		    p->sock->sk->sk_protocol != IPPROTO_TCP ||
		    READ_ONCE(p->sock->sk->sk_state) != TCP_ESTABLISHED)
			goto fail;
		if (kvm->arch.gvm->dsm_transport == KVM_DSM_TRANSPORT_RDMA) {
			struct gvm_irq_rdma *link;

			link = gvm_irq_rdma_open(p->sock, kvm->arch.dsm_id < i,
						 sizeof(struct notice));
			if (IS_ERR(link)) {
				ret = PTR_ERR(link);
				goto fail;
			}
			p->rdma = link;
			sockfd_put(p->sock);
			p->sock = NULL;
		}
		ret = make_worker(p, true);
		if (!ret)
			ret = make_worker(p, false);
		if (ret)
			goto fail;
	}
	smp_store_release(&kvm->arch.gvm->gvm_notify, n);
	for (i = 0; i < cfg.nodes; i++) {
		if (n->peer[i]) {
			wake_up_process(n->peer[i]->rx);
			wake_up_process(n->peer[i]->tx);
		}
	}
	return 0;
fail:
	/* No worker has been woken or route installed. */
	stop_peers(n);
	free_peers(n);
	return ret;
}
