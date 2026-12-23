// SPDX-License-Identifier: GPL-2.0
/* One reliable, ordered SEND/RECV queue pair per pair of IRQ owners. */
#include <linux/kthread.h>
#include <linux/random.h>
#include <linux/net.h>
#include <net/sock.h>
#include <rdma/rdma_cm.h>
#include "gvm-irq-rdma.h"

#define IRQ_RX_DEPTH 32
#define IRQ_SLOT_SIZE 64
#define IRQ_CM_MS 10000

struct irq_offer {
	__be16 port;
	__be16 size;
	u8 cookie[16];
};

struct irq_cq {
	struct ib_cq *cq;
	struct completion ready;
};

struct gvm_irq_rdma {
	struct rdma_cm_id *listener, *id;
	struct completion cm;
	enum rdma_cm_event_type event;
	struct irq_offer offer;
	struct ib_pd *pd;
	struct irq_cq tx, rx;
	void *buf;
	dma_addr_t dma;
	size_t size;
	bool stopped;
};

void gvm_irq_rdma_stop(struct gvm_irq_rdma *l)
{
	WRITE_ONCE(l->stopped, true);
	complete_all(&l->rx.ready);
	complete_all(&l->tx.ready);
}

static int irq_cm_event(struct rdma_cm_id *id, struct rdma_cm_event *ev)
{
	struct gvm_irq_rdma *l = id->context;

	if (ev->event == RDMA_CM_EVENT_CONNECT_REQUEST) {
		if (ev->param.conn.private_data_len < sizeof(l->offer) ||
		    !ev->param.conn.private_data ||
		    memcmp(ev->param.conn.private_data, &l->offer, sizeof(l->offer)) ||
		    cmpxchg(&l->id, NULL, id))
			return -ECONNREFUSED;
	}
	if (ev->event == RDMA_CM_EVENT_DISCONNECTED ||
	    ev->event == RDMA_CM_EVENT_DEVICE_REMOVAL ||
	    ev->event == RDMA_CM_EVENT_ADDR_CHANGE)
		gvm_irq_rdma_stop(l);
	WRITE_ONCE(l->event, ev->event);
	complete(&l->cm);
	return 0;
}

static int wait_cm(struct gvm_irq_rdma *l, enum rdma_cm_event_type expected)
{
	long ret = wait_for_completion_killable_timeout(&l->cm,
						       msecs_to_jiffies(IRQ_CM_MS));

	if (ret <= 0)
		return ret ? ret : -ETIMEDOUT;
	if (READ_ONCE(l->stopped) || READ_ONCE(l->event) != expected)
		return -ECONNRESET;
	return 0;
}

/* The verified TCP connection carries only this fixed-size CM offer. */
static int exchange_offer(struct socket *sock, struct irq_offer *offer, bool send)
{
	unsigned long end = jiffies + msecs_to_jiffies(IRQ_CM_MS);
	struct kvec v = { .iov_base = offer, .iov_len = sizeof(*offer) };

	while (v.iov_len) {
		struct msghdr h = { .msg_flags = MSG_DONTWAIT | MSG_NOSIGNAL };
		int n;

		if (fatal_signal_pending(current))
			return -EINTR;
		if (time_after_eq(jiffies, end))
			return -ETIMEDOUT;
		n = send ? kernel_sendmsg(sock, &h, &v, 1, v.iov_len) :
			   kernel_recvmsg(sock, &h, &v, 1, v.iov_len, MSG_DONTWAIT);
		if (n == -EAGAIN) {
			usleep_range(500, 1000);
			continue;
		}
		if (n <= 0)
			return n ? n : -EPIPE;
		v.iov_base += n;
		v.iov_len -= n;
	}
	return 0;
}

static int prepare_cm(struct gvm_irq_rdma *l, struct socket *sock, bool server)
{
	struct sockaddr_in local = {}, remote = {};
	struct rdma_cm_id *id;
	int ret;

	ret = kernel_getsockname(sock, (struct sockaddr *)&local);
	if (ret < 0)
		return ret;
	ret = kernel_getpeername(sock, (struct sockaddr *)&remote);
	if (ret < 0)
		return ret;
	local.sin_port = 0;
	id = rdma_create_id(sock_net(sock->sk), irq_cm_event, l, RDMA_PS_TCP,
			    IB_QPT_RC);
	if (IS_ERR(id))
		return PTR_ERR(id);
	if (server) {
		struct sockaddr_in *bound = (void *)&id->route.addr.src_addr;

		l->listener = id;
		ret = rdma_bind_addr(id, (struct sockaddr *)&local);
		if (ret)
			return ret;
		l->offer.port = bound->sin_port;
		l->offer.size = htons(l->size);
		get_random_bytes(l->offer.cookie, sizeof(l->offer.cookie));
		ret = rdma_listen(id, 1);
		if (ret)
			return ret;
		ret = exchange_offer(sock, &l->offer, true);
		if (ret)
			return ret;
		return wait_cm(l, RDMA_CM_EVENT_CONNECT_REQUEST);
	}

	l->id = id;
	ret = exchange_offer(sock, &l->offer, false);
	if (ret)
		return ret;
	if (!l->offer.port || ntohs(l->offer.size) != l->size)
		return -EPROTO;
	remote.sin_port = l->offer.port;
	ret = rdma_resolve_addr(id, (struct sockaddr *)&local,
				(struct sockaddr *)&remote, IRQ_CM_MS);
	if (ret)
		return ret;
	ret = wait_cm(l, RDMA_CM_EVENT_ADDR_RESOLVED);
	if (ret)
		return ret;
	ret = rdma_resolve_route(id, IRQ_CM_MS);
	if (ret)
		return ret;
	return wait_cm(l, RDMA_CM_EVENT_ROUTE_RESOLVED);
}

static void notify_cq(struct ib_cq *cq, void *context)
{
	struct irq_cq *q = context;

	complete(&q->ready);
}

static int create_cq(struct ib_device *dev, struct irq_cq *q)
{
	struct ib_cq_init_attr attr = { .cqe = IRQ_RX_DEPTH + 1 };
	struct ib_cq *cq = ib_create_cq(dev, notify_cq, NULL, q, &attr);

	if (IS_ERR(cq))
		return PTR_ERR(cq);
	q->cq = cq;
	return 0;
}

static struct ib_sge irq_sge(struct gvm_irq_rdma *l, unsigned int slot)
{
	return (struct ib_sge) {
		.addr = l->dma + slot * IRQ_SLOT_SIZE,
		.length = l->size,
		.lkey = l->pd->local_dma_lkey,
	};
}

static int post_rx(struct gvm_irq_rdma *l, unsigned int slot)
{
	struct ib_sge sge = irq_sge(l, slot);
	struct ib_recv_wr wr = { .wr_id = slot, .sg_list = &sge, .num_sge = 1 };

	return ib_post_recv(l->id->qp, &wr, NULL);
}

static int prepare_qp(struct gvm_irq_rdma *l)
{
	struct ib_device *dev = l->id->device;
	struct ib_qp_init_attr attr = {
		.qp_type = IB_QPT_RC, .sq_sig_type = IB_SIGNAL_REQ_WR,
		.cap = { .max_send_wr = 1, .max_recv_wr = IRQ_RX_DEPTH,
			 .max_send_sge = 1, .max_recv_sge = 1 },
	};
	struct ib_pd *pd;
	int ret, i;

	BUILD_BUG_ON((IRQ_RX_DEPTH + 1) * IRQ_SLOT_SIZE > PAGE_SIZE);
	if (!dev->dma_device)
		return -EOPNOTSUPP;
	pd = ib_alloc_pd(dev, 0);
	if (IS_ERR(pd))
		return PTR_ERR(pd);
	l->pd = pd;
	ret = create_cq(dev, &l->tx);
	if (ret)
		return ret;
	ret = create_cq(dev, &l->rx);
	if (ret)
		return ret;
	attr.send_cq = l->tx.cq;
	attr.recv_cq = l->rx.cq;
	ret = rdma_create_qp(l->id, pd, &attr);
	if (ret)
		return ret;
	l->buf = dma_alloc_coherent(dev->dma_device, PAGE_SIZE, &l->dma, GFP_KERNEL);
	if (!l->buf)
		return -ENOMEM;
	for (i = 0; i < IRQ_RX_DEPTH; i++) {
		ret = post_rx(l, i);
		if (ret)
			return ret;
	}
	return 0;
}

/* Exactly one worker consumes each CQ. Arm, then poll again to close
 * the race between an empty poll and enabling notifications.
 */
static int wait_wc(struct gvm_irq_rdma *l, struct irq_cq *q, struct ib_wc *wc)
{
	for (;;) {
		int n;

		if (READ_ONCE(l->stopped) || kthread_should_stop())
			return -EPIPE;
		n = ib_poll_cq(q->cq, 1, wc);
		if (n)
			return n < 0 ? n : (wc->status == IB_WC_SUCCESS ? 0 : -EIO);
		reinit_completion(&q->ready);
		n = ib_req_notify_cq(q->cq, IB_CQ_NEXT_COMP);
		if (n < 0)
			return n;
		n = ib_poll_cq(q->cq, 1, wc);
		if (n)
			return n < 0 ? n : (wc->status == IB_WC_SUCCESS ? 0 : -EIO);
		if (!READ_ONCE(l->stopped))
			wait_for_completion_timeout(&q->ready, HZ);
	}
}

int gvm_irq_rdma_transfer(struct gvm_irq_rdma *l, void *msg, size_t size, bool tx)
{
	struct ib_wc wc;
	int ret;

	if (size != l->size)
		return -EMSGSIZE;
	if (READ_ONCE(l->stopped))
		return -EPIPE;
	if (tx) {
		struct ib_sge sge = irq_sge(l, IRQ_RX_DEPTH);
		struct ib_send_wr wr = {
			.opcode = IB_WR_SEND, .send_flags = IB_SEND_SIGNALED,
			.sg_list = &sge, .num_sge = 1,
		};

		memcpy(l->buf + IRQ_RX_DEPTH * IRQ_SLOT_SIZE, msg, size);
		ret = ib_post_send(l->id->qp, &wr, NULL);
		if (ret)
			return ret;
		return wait_wc(l, &l->tx, &wc);
	}

	ret = wait_wc(l, &l->rx, &wc);
	if (ret)
		return ret;
	if (wc.opcode != IB_WC_RECV || wc.byte_len != size ||
	    wc.wr_id >= IRQ_RX_DEPTH)
		return -EPROTO;
	memcpy(msg, l->buf + wc.wr_id * IRQ_SLOT_SIZE, size);
	return post_rx(l, wc.wr_id);
}

void gvm_irq_rdma_free(struct gvm_irq_rdma *l)
{
	gvm_irq_rdma_stop(l);
	if (l->listener)
		rdma_destroy_id(l->listener);
	if (l->id) {
		if (l->id->qp) {
			rdma_disconnect(l->id);
			rdma_destroy_qp(l->id);
		}
		if (l->rx.cq)
			ib_destroy_cq(l->rx.cq);
		if (l->tx.cq)
			ib_destroy_cq(l->tx.cq);
		if (l->buf)
			dma_free_coherent(l->pd->device->dma_device, PAGE_SIZE,
					  l->buf, l->dma);
		if (l->pd)
			ib_dealloc_pd(l->pd);
		rdma_destroy_id(l->id);
	}
	kfree(l);
}

struct gvm_irq_rdma *gvm_irq_rdma_open(struct socket *sock, bool server, size_t size)
{
	struct rdma_conn_param params = { .retry_count = 7, .rnr_retry_count = 6 };
	struct gvm_irq_rdma *l;
	int ret;

	if (!size || size > IRQ_SLOT_SIZE)
		return ERR_PTR(-EMSGSIZE);
	l = kzalloc(sizeof(*l), GFP_KERNEL);
	if (!l)
		return ERR_PTR(-ENOMEM);
	init_completion(&l->cm);
	init_completion(&l->tx.ready);
	init_completion(&l->rx.ready);
	l->size = size;
	ret = prepare_cm(l, sock, server);
	if (ret)
		goto fail;
	ret = prepare_qp(l);
	if (ret)
		goto fail;
	if (server) {
		ret = rdma_accept(l->id, &params);
	} else {
		params.private_data = &l->offer;
		params.private_data_len = sizeof(l->offer);
		ret = rdma_connect(l->id, &params);
	}
	if (ret)
		goto fail;
	ret = wait_cm(l, RDMA_CM_EVENT_ESTABLISHED);
	if (ret)
		goto fail;
	if (l->listener) {
		rdma_destroy_id(l->listener);
		l->listener = NULL;
	}
	pr_info("kvm-gvm: IRQ RDMA device=%s port=%u qp=%u\n",
		l->id->device->name, l->id->port_num, l->id->qp->qp_num);
	return l;
fail:
	pr_warn("kvm-gvm: IRQ RDMA setup failed role=%s event=%d ret=%d\n",
		server ? "server" : "client", READ_ONCE(l->event), ret);
	gvm_irq_rdma_free(l);
	return ERR_PTR(ret);
}
