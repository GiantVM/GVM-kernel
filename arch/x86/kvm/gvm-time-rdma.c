// SPDX-License-Identifier: GPL-2.0
/* Independent jiffies transport. No DSM socket, page pin, or userspace exit.
 * RDMA READ is one-sided. Only publication/invalidation uses request + ACK.
 */
#include <linux/kvm_host.h>
#include <linux/kvm_para.h>
#include <linux/inet.h>
#include <linux/kthread.h>
#include <linux/delay.h>
#include <linux/moduleparam.h>
#include <linux/sched/signal.h>
#include <linux/scatterlist.h>
#include <rdma/rdma_cm.h>
#include <rdma/ib_cm.h>
#include <linux/net.h>
#include <net/sock.h>
#include <net/tcp.h>
#include "gvm-time.h"

static bool gvm_jiffies_rdma;
module_param(gvm_jiffies_rdma, bool, 0444);
MODULE_PARM_DESC(gvm_jiffies_rdma, "Enable independent kernel jiffies service (TCP or RDMA)");
/* Transport-neutral alias; retain the old parameter for existing launchers. */
module_param_named(gvm_jiffies, gvm_jiffies_rdma, bool, 0444);
static unsigned int gvm_jiffies_port = 37990;
module_param(gvm_jiffies_port, uint, 0444);
static unsigned int gvm_jiffies_lanes = 16;
module_param(gvm_jiffies_lanes, uint, 0444);

#define GT_MAX_LANES 64
#define GT_TIMEOUT_MS 3000
#define GT_CONNECT_TIMEOUT_MS 10000
#define GT_HELLO 0x100
#define GT_TX PAGE_SIZE
#define GT_RX (PAGE_SIZE + sizeof(struct gt_message))
#define GT_COMMIT (GT_RX + sizeof(struct gt_message))
#define GT_READ ALIGN(GT_COMMIT + sizeof(u64), 64)
struct gt_message {
	u64 magic, op, value, address;
	s64 status;
	u32 rkey, size;
	u64 reserved[2];
	u8 payload[64];
};
static_assert(offsetof(struct gt_message, payload) == 64);
static_assert(sizeof(struct gt_message) == 128);
struct gt_connection {
	struct list_head link;
	struct gvm_time_net *net;
	struct rdma_cm_id *id;
	struct socket *socket;
	struct ib_pd *pd;
	struct ib_cq *scq, *rcq;
	struct ib_mr *mr;
	void *buf;
	dma_addr_t dma;
	struct completion cm;
	wait_queue_head_t rx_wait;
	int event, event_status;
	unsigned long connect_deadline;
	atomic_t rx_event;
	bool dead, tx_pending, inline_send;
	u64 tx_sequence, rx_sequence;
	struct mutex lock;
	struct task_struct *worker;
	u64 remote_addr;
	u32 remote_key;
};
struct gvm_time_net {
	struct kvm *kvm;
	bool master, stopping, tcp, coarse_page;
	struct socket *tcp_listener;
	int page_owner; /* coarse-page owner node; -1 for the jiffies service */
	unsigned int port;
	struct rdma_cm_id *listener;
	struct task_struct *acceptor;
	wait_queue_head_t pending_wait;
	spinlock_t lock;
	struct list_head pending, connections;
	struct gt_connection *lanes[GT_MAX_LANES];
	unsigned int nr_lanes;
	unsigned int configured_lanes, accepted_lanes;
	struct ib_device *device;
	struct gvm_time_publication *publication;
	dma_addr_t publication_dma;
};

/* Fixed 64-byte time and coarse-page frames. */
static size_t gt_frame_size(struct gt_connection *c)
{
	return offsetof(struct gt_message, payload);
}

struct gvm_time_publication *gvm_time_net_publication(struct gvm_time_net *n)
{
	return n && n->master ? n->publication : NULL;
}

static void gt_recv_event(struct ib_cq *cq, void *context)
{
	struct gt_connection *c = context;
	atomic_set(&c->rx_event, 1);
	wake_up_all(&c->rx_wait);
}

static struct gt_connection *gt_new(struct gvm_time_net *n)
{
	struct gt_connection *c = kzalloc(sizeof(*c), GFP_KERNEL);

	if (!c)
		return NULL;
	c->net = n;
	INIT_LIST_HEAD(&c->link);
	init_completion(&c->cm);
	init_waitqueue_head(&c->rx_wait);
	atomic_set(&c->rx_event, 0);
	mutex_init(&c->lock);
	return c;
}

static int gt_cm_event(struct rdma_cm_id *id, struct rdma_cm_event *ev);

static int gt_listener_event(struct rdma_cm_id *id, struct rdma_cm_event *ev)
{
	struct gt_connection *c;
	struct gvm_time_net *n;
	unsigned long flags;

	if (ev->event == RDMA_CM_EVENT_CONNECT_REQUEST) {
		const struct gt_message *hello = ev->param.conn.private_data;
		struct sockaddr_in *peer = (void *)&id->route.addr.dst_addr;
		unsigned int i;
		bool allowed = false;

		n = id->context; /* Inherited listener context. */
		if (n->coarse_page)
			allowed = peer->sin_family == AF_INET &&
				peer->sin_addr.s_addr == in_aton(n->kvm->arch.cluster_iplist[0]);
		for (i = 1; !n->coarse_page && i < n->kvm->arch.cluster_iplist_len; i++)
			if (peer->sin_family == AF_INET &&
			    peer->sin_addr.s_addr == in_aton(n->kvm->arch.cluster_iplist[i]))
				allowed = true;
		if (READ_ONCE(n->stopping) || !allowed ||
		    ev->param.conn.private_data_len < sizeof(hello->magic) ||
		    hello->magic != KVM_GVM_JIFFIES_MAGIC) {
			rdma_reject(id, NULL, 0, IB_CM_REJ_CONSUMER_DEFINED);
			return -EINVAL; /* CM destroys rejected child. */
		}
		c = gt_new(n);
		if (!c)
			return -ENOMEM;
		c->id = id;
		id->context = c;
		id->event_handler = gt_cm_event;
		spin_lock_irqsave(&n->lock, flags);
		list_add_tail(&c->link, &n->pending);
		spin_unlock_irqrestore(&n->lock, flags);
		wake_up_all(&n->pending_wait);
		return 0;
	}
	return 0;
}

static int gt_cm_event(struct rdma_cm_id *id, struct rdma_cm_event *ev)
{
	struct gt_connection *c = id->context;
	WRITE_ONCE(c->event_status, ev->status);
	WRITE_ONCE(c->event, ev->event);
	if (ev->event == RDMA_CM_EVENT_DISCONNECTED ||
	    ev->event == RDMA_CM_EVENT_DEVICE_REMOVAL ||
	    ev->event == RDMA_CM_EVENT_CONNECT_ERROR ||
	    ev->event == RDMA_CM_EVENT_REJECTED)
		WRITE_ONCE(c->dead, true);
	complete(&c->cm);
	wake_up_all(&c->rx_wait);
	return 0;
}

/* Cap every startup wait to the remaining retry window. Server connections
 * retain their per-operation timeout. */
static unsigned int gt_connect_timeout(struct gt_connection *c)
{
	unsigned long now = jiffies;

	if (!c->connect_deadline)
		return GT_TIMEOUT_MS;
	if (time_after_eq(now, c->connect_deadline))
		return 0;
	return min_t(unsigned int, GT_TIMEOUT_MS,
		     jiffies_to_msecs(c->connect_deadline - now));
}

static int gt_wait_cm(struct gt_connection *c, int event)
{
	unsigned int timeout = gt_connect_timeout(c);

	if (!timeout || !wait_for_completion_timeout(&c->cm,
						    msecs_to_jiffies(timeout)))
		return -ETIMEDOUT;
	if (READ_ONCE(c->dead) || READ_ONCE(c->event) != event)
		return -ECONNRESET;
	reinit_completion(&c->cm);
	return 0;
}

static int gt_post_recv(struct gt_connection *c)
{
	struct ib_sge sg = {
		.addr = c->dma + GT_RX, .length = gt_frame_size(c),
		.lkey = c->pd->local_dma_lkey,
	};
	struct ib_recv_wr wr = { .wr_id = 1, .sg_list = &sg, .num_sge = 1 };
	const struct ib_recv_wr *bad;

	return ib_post_recv(c->id->qp, &wr, &bad);
}

static int gt_resources(struct gt_connection *c)
{
	struct ib_cq_init_attr cq = { .cqe = 8 };
	struct ib_qp_init_attr qp = {
		.qp_type = IB_QPT_RC, .sq_sig_type = IB_SIGNAL_REQ_WR,
		.cap = { .max_send_wr = 8, .max_recv_wr = 2,
			 .max_send_sge = 1, .max_recv_sge = 1 },
	};
	int ret;

	c->pd = ib_alloc_pd(c->id->device, 0);
	if (IS_ERR(c->pd)) {
		ret = PTR_ERR(c->pd); c->pd = NULL; return ret;
	}
	c->scq = ib_create_cq(c->id->device, NULL, NULL, c, &cq);
	if (IS_ERR(c->scq)) {
		ret = PTR_ERR(c->scq); c->scq = NULL; return ret;
	}
	c->rcq = ib_create_cq(c->id->device, gt_recv_event, NULL, c, &cq);
	if (IS_ERR(c->rcq)) {
		ret = PTR_ERR(c->rcq); c->rcq = NULL; return ret;
	}
	qp.send_cq = c->scq; qp.recv_cq = c->rcq;
	if (c->net->coarse_page)
		qp.cap.max_inline_data = sizeof(struct gt_message);
	ret = rdma_create_qp(c->id, c->pd, &qp);
	if (ret)
		return ret;
	c->inline_send = c->net->coarse_page &&
		qp.cap.max_inline_data >= sizeof(struct gt_message);
	c->buf = dma_alloc_coherent(c->id->device->dma_device, PAGE_SIZE * 2,
				    &c->dma, GFP_KERNEL);
	if (!c->buf)
		return -ENOMEM;
	memset(c->buf, 0, PAGE_SIZE * 2);
	return gt_post_recv(c);
}

static int gt_send_completion(struct gt_connection *c)
{
	unsigned long deadline = jiffies + msecs_to_jiffies(GT_TIMEOUT_MS);
	struct ib_wc wc;
	int ret, polls = 0;

	for (;;) {
		ret = ib_poll_cq(c->scq, 1, &wc);
		if (ret < 0)
			break;
		if (ret == 1) {
			ret = wc.status == IB_WC_SUCCESS ? 0 : -EIO;
			break;
		}
		if (READ_ONCE(c->dead) || READ_ONCE(c->net->stopping)) {
			ret = -ENOTCONN;
			break;
		}
		if (time_after(jiffies, deadline)) {
			ret = -ETIMEDOUT;
			break;
		}
		cpu_relax();
		if (!(++polls & 127))
			cond_resched();
	}
	if (ret)
		WRITE_ONCE(c->dead, true);
	dma_rmb();
	return ret;
}

/* Exact fixed-size frames. A timeout after a partial frame is fatal: never
 * replay a memory operation or reinterpret its tail as another request. */
static int gt_tcp_xfer(struct gt_connection *c, void *buf, size_t size,
                       bool send, unsigned int ms)
{
    size_t done = 0;
    unsigned long deadline = jiffies + msecs_to_jiffies(ms);
    while (done < size) {
        struct kvec vec = { .iov_base = (char *)buf + done,
                            .iov_len = size - done };
        struct msghdr msg = { .msg_flags = MSG_DONTWAIT | MSG_NOSIGNAL };
        int ret;
        if (READ_ONCE(c->dead) || READ_ONCE(c->net->stopping))
            return -ENOTCONN;
        ret = send ? kernel_sendmsg(c->socket, &msg, &vec, 1, vec.iov_len) :
                     kernel_recvmsg(c->socket, &msg, &vec, 1, vec.iov_len,
                                    MSG_DONTWAIT);
        if (ret > 0) {
            done += ret;
            continue;
        }
        if (ret != -EAGAIN && ret != -EINTR && ret != -ERESTARTSYS) {
            WRITE_ONCE(c->dead, true);
            return ret ?: -ECONNRESET;
        }
        if (time_after_eq(jiffies, deadline)) {
            if (done || send) {
                WRITE_ONCE(c->dead, true);
                return -EIO;
            }
            return -ETIMEDOUT;
        }
        /* Ordinary vCPU kicks must not cancel a partially consumed frame. */
        if (c->net->coarse_page) {
            cpu_relax();
            cond_resched();
        } else {
            usleep_range(10, 30);
        }
    }
    return 0;
}

static int gt_send(struct gt_connection *c, const struct gt_message *msg)
{
	struct ib_sge sg = {
		.addr = c->dma + GT_TX, .length = gt_frame_size(c),
		.lkey = c->pd ? c->pd->local_dma_lkey : 0,
	};
	struct ib_send_wr wr = {
		.opcode = IB_WR_SEND, .send_flags = IB_SEND_SIGNALED,
		.sg_list = &sg, .num_sge = 1,
	};
	const struct ib_send_wr *bad;
	int ret;

	if (c->socket)
		return gt_tcp_xfer(c, (void *)msg, gt_frame_size(c), true, GT_TIMEOUT_MS);
	if (c->tx_pending) {
		ret = gt_send_completion(c);
		if (ret)
			return ret;
		c->tx_pending = false;
	}
	if (c->net->coarse_page && c->inline_send) {
		/* Inline SGEs name kernel virtual memory, not DMA addresses. */
		sg.addr = (unsigned long)msg;
		wr.send_flags |= IB_SEND_INLINE;
	} else {
		memcpy(c->buf + GT_TX, msg, gt_frame_size(c));
		dma_wmb();
	}
	ret = ib_post_send(c->id->qp, &wr, &bad);
	if (!ret && c->net->coarse_page) {
		c->tx_pending = true;
		return 0;
	}
	return ret ?: gt_send_completion(c);
}

/* Pure CQ polling: no notification arming or shared event writes. */
static int gt_recv_spin(struct gt_connection *c, struct gt_message *msg,
			unsigned int ms)
{
	unsigned long deadline = jiffies + msecs_to_jiffies(ms);
	struct ib_wc wc;
	unsigned int polls = 0;
	int ret;

	for (;;) {
		ret = ib_poll_cq(c->rcq, 1, &wc);
		if (ret < 0)
			return ret;
		if (ret) {
			if (wc.status != IB_WC_SUCCESS || wc.byte_len != gt_frame_size(c))
				return -EIO;
			dma_rmb();
			memcpy(msg, c->buf + GT_RX, gt_frame_size(c));
			return gt_post_recv(c);
		}
		cpu_relax();
		if (!(++polls & 255)) {
			if (READ_ONCE(c->dead) || READ_ONCE(c->net->stopping))
				return -ENOTCONN;
			if (time_after_eq(jiffies, deadline))
				return -ETIMEDOUT;
			cond_resched();
		}
	}
}

/* Bounded receive; idle workers retry timeout, failed client transactions die. */
static int gt_recv(struct gt_connection *c, struct gt_message *msg, unsigned int ms)
{
	unsigned long deadline = jiffies + msecs_to_jiffies(ms);
	struct ib_wc wc;
	int ret;

	if (c->socket)
		return gt_tcp_xfer(c, msg, gt_frame_size(c), false, ms);
	if (c->net->coarse_page)
		return gt_recv_spin(c, msg, ms);
	for (;;) {
		if (READ_ONCE(c->dead) || READ_ONCE(c->net->stopping))
			return -ENOTCONN;
		atomic_set(&c->rx_event, 0);
		ret = ib_req_notify_cq(c->rcq, IB_CQ_NEXT_COMP);
		if (ret < 0)
			return ret;
		ret = ib_poll_cq(c->rcq, 1, &wc);
		if (ret < 0)
			return ret;
		if (ret) {
			if (wc.status != IB_WC_SUCCESS || wc.byte_len != gt_frame_size(c))
				return -EIO;
			dma_rmb();
			memcpy(msg, c->buf + GT_RX, gt_frame_size(c));
			return gt_post_recv(c);
		}
		if (time_after_eq(jiffies, deadline))
			return -ETIMEDOUT;
		/* Short bounded wait also handles event/poll races without a hang. */
		wait_event_timeout(c->rx_wait, READ_ONCE(c->dead) ||
				   READ_ONCE(c->net->stopping) || atomic_read(&c->rx_event),
				   msecs_to_jiffies(1));
	}
}

static int gt_register(struct gt_connection *c)
{
	struct scatterlist sg;
	struct ib_reg_wr wr = {
		.wr.opcode = IB_WR_REG_MR, .wr.send_flags = IB_SEND_SIGNALED,
		.access = IB_ACCESS_LOCAL_WRITE | IB_ACCESS_REMOTE_READ,
	};
	const struct ib_send_wr *bad;
	int ret;

	c->mr = ib_alloc_mr(c->pd, IB_MR_TYPE_MEM_REG, 1);
	if (IS_ERR(c->mr)) {
		ret = PTR_ERR(c->mr); c->mr = NULL; return ret;
	}
	sg_init_table(&sg, 1);
	sg_dma_address(&sg) = c->net->publication_dma;
	sg_dma_len(&sg) = PAGE_SIZE;
	ret = ib_map_mr_sg(c->mr, &sg, 1, NULL, PAGE_SIZE);
	if (ret != 1)
		return ret < 0 ? ret : -EINVAL;
	ib_update_fast_reg_key(c->mr, ib_inc_rkey(c->mr->rkey));
	wr.mr = c->mr;
	wr.key = c->mr->rkey;
	ret = ib_post_send(c->id->qp, &wr.wr, &bad);
	return ret ?: gt_send_completion(c);
}

static int gt_read(struct gt_connection *c, u64 offset, void *dst, unsigned int len)
{
	struct ib_sge sg = {
		.addr = c->dma + GT_READ, .length = len, .lkey = c->pd->local_dma_lkey,
	};
	struct ib_rdma_wr wr = {
		.wr.opcode = IB_WR_RDMA_READ, .wr.send_flags = IB_SEND_SIGNALED,
		.wr.sg_list = &sg, .wr.num_sge = 1,
		.remote_addr = c->remote_addr + offset, .rkey = c->remote_key,
	};
	const struct ib_send_wr *bad;
	int ret;

	if (offset > PAGE_SIZE || len > PAGE_SIZE - offset ||
	    len > sizeof(struct gvm_time_slot))
		return -EINVAL;
	ret = ib_post_send(c->id->qp, &wr.wr, &bad);
	if (!ret)
		ret = gt_send_completion(c);
	if (!ret)
		memcpy(dst, c->buf + GT_READ, len);
	return ret;
}

static void gt_free(struct gt_connection *c)
{
	if (!c)
		return;
	if (c->socket)
		sock_release(c->socket);
	if (c->id) {
		rdma_disconnect(c->id);
		if (c->id->qp)
			rdma_destroy_qp(c->id);
	}
	if (c->mr)
		ib_dereg_mr(c->mr);
	if (c->buf)
		dma_free_coherent(c->id->device->dma_device, PAGE_SIZE * 2,
				  c->buf, c->dma);
	if (c->scq)
		ib_destroy_cq(c->scq);
	if (c->rcq)
		ib_destroy_cq(c->rcq);
	if (c->pd)
		ib_dealloc_pd(c->pd);
	if (c->id)
		rdma_destroy_id(c->id);
	kfree(c);
}

static int gt_server(void *arg)
{
	struct gt_connection *c = arg;
	struct gvm_time_net *n = c->net;
	struct rdma_conn_param cp = {
		.responder_resources = 1, .initiator_depth = 1,
		.retry_count = 7, .rnr_retry_count = 7,
	};
	struct gt_message msg = {}, reply = {};
	int ret;

	if (n->tcp) {
        ret = gt_recv(c, &msg, GT_TIMEOUT_MS);
        if (ret || msg.magic != KVM_GVM_JIFFIES_MAGIC ||
            msg.op != GT_HELLO || msg.value != 1 ||
            msg.size != n->configured_lanes ||
            msg.address != (u64)(n->page_owner + 1)) {
            ret = ret ?: -EPROTO;
            goto out;
        }
        reply = msg;
        ret = gt_send(c, &reply);
        goto serve;
    }
	if (c->id->device != n->device) {
		ret = -EXDEV;
		goto out;
	}
	ret = gt_resources(c);
	if (!ret)
		ret = rdma_accept(c->id, &cp);
	if (!ret)
		ret = gt_wait_cm(c, RDMA_CM_EVENT_ESTABLISHED);
	if (!ret)
		ret = gt_register(c);
	if (ret)
		goto out;
	reply.magic = KVM_GVM_JIFFIES_MAGIC;
	reply.op = GT_HELLO;
	if (n->page_owner >= 0) reply.reserved[0] = n->configured_lanes;
	reply.address = c->mr->iova;
	reply.rkey = c->mr->rkey;
	reply.size = PAGE_SIZE;
	ret = gt_send(c, &reply);
serve:
	while (!ret && !kthread_should_stop() && !READ_ONCE(n->stopping)) {
		ret = gt_recv(c, &msg, 100);
		if (ret == -ETIMEDOUT) {
			ret = 0;
			continue;
		}
		if (ret)
			break;
		memset(&reply, 0, sizeof(reply));
		reply.magic = KVM_GVM_JIFFIES_MAGIC;
		reply.op = msg.op;
		reply.status = -EINVAL;
		if (!n->coarse_page && msg.magic == KVM_GVM_JIFFIES_MAGIC &&
            msg.op == KVM_GVM_JIFFIES_READ)
            reply.status = kvm_gvm_time_read(n->kvm, &reply.value);
        if (!n->coarse_page && msg.magic == KVM_GVM_JIFFIES_MAGIC &&
            msg.op == KVM_GVM_JIFFIES_QUERY) {
            reply.status = 0;
            reply.value = KVM_GVM_JIFFIES_MAGIC;
        }
		if (!n->coarse_page && msg.magic == KVM_GVM_JIFFIES_MAGIC &&
		    (msg.op == KVM_GVM_JIFFIES_PUBLISH ||
		     msg.op == KVM_GVM_JIFFIES_INVALIDATE))
			reply.status = kvm_gvm_time_update(n->kvm, msg.value,
					msg.op == KVM_GVM_JIFFIES_PUBLISH);
		if (!n->coarse_page && msg.magic == KVM_GVM_JIFFIES_MAGIC) {
			switch (msg.op) {
			case KVM_GVM_COARSE_QUERY:
				reply.status = 0;
				reply.value = KVM_GVM_COARSE_MAGIC;
				break;
			case KVM_GVM_COARSE_READ:
				reply.status = kvm_gvm_coarse_read(n->kvm,
					&reply.value, &reply.reserved[0]);
				break;
			case KVM_GVM_COARSE_PUBLISH:
			case KVM_GVM_COARSE_INVALIDATE:
				reply.status = kvm_gvm_coarse_update(n->kvm,
					msg.value, msg.reserved[0],
					msg.op == KVM_GVM_COARSE_PUBLISH);
				break;
			}
		}
		if (n->coarse_page && msg.magic == KVM_GVM_JIFFIES_MAGIC &&
		    (msg.op == KVM_GVM_COARSE_PAGE_PREPARE ||
		     msg.op == KVM_GVM_COARSE_PAGE_COMMIT))
			reply.status = kvm_gvm_coarse_page_receive(n->kvm,
				msg.op, msg.value,
				msg.reserved[0] == U64_MAX ? 0 : msg.reserved[0],
				msg.reserved[0] != U64_MAX);
		ret = gt_send(c, &reply);
	}
out:
	WRITE_ONCE(c->dead, true);
	if (ret && !READ_ONCE(n->stopping))
		pr_warn("kvm-gvm-time: server lane failed: %d\n", ret);
	return ret;
}

static int gt_acceptor(void *arg)
{
	struct gvm_time_net *n = arg;
	struct gt_connection *c;
	unsigned long flags;

	while (!kthread_should_stop() && !READ_ONCE(n->stopping)) {
		wait_event_timeout(n->pending_wait,
			!list_empty_careful(&n->pending) || READ_ONCE(n->stopping),
			msecs_to_jiffies(100));
		spin_lock_irqsave(&n->lock, flags);
		if (list_empty(&n->pending)) {
			spin_unlock_irqrestore(&n->lock, flags);
			continue;
		}
		c = list_first_entry(&n->pending, struct gt_connection, link);
		list_move_tail(&c->link, &n->connections);
		spin_unlock_irqrestore(&n->lock, flags);
        if (n->page_owner >= 0 &&
            n->accepted_lanes >= n->configured_lanes) {
            WRITE_ONCE(c->dead, true);
            rdma_reject(c->id, NULL, 0, IB_CM_REJ_CONSUMER_DEFINED);
            continue;
        }
        c->worker = kthread_create(gt_server, c, n->coarse_page ? "gvm-coarse-rx" : "gvm-jif-rx");
		if (IS_ERR(c->worker)) {
			c->worker = NULL;
			WRITE_ONCE(c->dead, true);
		} else {
			/* A disconnect can make the thread return before VM teardown.
			 * Hold a reference BEFORE waking it for kthread_stop(). */
            if (n->page_owner >= 0)
                n->accepted_lanes++;
            get_task_struct(c->worker);
            wake_up_process(c->worker);
		}
	}
	return 0;
}

static int gt_client(struct gvm_time_net *n, const char *host,
		     struct gt_connection **out, unsigned long deadline,
		     bool report_failure)
{
	struct gt_connection *c = gt_new(n);
	struct sockaddr_in addr = {
		.sin_family = AF_INET, .sin_port = htons(n->port),
		.sin_addr.s_addr = in_aton(host),
	};
	struct gt_message hello = { .magic = KVM_GVM_JIFFIES_MAGIC };
	struct rdma_conn_param cp = {
		.responder_resources = 1, .initiator_depth = 1,
		.retry_count = 7, .rnr_retry_count = 7,
		.private_data = &hello, .private_data_len = sizeof(hello.magic),
	};
	int ret;

	if (!c)
		return -ENOMEM;
	c->connect_deadline = deadline;
	c->id = rdma_create_id(&init_net, gt_cm_event, c, RDMA_PS_TCP, IB_QPT_RC);
	if (IS_ERR(c->id)) {
		ret = PTR_ERR(c->id); c->id = NULL; goto fail;
	}
	ret = rdma_resolve_addr(c->id, NULL, (void *)&addr, GT_TIMEOUT_MS);
	if (!ret)
		ret = gt_wait_cm(c, RDMA_CM_EVENT_ADDR_RESOLVED);
	if (!ret)
		ret = rdma_resolve_route(c->id, GT_TIMEOUT_MS);
	if (!ret)
		ret = gt_wait_cm(c, RDMA_CM_EVENT_ROUTE_RESOLVED);
	if (!ret)
		ret = gt_resources(c);
	if (!ret)
		ret = rdma_connect(c->id, &cp);
	if (!ret)
		ret = gt_wait_cm(c, RDMA_CM_EVENT_ESTABLISHED);
	if (!ret) {
		unsigned int timeout = gt_connect_timeout(c);

		ret = timeout ? gt_recv(c, &hello, timeout) : -ETIMEDOUT;
	}
	if (ret)
		goto fail;
	if (hello.magic != KVM_GVM_JIFFIES_MAGIC || hello.op != GT_HELLO ||
	    hello.size != PAGE_SIZE ||
        (n->page_owner >= 0 && hello.reserved[0] != n->configured_lanes)) {
		ret = -EPROTO;
		goto fail;
	}
	c->remote_addr = hello.address;
	c->remote_key = hello.rkey;
	*out = c;
	return 0;
fail:
	if (report_failure)
		pr_warn("kvm-gvm-time: RDMA connect to %s:%u failed: %d, last CM event=%d status=%d\n",
			host, n->port, ret, READ_ONCE(c->event),
			READ_ONCE(c->event_status));
	gt_free(c);
	return ret;
}

void gvm_time_net_stop(struct gvm_time_net *n)
{
	struct gt_connection *c, *tmp;
	unsigned int i;

	if (!n)
		return;
	WRITE_ONCE(n->stopping, true);
	wake_up_all(&n->pending_wait);
	if (n->tcp_listener)
		kernel_sock_shutdown(n->tcp_listener, SHUT_RDWR);
	if (n->acceptor) {
		kthread_stop(n->acceptor);
		put_task_struct(n->acceptor);
	}
	if (n->tcp_listener)
		sock_release(n->tcp_listener);
	/* Destroying the listener drains its callbacks before list cleanup. */
	if (n->listener)
		rdma_destroy_id(n->listener);
	list_splice_tail_init(&n->pending, &n->connections);
	list_for_each_entry(c, &n->connections, link) {
		if (c->socket)
			kernel_sock_shutdown(c->socket, SHUT_RDWR);
		if (c->worker) {
			wake_up_all(&c->rx_wait);
			kthread_stop(c->worker);
			put_task_struct(c->worker);
		}
	}
	list_for_each_entry_safe(c, tmp, &n->connections, link) {
		list_del(&c->link);
		gt_free(c);
	}
	for (i = 0; i < n->nr_lanes; i++)
		gt_free(n->lanes[i]);
	if (n->tcp)
		kfree(n->publication);
	else if (n->publication)
		dma_free_coherent(n->device->dma_device, PAGE_SIZE,
				  n->publication, n->publication_dma);
	if (n->device)
		put_device(&n->device->dev);
	kfree(n);
}


static int gt_tcp_acceptor(void *arg)
{
    struct gvm_time_net *n = arg;
    while (!kthread_should_stop() && !READ_ONCE(n->stopping)) {
        struct socket *sock;
        struct sockaddr_in peer;
        struct gt_connection *c;
        unsigned int i;
        bool allowed = false;
        int ret = kernel_accept(n->tcp_listener, &sock, O_NONBLOCK);
        if (ret) {
            if (ret != -EAGAIN && ret != -EINTR && !READ_ONCE(n->stopping))
                pr_warn_ratelimited("gvm TCP accept failed: %d\n", ret);
            msleep(10);
            continue;
        }
        ret = kernel_getpeername(sock, (struct sockaddr *)&peer);
        for (i = 0; ret >= 0 && i < n->kvm->arch.cluster_iplist_len; i++)
            if (peer.sin_addr.s_addr == in_aton(n->kvm->arch.cluster_iplist[i]) &&
                i != n->kvm->arch.dsm_id)
                allowed = true;
        if (!allowed || n->accepted_lanes >= n->configured_lanes) {
            sock_release(sock);
            continue;
        }
        c = gt_new(n);
        if (!c) { sock_release(sock); continue; }
        c->socket = sock;
        tcp_sock_set_nodelay(sock->sk);
        list_add_tail(&c->link, &n->connections);
        c->worker = kthread_create(gt_server, c,
                                    n->coarse_page ? "gvm-coarse-tcp" : "gvm-jif-tcp");
        if (IS_ERR(c->worker)) {
            c->worker = NULL;
            list_del(&c->link);
            gt_free(c);
            continue;
        }
        n->accepted_lanes++;
        get_task_struct(c->worker);
        wake_up_process(c->worker);
    }
    return 0;
}

static int gt_tcp_start(struct gvm_time_net *n, const char *server)
{
    struct sockaddr_in addr = { .sin_family = AF_INET,
        .sin_port = htons(n->port), .sin_addr.s_addr = in_aton(server) };
    unsigned int i;
    int ret;
    if (n->master) {
        n->publication = kzalloc(PAGE_SIZE, GFP_KERNEL);
        if (!n->publication) return -ENOMEM;
        ret = sock_create_kern(&init_net, AF_INET, SOCK_STREAM, IPPROTO_TCP,
                               &n->tcp_listener);
        if (ret) return ret;
        sock_set_reuseaddr(n->tcp_listener->sk);
        ret = kernel_bind(n->tcp_listener, (struct sockaddr *)&addr, sizeof(addr));
        if (!ret) ret = kernel_listen(n->tcp_listener, GT_MAX_LANES);
        if (ret) return ret;
        n->acceptor = kthread_create(gt_tcp_acceptor, n, "gvm-tcp-listen");
        if (IS_ERR(n->acceptor)) {
            ret = PTR_ERR(n->acceptor); n->acceptor = NULL; return ret;
        }
        get_task_struct(n->acceptor);
        wake_up_process(n->acceptor);
        return 0;
    }
    for (i = 0; i < n->configured_lanes; i++) {
        struct gt_message hello = { .magic = KVM_GVM_JIFFIES_MAGIC,
            .op = GT_HELLO, .value = 1, .size = n->configured_lanes,
            .address = n->page_owner + 1 }, reply;
        struct gt_connection *c = gt_new(n);
        unsigned long deadline = jiffies + msecs_to_jiffies(10000);
        if (!c) return -ENOMEM;
        n->lanes[n->nr_lanes++] = c;
        do {
            ret = sock_create_kern(&init_net, AF_INET, SOCK_STREAM, IPPROTO_TCP,
                                   &c->socket);
            if (ret) return ret;
            c->socket->sk->sk_sndtimeo = msecs_to_jiffies(GT_TIMEOUT_MS);
            ret = kernel_connect(c->socket, (struct sockaddr *)&addr,
                                  sizeof(addr), 0);
            if (!ret) break;
            sock_release(c->socket); c->socket = NULL;
            if (time_after_eq(jiffies, deadline)) return ret;
            msleep(20);
        } while (!READ_ONCE(n->stopping));
        if (!c->socket) return -ENOTCONN;
        tcp_sock_set_nodelay(c->socket->sk);
        ret = gt_send(c, &hello);
        if (!ret) ret = gt_recv(c, &reply, GT_TIMEOUT_MS);
        if (!ret && memcmp(&hello, &reply, sizeof(hello))) ret = -EPROTO;
        if (ret) return ret;
    }
    return 0;
}

/* Two services share this transport: the jiffies/coarse-time service
 * (owner < 0, node 0 serves) and per-owner coarse-page replication. */
static int gt_start(struct kvm *kvm, struct gvm_time_net **out, int owner, bool coarse_page)
{
	struct gvm_time_net *n;
	struct sockaddr_in addr = {
		.sin_family = AF_INET,
		.sin_port = htons(coarse_page ? 37996 : gvm_jiffies_port),
	};
	unsigned int i, lanes = coarse_page ? 1 : gvm_jiffies_lanes;
	int ret = 0;
	const char *server;

	/* Coarse-page replication: node 0 is a client of every node k (owner k). */
	if (owner >= 0 && coarse_page &&
	    (owner < 1 || owner >= kvm->arch.cluster_iplist_len ||
	     (kvm->arch.dsm_id != 0 && kvm->arch.dsm_id != owner)))
		return -EINVAL;
	if (owner >= 0 && !coarse_page)
		return -EINVAL;
	if (!coarse_page && !gvm_jiffies_rdma)
		return 0;
	if (kvm->arch.dsm_transport != KVM_DSM_TRANSPORT_RDMA &&
	    kvm->arch.dsm_transport != KVM_DSM_TRANSPORT_TCP)
		return -EOPNOTSUPP;
	if (!coarse_page && (!gvm_jiffies_port || gvm_jiffies_port > 65535 ||
	    !gvm_jiffies_lanes || gvm_jiffies_lanes > GT_MAX_LANES ||
	    !kvm->arch.cluster_iplist_len))
		return -EINVAL;
	server = owner >= 0 ? kvm->arch.cluster_iplist[owner] :
		kvm->arch.cluster_iplist[0];
	n = kzalloc(sizeof(*n), GFP_KERNEL);
	if (!n)
		return -ENOMEM;
	n->kvm = kvm;
	n->tcp = kvm->arch.dsm_transport == KVM_DSM_TRANSPORT_TCP;
	n->coarse_page = coarse_page;
	n->page_owner = owner;
	n->configured_lanes = lanes;
	n->port = ntohs(addr.sin_port);
	n->master = owner >= 0 ? kvm->arch.dsm_id == owner : kvm->arch.dsm_id == 0;
	spin_lock_init(&n->lock);
	INIT_LIST_HEAD(&n->pending);
	INIT_LIST_HEAD(&n->connections);
	init_waitqueue_head(&n->pending_wait);
	if (n->tcp) {
		ret = gt_tcp_start(n, server);
		if (ret) goto fail;
		goto ready;
	}
	if (n->master) {
		addr.sin_addr.s_addr = in_aton(server);
		n->listener = rdma_create_id(&init_net, gt_listener_event, n, RDMA_PS_TCP, IB_QPT_RC);
		if (IS_ERR(n->listener)) {
			ret = PTR_ERR(n->listener); n->listener = NULL; goto fail;
		}
		ret = rdma_bind_addr(n->listener, (void *)&addr);
		if (ret)
			goto fail;
		n->device = n->listener->device;
		if (!n->device) {
			ret = -ENODEV;
			goto fail;
		}
		get_device(&n->device->dev);
		n->publication = dma_alloc_coherent(n->device->dma_device, PAGE_SIZE,
						    &n->publication_dma, GFP_KERNEL);
		if (!n->publication) {
			ret = -ENOMEM;
			goto fail;
		}
		memset(n->publication, 0, PAGE_SIZE);
		ret = rdma_listen(n->listener, GT_MAX_LANES);
		if (ret)
			goto fail;
		n->acceptor = kthread_create(gt_acceptor, n, "gvm-jif-listen");
		if (IS_ERR(n->acceptor)) {
			ret = PTR_ERR(n->acceptor); n->acceptor = NULL; goto fail;
		}
		get_task_struct(n->acceptor);
		wake_up_process(n->acceptor);
	} else {
		bool reported = false;

		for (i = 0; i < lanes; i++) {
			unsigned long deadline =
				jiffies + msecs_to_jiffies(GT_CONNECT_TIMEOUT_MS);

			for (;;) {
				/* Each attempt owns a fresh CM ID/QP. A failed
				 * attempt is fully released by gt_client(). */
				ret = gt_client(n, server, &n->lanes[i], deadline,
						!reported);
				if (!ret)
					break;
				reported = true;
				if (READ_ONCE(n->stopping) ||
				    fatal_signal_pending(current) ||
				    time_after_eq(jiffies, deadline))
					goto fail;
				switch (ret) {
				case -ECONNRESET:
				case -ECONNREFUSED:
				case -ETIMEDOUT:
				case -ENOTCONN:
				case -EHOSTUNREACH:
				case -ENETUNREACH:
					msleep(20);
					break;
				default:
					goto fail;
				}
			}
			n->nr_lanes++;
		}
	}
ready:
	*out = n;
	pr_info("kvm-gvm-time: node %d ready, independent %s port=%u lanes=%u\n",
		kvm->arch.dsm_id,
		n->tcp ? "TCP" : "RDMA", n->port, lanes);
	return 0;
fail:
	gvm_time_net_stop(n);
	return ret;
}

long gvm_time_net_call(struct gvm_time_net *n, unsigned int cpu, u64 op,
		      u64 value, u64 *result)
{
	struct gt_connection *c;
	struct gt_message msg = { .magic = KVM_GVM_JIFFIES_MAGIC, .op = op, .value = value };
	struct gvm_time_slot slot;
	u64 seq, verify, offset;
	int ret = -EAGAIN, attempt;

	if (!n || n->master || !n->nr_lanes || READ_ONCE(n->stopping))
		return -EOPNOTSUPP;
	c = n->lanes[cpu % n->nr_lanes];
	mutex_lock(&c->lock);
	if (READ_ONCE(c->dead)) {
		ret = -ENOTCONN;
		goto out;
	}
	if (n->tcp) {
        ret = gt_send(c, &msg);
        if (!ret) ret = gt_recv(c, &msg, GT_TIMEOUT_MS);
        if (!ret && (msg.magic != KVM_GVM_JIFFIES_MAGIC || msg.op != op))
            ret = -EPROTO;
        if (ret)
            WRITE_ONCE(c->dead, true);
        else {
            ret = msg.status;
            *result = msg.value;
        }
        goto out;
    }
	switch (op) {
	case KVM_GVM_JIFFIES_QUERY:
		*result = KVM_GVM_JIFFIES_MAGIC;
		ret = 0;
		break;
	case KVM_GVM_JIFFIES_READ:
		for (attempt = 0; attempt < 4; attempt++) {
			ret = gt_read(c, 0, &seq, sizeof(seq));
			if (ret)
				break;
			if (!seq) {
				ret = -ENODATA;
				break;
			}
			offset = offsetof(struct gvm_time_publication, slots) +
				 (seq % GVM_TIME_SLOTS) * sizeof(slot);
			ret = gt_read(c, offset, &slot, sizeof(slot));
			if (!ret)
				ret = gt_read(c, offset, &verify, sizeof(verify));
			if (ret)
				break;
			if (slot.sequence != seq || verify != seq) {
				ret = -EAGAIN;
				continue;
			}
			ret = slot.valid ? 0 : -ENODATA;
			if (!ret)
				*result = slot.jiffies;
			break;
		}
		break;
	case KVM_GVM_JIFFIES_PUBLISH:
	case KVM_GVM_JIFFIES_INVALIDATE:
		ret = gt_send(c, &msg);
		if (!ret)
			ret = gt_recv(c, &msg, GT_TIMEOUT_MS);
		if (!ret && (msg.magic != KVM_GVM_JIFFIES_MAGIC || msg.op != op))
			ret = -EPROTO;
		if (ret)
			WRITE_ONCE(c->dead, true);
		else
			ret = msg.status;
		break;
	default:
		ret = -EINVAL;
	}
out:
	mutex_unlock(&c->lock);
	return ret;
}

/* RDMA uses the same validated publication ring as jiffies, with its
 * own sequence and slots. TCP uses one request/reply carrying the tuple.
 */
long gvm_coarse_net_call(struct gvm_time_net *n, unsigned int cpu,
			 u64 op, u64 sec, u64 nsec, u64 *seconds, u64 *nanoseconds)
{
	struct gt_message msg = {
		.magic = KVM_GVM_JIFFIES_MAGIC, .op = op, .value = sec,
		.reserved = { nsec },
	};
	struct gt_connection *c;
	struct gvm_coarse_slot slot;
	u64 seq, verify, offset;
	int ret = -EAGAIN, attempt;

	if (!n || n->master || !n->nr_lanes || READ_ONCE(n->stopping))
		return -EOPNOTSUPP;
	c = n->lanes[cpu % n->nr_lanes];
	mutex_lock(&c->lock);
	if (READ_ONCE(c->dead)) {
		ret = -ENOTCONN;
		goto out;
	}
	if (n->tcp || op != KVM_GVM_COARSE_READ) {
		ret = gt_send(c, &msg);
		if (!ret)
			ret = gt_recv(c, &msg, GT_TIMEOUT_MS);
		if (!ret && (msg.magic != KVM_GVM_JIFFIES_MAGIC || msg.op != op))
			ret = -EPROTO;
		if (ret)
			WRITE_ONCE(c->dead, true);
		else {
			ret = msg.status;
			if (!ret) {
				*seconds = msg.value;
				*nanoseconds = msg.reserved[0];
			}
		}
		goto out;
	}
	for (attempt = 0; attempt < 4; attempt++) {
		ret = gt_read(c, offsetof(struct gvm_time_publication, coarse_latest),
			      &seq, sizeof(seq));
		if (ret)
			break;
		if (!seq) {
			ret = -ENODATA;
			break;
		}
		offset = offsetof(struct gvm_time_publication, coarse_slots) +
			(seq % GVM_COARSE_SLOTS) * sizeof(slot);
		ret = gt_read(c, offset, &slot, sizeof(slot));
		if (!ret)
			ret = gt_read(c, offset, &verify, sizeof(verify));
		if (ret)
			break;
		if (slot.sequence != seq || verify != seq) {
			ret = -EAGAIN;
			continue;
		}
		ret = slot.valid ? 0 : -ENODATA;
		if (!ret && slot.nanoseconds >= NSEC_PER_SEC)
			ret = -EPROTO;
		if (!ret) {
			*seconds = slot.seconds;
			*nanoseconds = slot.nanoseconds;
		}
		break;
	}
out:
	mutex_unlock(&c->lock);
	return ret;
}

int gvm_coarse_page_net_start(struct kvm *kvm, int owner, struct gvm_time_net **out)
{
	return gt_start(kvm, out, owner, true);
}

int gvm_time_net_start(struct kvm *kvm, struct gvm_time_net **out)
{
	return gt_start(kvm, out, -1, false);
}
