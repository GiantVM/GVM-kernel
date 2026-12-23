/*
 * RDMA support for KVM software distributed memory
 *
 * This feature allows us to run multiple KVM instances on different machines
 * sharing the same address space.
 *
 * Authors:
 *   Chen Yubin <i@binss.me>
 *   Ding Zhuocheng <tcbbdddd@gmail.com>
 *   Zhang Jin <437629012@qq.com>
 *
 * This work is licensed under the terms of the GNU GPL, version 2.  See
 * the COPYING file in the top-level directory.
 */

#include <linux/init.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/inet.h>
#include <linux/proc_fs.h>
#include <linux/kthread.h>
#include <linux/sched/signal.h>
#include <linux/kvm_host.h>
#include "gvm-types.h"

#include "krdma.h"

static bool dbg = 0;
#define pgprintk(x...) do { if (dbg) printk(x); } while (0)

typedef struct krdma_send_trans {
	/* For DMA */
	void *send_buf;
	dma_addr_t send_dma_addr;
	struct ib_cqe cqe;

	struct ib_sge send_sge;
	struct ib_send_wr sq_wr;
} krdma_send_trans_t;

typedef struct krdma_recv_trans {
	/* For DMA */
	void *recv_buf;
	dma_addr_t recv_dma_addr;
	size_t length;
	struct ib_cqe cqe;
	struct list_head link;
	tx_add_t meta;

	struct ib_sge recv_sge;
	struct ib_recv_wr rq_wr;
} krdma_recv_trans_t;

/* control block */
struct krdma_cb {
	unsigned long tx_busy;
	wait_queue_head_t tx_wait;
	spinlock_t rx_lock;
	struct list_head ready_rx;
	wait_queue_head_t request_wait;
	spinlock_t poll_lock ____cacheline_aligned_in_smp;
	int error;

	enum krdma_role role;

	enum {
		KRDMA_INIT = 0,
		KRDMA_ADDR_RESOLVED = 1,
		KRDMA_ROUTE_RESOLVED = 2,
		KRDMA_CONNECTED = 3,
		KRDMA_FLUSHING = 4,
		KRDMA_CLOSING = 5,
		KRDMA_CLOSED = 6,
		KRDMA_SEND_DONE = 7,
		KRDMA_RECV_DONE = 8,
		KRDMA_ERROR = 9,
		KRDMA_CONNECT_REJECTED = 10,
		KRDMA_DISCONNECTED = 11,
	} state;

	/* Communication Manager id */
	struct rdma_cm_id *cm_id;

	/* Completion Queue */
	struct ib_cq *send_cq;
	struct ib_cq *recv_cq;
	/* Protection Domain */
	struct ib_pd *pd;
	/* Queue Pair */
	struct ib_qp *qp;

	/* Stable storage for posted WRs and completion callbacks. */
	krdma_send_trans_t send_trans_buf[RDMA_SEND_BUF_SIZE];
	krdma_recv_trans_t recv_trans_buf[RDMA_RECV_BUF_SIZE];

	struct completion cm_done;

	struct list_head list;

	struct list_head ready_conn;
	struct list_head active_conn;

	int retry_count;
};

static void krdma_tx_done(struct ib_cq *cq, struct ib_wc *wc);
static void krdma_rx_done(struct ib_cq *cq, struct ib_wc *wc);
static void krdma_fail(struct krdma_cb *cb, int ret);

int krdma_create_cb(struct krdma_cb **cbp, enum krdma_role role)
{
	struct krdma_cb *cb;

	cb = kzalloc(sizeof(*cb), GFP_KERNEL);
	if (!cb)
		return -ENOMEM;
	init_completion(&cb->cm_done);
	init_waitqueue_head(&cb->tx_wait);
	init_waitqueue_head(&cb->request_wait);
	spin_lock_init(&cb->poll_lock);
	spin_lock_init(&cb->rx_lock);
	INIT_LIST_HEAD(&cb->ready_rx);

	cb->role = role;
	if (cb->role == KRDMA_LISTEN_CONN) {
		INIT_LIST_HEAD(&cb->ready_conn);
		INIT_LIST_HEAD(&cb->active_conn);
	}

	*cbp = cb;
	return 0;
}

/* Ordinary vCPU kicks are not cancellation. There is no new deadline for
 * a healthy transfer, including a slow initialization. Only explicit
 * thread shutdown or a fatal userspace signal cancels it. */
static bool krdma_cancelled(void)
{
	return fatal_signal_pending(current) ||
		((current->flags & PF_KTHREAD) && kthread_should_stop());
}

static int krdma_wait_cm(struct krdma_cb *cb)
{
	for (;;) {
		if (krdma_cancelled())
			return -ERESTARTSYS;
		if (wait_for_completion_timeout(&cb->cm_done,
					       msecs_to_jiffies(100)))
			return 0;
	}
}

static int krdma_cma_event_handler(struct rdma_cm_id *cm_id,
		struct rdma_cm_event *event)
{
	int ret;
	struct krdma_cb *cb = cm_id->context;
	struct krdma_cb *conn_cb = NULL;

	switch (event->event) {
	case RDMA_CM_EVENT_ADDR_RESOLVED:
		pgprintk("%s: RDMA_CM_EVENT_ADDR_RESOLVED, cm_id %p\n",
				__func__, cm_id);
		cb->state = KRDMA_ADDR_RESOLVED;
		break;

	case RDMA_CM_EVENT_ROUTE_RESOLVED:
		pgprintk("%s: RDMA_CM_EVENT_ROUTE_RESOLVED, cm_id %p\n",
				__func__, cm_id);
		cb->state = KRDMA_ROUTE_RESOLVED;
		break;

	case RDMA_CM_EVENT_ROUTE_ERROR:
		pgprintk("%s: RDMA_CM_EVENT_ROUTE_ERROR, cm_id %p, error %d\n",
				__func__, cm_id, event->status);
		break;

	case RDMA_CM_EVENT_CONNECT_REQUEST:
		pgprintk("%s: RDMA_CM_EVENT_CONNECT_REQUEST, cm_id %p\n",
				__func__, cm_id);
		/* create a new cb */
		ret = krdma_create_cb(&conn_cb, KRDMA_ACCEPT_CONN);
		if (!ret) {
			conn_cb->cm_id = cm_id;
			cm_id->context = conn_cb;
			list_add_tail(&conn_cb->list, &cb->ready_conn);
		} else {
			printk(KERN_ERR "%s: krdma_create_cb fail, ret %d\n",
					__func__, ret);
			cb->state = KRDMA_ERROR;
		}
		break;

	case RDMA_CM_EVENT_ESTABLISHED:
		pgprintk("%s: RDMA_CM_EVENT_ESTABLISHED, cm_id %p\n",
				__func__, cm_id);
		cb->state = KRDMA_CONNECTED;
		break;

	case RDMA_CM_EVENT_DISCONNECTED:
		pgprintk(KERN_ERR "%s: RDMA_CM_EVENT_DISCONNECTED, cm_id %p\n",
				__func__, cm_id);
		cb->state = KRDMA_DISCONNECTED;
		krdma_fail(cb, -EPIPE);
		break;

	case RDMA_CM_EVENT_ADDR_CHANGE:
	case RDMA_CM_EVENT_CONNECT_ERROR:
	case RDMA_CM_EVENT_UNREACHABLE:
	case RDMA_CM_EVENT_REJECTED:
		printk(KERN_ERR "%s: RDMA_CM_EVENT %d, cm_id %p\n",
				__func__, event->event, cm_id);
		cb->state = KRDMA_CONNECT_REJECTED;
		krdma_fail(cb, -ECONNRESET);
		break;
	default:
		pgprintk("%s: unknown event %d, cm_id %p\n",
				__func__, event->event, cm_id);
	}
	complete(&cb->cm_done);
	return 0;
}

int krdma_setup_buffers(struct krdma_cb *cb)
{
	int i;

	BUILD_BUG_ON(RDMA_SEND_BUF_SIZE > BITS_PER_LONG);
	BUILD_BUG_ON(sizeof(tx_add_t) < sizeof(imm_t));

	memset(cb->send_trans_buf, 0, RDMA_SEND_BUF_SIZE *
			sizeof(krdma_send_trans_t));
	memset(cb->recv_trans_buf, 0, RDMA_RECV_BUF_SIZE *
			sizeof(krdma_recv_trans_t));

	for (i = 0; i < RDMA_SEND_BUF_SIZE; i++) {
		cb->send_trans_buf[i].send_buf = dma_alloc_coherent(cb->pd->device->dma_device,
				RDMA_SEND_BUF_LEN, &cb->send_trans_buf[i].send_dma_addr,
				GFP_KERNEL | GFP_DMA);
		if (!cb->send_trans_buf[i].send_buf) {
			printk(KERN_ERR "%s: dma_alloc_coherent send_buf failed\n",
					 __func__);
			goto out_free_bufs;
		}

		cb->send_trans_buf[i].send_sge.lkey = cb->pd->local_dma_lkey;
		/* .length is set at runtime. */
		cb->send_trans_buf[i].send_sge.addr = cb->send_trans_buf[i].send_dma_addr;
		cb->send_trans_buf[i].sq_wr.next = NULL;
		cb->send_trans_buf[i].cqe.done = krdma_tx_done;
		cb->send_trans_buf[i].sq_wr.wr_cqe = &cb->send_trans_buf[i].cqe;
		cb->send_trans_buf[i].sq_wr.sg_list = &cb->send_trans_buf[i].send_sge;
		cb->send_trans_buf[i].sq_wr.num_sge = 1;
		cb->send_trans_buf[i].sq_wr.opcode = IB_WR_SEND_WITH_IMM;
		cb->send_trans_buf[i].sq_wr.send_flags = IB_SEND_SIGNALED;
		/* .ex.imm_data is set at runtime. */
	}

	for (i = 0; i < RDMA_RECV_BUF_SIZE; i++) {
		cb->recv_trans_buf[i].recv_buf = dma_alloc_coherent(cb->pd->device->dma_device,
				RDMA_RECV_BUF_LEN, &cb->recv_trans_buf[i].recv_dma_addr,
				GFP_KERNEL | GFP_DMA);
		if (!cb->recv_trans_buf[i].recv_buf) {
			printk(KERN_ERR "%s: ib_dma_alloc_coherent recv_buf failed\n",
					 __func__);
			goto out_free_bufs;
		}

		cb->recv_trans_buf[i].recv_sge.lkey = cb->pd->local_dma_lkey;
		cb->recv_trans_buf[i].recv_sge.length = RDMA_RECV_BUF_LEN;
		cb->recv_trans_buf[i].recv_sge.addr = cb->recv_trans_buf[i].recv_dma_addr;
		cb->recv_trans_buf[i].rq_wr.next = NULL;
		cb->recv_trans_buf[i].cqe.done = krdma_rx_done;
		cb->recv_trans_buf[i].rq_wr.wr_cqe = &cb->recv_trans_buf[i].cqe;
		cb->recv_trans_buf[i].rq_wr.sg_list = &cb->recv_trans_buf[i].recv_sge;
		cb->recv_trans_buf[i].rq_wr.num_sge = 1;
	}

	return 0;

out_free_bufs:
	for (i = 0; i < RDMA_SEND_BUF_SIZE; i++) {
		if (cb->send_trans_buf[i].send_buf) {
			dma_free_coherent(cb->pd->device->dma_device, RDMA_SEND_BUF_LEN,
					cb->send_trans_buf[i].send_buf,
					cb->send_trans_buf[i].send_dma_addr);
			cb->send_trans_buf[i].send_buf = NULL;
		}
	}
	for (i = 0; i < RDMA_RECV_BUF_SIZE; i++) {
		if (cb->recv_trans_buf[i].recv_buf) {
			dma_free_coherent(cb->pd->device->dma_device, RDMA_RECV_BUF_LEN,
					cb->recv_trans_buf[i].recv_buf,
					cb->recv_trans_buf[i].recv_dma_addr);
			cb->recv_trans_buf[i].recv_buf = NULL;
		}
	}
	return -ENOMEM;
}

int krdma_free_buffers(struct krdma_cb *cb)
{
	int i;

	for (i = 0; i < RDMA_SEND_BUF_SIZE; i++) {
		if (cb->send_trans_buf[i].send_buf) {
			dma_free_coherent(cb->pd->device->dma_device, RDMA_SEND_BUF_LEN,
					cb->send_trans_buf[i].send_buf,
					cb->send_trans_buf[i].send_dma_addr);
			cb->send_trans_buf[i].send_buf = NULL;
		}
	}
	for (i = 0; i < RDMA_RECV_BUF_SIZE; i++) {
		if (cb->recv_trans_buf[i].recv_buf) {
			dma_free_coherent(cb->pd->device->dma_device, RDMA_RECV_BUF_LEN,
					cb->recv_trans_buf[i].recv_buf,
					cb->recv_trans_buf[i].recv_dma_addr);
		}
		cb->recv_trans_buf[i].recv_buf = NULL;
	}

	return 0;
}

static int krdma_post_recv(struct krdma_cb *cb);

static int krdma_connect_single(const char *host, const char *port,
		struct krdma_cb *cb)
{
	int ret;
	struct sockaddr_in addr;
	long portdec;
	struct ib_qp_init_attr qp_init_attr;
	struct rdma_conn_param conn_param;

	if (host == NULL || port == NULL || cb == NULL)
		return -EINVAL;

	/* Previous CM callbacks are drained before a connect retry. */
	reinit_completion(&cb->cm_done);
	cb->error = 0;
	INIT_LIST_HEAD(&cb->ready_rx);
	/* Create cm_id */
	cb->cm_id = rdma_create_id(&init_net, krdma_cma_event_handler, cb,
					RDMA_PS_TCP, IB_QPT_RC);
	if (IS_ERR(cb->cm_id)) {
		ret = PTR_ERR(cb->cm_id);
		printk(KERN_ERR "rdma_create_id error %d\n", ret);
		goto exit;
	}
	printk("created cm_id %p\n", cb->cm_id);

	/* Resolve address */
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	BUG_ON(kstrtol(port, 10, &portdec) != 0);
	addr.sin_addr.s_addr = in_aton(host);
	addr.sin_port = htons(portdec);
	ret = rdma_resolve_addr(cb->cm_id, NULL,
			(struct sockaddr *)&addr, RDMA_RESOLVE_TIMEOUT);
	if (ret) {
		printk(KERN_ERR "rdma_resolve_addr failed, ret %d\n", ret);
		goto free_cm_id;
	}
	ret = krdma_wait_cm(cb);
	if (ret)
		goto free_cm_id;
	if (cb->state != KRDMA_ADDR_RESOLVED) {
		ret = -STATE_ERROR;
		printk(KERN_ERR "rdma_resolve_route state error, ret %d\n", ret);
		goto free_cm_id;
	}
	pgprintk("rdma_resolve_addr succeed, device[%s] port_num[%u]\n",
			cb->cm_id->device->name, cb->cm_id->port_num);

	/* Resolve route. */
	ret = rdma_resolve_route(cb->cm_id, RDMA_RESOLVE_TIMEOUT);
	if (ret) {
		printk(KERN_ERR "rdma_resolve_route failed, ret %d\n", ret);
		goto free_cm_id;
	}
	ret = krdma_wait_cm(cb);
	if (ret)
		goto free_cm_id;
	if (cb->state != KRDMA_ROUTE_RESOLVED) {
		ret = -STATE_ERROR;
		printk(KERN_ERR "rdma_resolve_route state error, ret %d\n", ret);
		goto free_cm_id;
	}
	pgprintk("rdma_resolve_route succeed, cm_id %p\n", cb->cm_id);

	/* Create Protection Domain. */
	cb->pd = ib_alloc_pd(cb->cm_id->device, 0);
	if (IS_ERR(cb->pd)) {
		ret = PTR_ERR(cb->pd);
		printk(KERN_ERR "ib_alloc_pd failed\n");
		goto free_cm_id;
	}
	pgprintk("ib_alloc_pd succeed, cm_id %p\n", cb->cm_id);

	/* Create send Completion Queue. */
	cb->send_cq = ib_alloc_cq_any(cb->cm_id->device, cb, RDMA_CQ_QUEUE_DEPTH,
				      IB_POLL_SOFTIRQ);
	if (IS_ERR(cb->send_cq)) {
		ret = PTR_ERR(cb->send_cq);
		printk(KERN_ERR "ib_alloc_cq_any failed, ret%d\n", ret);
		goto free_pd;
	}

	/* Create recv Completion Queue. */
	cb->recv_cq = ib_alloc_cq_any(cb->cm_id->device, cb, RDMA_CQ_QUEUE_DEPTH,
				      IB_POLL_DIRECT);
	if (IS_ERR(cb->recv_cq)) {
		ret = PTR_ERR(cb->recv_cq);
		printk(KERN_ERR "ib_alloc_cq_any failed, ret%d\n", ret);
		goto free_send_cq;
	}

	pgprintk("ib_alloc_cq_any succeed, cm_id %p\n", cb->cm_id);

	/* Create Queue Pair. */
	memset(&qp_init_attr, 0, sizeof(qp_init_attr));
	qp_init_attr.cap.max_send_wr = RDMA_SEND_QUEUE_DEPTH;
	qp_init_attr.cap.max_recv_wr = RDMA_RECV_QUEUE_DEPTH;
	qp_init_attr.cap.max_recv_sge = 1;
	qp_init_attr.cap.max_send_sge = 1;
	/* Mlx doesn't support inline sends for kernel QPs (yet) */
	qp_init_attr.cap.max_inline_data = 0;
	qp_init_attr.qp_type = IB_QPT_RC;
	qp_init_attr.send_cq = cb->send_cq;
	qp_init_attr.recv_cq = cb->recv_cq;
	qp_init_attr.sq_sig_type = IB_SIGNAL_REQ_WR;
	ret = rdma_create_qp(cb->cm_id, cb->pd, &qp_init_attr);
	if (ret) {
		printk(KERN_ERR "rdma_create_qp failed, ret %d\n", ret);
		goto free_recv_cq;
	}
	cb->qp = cb->cm_id->qp;
	pgprintk("ib_create_qp succeed, cm_id %p\n", cb->cm_id);

	/* Setup buffers. */
	ret = krdma_setup_buffers(cb);
	if (ret) {
		printk(KERN_ERR "krdma_setup_buffers failed, ret %d\n", ret);
		goto free_buffers;
	}

	ret = krdma_post_recv(cb);
	if (ret) {
		printk(KERN_ERR "krdma_post_recv failed, ret %d\n", ret);
		goto free_buffers;
	}

	/* Connect to remote. */
	memset(&conn_param, 0, sizeof(conn_param));
	/*
	 * The maximum number of times that a data transfer operation
	 * should be retried on the connection when an error occurs. This setting controls
	 * the number of times to retry send, RDMA, and atomic operations when timeouts
	 * occur.
	 */
	conn_param.retry_count = 7;
	/*
	 * The maximum number of times that a send operation from the
	 * remote peer should be retried on a connection after receiving a receiver not
	 * ready (RNR) error.
	 */
	conn_param.rnr_retry_count = 7;

	/* CM defaults to code 0 (655.36 ms), not a zero-delay RNR retry.
	 * DSM bursts can briefly exhaust receive credits; advertise 640 us
	 * instead while retaining reliable delivery and infinite RNR retries.
	 */
	ret = rdma_set_min_rnr_timer(cb->cm_id, IB_RNR_TIMER_000_64);
	if (ret)
		goto free_buffers;

	ret = rdma_connect(cb->cm_id, &conn_param);
	if (ret) {
		printk(KERN_ERR "rdma_connect failed, ret %d\n", ret);
		goto free_buffers;
	}
	ret = krdma_wait_cm(cb);
	if (ret)
		goto free_buffers;
	if (cb->state != KRDMA_CONNECTED) {
		printk(KERN_ERR "%s: wait for KRDMA_CONNECTED state, but get %d\n",
				__func__, cb->state);
		if (cb->state == KRDMA_CONNECT_REJECTED)
			ret = -CLIENT_RETRY;
		else
			ret = -CLIENT_EXIT;

		goto free_buffers;
	}
	pgprintk("krdma_connect_single succeed, cm_id %p\n", cb->cm_id);
	return 0;

free_buffers:
	/* Posted receive buffers remain HCA-owned until QP destruction. */
	rdma_destroy_qp(cb->cm_id);
free_recv_cq:
	ib_free_cq(cb->recv_cq);
free_send_cq:
	ib_free_cq(cb->send_cq);
	krdma_free_buffers(cb);
free_pd:
	ib_dealloc_pd(cb->pd);
free_cm_id:
	rdma_destroy_id(cb->cm_id);
	cb->cm_id = NULL;
exit:
	return ret;
}

int krdma_connect(const char *host, const char *port, struct krdma_cb **conn_cb)
{
	int ret;
	struct krdma_cb *cb;

	if (host == NULL || port == NULL || conn_cb == NULL)
		return -EINVAL;

	ret = krdma_create_cb(&cb, KRDMA_CLIENT_CONN);
	if (ret) {
		printk(KERN_ERR "%s: krdma_create_cb fail, ret %d\n",
				__func__, ret);
		return ret;
	}

retry:
	ret = krdma_connect_single(host, port, cb);
	if (ret == 0) {
		/*
		 * If multiple clients desire to connect to remote servers, only one of
		 * them can call this function. Others must be blocked even if conn_cb
		 * has not been set here. Then double checking whether conn_cb is
		 * non-NULL can ensure the correctness of lazy connection.
		 */
		smp_mb();
		*conn_cb = cb;
		printk("%s: %p krdma_connect succeed\n", __func__, cb);
		return 0;
	}
	if (ret == -CLIENT_RETRY &&
				++cb->retry_count < RDMA_CONNECT_RETRY_MAX) {
		printk(KERN_ERR "%s: krdma_connect_single failed, retry_count %d, " \
				"reconnecting...\n", __func__, cb->retry_count);
		msleep(1000);
		goto retry;
	}
	*conn_cb = NULL;
	printk(KERN_ERR "%s: krdma_connect_single failed, ret: %d\n",
			__func__, ret);
	kfree(cb);
	return ret;
}

int krdma_listen(const char *host, const char *port, struct krdma_cb **listen_cb)
{
	int ret;
	long portdec;
	struct sockaddr_in addr;
	struct krdma_cb *cb;

	if (host == NULL || port == NULL || listen_cb == NULL)
		return -EINVAL;

	ret = krdma_create_cb(listen_cb, KRDMA_LISTEN_CONN);
	if (ret) {
		printk(KERN_ERR "%s: krdma_create_cb fail, ret %d\n",
				 __func__, ret);
		goto exit;
	}
	cb = *listen_cb;

	/* Create cm_id. */
	cb->cm_id = rdma_create_id(&init_net, krdma_cma_event_handler, cb,
			RDMA_PS_TCP, IB_QPT_RC);
	if (IS_ERR(cb->cm_id)) {
		ret = PTR_ERR(cb->cm_id);
		printk(KERN_ERR "rdma_create_id error %d\n", ret);
		goto exit;
	}
	printk("created cm_id %p\n", cb->cm_id);

	/* Bind address. */
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	BUG_ON(kstrtol(port, 10, &portdec) != 0);
	addr.sin_addr.s_addr = in_aton(host);
	addr.sin_port = htons(portdec);
	ret = rdma_bind_addr(cb->cm_id, (struct sockaddr *)&addr);
	if (ret) {
		printk(KERN_ERR "rdma_bind_addr failed, ret %d\n", ret);
		goto free_cm_id;
	}
	printk("rdma_bind_addr succeed, device[%s] port_num[%u]\n",
			cb->cm_id->device->name, cb->cm_id->port_num);

	ret = rdma_listen(cb->cm_id, 3);
	if (ret) {
		printk(KERN_ERR "rdma_listen failed: %d\n", ret);
		goto free_cm_id;
	}
	printk("rdma_listen start...\n");
	return 0;

free_cm_id:
	rdma_destroy_id(cb->cm_id);
exit:
	return ret;
}

int krdma_accept(struct krdma_cb *listen_cb, struct krdma_cb **accept_cb,
		unsigned long flag)
{
	int ret = 0;
	struct ib_qp_init_attr qp_init_attr;
	struct rdma_conn_param conn_param;
	struct krdma_cb *cb;

	if (listen_cb == NULL) {
		printk(KERN_ERR "%s: null listen_socket\n", __func__);
		ret = -EINVAL;
		goto exit;
	}

	while (list_empty(&listen_cb->ready_conn)) {
		ret = wait_for_completion_interruptible(&listen_cb->cm_done);
		if (listen_cb->state == KRDMA_ERROR) {
			printk(KERN_ERR "%s: rdma_listen cancel\n", __func__);
			ret = -SERVER_EXIT;
			goto exit;
		}
		if (ret || kthread_should_stop()) {
			ret = -ERESTARTSYS;
			goto exit;
		}
	}

	/* Pick a ready connnection. */
	cb = list_first_entry(&listen_cb->ready_conn, struct krdma_cb, list);
	list_del(&cb->list);
	list_add_tail(&cb->list, &listen_cb->active_conn);
	*accept_cb = cb;

	printk("get connection, cm_id %p\n", cb->cm_id);

	/* Create Protection Domain. */
	cb->pd = ib_alloc_pd(cb->cm_id->device, 0);
	if (IS_ERR(cb->pd)) {
		ret = PTR_ERR(cb->pd);
		goto free_conn_cm_id;
	}
	printk("ib_alloc_pd succeed, cm_id %p\n", cb->cm_id);

	/* Create send Completion Queue. */
	cb->send_cq = ib_alloc_cq_any(cb->cm_id->device, cb, RDMA_CQ_QUEUE_DEPTH,
				      IB_POLL_SOFTIRQ);
	if (IS_ERR(cb->send_cq)) {
		ret = PTR_ERR(cb->send_cq);
		printk(KERN_ERR "ib_alloc_cq_any failed, ret%d\n", ret);
		goto free_pd;
	}

	/* Create recv Completion Queue. */
	cb->recv_cq = ib_alloc_cq_any(cb->cm_id->device, cb, RDMA_CQ_QUEUE_DEPTH,
				      IB_POLL_SOFTIRQ);
	if (IS_ERR(cb->recv_cq)) {
		ret = PTR_ERR(cb->recv_cq);
		printk(KERN_ERR "ib_alloc_cq_any failed, ret%d\n", ret);
		goto free_send_cq;
	}

	printk("ib_alloc_cq_any succeed, cm_id %p\n", cb->cm_id);

	/* Create Queue Pair. */
	memset(&qp_init_attr, 0, sizeof(qp_init_attr));
	qp_init_attr.cap.max_send_wr = RDMA_SEND_QUEUE_DEPTH;
	qp_init_attr.cap.max_recv_wr = RDMA_RECV_QUEUE_DEPTH;
	qp_init_attr.cap.max_recv_sge = 1;
	qp_init_attr.cap.max_send_sge = 1;
	/* Mlx doesn't support inline sends for kernel QPs (yet) */
	qp_init_attr.cap.max_inline_data = 0;
	qp_init_attr.qp_type = IB_QPT_RC;
	qp_init_attr.send_cq = cb->send_cq;
	qp_init_attr.recv_cq = cb->recv_cq;
	qp_init_attr.sq_sig_type = IB_SIGNAL_REQ_WR;
	ret = rdma_create_qp(cb->cm_id, cb->pd, &qp_init_attr);
	if (ret) {
		printk(KERN_ERR "rdma_create_qp failed, ret %d\n", ret);
		goto free_recv_cq;
	}
	cb->qp = cb->cm_id->qp;
	printk("ib_create_qp succeed, cm_id %p\n", cb->cm_id);

	/* Setup buffers. */
	ret = krdma_setup_buffers(cb);
	if (ret) {
		printk(KERN_ERR "krdma_setup_buffers failed, ret %d\n", ret);
		goto free_buffers;
	}

	ret = krdma_post_recv(cb);
	if (ret) {
		printk(KERN_ERR "krdma_post_recv failed, ret %d\n", ret);
		goto free_buffers;
	}

	/* Accept */
	memset(&conn_param, 0, sizeof conn_param);
	conn_param.retry_count = conn_param.rnr_retry_count = 7;

	/* CM defaults to code 0 (655.36 ms), not a zero-delay RNR retry.
	 * DSM bursts can briefly exhaust receive credits; advertise 640 us
	 * instead while retaining reliable delivery and infinite RNR retries.
	 */
	ret = rdma_set_min_rnr_timer(cb->cm_id, IB_RNR_TIMER_000_64);
	if (ret)
		goto free_buffers;

	ret = rdma_accept(cb->cm_id, &conn_param);
	if (ret) {
		printk(KERN_ERR "rdma_accept error: %d\n", ret);
		goto free_buffers;
	}
	ret = krdma_wait_cm(cb);
	if (ret)
		goto free_buffers;
	if (cb->state != KRDMA_CONNECTED) {
		ret = -ECONNRESET;
		printk(KERN_ERR "%s: wait for KRDMA_CONNECTED state, but get %d\n",
				 __func__, cb->state);
		goto free_buffers;
	}

	printk("new connection accepted with the following attributes:\n"
		"local: %pI4:%d\nremote: %pI4:%d\n",
		&((struct sockaddr_in *)&cb->cm_id->route.addr.src_addr)->sin_addr.s_addr,
		ntohs(((struct sockaddr_in *)&cb->cm_id->route.addr.src_addr)->sin_port),
		&((struct sockaddr_in *)&cb->cm_id->route.addr.dst_addr)->sin_addr.s_addr,
		ntohs(((struct sockaddr_in *)&cb->cm_id->route.addr.dst_addr)->sin_port));

	return 0;

free_buffers:
	/* Posted receive buffers remain HCA-owned until QP destruction. */
	rdma_destroy_qp(cb->cm_id);
free_recv_cq:
	ib_free_cq(cb->recv_cq);
free_send_cq:
	ib_free_cq(cb->send_cq);
	krdma_free_buffers(cb);
free_pd:
	ib_dealloc_pd(cb->pd);
free_conn_cm_id:
	rdma_destroy_id(cb->cm_id);
	cb->cm_id = NULL;
exit:
	return ret;
}

int krdma_release(struct krdma_cb *cb)
{
	struct krdma_cb *entry = NULL;
	struct krdma_cb *this = NULL;

	if (cb == NULL)
		return -EINVAL;

	if (!cb->cm_id)
		return -EINVAL;

	rdma_disconnect(cb->cm_id);
	if (cb->cm_id->qp)
		rdma_destroy_qp(cb->cm_id);

	if (cb->send_cq)
		ib_free_cq(cb->send_cq);
	if (cb->recv_cq)
		ib_free_cq(cb->recv_cq);
	krdma_free_buffers(cb);

	if (cb->pd)
		ib_dealloc_pd(cb->pd);

	rdma_destroy_id(cb->cm_id);
	cb->cm_id = NULL;

	if (cb->role == KRDMA_LISTEN_CONN) {
		list_for_each_entry_safe(entry, this, &cb->ready_conn, list) {
			krdma_release(entry);
			list_del(&entry->list);
			kfree(entry);
		}
		list_for_each_entry_safe(entry, this, &cb->active_conn, list) {
			krdma_release(entry);
			list_del(&entry->list);
			kfree(entry);
		}
	}
	/* Accepted connection records remain on the listener's active list. */
	if (cb->role != KRDMA_ACCEPT_CONN)
		kfree(cb);

	return 0;
}

/* A completed receive stays in its DMA buffer until the matching worker
 * consumes it and restores the credit.
 */
#define KRDMA_ANY 0xff
#define KRDMA_TX_TAIL (sizeof(tx_add_t) - sizeof(imm_t))

static void krdma_fail(struct krdma_cb *cb, int ret)
{
	if (cmpxchg(&cb->error, 0, ret))
		return;
	wake_up_all(&cb->tx_wait);
	wake_up_all(&cb->request_wait);
}

static void krdma_tx_done(struct ib_cq *cq, struct ib_wc *wc)
{
	struct krdma_cb *cb = cq->cq_context;
	krdma_send_trans_t *tx = container_of(wc->wr_cqe, krdma_send_trans_t, cqe);

	if (wc->status != IB_WC_SUCCESS || wc->opcode != IB_WC_SEND) {
		krdma_fail(cb, -EIO);
		return;
	}
	clear_bit_unlock(tx - cb->send_trans_buf, &cb->tx_busy);
	wake_up(&cb->tx_wait);
}

static void krdma_rx_done(struct ib_cq *cq, struct ib_wc *wc)
{
	struct krdma_cb *cb = cq->cq_context;
	krdma_recv_trans_t *rx = container_of(wc->wr_cqe, krdma_recv_trans_t, cqe);
	imm_t imm;

	if (wc->status != IB_WC_SUCCESS) {
		krdma_fail(cb, wc->status == IB_WC_WR_FLUSH_ERR ? -EPIPE : -EIO);
		return;
	}
	if (wc->opcode != IB_WC_RECV || !(wc->wc_flags & IB_WC_WITH_IMM) ||
	    wc->byte_len < KRDMA_TX_TAIL || wc->byte_len > RDMA_RECV_BUF_LEN) {
		krdma_fail(cb, -EPROTO);
		return;
	}
	imm = ntohl(wc->ex.imm_data);
	rx->length = wc->byte_len - KRDMA_TX_TAIL;
	memcpy(&rx->meta, &imm, sizeof(imm));
	memcpy((char *)&rx->meta + sizeof(imm), rx->recv_buf + rx->length,
	       KRDMA_TX_TAIL);
	spin_lock(&cb->rx_lock);
	list_add_tail(&rx->link, &cb->ready_rx);
	spin_unlock(&cb->rx_lock);
	if (cb->role == KRDMA_ACCEPT_CONN)
		wake_up(&cb->request_wait);
}

static int krdma_post_recv(struct krdma_cb *cb)
{
	int i, ret;

	for (i = 0; i < RDMA_RECV_BUF_SIZE; i++) {
		ret = ib_post_recv(cb->qp, &cb->recv_trans_buf[i].rq_wr, NULL);
		if (ret)
			return ret;
	}
	return 0;
}

static krdma_recv_trans_t *krdma_take_rx(struct krdma_cb *cb, u16 id)
{
	krdma_recv_trans_t *rx, *match = NULL;

	spin_lock_bh(&cb->rx_lock);
	list_for_each_entry(rx, &cb->ready_rx, link) {
		if (id == KRDMA_ANY || rx->meta.txid == id) {
			list_del(&rx->link);
			match = rx;
			break;
		}
	}
	spin_unlock_bh(&cb->rx_lock);
	return match;
}

static bool krdma_stopped(struct krdma_cb *cb)
{
	return READ_ONCE(cb->error) || krdma_cancelled();
}

/* Accepted QPs receive unsolicited requests through softirq completions.
 * On outbound QPs there is always a waiter for each reply. Any waiter can
 * dispatch a batch for its peers without taking a lock across a wait.
 */
static void krdma_progress_replies(struct krdma_cb *cb)
{
	struct ib_wc wc[4];
	int i, n;

	/* Avoid bouncing the poll lock between vCPUs on each empty CQ. */
	if (spin_is_locked(&cb->poll_lock) || !spin_trylock_bh(&cb->poll_lock))
		return;
	for (i = 0; i < 8; i++) {
		n = ib_poll_cq(cb->recv_cq, ARRAY_SIZE(wc), wc);
		if (n)
			break;
		cpu_relax();
	}
	if (n < 0)
		krdma_fail(cb, n);
	for (i = 0; i < n; i++)
		krdma_rx_done(cb->recv_cq, &wc[i]);
	spin_unlock_bh(&cb->poll_lock);
}

int krdma_receive(struct krdma_cb *cb, char *buffer, size_t capacity,
		  unsigned long flags, tx_add_t *meta)
{
	u16 id = meta->txid;
	krdma_recv_trans_t *rx = NULL;
	unsigned int spins = 0;
	int ret;

	if ((id == KRDMA_ANY) != (cb->role == KRDMA_ACCEPT_CONN))
		return -EINVAL;
	while (!krdma_stopped(cb)) {
		if (id != KRDMA_ANY)
			krdma_progress_replies(cb);
		if (!list_empty(&cb->ready_rx)) {
			rx = krdma_take_rx(cb, id);
			if (rx)
				break;
		}
		if (flags & SOCK_NONBLOCK)
			return -EAGAIN;
		if (++spins < 512 && !need_resched()) {
			cpu_relax();
			continue;
		}
		if (id == KRDMA_ANY) {
			ret = wait_event_killable_exclusive(cb->request_wait,
					krdma_stopped(cb) || (rx = krdma_take_rx(cb, id)));
			if (ret)
				return ret;
			break;
		}
		spins = 0;
		usleep_range(1, 5);
	}
	if (!rx) {
		ret = READ_ONCE(cb->error);
		if (id == KRDMA_ANY && ret == -EPIPE)
			return -ENODATA;
		return ret ?: -ERESTARTSYS;
	}
	if (rx->length > capacity) {
		krdma_fail(cb, -EMSGSIZE);
		return -EMSGSIZE;
	}
	ret = rx->length;
	*meta = rx->meta;
	if (ret)
		memcpy(buffer, rx->recv_buf, ret);
	if (ib_post_recv(cb->qp, &rx->rq_wr, NULL)) {
		krdma_fail(cb, -EIO);
		return -EIO;
	}
	return ret;
}

static krdma_send_trans_t *krdma_take_tx(struct krdma_cb *cb)
{
	unsigned int i;

	for (i = 0; i < RDMA_SEND_BUF_SIZE; i++)
		if (!test_and_set_bit_lock(i, &cb->tx_busy))
			return &cb->send_trans_buf[i];
	return NULL;
}

int krdma_send(struct krdma_cb *cb, const char *buffer, size_t length,
	       unsigned long flags, const tx_add_t *meta)
{
	krdma_send_trans_t *tx = NULL;
	imm_t imm;
	int ret;

	if (length > RDMA_SEND_BUF_LEN - KRDMA_TX_TAIL)
		return -EMSGSIZE;
	ret = wait_event_killable_exclusive(cb->tx_wait, krdma_stopped(cb) ||
					    (tx = krdma_take_tx(cb)));
	if (!tx)
		return READ_ONCE(cb->error) ?: ret ?: -ERESTARTSYS;

	memcpy(&imm, meta, sizeof(imm));
	tx->sq_wr.ex.imm_data = htonl(imm);
	tx->send_sge.length = length + KRDMA_TX_TAIL;
	memcpy(tx->send_buf + length, (const char *)meta + sizeof(imm),
	       KRDMA_TX_TAIL);
	if (length)
		memcpy(tx->send_buf, buffer, length);

	/* Once posted, only the CQ owns this slot. Failed slots stay
	 * quarantined until the QP and both completion queues are gone.
	 */
	ret = ib_post_send(cb->qp, &tx->sq_wr, NULL);
	if (ret) {
		krdma_fail(cb, ret);
		return ret;
	}
	return length;
}
