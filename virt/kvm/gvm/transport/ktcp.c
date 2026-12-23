/*
 * TCP support for KVM software distributed memory
 *
 * This feature allows us to run multiple KVM instances on different machines
 * sharing the same address space.
 * 
 * Copyright (C) 2019, Trusted Cloud Group, Shanghai Jiao Tong University.
 *
 * Authors:
 *   Yubin Chen <binsschen@sjtu.edu.cn>
 *   Zhuocheng Ding <tcbbd@sjtu.edu.cn>
 *   Jin Zhang <jzhang3002@sjtu.edu.cn>
 *   Boshi Yu <201608ybs@sjtu.edu.cn>
 *
 * This work is licensed under the terms of the GNU GPL, version 2.  See
 * the COPYING file in the top-level directory.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/init.h>

#include <linux/kthread.h>
#include <linux/net.h>
#include <linux/inet.h>
#include <net/sock.h>
#include <net/tcp.h>
#include <net/net_namespace.h>
#include <linux/tcp.h>
#include <linux/in.h>
#include <asm/uaccess.h>
#include <linux/socket.h>
#include <linux/slab.h>
#include <linux/delay.h>
#include <linux/kvm_host.h>
#include "gvm-types.h"

#include "ktcp.h"
#include "dsm-util.h"

/*
 * vCPU kicks are not cancellation.  Abandoning an in-flight TCP frame on an
 * ordinary QEMU wakeup signal loses stream alignment and the DSM transaction.
 * Match the RDMA backend: only fatal signals or worker shutdown may cancel.
 */
static bool ktcp_stopping(void)
{
	return fatal_signal_pending(current) ||
		   ((current->flags & PF_KTHREAD) && kthread_should_stop());
}

static int ktcp_lock_cancellable(struct mutex *lock)
{
	if (!(current->flags & PF_KTHREAD))
		return mutex_lock_killable(lock);
	while (!mutex_trylock(lock)) {
		if (ktcp_stopping())
			return -ERESTARTSYS;
		usleep_range(50, 100);
	}
	if (ktcp_stopping()) {
		mutex_unlock(lock);
		return -ERESTARTSYS;
	}
	return 0;
}

#define KTCP_RECV_BUF_SIZE 32

struct ktcp_hdr {
	size_t length;
	tx_add_t tx_add;
} __attribute__((packed));

typedef struct ktcp_msg
{
	uint16_t txid;
	void *recv_buf;
} ktcp_msg_t;

struct ktcp_cb
{
	struct mutex slock;
	struct mutex rlock;
	ktcp_msg_t recv_trans_buf[KTCP_RECV_BUF_SIZE];
	struct socket *socket;
	int failed;
};

/* A cancelled partial frame cannot be followed by another transaction.
 * Shut down the stream and reject later operations; never guess alignment. */
static void ktcp_fail(struct ktcp_cb *cb, int error)
{
	WRITE_ONCE(cb->failed, error);
	kernel_sock_shutdown(cb->socket, SHUT_RDWR);
}

/* Ordinary page traffic keeps its original padded frame. Only negotiated
 * DMA requests and their replies use length-delimited payloads.
 */
#define KTCP_COMPACT BIT_ULL(63)
#define KTCP_BUFFER_SIZE (sizeof(struct ktcp_hdr) + PAGE_SIZE)

static int __ktcp_send(struct socket *sock, const char *buffer, size_t length,
		unsigned long flags)
{
	struct kvec vec;
	int len, written = 0, left = length;
	int ret;
	// printk("gvmdebug %s(%s:%d): with header length: %llu buffer content: %02x %02x %02x %02x %02x %02x %02x %02x\n",
	// 	__func__, __FILE__, __LINE__, (u64)length,
	// 	buffer[0], buffer[1], buffer[2], buffer[3], buffer[4], buffer[5], buffer[6], buffer[7]);
	struct msghdr msg = {
		.msg_name    = 0,
		.msg_namelen = 0,
		.msg_control = NULL,
		.msg_controllen = 0,
		.msg_flags   = flags | MSG_DONTWAIT,
	};

repeat_send:
	if (ktcp_stopping())
		return -ERESTARTSYS;
	vec.iov_len = left;
	vec.iov_base = (char *)buffer + written;

	len = kernel_sendmsg(sock, &msg, &vec, 1, left);
	if (len == -EAGAIN && !ktcp_stopping()) {
		usleep_range(50, 100);
		goto repeat_send;
	}
	if (len > 0) {
		written += len;
		left -= len;
		if (left != 0) {
			goto repeat_send;
		}
	}

	ret = written == length ? written : (len < 0 ? len : -EPIPE);
	// if (ret > 0 && ret != length) {
	// 	printk("gvmdebug ktcp_send send %d bytes which expected_size=%lu bytes", ret, length);
	// }

	// if (ret < 0) {
	// 	printk(KERN_ERR "gvmdebug ktcp_send %d", ret);
	// }
	// printk("gvmdebug ktcp_send send %d bytes which expected_size=%lu bytes", ret, length);
	return ret;
}

int ktcp_send(struct ktcp_cb *cb, const char *buffer, size_t length,
		unsigned long flags, const tx_add_t *tx_add)
{
	int ret;
	struct ktcp_hdr hdr;
	char *local_buffer;
	bool compact = flags & DSM_SEND_COMPACT;
	size_t wire = compact ? sizeof(hdr) + length : KTCP_BUFFER_SIZE;

	flags &= ~DSM_SEND_COMPACT;
	if (length > (compact ? DSM_FRAME_MAX : PAGE_SIZE))
		return -EMSGSIZE;
	if (ktcp_lock_cancellable(&cb->slock))
		return -ERESTARTSYS;
	ret = READ_ONCE(cb->failed);
	if (ret) {
		mutex_unlock(&cb->slock);
		return ret;
	}
	hdr.tx_add = *tx_add;
	hdr.length = sizeof(hdr) + length;
	if (compact)
		hdr.length |= KTCP_COMPACT;
	local_buffer = kvzalloc(wire, GFP_KERNEL);
	if (!local_buffer) {
		mutex_unlock(&cb->slock);
		return -ENOMEM;
	}
	memcpy(local_buffer, &hdr, sizeof(hdr));
	memcpy(local_buffer + sizeof(hdr), buffer, length);
	ret = __ktcp_send(cb->socket, local_buffer, wire, flags | MSG_NOSIGNAL);
	if (ret < 0)
		ktcp_fail(cb, ret);

	kvfree(local_buffer);
	mutex_unlock(&cb->slock);
	return ret < 0 ? ret : (int)(sizeof(hdr) + length);
}

static bool search_recv_buf(struct ktcp_cb *cb, uint16_t txid, ktcp_msg_t *msg)
{
	int i;

	for(i = 0; i < KTCP_RECV_BUF_SIZE; ++i)
	{
		if (cb->recv_trans_buf[i].txid == txid && cb->recv_trans_buf[i].recv_buf != NULL) {
				*msg = cb->recv_trans_buf[i];
				cb->recv_trans_buf[i].txid = 0;
				cb->recv_trans_buf[i].recv_buf = NULL;
				return true;
		}
	}
	return false;
}

static bool insert_into_recv_buf(struct ktcp_cb *cb, ktcp_msg_t msg)
{
	int i;

	for(i = 0; i < KTCP_RECV_BUF_SIZE; ++i)
	{ 
		if (cb->recv_trans_buf[i].txid == 0 && cb->recv_trans_buf[i].recv_buf == NULL) {
				cb->recv_trans_buf[i] = msg;
				return true;
		}
	}

	return false;
}

static int build_ktcp_recv_output(ktcp_msg_t msg, char *buffer, size_t capacity, tx_add_t *tx_add)
{
	size_t real_length;
	struct ktcp_hdr hdr;
	memcpy(&hdr, (char *)msg.recv_buf, sizeof(struct ktcp_hdr));
	real_length = hdr.length - sizeof(struct ktcp_hdr);
	if (real_length > capacity) {
		kvfree(msg.recv_buf);
		return -EMSGSIZE;
	}
	memcpy(buffer, (char *)msg.recv_buf + sizeof(struct ktcp_hdr), real_length);
	*tx_add = hdr.tx_add;
	kvfree(msg.recv_buf);
	return real_length;
}

static int __ktcp_receive(struct socket *sock, char *buffer, size_t expected_size,
		unsigned long flags)
{
	struct kvec vec;
	int ret;
	int len = 0;
	
	struct msghdr msg = {
		.msg_name    = 0,
		.msg_namelen = 0,
		.msg_control = NULL,
		.msg_controllen = 0,
		.msg_flags   = flags | MSG_DONTWAIT,
	};

	if (expected_size == 0) {
		return 0;
	}

read_again:
	if (ktcp_stopping())
		return -ERESTARTSYS;
	vec.iov_len = expected_size - len;
	vec.iov_base = buffer + len;
	ret = kernel_recvmsg(sock, &msg, &vec, 1, expected_size - len, flags | MSG_DONTWAIT);

	if (!ret)
		return len ? -EPROTO : -ENODATA;

	// Non-blocking on the first try
	if (len == 0 && (flags & SOCK_NONBLOCK) &&
			(ret == -EWOULDBLOCK || ret == -EAGAIN)) {
		return ret;
	}

	if (ret == -EAGAIN && !ktcp_stopping()) {
		usleep_range(50, 100);
		goto read_again;
	}
	else if (ret < 0) {
		printk(KERN_ERR "kernel_recvmsg %d\n", ret);
		return ret;
	}
	len += ret;
	if (len != expected_size) {
		// printk(KERN_WARNING "gvmdebug ktcp_receive receive %d bytes which expected_size=%lu bytes, read again", len, expected_size);
		goto read_again;
	}

	return len;
}

int ktcp_receive(struct ktcp_cb *cb, char *buffer, size_t capacity,
		unsigned long flags,
		tx_add_t *tx_add)
{
	struct ktcp_hdr hdr;
	int ret;
	ktcp_msg_t msg;
	uint32_t usec_sleep = 0;
	char *local_buffer;
	size_t payload;
	bool compact;

	BUG_ON(cb == NULL || buffer == NULL || tx_add == NULL);

	if (ktcp_lock_cancellable(&cb->rlock))
		return -ERESTARTSYS;
repoll:
	ret = READ_ONCE(cb->failed);
	if (ret)
		goto out;
	if (ktcp_stopping()) {
		ret = -ERESTARTSYS;
		goto out;
	}
	if (search_recv_buf(cb, tx_add->txid, &msg)){
		ret = build_ktcp_recv_output(msg, buffer, capacity, tx_add);
		mutex_unlock(&cb->rlock);
		return ret;
	}
	ret = __ktcp_receive(cb->socket, (char *)&hdr, sizeof(hdr),
			     flags | SOCK_NONBLOCK);
	if (ret == -EAGAIN) {
		if (ktcp_stopping()) {
			ret = -ERESTARTSYS;
			goto out;
		}
		mutex_unlock(&cb->rlock);
		usec_sleep = min(usec_sleep + 1, 1000U);
		usleep_range(usec_sleep, usec_sleep);
		if (ktcp_lock_cancellable(&cb->rlock))
			return -ERESTARTSYS;
		goto repoll;
	}
	if (ret < 0) {
		if (ret == -ENODATA && tx_add->txid != 0xFF)
			ret = -EPIPE;
		goto out;
	}
	compact = hdr.length & KTCP_COMPACT;
	hdr.length &= ~KTCP_COMPACT;
	if (hdr.length < sizeof(hdr) ||
	    hdr.length > sizeof(hdr) + (compact ? DSM_FRAME_MAX : PAGE_SIZE)) {
		ret = -EPROTO;
		goto out;
	}
	payload = compact ? hdr.length - sizeof(hdr) : PAGE_SIZE;
	local_buffer = kvmalloc(sizeof(hdr) + payload, GFP_KERNEL);
	if (!local_buffer) {
		/* The header has been consumed, so the stream cannot be reused. */
		ret = -EIO;
		goto out;
	}
	memcpy(local_buffer, &hdr, sizeof(hdr));
	ret = __ktcp_receive(cb->socket, local_buffer + sizeof(hdr), payload, 0);
	if (ret != payload) {
		kvfree(local_buffer);
		ret = -EPROTO;
		goto out;
	}
	msg.recv_buf = local_buffer;
	msg.txid = hdr.tx_add.txid;
	if (hdr.tx_add.txid != tx_add->txid && tx_add->txid != 0xFF){
		while(!insert_into_recv_buf(cb, msg)){
			if (ktcp_stopping()) {
				kvfree(local_buffer);
				ret = -ERESTARTSYS;
				goto out;
			}
			mutex_unlock(&cb->rlock);
			usec_sleep = (usec_sleep + 1) > 1000 ? 1000 : (usec_sleep + 1);
			usleep_range(usec_sleep, usec_sleep);
			if (ktcp_lock_cancellable(&cb->rlock)) {
				kvfree(local_buffer);
				ktcp_fail(cb, -ERESTARTSYS);
				return -ERESTARTSYS;
			}
		}
		usec_sleep = 0;
		goto repoll;
	}
	else{
		ret = build_ktcp_recv_output(msg, buffer, capacity, tx_add);
	}
out:
	if (ret < 0 && ret != -EAGAIN && ret != -ENOMEM)
		ktcp_fail(cb, ret);
	mutex_unlock(&cb->rlock);
	return ret;
}

static int ktcp_create_cb(struct ktcp_cb **cbp)
{
	int i;
	struct ktcp_cb *cb;

	cb = kzalloc(sizeof(*cb), GFP_KERNEL);
	if (!cb)
		return -ENOMEM;
	
	for(i = 0; i < KTCP_RECV_BUF_SIZE; ++i){
		cb->recv_trans_buf[i].txid = 0;
		cb->recv_trans_buf[i].recv_buf = NULL;
	}

	mutex_init(&cb->slock);
	mutex_init(&cb->rlock);
	*cbp = cb;
	return 0;
}

int ktcp_connect(const char *host, const char *port, struct ktcp_cb **conn_cb)
{
	int ret;
	struct sockaddr_in saddr;
	long portdec;
	struct ktcp_cb *cb;
	struct socket *conn_socket;

	if (host == NULL || port == NULL || conn_cb == NULL) {
		return -EINVAL;
	}

	ret = ktcp_create_cb(&cb);
	if (ret < 0) {
		printk(KERN_ERR "%s: ktcp_create_cb fail, return %d\n",
				__func__, ret);
		return ret;
	}

	ret = sock_create_kern(&init_net, PF_INET, SOCK_STREAM, IPPROTO_TCP, &conn_socket);
	if (ret < 0) {
		printk(KERN_ERR "%s: sock_create failed, return %d\n", __func__, ret);
		return ret;
	}

	memset(&saddr, 0, sizeof(saddr));
	saddr.sin_family = AF_INET;
	BUG_ON(kstrtol(port, 10, &portdec) != 0);
	saddr.sin_port = htons(portdec);
	saddr.sin_addr.s_addr = in_aton(host);

re_connect:
	ret = conn_socket->ops->connect(conn_socket, (struct sockaddr *)&saddr,
			sizeof(saddr), O_RDWR);
	if (ret == -EAGAIN || ret == -ERESTARTSYS) {
		goto re_connect;
	}

	if (ret && (ret != -EINPROGRESS)) {
		printk(KERN_ERR "%s: connct failed, return %d\n", __func__, ret);
		sock_release(conn_socket);
		kfree(cb);
		return ret;
	}

	tcp_sock_set_nodelay(conn_socket->sk);
	cb->socket = conn_socket;
	mutex_init(&cb->slock);
	mutex_init(&cb->rlock);
	*conn_cb = cb;
	return SUCCESS;
}

int ktcp_listen(const char *host, const char *port, struct ktcp_cb **listen_cb)
{
	int ret;
	struct sockaddr_in saddr;
	long portdec;
	struct ktcp_cb *cb;
	struct socket *listen_socket;

	ret = ktcp_create_cb(&cb);
	if (ret < 0) {
		printk(KERN_ERR "%s: ktcp_create_cb failed, return %d\n",
				__func__, ret);
		return ret;
	}

	ret = sock_create_kern(&init_net, PF_INET, SOCK_STREAM, IPPROTO_TCP, &listen_socket);
	if (ret != 0) {
		printk(KERN_ERR "%s: sock_create failed, return %d\n", __func__, ret);
		return ret;
	}
	memset(&saddr, 0, sizeof(saddr));
	saddr.sin_family = AF_INET;
	BUG_ON(kstrtol(port, 10, &portdec) != 0);
	saddr.sin_port = htons(portdec);
	saddr.sin_addr.s_addr = in_aton(host);

	sock_set_reuseaddr(listen_socket->sk);
	ret = listen_socket->ops->bind(listen_socket, (struct sockaddr *)&saddr, sizeof(saddr));
	if (ret != 0) {
		printk(KERN_ERR "%s: bind failed, return %d\n", __func__, ret);
		sock_release(listen_socket);
		kfree(cb);
		return ret;
	}

	ret = listen_socket->ops->listen(listen_socket, DEFAULT_BACKLOG);
	if (ret != 0) {
		printk(KERN_ERR "%s: listen failed, return %d\n", __func__, ret);
		sock_release(listen_socket);
		kfree(cb);
		return ret;
	}

	cb->socket = listen_socket;
	*listen_cb = cb;
	return SUCCESS;
}

int ktcp_accept(struct ktcp_cb *listen_cb, struct ktcp_cb **accept_cb, unsigned long flag)
{
	int ret;
	struct ktcp_cb *cb;
	struct socket *listen_socket, *accept_socket;

	if (listen_cb == NULL || (listen_socket = listen_cb->socket) == NULL) {
		printk(KERN_ERR "%s: null listen_cb\n", __func__);
		return -EINVAL;
	}

	ret = ktcp_create_cb(&cb);
	if (ret < 0) {
		printk(KERN_ERR "%s: ktcp_create_cb failed, return %d\n",
				__func__, ret);
		return ret;
	}

	ret = sock_create_lite(listen_socket->sk->sk_family, listen_socket->sk->sk_type,
			listen_socket->sk->sk_protocol, &accept_socket);
	if (ret != 0) {
		printk(KERN_ERR "%s: sock_create failed, return %d\n", __func__, ret);
		return ret;
	}

re_accept:
	ret = listen_socket->ops->accept(listen_socket, accept_socket, flag,0);
	if (ret == -ERESTARTSYS) {
		if (kthread_should_stop()) {
			sock_release(accept_socket);
			kfree(cb);
			return ret;
		}
		goto re_accept;
	}
	// When setting SOCK_NONBLOCK flag, accept return this when there's nothing in waiting queue.
	if (ret == -EWOULDBLOCK || ret == -EAGAIN) {
		sock_release(accept_socket);
		accept_socket = NULL;
		kfree(cb);
		return ret;
	}
	if (ret < 0) {
		printk(KERN_ERR "%s: accept failed, return %d\n", __func__, ret);
		sock_release(accept_socket);
		accept_socket = NULL;
		kfree(cb);
		return ret;
	}

	accept_socket->ops = listen_socket->ops;
	tcp_sock_set_nodelay(accept_socket->sk);
	cb->socket = accept_socket;
	mutex_init(&cb->slock);
	mutex_init(&cb->rlock);
	*accept_cb = cb;
	return SUCCESS;
}

int ktcp_release(struct ktcp_cb *conn_cb)
{
	if (conn_cb == NULL) {
		return -EINVAL;
	}

	sock_release(conn_cb->socket);
	for (int i = 0; i < KTCP_RECV_BUF_SIZE; i++)
		kvfree(conn_cb->recv_trans_buf[i].recv_buf);
	kfree(conn_cb);
	return SUCCESS;
}
