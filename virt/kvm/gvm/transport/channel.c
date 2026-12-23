// SPDX-License-Identifier: GPL-2.0
/* Framing, transactions and message ordering belong to each caller. */
#include <linux/kthread.h>
#include <linux/net.h>
#include <linux/delay.h>
#include <net/sock.h>
#include "channel.h"
#include "channel-rdma.h"

/* A normal vCPU kick must not abandon a partially transferred DSM frame. */
bool gvm_transport_stopping(void)
{
	return fatal_signal_pending(current) ||
	       ((current->flags & PF_KTHREAD) && kthread_should_stop());
}

/* Return zero only after transferring the entire buffer. DSM polls for the
 * first header byte but must retain stream ownership once a frame starts.
 */
int gvm_tcp_exact(struct socket *sock, void *buf, size_t size, bool tx,
		  unsigned int flags, enum gvm_tcp_mode mode, unsigned long deadline)
{
	struct kvec v = { .iov_base = buf, .iov_len = size };
	unsigned int io = mode == GVM_TCP_BLOCKING ? 0 : MSG_DONTWAIT;
	bool poll_first = mode == GVM_TCP_DSM && !tx && (flags & SOCK_NONBLOCK);

	if (poll_first)
		flags &= ~SOCK_NONBLOCK;
	while (v.iov_len) {
		struct msghdr h = { .msg_flags = flags | io | MSG_NOSIGNAL };
		int n;

		if (mode == GVM_TCP_DSM && gvm_transport_stopping())
			return -ERESTARTSYS;
		if (mode == GVM_TCP_OFFER) {
			if (fatal_signal_pending(current))
				return -EINTR;
			if (time_after_eq(jiffies, deadline))
				return -ETIMEDOUT;
		}
		n = tx ? kernel_sendmsg(sock, &h, &v, 1, v.iov_len) :
			 kernel_recvmsg(sock, &h, &v, 1, v.iov_len, flags | io);
		if (n == -EAGAIN && mode != GVM_TCP_BLOCKING) {
			if (poll_first && v.iov_len == size)
				return -EAGAIN;
			if (mode == GVM_TCP_OFFER)
				usleep_range(500, 1000);
			else
				usleep_range(50, 100);
			continue;
		}
		if (n < 0)
			return n;
		if (!n) {
			if (!tx && mode == GVM_TCP_DSM)
				return v.iov_len == size ? -ENODATA : -EPROTO;
			return -EPIPE;
		}
		v.iov_base += n;
		v.iov_len -= n;
	}
	return 0;
}

int gvm_channel_open(struct gvm_channel *ch, int fd, bool rdma, bool server,
		     size_t size)
{
	struct gvm_channel_rdma *link;
	struct socket *sock;
	int ret;

	sock = sockfd_lookup(fd, &ret);
	if (!sock)
		return ret;
	ret = -EINVAL;
	if (sock->type != SOCK_STREAM || !sock->sk ||
	    sock->sk->sk_family != AF_INET || sock->sk->sk_protocol != IPPROTO_TCP ||
	    READ_ONCE(sock->sk->sk_state) != TCP_ESTABLISHED)
		goto put;
	if (!rdma) {
		ch->sock = sock;
		return 0;
	}
	link = gvm_channel_rdma_open(sock, server, size);
	ret = PTR_ERR_OR_ZERO(link);
	if (!ret)
		ch->rdma = link;
put:
	sockfd_put(sock);
	return ret;
}

int gvm_channel_transfer(struct gvm_channel *ch, void *msg, size_t size, bool tx)
{
	if (ch->rdma)
		return gvm_channel_rdma_transfer(ch->rdma, msg, size, tx);
	return gvm_tcp_exact(ch->sock, msg, size, tx, 0, GVM_TCP_BLOCKING, 0);
}

/* Wake blocked workers first. Release resources only after both have exited. */
void gvm_channel_stop(struct gvm_channel *ch)
{
	if (ch->rdma)
		gvm_channel_rdma_stop(ch->rdma);
	if (ch->sock)
		kernel_sock_shutdown(ch->sock, SHUT_RDWR);
}

void gvm_channel_release(struct gvm_channel *ch)
{
	if (ch->sock)
		sockfd_put(ch->sock);
	if (ch->rdma)
		gvm_channel_rdma_free(ch->rdma);
	ch->sock = NULL;
	ch->rdma = NULL;
}
