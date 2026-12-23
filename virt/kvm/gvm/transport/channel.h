/* SPDX-License-Identifier: GPL-2.0 */
#ifndef KVM_GVM_CHANNEL_H
#define KVM_GVM_CHANNEL_H
#include <linux/types.h>

struct socket;
struct gvm_channel_rdma;

/* Dedicated ordered stream for one peer and one record type. */
struct gvm_channel {
	struct socket *sock;
	struct gvm_channel_rdma *rdma;
};

int gvm_channel_open(struct gvm_channel *ch, int fd, bool rdma, bool server,
		     size_t size);
int gvm_channel_transfer(struct gvm_channel *ch, void *msg, size_t size, bool tx);
void gvm_channel_stop(struct gvm_channel *ch);
void gvm_channel_release(struct gvm_channel *ch);

enum gvm_tcp_mode {
	GVM_TCP_BLOCKING,
	GVM_TCP_DSM,
	GVM_TCP_OFFER,
};

int gvm_tcp_exact(struct socket *sock, void *buf, size_t size, bool tx,
		  unsigned int flags, enum gvm_tcp_mode mode, unsigned long deadline);
bool gvm_transport_stopping(void);
#endif
