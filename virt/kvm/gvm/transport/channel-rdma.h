/* SPDX-License-Identifier: GPL-2.0 */
#ifndef KVM_GVM_CHANNEL_RDMA_H
#define KVM_GVM_CHANNEL_RDMA_H
#include <linux/err.h>
struct socket;
struct gvm_channel_rdma;

#ifdef GVM_HAVE_RDMA
struct gvm_channel_rdma *gvm_channel_rdma_open(struct socket *sock, bool server, size_t size);
int gvm_channel_rdma_transfer(struct gvm_channel_rdma *l, void *msg, size_t size, bool tx);
void gvm_channel_rdma_stop(struct gvm_channel_rdma *l);
void gvm_channel_rdma_free(struct gvm_channel_rdma *l);
#else
static inline struct gvm_channel_rdma *gvm_channel_rdma_open(struct socket *sock,
						     bool server, size_t size)
{
	return ERR_PTR(-EOPNOTSUPP);
}

static inline int gvm_channel_rdma_transfer(struct gvm_channel_rdma *l, void *msg,
					size_t size, bool tx)
{
	return -EOPNOTSUPP;
}

static inline void gvm_channel_rdma_stop(struct gvm_channel_rdma *l) {}
static inline void gvm_channel_rdma_free(struct gvm_channel_rdma *l) {}
#endif
#endif
