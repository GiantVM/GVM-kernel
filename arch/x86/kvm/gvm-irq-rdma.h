/* SPDX-License-Identifier: GPL-2.0 */
#ifndef KVM_X86_GVM_IRQ_RDMA_H
#define KVM_X86_GVM_IRQ_RDMA_H
#include <linux/err.h>
struct socket;
struct gvm_irq_rdma;

#ifdef GVM_HAVE_RDMA
struct gvm_irq_rdma *gvm_irq_rdma_open(struct socket *sock, bool server, size_t size);
int gvm_irq_rdma_transfer(struct gvm_irq_rdma *l, void *msg, size_t size, bool tx);
void gvm_irq_rdma_stop(struct gvm_irq_rdma *l);
void gvm_irq_rdma_free(struct gvm_irq_rdma *l);
#else
static inline struct gvm_irq_rdma *gvm_irq_rdma_open(struct socket *sock,
						     bool server, size_t size)
{
	return ERR_PTR(-EOPNOTSUPP);
}

static inline int gvm_irq_rdma_transfer(struct gvm_irq_rdma *l, void *msg,
					size_t size, bool tx)
{
	return -EOPNOTSUPP;
}

static inline void gvm_irq_rdma_stop(struct gvm_irq_rdma *l) {}
static inline void gvm_irq_rdma_free(struct gvm_irq_rdma *l) {}
#endif
#endif
