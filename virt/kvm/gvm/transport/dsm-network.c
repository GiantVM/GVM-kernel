// SPDX-License-Identifier: GPL-2.0
/* Typed transport adapters. Never change another VM's connection methods. */
#include <linux/kvm_host.h>
#include <linux/kvm.h>
#include "dsm-util.h"

#ifdef CONFIG_INET
#include "ktcp.h"
static int ktcp_op_send(kconnection_t *c, const char *b, size_t n, unsigned long flags, const tx_add_t *tx)
{
	return ktcp_send(c, b, n, flags, tx);
}
static int ktcp_op_receive(kconnection_t *c, char *b, size_t capacity,
		unsigned long flags, tx_add_t *tx)
{
	return ktcp_receive(c, b, capacity, flags, tx);
}
static int ktcp_op_connect(const char *h, const char *p, kconnection_t **out)
{
	struct ktcp_cb *c = NULL;
	int ret = ktcp_connect(h, p, &c);
	if (!ret)
		*out = c;
	return ret;
}
static int ktcp_op_listen(const char *h, const char *p, kconnection_t **out)
{
	struct ktcp_cb *c = NULL;
	int ret = ktcp_listen(h, p, &c);
	if (!ret)
		*out = c;
	return ret;
}
static int ktcp_op_accept(kconnection_t *listener, kconnection_t **out, unsigned long flags)
{
	struct ktcp_cb *c = NULL;
	int ret = ktcp_accept(listener, &c, flags);
	if (!ret)
		*out = c;
	return ret;
}
static int ktcp_op_release(kconnection_t *c)
{
	return ktcp_release(c);
}
static const struct kvm_network_ops ktcp_ops = {
	.send = ktcp_op_send,
	.receive = ktcp_op_receive,
	.connect = ktcp_op_connect,
	.listen = ktcp_op_listen,
	.accept = ktcp_op_accept,
	.release = ktcp_op_release,
};
#endif

#ifdef GVM_HAVE_RDMA
#include "krdma.h"
static int krdma_op_send(kconnection_t *c, const char *b, size_t n, unsigned long flags, const tx_add_t *tx)
{
	return krdma_send(c, b, n, flags, tx);
}
static int krdma_op_receive(kconnection_t *c, char *b, size_t capacity,
		unsigned long flags, tx_add_t *tx)
{
	return krdma_receive(c, b, capacity, flags, tx);
}
static int krdma_op_connect(const char *h, const char *p, kconnection_t **out)
{
	struct krdma_cb *c = NULL;
	int ret = krdma_connect(h, p, &c);
	if (!ret)
		*out = c;
	return ret;
}
static int krdma_op_listen(const char *h, const char *p, kconnection_t **out)
{
	struct krdma_cb *c = NULL;
	int ret = krdma_listen(h, p, &c);
	if (!ret)
		*out = c;
	return ret;
}
static int krdma_op_accept(kconnection_t *listener, kconnection_t **out, unsigned long flags)
{
	struct krdma_cb *c = NULL;
	int ret = krdma_accept(listener, &c, flags);
	if (!ret)
		*out = c;
	return ret;
}
static int krdma_op_release(kconnection_t *c)
{
	return krdma_release(c);
}
static const struct kvm_network_ops krdma_ops = {
	.send = krdma_op_send,
	.receive = krdma_op_receive,
	.connect = krdma_op_connect,
	.listen = krdma_op_listen,
	.accept = krdma_op_accept,
	.release = krdma_op_release,
};
#endif
const struct kvm_network_ops *kvm_dsm_network_ops(u32 method)
{
	switch (method) {
#ifdef CONFIG_INET
	case KVM_DSM_TRANSPORT_TCP: return &ktcp_ops;
#endif
#ifdef GVM_HAVE_RDMA
	case KVM_DSM_TRANSPORT_RDMA: return &krdma_ops;
#endif
	default: return NULL;
	}
}

u32 kvm_dsm_transports(void)
{
	u32 caps = 0;

	if (kvm_dsm_network_ops(KVM_DSM_TRANSPORT_TCP))
		caps |= KVM_GVM_CAP_TCP;
	if (kvm_dsm_network_ops(KVM_DSM_TRANSPORT_RDMA))
		caps |= KVM_GVM_CAP_RDMA;
	return caps;
}
