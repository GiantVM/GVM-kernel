/* SPDX-License-Identifier: GPL-2.0 */
#ifndef KVM_GVM_RDMA_H
#define KVM_GVM_RDMA_H
#include <rdma/rdma_cm.h>

/* DSM and control links use RC, but own different CQs and queue depths. */
static inline int gvm_create_rc_qp(struct rdma_cm_id *id, struct ib_pd *pd,
				   struct ib_cq *tx, struct ib_cq *rx,
				   u32 sends, u32 recvs)
{
	struct ib_qp_init_attr attr = {
		.qp_type = IB_QPT_RC,
		.sq_sig_type = IB_SIGNAL_REQ_WR,
		.send_cq = tx,
		.recv_cq = rx,
		.cap = { .max_send_wr = sends, .max_recv_wr = recvs,
			 .max_send_sge = 1, .max_recv_sge = 1 },
	};

	return rdma_create_qp(id, pd, &attr);
}
#endif
