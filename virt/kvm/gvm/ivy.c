/*
 * Support KVM software distributed memory (Ivy Protocol)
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

/************************
 **DEADLOCK DELENDA EST**
 ************************/

#include <linux/kvm_host.h>
#include <linux/kvm.h>
#include "dsm-util.h"
#include "ivy.h"
#ifdef CONFIG_X86
#include "mmu.h"
#include "gvm-trace.h"
#endif

#include <linux/kthread.h>
#include <linux/mmu_context.h>

static uint64_t dsm_page_fault_counter = 0;
static u64 total_time=0;
static uint64_t write_req_counter = 0;
static uint64_t read_req_counter = 0;

enum kvm_dsm_request_type {
	DSM_REQ_INVALIDATE,
	DSM_REQ_READ,
	DSM_REQ_WRITE,
	DSM_DMA_READ,
	DSM_DMA_WRITE,
};
static char* req_desc[] = {"INV", "READ", "WRITE", "DMA_READ", "DMA_WRITE"};

static inline copyset_t *dsm_get_copyset(
		struct kvm_dsm_memory_slot *slot, hfn_t vfn)
{
	return slot->vfn_dsm_state[vfn - slot->base_vfn].copyset;
}

static inline void dsm_add_to_copyset(struct kvm_dsm_memory_slot *slot, hfn_t vfn, int id)
{
	set_bit(id, slot->vfn_dsm_state[vfn - slot->base_vfn].copyset);
}

static inline void dsm_clear_copyset(struct kvm_dsm_memory_slot *slot, hfn_t vfn)
{
	bitmap_zero(dsm_get_copyset(slot, vfn), DSM_MAX_INSTANCES);
}

/*
 * @requester:	the requester (real message sender or manager or probOwner) of
 * this invalidate request.
 * @msg_sender: the real message sender.
 */



/* Node 0 initializes untouched pages, regardless of guest NUMA layout. */
static inline bool dsm_initial_mine(struct kvm *kvm,
				    struct kvm_dsm_memory_slot *slot, hfn_t vfn)
{
	return !kvm->arch.dsm_id && dsm_is_initial(slot, vfn);
}

static inline int dsm_route_owner(struct kvm_dsm_memory_slot *slot, hfn_t vfn)
{
	return dsm_is_initial(slot, vfn) ? 0 : dsm_get_prob_owner(slot, vfn);
}

/*
 * Zero-page responses (gvm_dsm_zero_resp): a page response whose content is
 * all zero is sent as DSM_ZERO_LEN bytes and expanded by the requester. Only
 * page-sized responses are affected (0 still means "your copy is current").
 */
static bool gvm_dsm_zero_resp;
module_param(gvm_dsm_zero_resp, bool, 0644);
#define DSM_ZERO_LEN 1

static inline int dsm_maybe_zero(const char *page, int length)
{
	if (READ_ONCE(gvm_dsm_zero_resp) && length == PAGE_SIZE &&
	    !memchr_inv(page, 0, PAGE_SIZE))
		return DSM_ZERO_LEN;
	return length;
}

static inline int dsm_expand_zero(char *page, int length)
{
	if (length != DSM_ZERO_LEN)
		return length;
	memset(page, 0, PAGE_SIZE);
	return PAGE_SIZE;
}

struct dsm_response {
	copyset_t inv_copyset;
	uint16_t version;
};

/*
 * @msg_sender: the message may be delegated by manager (or other probOwners)
 * (kvm->arch.dsm_id) and real sender can be appointed here.
 * @inv_copyset: if req_type = DSM_REQ_WRITE, the requester becomes owner and has duty
 * to broadcast invalidate.
 * @return: the length of response
 */
static int kvm_dsm_fetch(struct kvm *kvm, uint16_t dest_id, bool from_server,
		const struct dsm_request *req, void *data, struct dsm_response *resp)
{
	kconnection_t **conn_sock;
	int ret;
	tx_add_t tx_add = {
		.txid = generate_txid(kvm, dest_id),
	};
	int retry_cnt = 0;
	bool dma = req->req_type == DSM_DMA_WRITE || req->req_type == DSM_DMA_READ;
	size_t size = sizeof(*req) + (req->req_type == DSM_DMA_WRITE ? req->bytes : 0);
	size_t capacity = dma ? req->bytes : PAGE_SIZE;

	if (kvm->arch.gvm->dsm_stopped)
		return -EINVAL;

	if (!from_server)
		conn_sock = &kvm->arch.gvm->dsm_conn_socks[dest_id];
	else {
		conn_sock = &kvm->arch.gvm->dsm_conn_socks[DSM_MAX_INSTANCES + dest_id];
	}

	/*
	 * Mutiple vCPUs/servers may connect to a remote node simultaneously.
	 */
	if (*conn_sock == NULL) {
		mutex_lock(&kvm->arch.gvm->conn_init_lock);
		if (*conn_sock == NULL) {
			ret = kvm_dsm_connect(kvm, dest_id, conn_sock);
			if (ret < 0) {
				mutex_unlock(&kvm->arch.gvm->conn_init_lock);
				return ret;
			}
		}
		mutex_unlock(&kvm->arch.gvm->conn_init_lock);
	}

	dsm_debug_v("kvm[%d] sent request[0x%x] to kvm[%d] req_type[%s] gfn[0x%llx,%d]",
			kvm->arch.dsm_id, tx_add.txid, dest_id, req_desc[req->req_type],
			req->gfn, req->is_smm);
	// printk("kvm[%d] sent request[0x%x] to kvm[%d] req_type[%s] gfn[0x%llx,%d]",
		// kvm->arch.dsm_id, tx_add.txid, dest_id, req_desc[req->req_type],
		// req->gfn, req->is_smm);
// 
	ret = kvm->arch.gvm->dsm_network_ops->send(*conn_sock, (const char *)req, size,
						 dma ? DSM_SEND_COMPACT : 0, &tx_add);
	if (ret < 0) {
		dsm_debug_v("send request to kvm %d failed\n", dest_id);
		goto done;
	}

	retry_cnt = 0;
	if (req->req_type == DSM_REQ_INVALIDATE) {
		ret = kvm->arch.gvm->dsm_network_ops->receive(*conn_sock, data, 1, 0, &tx_add);
	}
	else {
retry:
		ret = kvm->arch.gvm->dsm_network_ops->receive(*conn_sock, data, capacity,
				kvm->arch.gvm->dsm_transport == KVM_DSM_TRANSPORT_RDMA ?
				0 : SOCK_NONBLOCK, &tx_add);
		if (ret == -EAGAIN) {
			retry_cnt++;
			if (retry_cnt > 100000) {
				dsm_debug_v("%s: DEADLOCK kvm %d wait for gfn 0x%llx response from "
						"kvm %d for too LONG",
						__func__, kvm->arch.dsm_id, req->gfn, dest_id);
				retry_cnt = 0;
			}
			goto retry;
		}
		resp->inv_copyset = tx_add.inv_copyset;
		resp->version = tx_add.version;
	}
	if (ret < 0)
	{
		dsm_debug_v("receive response from kvm %d failed\n", dest_id);
		goto done;
	}

done:
	return ret;
}

/*
 * kvm_dsm_invalidate - issued by owner of a page to invalidate all of its copies
 * @cpyset: given copyset. NULL means using its own copyset.
 */
static int kvm_dsm_invalidate(struct kvm *kvm, gfn_t gfn, bool is_smm,
		struct kvm_dsm_memory_slot *slot, hfn_t vfn, copyset_t *cpyset, int req)
{
	int holder;
	int ret = 0;
	char r = 1;
	copyset_t *copyset;
	struct dsm_response resp;

	copyset = cpyset ? cpyset : dsm_get_copyset(slot, vfn);

	/*
	 * A given copyset has been properly tailored so that no redundant INVs will
	 * be sent to invalid nodes (nodes in the call-chain).
	 */
	for_each_set_bit(holder, copyset, DSM_MAX_INSTANCES) {
		struct dsm_request req = {
			.req_type = DSM_REQ_INVALIDATE,
			.requester = kvm->arch.dsm_id,
			.msg_sender = kvm->arch.dsm_id,
			.gfn = gfn,
			.is_smm = is_smm,
			.version = dsm_get_version(slot, vfn),
		};
		if (kvm->arch.dsm_id == holder)
			continue;
		/* Santiy check on copyset consistency. */
		BUG_ON(holder >= kvm->arch.gvm->cluster_iplist_len);

		ret = kvm_dsm_fetch(kvm, holder, false, &req, &r, &resp);
		if (ret < 0)
			return ret;
	}

	return 0;
}

static int dsm_handle_invalidate_req(struct kvm *kvm, kconnection_t *conn_sock,
		struct kvm_memory_slot *memslot, struct kvm_dsm_memory_slot *slot,
		const struct dsm_request *req, bool *retry, hfn_t vfn, char *page,
		tx_add_t *tx_add)
{
	int ret = 0;
	char r;
	if (dsm_is_pinned(slot, vfn) && !kvm->arch.gvm->dsm_stopped) {
		*retry = true;
		dsm_debug("kvm[%d] REQ_INV blocked by pinned gfn[%llu,%d], sleep then retry\n",
				kvm->arch.dsm_id, req->gfn, req->is_smm);
		return 0;
	}

	/*
	 * The vfn->gfn rmap can be inconsistent with kvm_memslots when
	 * we're setting memslot, but this will not affect the correctness.
	 * If the old memslot is deleted, then the sptes will be zapped
	 * anyway, so nothing should be done with this case. On the other
	 * hand, if the new memslot is inserted (freshly created or moved),
	 * its sptes are yet to be constructed in tdp_page_fault, and that
	 * is protected by dsm_lock and cannot happen concurrently with the
	 * server side transaction, so the correct DSM state will be seen
	 * in spte construction.
	 *
	 * For usual cases, order between these two operations (change DSM state and
	 * modify page table right) counts. After spte is zapped, DSM software
	 * should make sure that #PF handler read the correct DSM state.
	 */
	BUG_ON(dsm_is_modified(slot, vfn));

	dsm_lock_fast_path(slot, vfn, true);

	dsm_change_state(slot, vfn, DSM_INVALID);
	kvm_dsm_apply_access_right(kvm, slot, vfn, DSM_INVALID);
	unsigned char old_owner = dsm_get_prob_owner(slot, vfn);
	dsm_set_prob_owner(slot, vfn, req->msg_sender);
	dsm_debug_v("kvm[%d](INV) changed owner of gfn[%llu,%d] "
				"from kvm[%d] to kvm[%d]\n", kvm->arch.dsm_id, req->gfn,
				req->is_smm, old_owner, req->msg_sender);
	dsm_clear_copyset(slot, vfn);
	ret = kvm->arch.gvm->dsm_network_ops->send(conn_sock, &r, 1, 0, tx_add);

	dsm_unlock_fast_path(slot, vfn, true);
	return ret < 0 ? ret : 0;
}

static int dsm_handle_write_req(struct kvm *kvm, kconnection_t *conn_sock,
		struct kvm_memory_slot *memslot, struct kvm_dsm_memory_slot *slot,
		const struct dsm_request *req, bool *retry, hfn_t vfn, char *page,
		tx_add_t *tx_add)
{
	int ret = 0, length = 0;
	int owner = -1;

	bool is_owner = false;
	struct dsm_response resp;

	if (dsm_is_pinned(slot, vfn) && !kvm->arch.gvm->dsm_stopped) {
		*retry = true;
		dsm_debug("kvm[%d] REQ_WRITE blocked by pinned gfn[%llu,%d], sleep then retry\n",
				kvm->arch.dsm_id, req->gfn, req->is_smm);
		return 0;
	}

	if ((is_owner = dsm_is_owner(slot, vfn))) {
		BUG_ON(dsm_get_prob_owner(slot, vfn) != kvm->arch.dsm_id);

		/* I'm owner */
		int old_owner = dsm_get_prob_owner(slot, vfn);
		dsm_set_prob_owner(slot, vfn, req->msg_sender);
		dsm_debug_v("kvm[%d](M1) changed owner of gfn[%llu,%d] "
				"from kvm[%d] to kvm[%d]\n", kvm->arch.dsm_id, req->gfn,
				req->is_smm, old_owner, req->msg_sender);
		// printk("kvm[%d](M1) changed owner of gfn[%llu,%d] "
		// "from kvm[%d] to kvm[%d]\n", kvm->arch.dsm_id, req->gfn,
		// req->is_smm, kvm->arch.dsm_id, req->msg_sender);
		dsm_change_state(slot, vfn, DSM_INVALID);
		kvm_dsm_apply_access_right(kvm, slot, vfn, DSM_INVALID);
		/* Send back copyset to new owner. */
		resp.inv_copyset = *dsm_get_copyset(slot, vfn);
		resp.version = dsm_get_version(slot, vfn);
		clear_bit(kvm->arch.dsm_id, &resp.inv_copyset);
		ret = kvm_read_guest_page_nonlocal(kvm, memslot, req->gfn, page, 0, PAGE_SIZE);
		if (ret < 0)
			return ret;
	}
	else if (dsm_initial_mine(kvm, slot, vfn)) {
		/* Send back a dummy copyset. */
		resp.inv_copyset = 0;
		resp.version = dsm_get_version(slot, vfn);
		ret = kvm_read_guest_page_nonlocal(kvm, memslot, req->gfn, page, 0, PAGE_SIZE);
		if (ret < 0)
			return ret;
		int old_owner = dsm_get_prob_owner(slot, vfn);
		length = PAGE_SIZE;
		dsm_set_prob_owner(slot, vfn, req->msg_sender);
		dsm_debug_v("kvm[%d](303) changed owner of gfn[%llu,%d] "
				"from kvm[%d] to kvm[%d]\n", old_owner, req->gfn,
				req->is_smm, kvm->arch.dsm_id, req->msg_sender);
		dsm_change_state(slot, vfn, DSM_INVALID);
	}
	else {
		struct dsm_request new_req = {
			.req_type = DSM_REQ_WRITE,
			.requester = kvm->arch.dsm_id,
			.msg_sender = req->msg_sender,
			.gfn = req->gfn,
			.is_smm = req->is_smm,
			.version = req->version,
		};
		owner = dsm_route_owner(slot, vfn);
		ret = length = kvm_dsm_fetch(kvm, owner, true, &new_req, page, &resp);
		if (ret < 0)
			return ret;

		dsm_change_state(slot, vfn, DSM_INVALID);
		kvm_dsm_apply_access_right(kvm, slot, vfn, DSM_INVALID);
		dsm_set_prob_owner(slot, vfn, req->msg_sender);
		dsm_debug_v("kvm[%d](M3) changed owner of gfn[%llu,%d] "
				"from kvm[%d] to kvm[%d]\n", kvm->arch.dsm_id, req->gfn,
				req->is_smm, owner, req->msg_sender);
		dsm_debug_v("kvm[%d](M3) changed owner of gfn[%llu,%d] "
		"from kvm[%d] to kvm[%d]\n", kvm->arch.dsm_id, req->gfn,
		req->is_smm, owner, req->msg_sender);

		clear_bit(kvm->arch.dsm_id, &resp.inv_copyset);
	}

	if (is_owner) {
		length = dsm_encode_diff(slot, vfn, req->msg_sender, page, memslot,
				req->gfn, req->version);
	}

	tx_add->inv_copyset = resp.inv_copyset;
	tx_add->version = resp.version;
	length = dsm_maybe_zero(page, length);
	ret = kvm->arch.gvm->dsm_network_ops->send(conn_sock, page, length, 0, tx_add);
	if (ret < 0)
		return ret;
	dsm_debug_v("kvm[%d] sent page[%llu,%d] to kvm[%d] length %d hash: 0x%x\n",
			kvm->arch.dsm_id, req->gfn, req->is_smm, req->requester, length,
			jhash(page, length, JHASH_INITVAL));
	// printk("kvm[%d] sent page[%llu,%d] to kvm[%d] length %d hash: 0x%x\n",
		// kvm->arch.dsm_id, req->gfn, req->is_smm, req->requester, length,
		// jhash(page, length, JHASH_INITVAL));
	return 0;
}

/*
 * A read fault causes owner transmission, too. It's different from original MSI
 * protocol. It mainly addresses a subtle data-race that *AFTER* DSM page fault
 * and *BEFORE* setting appropriate right a write requests (invalidation
 * request) issued by owner will be 'swallowed'. Specifically, in
 * mmu.c:tdp_page_fault:
 * // A read fault
 * [pf handler] dsm_access = kvm_dsm_vcpu_acquire_page()
 * .
 * . [server] dsm_handle_invalidate_req()
 * .
 * [pf handler] __direct_map(dsm_access)
 * [pf handler] kvm_dsm_vcpu_release_page()
 * dsm_handle_invalidate_req() takes no effects then (Note that invalidate
 * handler is lock-free). And if a read fault changes owner too, others write
 * faults will be synchronized by this node.
 */
static int dsm_handle_read_req(struct kvm *kvm, kconnection_t *conn_sock,
		struct kvm_memory_slot *memslot, struct kvm_dsm_memory_slot *slot,
		const struct dsm_request *req, bool *retry, hfn_t vfn, char *page,
		tx_add_t *tx_add)
{
	int ret = 0, length = 0;
	int owner = -1;
	bool is_owner = false;
	struct dsm_response resp = {
		.version = 0,
	};

	/* READ transfers ownership too: both DMA pin modes must exclude it. */
	if (dsm_is_pinned(slot, vfn) && !kvm->arch.gvm->dsm_stopped) {
		*retry = true;
		dsm_debug("kvm[%d] REQ_READ blocked by pinned gfn[0x%llx,%d], sleep then retry\n",
				kvm->arch.dsm_id, req->gfn, req->is_smm);
		return 0;
	}

	is_owner = dsm_is_owner(slot, vfn);
	dsm_debug_v("kvm[%d] dsm_is_owner(slot={base_vfn=0x%llx, npages=0x%llx}, vfn=0x%llx)=%d\n", kvm->arch.dsm_id,
			(u64)slot->base_vfn, (u64)slot->npages, (u64)vfn, is_owner);
	if (is_owner) {
		BUG_ON(dsm_get_prob_owner(slot, vfn) != kvm->arch.dsm_id);
		int old_owner = dsm_get_prob_owner(slot, vfn);
		dsm_set_prob_owner(slot, vfn, req->msg_sender);
		dsm_debug_v("kvm[%d](S1) changed owner of gfn[%llu,%d] "
				"from kvm[%d] to kvm[%d]\n", kvm->arch.dsm_id, req->gfn,
				req->is_smm, old_owner, req->msg_sender);
		// printk("kvm[%d](S1) changed owner of gfn[%llu,%d] "
		// "from kvm[%d] to kvm[%d]\n", kvm->arch.dsm_id, req->gfn,
		// req->is_smm, kvm->arch.dsm_id, req->msg_sender);
		/* TODO: if modified */
		dsm_change_state(slot, vfn, DSM_SHARED);
		kvm_dsm_apply_access_right(kvm, slot, vfn, DSM_SHARED);

		ret = kvm_read_guest_page_nonlocal(kvm, memslot, req->gfn, page, 0, PAGE_SIZE);
		if (ret < 0)
			goto out;
		/*
		 * read fault causes owner transmission, too. Send copyset back to new
		 * owner.
		 */
		resp.inv_copyset = *dsm_get_copyset(slot, vfn);
		BUG_ON(!(test_bit(kvm->arch.dsm_id, &resp.inv_copyset)));
		resp.version = dsm_get_version(slot, vfn);
	}
	else if (dsm_initial_mine(kvm, slot, vfn)) {
		ret = kvm_read_guest_page_nonlocal(kvm, memslot, req->gfn, page, 0, PAGE_SIZE);
		dsm_debug_v("kvm_read_guest_page_nonlocal = %d\n", ret);
		if (ret < 0)
			goto out;
		dsm_debug_v("page content: %02x %02x %02x %02x %02x %02x %02x %02x\n",
				page[0], page[1], page[2], page[3], page[4], page[5], page[6], page[7]);
		dsm_set_prob_owner(slot, vfn, req->msg_sender);
		dsm_debug_v("kvm[%d](read_handle) changed owner of gfn[%llu,%d] "
				"from kvm[%d] to kvm[%d]\n", kvm->arch.dsm_id, req->gfn,
				req->is_smm, 0, req->msg_sender);
		dsm_change_state(slot, vfn, DSM_SHARED);
		dsm_add_to_copyset(slot, vfn, kvm->arch.dsm_id);
		length = PAGE_SIZE;
		resp.inv_copyset = *dsm_get_copyset(slot, vfn);
		resp.version = dsm_get_version(slot, vfn);
	}
	else {
		struct dsm_request new_req = {
			.req_type = DSM_REQ_READ,
			.requester = kvm->arch.dsm_id,
			.msg_sender = req->msg_sender,
			.gfn = req->gfn,
			.is_smm = req->is_smm,
			.version = req->version,
		};
		owner = dsm_route_owner(slot, vfn);
		ret = length = kvm_dsm_fetch(kvm, owner, true, &new_req, page, &resp);
		if (ret < 0)
			goto out;
		BUG_ON(dsm_is_readable(slot, vfn) && !(test_bit(kvm->arch.dsm_id,
						&resp.inv_copyset)));
		/* Even read fault changes owner now. May the force be with you. */
		dsm_set_prob_owner(slot, vfn, req->msg_sender);
		dsm_debug_v("kvm[%d](S3) changed owner of gfn[%llu,%d] vfn[%llu] "
				"from kvm[%d] to kvm[%d]\n", kvm->arch.dsm_id, req->gfn,
				req->is_smm, vfn, owner, req->msg_sender);
		// printk("kvm[%d](S3) changed owner of gfn[%llu,%d] vfn[%llu] "
		// "from kvm[%d] to kvm[%d]\n", kvm->arch.dsm_id, req->gfn,
		// req->is_smm, vfn, owner, req->msg_sender);
	}

	if (is_owner) {
		length = dsm_encode_diff(slot, vfn, req->msg_sender, page, memslot,
				req->gfn, req->version);
		// printk("gvmdebug kvm[%d] encode diff (len=%d)\n", kvm->arch.dsm_id, length);
	}

	tx_add->inv_copyset = resp.inv_copyset;
	tx_add->version = resp.version;
	length = dsm_maybe_zero(page, length);
	ret = kvm->arch.gvm->dsm_network_ops->send(conn_sock, page, length, 0, tx_add);
	if (ret < 0)
		goto out;
	dsm_debug_v("kvm[%d] sent page[%llu,%d] to kvm[%d] length %d hash: 0x%x,network_sent %d\n",
			kvm->arch.dsm_id, req->gfn, req->is_smm, req->requester, length,
			jhash(page, length, JHASH_INITVAL),ret);
	// printk("kvm[%d] sent page[%llu,%d] to kvm[%d] length %d hash: 0x%x\n",
		// kvm->arch.dsm_id, req->gfn, req->is_smm, req->requester, length,
		// jhash(page, length, JHASH_INITVAL));
out:
	return ret;
}

/* Status travels in the reply's version field, never in the page directory.
 * Only DECLINED permits a retry through the normal coherence protocol.
 */
enum dma_result { DMA_DONE, DMA_DECLINED, DMA_FAILED };

static bool dma_slot_valid(struct kvm_memory_slot *ms, gfn_t gfn, int pages)
{
	return ms && ms->id < KVM_USER_MEM_SLOTS &&
	       !(ms->flags & (KVM_MEMSLOT_INVALID | KVM_MEM_READONLY)) &&
	       pages <= ms->npages - (gfn - ms->base_gfn);
}

/* SRCU protects both directories. Never wait for an owner while holding
 * any page lock. A concurrent page transfer can only make the hint stale.
 */
int ivy_dma_copy(struct kvm *kvm, unsigned long hva, void __user *buf,
		 size_t len, bool write)
{
	struct kvm_dsm_memory_slot *slot;
	struct kvm_memory_slot *ms;
	struct dsm_request *req;
	struct dsm_response resp;
	hfn_t vfn = hva >> PAGE_SHIFT;
	bool smm = false;
	gfn_t gfn;
	unsigned int off = offset_in_page(hva);
	int pages = DIV_ROUND_UP(off + len, PAGE_SIZE);
	int owner, ret;

	slot = vfn_to_hvaslot(kvm, vfn);
	if (!slot || pages > slot->npages - (vfn - slot->base_vfn))
		return DMA_DECLINED;
	owner = READ_ONCE(slot->vfn_dsm_state[vfn - slot->base_vfn].state) >>
		DSM_STATE_SHIFT;
	if (owner == kvm->arch.dsm_id || owner >= kvm->arch.gvm->cluster_iplist_len)
		return DMA_DECLINED;
	gfn = __kvm_dsm_vfn_to_gfn(slot, false, vfn, &smm, NULL, NULL);
	if (gfn == (gfn_t)-1)
		return -EFAULT;
	ms = __gfn_to_memslot(__kvm_memslots(kvm, smm), gfn);
	if (!dma_slot_valid(ms, gfn, pages) || __gfn_to_vfn_memslot(ms, gfn) != vfn)
		return DMA_DECLINED;

	req = kvzalloc(sizeof(*req) + len, GFP_KERNEL);
	if (!req)
		return DMA_DECLINED;
	*req = (struct dsm_request) {
		.req_type = write ? DSM_DMA_WRITE : DSM_DMA_READ,
		.requester = kvm->arch.dsm_id, .msg_sender = kvm->arch.dsm_id,
		.gfn = gfn, .is_smm = smm, .offset = off, .bytes = len,
	};
	ret = -EFAULT;
	if (write && copy_from_user(req + 1, buf, len))
		goto out;
	ret = kvm_dsm_fetch(kvm, owner, false, req, req + 1, &resp);
	if (ret < 0)
		goto out;
	if (resp.version == DMA_DECLINED && !ret) {
		ret = DMA_DECLINED;
		goto out;
	}
	if (resp.version != DMA_DONE || ret != (write ? 0 : len)) {
		ret = -EIO;
		goto out;
	}
	ret = !write && copy_to_user(buf, req + 1, len) ? -EFAULT : 0;
out:
	kvfree(req);
	return ret;
}

/*
 * DSM faults can originate in device and transport workers without a
 * running vCPU. Only enter KVM's dirty logging path for tracked slots.
 */
static int dsm_write_page(struct kvm *kvm, struct kvm_memory_slot *slot,
			  gfn_t gfn, const void *data, int offset, int len)
{
	unsigned long hva;

	if (kvm_slot_dirty_track_enabled(slot))
		return __kvm_write_guest_page(kvm, slot, gfn, data, offset, len);

	hva = gfn_to_hva_memslot(slot, gfn);
	if (kvm_is_error_hva(hva) ||
	    copy_to_user((void __user *)hva + offset, data, len))
		return -EFAULT;
	return 0;
}

/* Lock the complete range before touching its first byte. Only an exclusive
 * owner can store without invalidation. Shared or pinned pages and stale
 * routes decline the whole request without changing data or ownership.
 */
static int dma_at_owner(struct kvm *kvm, const struct dsm_request *req, char *data)
{
	struct kvm_memory_slot *ms;
	struct kvm_dsm_memory_slot *slot;
	struct kvm_dsm_info *first;
	unsigned int left = req->bytes, off = req->offset;
	int pages = DIV_ROUND_UP(off + left, PAGE_SIZE);
	int locked = 0, status = DMA_DECLINED;
	bool write = req->req_type == DSM_DMA_WRITE;
	hfn_t vfn;
	gfn_t gfn = req->gfn;

	ms = __gfn_to_memslot(__kvm_memslots(kvm, req->is_smm), gfn);
	if (!dma_slot_valid(ms, gfn, pages))
		return status;
	vfn = __gfn_to_vfn_memslot(ms, gfn);
	slot = vfn_to_hvaslot(kvm, vfn);
	if (!slot || pages > slot->npages - (vfn - slot->base_vfn))
		return status;
	first = &slot->vfn_dsm_state[vfn - slot->base_vfn];
	while (locked < pages) {
		if (!mutex_trylock(&first[locked].lock))
			goto out;
		locked++;
		if (!dsm_is_owner(slot, vfn) || !dsm_is_modified(slot, vfn) ||
		    dsm_is_pinned(slot, vfn))
			goto out;
		vfn++;
	}

	status = DMA_DONE;
	kthread_use_mm(kvm->mm);
	while (left) {
		unsigned int n = min_t(unsigned int, PAGE_SIZE - off, left);
		int err;

		if (write)
			err = dsm_write_page(kvm, ms, gfn, data, off, n);
		else
			err = __kvm_read_guest_page(ms, gfn, data, off, n);
		if (err) {
			status = DMA_FAILED;
			break;
		}
		data += n;
		left -= n;
		off = 0;
		gfn++;
	}
	kthread_unuse_mm(kvm->mm);
out:
	while (locked)
		mutex_unlock(&first[--locked].lock);
	return status;
}


int ivy_kvm_dsm_handle_req(void *data)
{
	int ret = 0, idx;

	struct dsm_conn *conn = (struct dsm_conn *)data;
	struct kvm *kvm = conn->kvm;
	kconnection_t *conn_sock = conn->sock;

	struct kvm_memory_slot *memslot;
	struct kvm_dsm_memory_slot *slot;
	struct dsm_request req;
	bool retry = false;
	hfn_t vfn;
	bool peer_closed = false;

	char *page;
	int len;

	/* A request and its reply reuse one per-worker buffer. */
	BUILD_BUG_ON(sizeof(req) != 24);
	page = kvmalloc(DSM_FRAME_MAX, GFP_KERNEL);
	if (page == NULL)
		return -ENOMEM;

	while (1) {
		tx_add_t tx_add = {
			/* Accept any incoming requests. */
			.txid = 0xFF,
		};

		if (kthread_should_stop()) {
			ret = 0;
			goto out;
		}

		len = kvm->arch.gvm->dsm_network_ops->receive(conn_sock, page, DSM_FRAME_MAX,
							  0, &tx_add);

		if (len <= 0) {
			peer_closed = len == -ENODATA;
			ret = len;
			goto out;
		}

		ret = -EPROTO;
		if (len < sizeof(req))
			goto out;
		memcpy(&req, page, sizeof(req));
		if (req.requester == kvm->arch.dsm_id ||
		    req.requester >= kvm->arch.gvm->cluster_iplist_len)
			goto out;
		if (req.req_type == DSM_DMA_READ || req.req_type == DSM_DMA_WRITE) {
			bool write = req.req_type == DSM_DMA_WRITE;
			char *payload = page + sizeof(req);

			if (!req.bytes || req.bytes > DSM_DMA_MAX ||
			    req.offset >= PAGE_SIZE ||
			    len != sizeof(req) + (write ? req.bytes : 0))
				goto out;
			idx = srcu_read_lock(&kvm->srcu);
			tx_add.version = dma_at_owner(kvm, &req, payload);
			srcu_read_unlock(&kvm->srcu, idx);
			len = !write && tx_add.version == DMA_DONE ? req.bytes : 0;
			ret = kvm->arch.gvm->dsm_network_ops->send(conn_sock, payload, len,
							      DSM_SEND_COMPACT, &tx_add);
			if (ret < 0)
				goto out;
			continue;
		}
		if (len != sizeof(req) || req.req_type > DSM_REQ_WRITE)
			goto out;

retry_handle_req:
		idx = srcu_read_lock(&kvm->srcu);
		memslot = __gfn_to_memslot(__kvm_memslots(kvm, req.is_smm), req.gfn);
		/*
		 * We should ignore private memslots since they are not really visible
		 * to guest and thus are not part of guest state that should be
		 * distributedly shared.
		 */
		if (!memslot || memslot->id >= KVM_USER_MEM_SLOTS ||
				memslot->flags & KVM_MEMSLOT_INVALID) {
			printk(KERN_WARNING "%s: kvm %d invalid gfn 0x%llx!\n",
					__func__, kvm->arch.dsm_id, req.gfn);
			srcu_read_unlock(&kvm->srcu, idx);
			schedule();
			goto retry_handle_req;
		}

		vfn = __gfn_to_vfn_memslot(memslot, req.gfn);
		slot = gfn_to_hvaslot(kvm, memslot, req.gfn);
		if (!slot) {
			printk(KERN_WARNING "%s: kvm %d slot of gfn 0x%llx doesn't exist!\n",
					__func__, kvm->arch.dsm_id, req.gfn);
			srcu_read_unlock(&kvm->srcu, idx);
			schedule();
			goto retry_handle_req;
		}

		dsm_debug_v("kvm[%d] received request[0x%x] from kvm[%d->%d] req_type[%s] "
				"gfn[%llu,%d] vfn[%llu] version %d myversion %d\n",
				kvm->arch.dsm_id, tx_add.txid, req.msg_sender, req.requester,
				req_desc[req.req_type], req.gfn, req.is_smm, vfn, req.version,
				dsm_get_version(slot, vfn));
		// printk("kvm[%d] received request[0x%x] from kvm[%d->%d] req_type[%s] "
		// "gfn[%llu,%d] vfn[%llu] version %d myversion %d\n",
		// kvm->arch.dsm_id, tx_add.txid, req.msg_sender, req.requester,
		// req_desc[req.req_type], req.gfn, req.is_smm, vfn, req.version,
		// dsm_get_version(slot, vfn));


		BUG_ON(dsm_is_initial(slot, vfn) && dsm_get_prob_owner(slot, vfn) != 0);
		/*
		 * All #PF transactions begin with acquiring owner's (global visble)
		 * dsm_lock. Since only owner can issue DSM_REQ_INVALIDATE, there's no
		 * need to acquire lock. And locking here is prone to cause deadlock.
		 *
		 * If the thread waits for the lock for too long, just buffer the
		 * request and finds whether there's some more requests.
		 */
		if (req.req_type != DSM_REQ_INVALIDATE) {
			dsm_lock(kvm, slot, vfn,NULL);
		}

		switch (req.req_type) {
		case DSM_REQ_INVALIDATE:
			ret = dsm_handle_invalidate_req(kvm, conn_sock, memslot, slot, &req,
					&retry, vfn, page, &tx_add);
			
			if (ret < 0)
				goto out_unlock;
			break;

		case DSM_REQ_WRITE:
			// printk("write req");
			ret = dsm_handle_write_req(kvm, conn_sock, memslot, slot, &req,
					&retry, vfn, page, &tx_add);
			if (ret < 0)
				goto out_unlock;
			break;

		case DSM_REQ_READ:
			ret = dsm_handle_read_req(kvm, conn_sock, memslot, slot, &req,
					&retry, vfn, page, &tx_add);
			if (ret < 0)
				goto out_unlock;
			break;

		default:
			BUG();
		}

		/* A pin-blocked retry has not transferred ownership or copies. */
		if (req.req_type != DSM_REQ_INVALIDATE && !retry)
			dsm_clear_copyset(slot, vfn);

		if (req.req_type != DSM_REQ_INVALIDATE)
			dsm_unlock(kvm, slot, vfn,NULL);

		srcu_read_unlock(&kvm->srcu, idx);

		if (retry) {
			retry = false;
			schedule();
			goto retry_handle_req;
		}
	}
out_unlock:
	if (req.req_type != DSM_REQ_INVALIDATE)
		dsm_unlock(kvm, slot, vfn,NULL);
	srcu_read_unlock(&kvm->srcu, idx);
out:
	kvfree(page);
	/*
	 * The peer may close an idle connection just before local teardown.
	 * Only allow that ordering for a bounded interval. A truncated frame,
	 * failed reply or disconnect during a fetch is always an error.
	 */
	if (peer_closed) {
		long left = HZ;

		for (;;) {
			set_current_state(TASK_UNINTERRUPTIBLE);
			if (READ_ONCE(kvm->arch.gvm->dsm_stopped) ||
			    kthread_should_stop() || !left)
				break;
			left = schedule_timeout(left);
		}
		__set_current_state(TASK_RUNNING);
		if (READ_ONCE(kvm->arch.gvm->dsm_stopped))
			ret = 0;
		else if (!xchg(&conn->disconnect_reported, true))
			pr_err_ratelimited("kvm-dsm: node-%d peer disconnected while active\n",
					   kvm->arch.dsm_id);
	} else if (ret == -ERESTARTSYS && READ_ONCE(kvm->arch.gvm->dsm_stopped)) {
		ret = 0;
	}

	/* Set the task state before checking stop to avoid a lost wakeup. */
	for (;;) {
		set_current_state(TASK_INTERRUPTIBLE);
		if (kthread_should_stop())
			break;
		schedule();
	}
	__set_current_state(TASK_RUNNING);
	return ret;
}

/*
 * A faulting vCPU can fill in the EPT correctly without network operations.
 * There're two scenerios:
 * 1. spte is dropped (swap, ksm, etc.)
 * 2. The faulting page has been updated by another vCPU.
 */
static bool is_fast_path(struct kvm *kvm, struct kvm_dsm_memory_slot *slot,
		hfn_t vfn, bool write)
{
	/*
	 * DCL is required here because the invalidation server may change the DSM
	 * state too.
	 * Futher, a data race ocurrs when an invalidation request
	 * arrives, the client is between kvm_dsm_page_fault and __direct_map (see
	 * the comment of dsm_handle_read_req). By then EPT is readable while DSM
	 * state is invalid. This causes invalidation request, i.e., a remote write
	 * is omitted.
	 * All transactions should be synchorized by the owner, which is a basic
	 * rule of IVY. But the fast path breaks it. To keep consistency, the fast
	 * path should not be interrupted by an invalidation request. So both fast
	 * path and dsm_handle_invalidate_req should hold a per-page fast_path_lock.
	 */
	if (write && dsm_is_modified(slot, vfn)) {
		dsm_lock_fast_path(slot, vfn, false);
		if (write && dsm_is_modified(slot, vfn)) {
			return true;
		}
		else {
			dsm_unlock_fast_path(slot, vfn, false);
			return false;
		}
	}
	if (!write && dsm_is_readable(slot, vfn)) {
		dsm_lock_fast_path(slot, vfn, false);
		if (!write && dsm_is_readable(slot, vfn)) {
			return true;
		}
		else {
			dsm_unlock_fast_path(slot, vfn, false);
			return false;
		}
	}
	return false;
}
void clean_couter(void) {
	dsm_page_fault_counter = 0;
	total_time=0;
}

/*
 * copyset rules:
 * 1. Only copyset residing on the owner side is valid, so when owner
 * transmission occurs, copyset of the old one should be cleared.
 * 2. Copyset of a fresh write fault owner is zero.
 * 3. Every node can only operate its own bit of a copyset. For example, in a
 * typical msg_sender->manager->owner (write fault) chain, both owner and
 * manager should clear their own bit in the copyset sent back to the new
 * owner (msg_sender). In the current implementation, the chain may becomes
 * msg_sender->probOwner0->probOwner1->...->requester->owner, each probOwner
 * should clear their own bit.
 *
 * version rules:
 * Overview: Each page (gfn) has a version. If versions of two pages on different
 * nodes are the same, the data of two pages are the same.
 * 1. Upon a write fault, the version of requster is resp.version (old owner) + 1
 * 2. Upon a read fault, the version of requester is the same as resp.version
 */
int ivy_kvm_dsm_page_fault(struct kvm *kvm, struct kvm_memory_slot *memslot,
		gfn_t gfn, bool is_smm, int write)
{
	// printk("ivy_page_fault return ACC_ALL for test");
	// return ACC_ALL;
	
	int ret, resp_len = 0;
	struct kvm_dsm_memory_slot *slot;
	hfn_t vfn;
	char *page = NULL;
	struct dsm_response resp;
	int owner;

	ret = 0;
	vfn = __gfn_to_vfn_memslot(memslot, gfn);
	slot = gfn_to_hvaslot(kvm, memslot, gfn);

	if (is_fast_path(kvm, slot, vfn, write)) {
		if (write) {
			return ACC_ALL;
		}
		else {
			return ACC_EXEC_MASK | ACC_USER_MASK;
		}
	}
	/* Diagnostic event after the local fast path, under the DSM page lock. */
#ifdef CONFIG_X86
	trace_gvm_dsm_request(kvm->arch.dsm_id, gfn, write, dsm_is_initial(slot, vfn));
#endif


	BUG_ON(dsm_is_initial(slot, vfn) && dsm_get_prob_owner(slot, vfn) != 0);

	page = kmalloc(PAGE_SIZE, GFP_KERNEL);
	if (page == NULL) {
		ret = -ENOMEM;
		printk(KERN_WARNING "%s: kvm %d failed to allocate page buffer 719\n",
				__func__, kvm->arch.dsm_id);
		goto out_error;
	}
	dsm_page_fault_counter++;
	dsmpf_debug("dsm_pf_total: %llu\n",dsm_page_fault_counter);

	ktime_t handle_start,handle_end;
	s64 handle_time;
	handle_start = ktime_get();
	/*
	 * If #PF is owner write fault, then issue invalidate by itself.
	 * Or this node will be owner after #PF, it still issue invalidate by
	 * receiving copyset from old owner.
	 */
	if (write) {
		write_req_counter++;
		struct dsm_request req = {
			.req_type = DSM_REQ_WRITE,
			.requester = kvm->arch.dsm_id,
			.msg_sender = kvm->arch.dsm_id,
			.gfn = gfn,
			.is_smm = is_smm,
			.version = dsm_get_version(slot, vfn),
		};
		if (dsm_is_owner(slot, vfn)) {
			BUG_ON(dsm_get_prob_owner(slot, vfn) != kvm->arch.dsm_id);
			
			dsmpf_debug("w_inv %llu %llu %d\n",write_req_counter,gfn,kvm->arch.dsm_id);
			ret = kvm_dsm_invalidate(kvm, gfn, is_smm, slot, vfn, NULL, kvm->arch.dsm_id);
			if (ret < 0){
				dsm_debug_v("kvm invalidate error");
				goto out_error;
			}
			resp.version = dsm_get_version(slot, vfn);
			resp_len = PAGE_SIZE;

			dsm_incr_version(slot, vfn);
		}
		else {
			owner = dsm_route_owner(slot, vfn);
			if (unlikely(dsm_initial_mine(kvm, slot, vfn))) {
				dsmpf_debug("w_init %llu %llu %d\n",write_req_counter,gfn,kvm->arch.dsm_id);
				dsm_set_prob_owner(slot, vfn, kvm->arch.dsm_id);
				dsm_debug_v("kvm[%d](init 773) init owner of gfn[%llu,%d] "
						"to kvm[%d]\n", kvm->arch.dsm_id, gfn,
						is_smm, kvm->arch.dsm_id);
				dsm_change_state(slot, vfn, DSM_OWNER | DSM_MODIFIED);
				dsm_add_to_copyset(slot, vfn, kvm->arch.dsm_id);
				ret = ACC_ALL;
				goto out;
			}
			/*
			 * Ask the probOwner. The prob(ably) owner is probably true owner,
			 * or not. If not, forward the request to next probOwner until find
			 * the true owner.
			 */
			dsmpf_debug("w_fet %llu %llu %d\n",write_req_counter,gfn,kvm->arch.dsm_id);
			ktime_t fetch_start,fetch_end;
			s64 fetch_time;
			fetch_start = ktime_get();
			ret = resp_len = kvm_dsm_fetch(kvm, owner, false, &req, page,
					&resp);
			if (ret >= 0)
				ret = resp_len = dsm_expand_zero(page, ret);
			fetch_end = ktime_get();
			fetch_time = ktime_to_ns(ktime_sub(fetch_end, fetch_start));
			total_time+=fetch_time;
			dsmpf_debug("w_fet %llu cost %lld \n",write_req_counter,fetch_time);
			if (ret < 0){
				dsm_debug_v("kvm fetch error");
				goto out_error;
			}
			ret = kvm_dsm_invalidate(kvm, gfn, is_smm, slot, vfn,
					&resp.inv_copyset, owner);
			if (ret < 0) {
				dsm_debug_v("kvm invalidate error");
				goto out_error;
			}

			dsm_set_version(slot, vfn, resp.version + 1);
		}

		dsm_clear_copyset(slot, vfn);
		dsm_add_to_copyset(slot, vfn, kvm->arch.dsm_id);

		dsm_decode_diff(page, resp_len, memslot, gfn);

		if (!dsm_is_owner(slot, vfn) && resp_len > 0) {
			ret = dsm_write_page(kvm, memslot, gfn, page, 0, PAGE_SIZE);
			if (ret < 0) {
				dsm_debug_v("kvm write guest page error");
				goto out_error;
			}
		}
// printk("ivy_page_fault 790 test hvaslot, %llx",gfn_to_hvaslot(kvm, memslot, gfn)->base_vfn);
		dsm_set_prob_owner(slot, vfn, kvm->arch.dsm_id);
		dsm_debug_v("kvm[%d](page_fault_handle 818) changed owner of gfn[%llu,%d] "
						"to kvm[%d]\n", kvm->arch.dsm_id, gfn,
						is_smm, kvm->arch.dsm_id);
		dsm_change_state(slot, vfn, DSM_OWNER | DSM_MODIFIED);
		ret = ACC_ALL;
	} else {
		read_req_counter++;
		struct dsm_request req = {
			.req_type = DSM_REQ_READ,
			.requester = kvm->arch.dsm_id,
			.msg_sender = kvm->arch.dsm_id,
			.gfn = gfn,
			.is_smm = is_smm,
			.version = dsm_get_version(slot, vfn),
		};
		owner = dsm_route_owner(slot, vfn);
		/*
		 * If I'm the owner, then I would have already been in Shared or
		 * Modified state.
		 */
		BUG_ON(dsm_is_owner(slot, vfn));
		if (unlikely(dsm_initial_mine(kvm, slot, vfn))) {
			dsmpf_debug("r_inv %llu %llu %d\n",read_req_counter,gfn,kvm->arch.dsm_id);
			dsm_set_prob_owner(slot, vfn, kvm->arch.dsm_id);
			dsm_debug_v("kvm[%d](init 841) init owner of gfn[%llu,%d] "
						"to kvm[%d]\n", kvm->arch.dsm_id, gfn,
						is_smm, kvm->arch.dsm_id);
			dsm_change_state(slot, vfn, DSM_OWNER | DSM_SHARED);
			dsm_add_to_copyset(slot, vfn, kvm->arch.dsm_id);
			ret = ACC_EXEC_MASK | ACC_USER_MASK;
			goto out;
		}
		/* Ask the probOwner */
		dsmpf_debug("r_fet %llu %llu %d\n",read_req_counter,gfn,kvm->arch.dsm_id);
		ktime_t fetch_start,fetch_end;
		s64 fetch_time;
		fetch_start = ktime_get();
		ret = resp_len = kvm_dsm_fetch(kvm, owner, false, &req, page, &resp);
		if (ret >= 0)
			ret = resp_len = dsm_expand_zero(page, ret);
		fetch_end = ktime_get();
		fetch_time = ktime_to_ns(ktime_sub(fetch_end, fetch_start));
		total_time+=fetch_time;
		dsmpf_debug("r_fet %llu cost %lld \n",read_req_counter,fetch_time);
		if (ret < 0){
			dsm_debug_v("kvm fetch error");
			goto out_error;
		}
		dsm_set_version(slot, vfn, resp.version);
		memcpy(dsm_get_copyset(slot, vfn), &resp.inv_copyset, sizeof(copyset_t));
		dsm_add_to_copyset(slot, vfn, kvm->arch.dsm_id);

		dsm_decode_diff(page, resp_len, memslot, gfn);
		ret = dsm_write_page(kvm, memslot, gfn, page, 0, PAGE_SIZE);
		if (ret < 0){
			dsm_debug_v("kvm write guest page error");
			goto out_error;
		}
		dsm_set_prob_owner(slot, vfn, kvm->arch.dsm_id);
		dsm_debug_v("kvm[%d](after __kvm_write_guest_page) change owner of gfn[%llu,%d] "
						"to kvm[%d]\n", kvm->arch.dsm_id, gfn,
						is_smm, kvm->arch.dsm_id);
		/*
		 * The node becomes owner after read fault because of data locality,
		 * i.e. a write fault may occur soon. It's not designed to avoid annoying
		 * bugs, right? See comments of dsm_handle_read_req.
		 */
		dsm_change_state(slot, vfn, DSM_OWNER | DSM_SHARED);
		ret = ACC_EXEC_MASK | ACC_USER_MASK;
	}

out:
	handle_end = ktime_get();
	handle_time = ktime_to_ns(ktime_sub(handle_end,handle_start));
	

	dsmpf_debug("handle cost: %lld \n",handle_time);
	dsmpf_debug("avg cost: %lld \n",total_time/dsm_page_fault_counter);
	kvm_dsm_pf_trace(kvm, slot, vfn, write, resp_len);
	kfree(page);
	
	return ret;

out_error:
	dump_stack();
	printk(KERN_ERR "kvm-dsm: node-%d failed to handle page fault on gfn[%llu,%d], "
			"error: %d\n", kvm->arch.dsm_id, gfn, is_smm, ret);
	kfree(page);
	return ret;
}