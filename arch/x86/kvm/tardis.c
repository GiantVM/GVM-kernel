/*
 * Support KVM software distributed memory (Tardis Protocol)
 *
 * This feature allows us to run multiple KVM instances on different machines
 * sharing the same address space.
 *
 * Authors:
 *   Zhang Jin <437629012@qq.com>
 *
 * This work is licensed under the terms of the GNU GPL, version 2.  See
 * the COPYING file in the top-level directory.
 */

/*
 * Yu, X., & Devadas, S. (2015, October). Tardis: Time traveling coherence
 * algorithm for distributed shared memory. In 2015 International Conference on
 * Parallel Architecture and Compilation (PACT) (pp. 227-240). IEEE.
 */

/*
 * Tardis allows S S ... M ... S I I, disallows S ... M M ... S I I.
 */
#include <linux/kvm_host.h>
#include <linux/kvm.h>
#include <linux/timer.h>
#include <linux/vmalloc.h>
#include <linux/sort.h>
#include "dsm-util.h"
#include "tardis.h"
#include "mmu.h"

#include <linux/kthread.h>
#include <linux/mmu_context.h>

#define TARDIS_LEASE 10
#define TARDIS_LEASE_TIMEOUT (HZ/100) /* in jiffies */

enum kvm_dsm_request_type {
	DSM_REQ_READ, /* SH_REQ */
	DSM_REQ_WRITE, /* EX_REQ */
	DSM_REQ_RENEWAL, /* RENEW_REQ */
};
static char* req_desc[3] = {"READ", "WRITE", "RENEWAL"};

struct page_info {
	gfn_t gfn;
	bool is_smm : 1;

	timestamp_t wts;
};

struct page_info_resp {
	/* Index in req.pages, -1 if not owned. */
	bool valid : 1;
	bool aborted : 1;
	unsigned length : 13;
	int pages_offset;
	/* idx in the original broadcasting request */
	unsigned short idx;

	timestamp_t wts;
	timestamp_t rts;
};

struct dsm_request {
	unsigned char req_type : 2;
	timestamp_t pts;
	unsigned char requester : 5;
	unsigned char msg_sender : 5;

	union {
		/* READ/WRITE */
		struct {
			gfn_t gfn;
			bool is_smm : 1;

			timestamp_t wts;
		};
		/* RENEWAL */
		struct {
			int n;
			struct page_info pages[];
		};
	};
};

struct dsm_response {
	union {
		/* READ/WRITE */
		struct {
			timestamp_t wts;
			timestamp_t rts;
			unsigned char owner : 5;
			bool aborted : 1;
		};
		/* RENEWAL */
		struct {
			int n;
			struct page_info_resp pages[];
		};
	};
};

struct dsm_state {
	timestamp_t wts : 32;
	/* rts-wts */
	timestamp_t rts_wts : 16;
	/* DSM_MAX_INSTANCES=16 */
	unsigned owner : 5;
	/* INITIAL, INVLAID, SHARED, MODIFIED */
	unsigned state : 2;
	/* Similar to transaction number in OCC */
	unsigned state_version : 9;
};
/*
 * The expiration entry should contains no pointers. gfn is enough to retrieve
 * all necessary data structures (kvm_memory_slot and kvm_dsm_memslot).
 */
struct expiration_entry {
	struct list_head link;
	gfn_t gfn;
	bool is_smm;
};

/* Lock is necessary. The caller should change ds->state_version to indicate a
 * potential data race. */
static inline void dsm_set_dsm_state(struct kvm_dsm_memory_slot *slot,
		hfn_t vfn, const struct dsm_state *ds)
{
	const uint64_t *ds64 = (const uint64_t*)ds;
	atomic64_set(&slot->vfn_dsm_state[vfn - slot->base_vfn].state, *ds64);
}

/* Lock is uncessary. */
static inline void dsm_get_dsm_state(struct kvm_dsm_memory_slot *slot,
		hfn_t vfn, struct dsm_state *ds)
{
	uint64_t *ds64 = (uint64_t*)ds;
	*ds64 = atomic64_read(&slot->vfn_dsm_state[vfn - slot->base_vfn].state);
}

static inline timestamp_t dsm_get_wts(const struct dsm_state *ds)
{
	BUILD_BUG_ON(sizeof(struct dsm_state) != sizeof(uint64_t));
	return ds->wts;
}

static inline timestamp_t dsm_get_rts(const struct dsm_state *ds)
{
	return ds->wts + ds->rts_wts;
}

static inline int dsm_get_prob_owner(const struct dsm_state *ds)
{
	return ds->owner;
}

static inline bool dsm_is_initial(const struct dsm_state *ds)
{
	return ds->state == DSM_INITIAL;
}

static inline bool dsm_is_modified(const struct dsm_state *ds)
{
	return ds->state == DSM_MODIFIED;
}

static inline bool dsm_is_readable(const struct dsm_state *ds)
{
	return ds->state == DSM_MODIFIED || ds->state == DSM_SHARED;
}

static inline bool dsm_is_owner(struct kvm *kvm, const struct dsm_state *ds)
{
	return ds->owner == kvm->arch.dsm_id;
}

static inline uint16_t dsm_get_state_version(const struct dsm_state *ds)
{
	return ds->state_version;
}

static inline timestamp_t dsm_get_pts(struct kvm *kvm)
{
	return atomic_read(&kvm->arch.pts);
}

/* pts can only be monotonically increased. */
static void inline dsm_set_pts(struct kvm *kvm, timestamp_t pts)
{
	do {
		timestamp_t old = atomic_read(&kvm->arch.pts);
		if (pts > old) {
			if (atomic_cmpxchg(&kvm->arch.pts, old, pts) == old) {
				break;
			}
		}
		else {
			break;
		}
	} while (true);
}

static int kvm_dsm_fetch(struct kvm *kvm, uint16_t dest_id, bool from_server,
		const struct dsm_request *req, void *data, struct dsm_response *resp)
{
	kconnection_t **conn_sock;
	int ret;
	int length;
#ifdef KVM_DSM_DEBUG
	int retry_cnt = 0;
#endif
	tx_add_t tx_add = {
		.txid = generate_txid(kvm, dest_id),
	};

	if (kvm->arch.dsm_stopped)
		return -EINVAL;

	if (dest_id == kvm->arch.dsm_id) {
		printk("%s: kvm[%d] gfn 0x%llx type %s\n", __func__, kvm->arch.dsm_id,
				req->gfn, req_desc[req->req_type]);
		BUG();
	}
	if (!from_server)
		conn_sock = &kvm->arch.dsm_conn_socks[dest_id];
	else {
		conn_sock = &kvm->arch.dsm_conn_socks[DSM_MAX_INSTANCES + dest_id];
	}

	if (*conn_sock == NULL) {
		ret = kvm_dsm_connect(kvm, dest_id, conn_sock);
		if (ret < 0) {
			return ret;
		}
	}

	if (req->req_type == DSM_REQ_READ) {
		dsm_debug_v("kvm[%d] sent request[0x%x] to kvm[%d] req_type[%s] "
				"gfn[%llu,%d] pts %d wts %d\n",
				kvm->arch.dsm_id, tx_add.txid, dest_id,
				req_desc[req->req_type], req->gfn, req->is_smm, req->pts,
				req->wts);
	}
	else {
		dsm_debug_v("kvm[%d] sent request[0x%x] to kvm[%d] req_type[%s] "
				"gfn[%llu,%d] wts %d\n",
				kvm->arch.dsm_id, tx_add.txid, dest_id,
				req_desc[req->req_type], req->gfn, req->is_smm, req->wts);
	}

	if (req->req_type == DSM_REQ_RENEWAL) {
		length = sizeof(struct dsm_request) + req->n * sizeof(struct
				page_info);
	}
	else {
		length = sizeof(struct dsm_request);
	}
	ret = kvm->arch.dsm_network_ops->send(*conn_sock, (const char *)req, length, 0, &tx_add);
	if (ret < 0)
		goto done;

#ifdef KVM_DSM_DEBUG
retry:
	ret = kvm->arch.dsm_network_ops->receive(*conn_sock, data, SOCK_NONBLOCK, &tx_add);
	if (ret == -EAGAIN) {
		retry_cnt++;
		usleep_range(10, 10);
		if (retry_cnt >= 1000) {
			char comm[TASK_COMM_LEN];
			get_task_comm(comm, current);
			printk(KERN_ERR "%s: kvm[%d->%d] waiting timeout task %s DEADLOCK on "
					"gfn 0x%llx caller %pf\n",
				__func__, kvm->arch.dsm_id, dest_id, comm, req->gfn,
				__builtin_return_address(0));
			retry_cnt = 0;
		}
		goto retry;
	}
#else
	ret = kvm->arch.dsm_network_ops->receive(*conn_sock, data, 0, &tx_add);
#endif
	if (ret < 0)
		goto done;
	resp->wts = tx_add.wts;
	resp->rts = tx_add.rts;
	resp->owner = tx_add.owner;
	resp->aborted = tx_add.aborted;

done:
	return ret;
}

static int add_to_expiration_list(struct kvm *kvm, struct kvm_memory_slot *
		memslot, gfn_t gfn, bool is_smm)
{
	struct expiration_entry *ee;

	ee = kmalloc(sizeof(struct expiration_entry), GFP_KERNEL);
	if (ee == NULL) {
		return -ENOMEM;
	}

	ee->gfn = gfn;
	ee->is_smm = is_smm;

	spin_lock(&kvm->arch.expiration_list_writer_lock);
	list_add_tail_rcu(&ee->link, &kvm->arch.expiration_list);
	spin_unlock(&kvm->arch.expiration_list_writer_lock);

	return 0;
}

static int delete_from_expiration_list(struct kvm *kvm, struct
		kvm_memory_slot *memslot, gfn_t gfn)
{
	struct expiration_entry *ee;

	spin_lock(&kvm->arch.expiration_list_writer_lock);
	list_for_each_entry(ee, &kvm->arch.expiration_list, link) {
		if (ee->gfn == gfn) {
			list_del_rcu(&ee->link);
			spin_unlock(&kvm->arch.expiration_list_writer_lock);
			synchronize_srcu(&kvm->arch.expiration_list_srcu);
			kfree(ee);
			return 0;
		}
	}
	spin_unlock(&kvm->arch.expiration_list_writer_lock);
	return -ENOENT;
}

static void renew_expiration_timer(unsigned long ptr);

/* do not need to hold the lock */
static inline bool is_expired(struct kvm *kvm, const struct dsm_state *ds,
		timestamp_t pts)
{
	timestamp_t rts = dsm_get_rts(ds);
	return likely(dsm_is_readable(ds) && !dsm_is_modified(ds)
		&& !dsm_is_owner(kvm, ds) && rts < pts);
}

#define MAX_EXPIRED_PAGES 4096
/*
 * The index is the same as req->pages. The one is local, while req is sent to
 * the remote side.
 */
struct tx_page_info {
	uint16_t state_version;
};

/* Remeber to free req after construction. */
/* @return number of non-owner shared pages */
static int construct_batch_request(struct kvm *kvm, struct dsm_request **req, struct
		tx_page_info *tpi, timestamp_t pts)
{
	struct dsm_state ds;
	struct expiration_entry *ee, *tmp_ee;
	struct list_head expired_list;
	struct kvm_memory_slot *memslot;
	struct kvm_dsm_memory_slot *slot;
	hfn_t vfn;
	int idx;
	int i;
	int n = 0;
	int ret = 0;

	INIT_LIST_HEAD(&expired_list);

	/* Retrieve all expired pages. This code snippet is protected by SRCU reader
	 * side. */
	idx = srcu_read_lock(&kvm->arch.expiration_list_srcu);
	list_for_each_entry_rcu(ee, &kvm->arch.expiration_list, link) {
		memslot = gfn_to_memslot(kvm, ee->gfn);
		if (!memslot) {
			BUG();
		}
		vfn = __gfn_to_vfn_memslot(memslot, ee->gfn);
		slot = gfn_to_hvaslot(kvm, memslot, ee->gfn);

		dsm_get_dsm_state(slot, vfn, &ds);
		BUG_ON(dsm_is_modified(&ds) || dsm_is_owner(kvm, &ds));

		ret++;

		/* Expire! */
		/* A sanity check. No need to lock. */
		if (is_expired(kvm, &ds, pts)) {
			tmp_ee = kmalloc(sizeof(struct expiration_entry), GFP_KERNEL);
			if (!tmp_ee) {
				ret = -ENOMEM;
				goto out_error;
			}
			tmp_ee->gfn = ee->gfn;
			tmp_ee->is_smm = ee->is_smm;
			n++;
			list_add_tail(&tmp_ee->link, &expired_list);
		}
	}
	srcu_read_unlock(&kvm->arch.expiration_list_srcu, idx);

	/* Construct the batch request */
	(*req) = vmalloc(sizeof(struct dsm_request) + n * sizeof(struct page_info));
	if (!(*req)) {
		ret = -ENOMEM;
		goto out_error;
	}
	(*req)->req_type = DSM_REQ_RENEWAL;
	(*req)->pts = pts;
	(*req)->requester = kvm->arch.dsm_id;
	(*req)->msg_sender = kvm->arch.dsm_id;
	(*req)->n = n;

	i = 0;
	list_for_each_entry(ee, &expired_list, link) {
		memslot = gfn_to_memslot(kvm, ee->gfn);
		BUG_ON(!memslot); /* memslots have been protected by kvm->srcu */
		vfn = __gfn_to_vfn_memslot(memslot, ee->gfn);
		slot = gfn_to_hvaslot(kvm, memslot, ee->gfn);

		dsm_get_dsm_state(slot, vfn, &ds);

		BUG_ON(i >= MAX_EXPIRED_PAGES);
		(*req)->pages[i].gfn = ee->gfn;
		(*req)->pages[i].is_smm = ee->is_smm;
		(*req)->pages[i].wts = dsm_get_wts(&ds);
		tpi[i].state_version = dsm_get_state_version(&ds);
		i++;
	}
	BUG_ON(i != n);

out_error:
	while (!list_empty(&expired_list)) {
		tmp_ee = (struct expiration_entry *)expired_list.next;
		list_del(&tmp_ee->link);
		kfree(tmp_ee);
	}

	return ret;
}

static int sc_cmp(const void *a, const void *b)
{
	const struct page_info_resp *r1 = a;
	const struct page_info_resp *r2 = b;

	return r1->wts - r2->wts;
}

/*
 * The write must be committed with the same order on all the nodes.
 * Specifically, the order is determined by pts. When fetching a page from the
 * remote side, its wts is the timestamp.
 */
static void sort_resp_by_sc(struct dsm_response *resp)
{
	sort(resp->pages, resp->n, sizeof(struct page_info_resp), sc_cmp, NULL);
}

static int dispose_renewal_response(struct kvm *kvm, const struct dsm_request *req,
		char *pages, struct dsm_response *resp,
		const struct tx_page_info *tpi, int dest_id, timestamp_t pts)
{
	struct dsm_state ds;
	int ret = 0;
	int i;
	struct kvm_memory_slot *memslot;
	struct kvm_dsm_memory_slot *slot;
	hfn_t vfn;
	int updated = 0;

	BUG_ON(req->n != resp->n);

	sort_resp_by_sc(resp);

	for (i = 0; i < resp->n; i++) {
		if (!resp->pages[i].valid) {
			continue;
		}
		memslot = gfn_to_memslot(kvm, req->pages[resp->pages[i].idx].gfn);
		if (!memslot) {
			continue;
		}
		vfn = __gfn_to_vfn_memslot(memslot, req->pages[resp->pages[i].idx].gfn);
		slot = gfn_to_hvaslot(kvm, memslot, req->pages[resp->pages[i].idx].gfn);

		/*
		 *   #PF on P2        (fetching P1)
		 * kvmX-vcpuX1 (P2) --------------------> kvmY-server
		 *       ^                                    |
		 *       |                                    |
		 *       |                     (fetching P1)  |
		 *       | (P2 lock)                          |
		 *       |                                    |
		 *       |                                    V
		 * kvmX-server                           kvmZ-server
		 *       ^                                    |
		 *       |                                    |
		 *       |                      (P1 lock)     |
		 *       | (fetching P2)                      |
		 *       |                                    |
		 *       |             (fetching P2)          V
		 *  kvmY-server    <--------------------kvmZ-vcpuZ1 (P1)
		 *                                        #PF on P1
		 *
		 * This DEADLOCK is similar to the one above, the incorrect order of
		 * acquring multiple locks. Still there's a trick to solve it. There're
		 * two methods to update a expired page. One is synchronized, the
		 * trapping vCPU thread volunteers to fetch newest pages from remote
		 * owners. Another is asynchronized, the trapping vCPU thread simply
		 * sets EPT as INVALID, so other vCPU (may be the same one) touching
		 * it the next time should fetch the page by itself. It's believed that
		 * synchronized method can make use of concurrency of RDMA or other
		 * benefits. However, the pure asynchronized method has unknown bugs.
		 *
		 * The trick is to apply asynchorized method if potiential DEADLOCK is
		 * detected by kvmX-server cannot acquire P2 lock for a while. If it
		 * happens, the kvmX-server aborts the transaction and finally notifies
		 * kvmZ-vcpuZ1. vcpuZ1 invalids EPTE and continues.
		 */
		if (resp->pages[i].aborted || resp->pages[i].wts > pts) {
retry1:
			if (dsm_trylock(kvm, slot, vfn) == -EAGAIN) {
				dsm_get_dsm_state(slot, vfn, &ds);
				if (!is_expired(kvm, &ds, pts)) {
					continue;
				}
				else {
					goto retry1;
				}
			}

			dsm_get_dsm_state(slot, vfn, &ds);

			if (tpi[resp->pages[i].idx].state_version != dsm_get_state_version(&ds) ||
					dest_id == kvm->arch.dsm_id || dsm_is_owner(kvm, &ds)) {
				dsm_unlock(kvm, slot, vfn);
				continue;
			}

			updated++;
			ds.state = DSM_INVALID;
			kvm_dsm_apply_access_right(kvm, slot, vfn, DSM_INVALID);
			ds.owner = dest_id;

			ret = delete_from_expiration_list(kvm, memslot,
					req->pages[resp->pages[i].idx].gfn);

			ds.state_version++;
			dsm_set_dsm_state(slot, vfn, &ds);
			dsm_unlock(kvm, slot, vfn);

			continue;
		}

		dsm_debug_v("kvm[%d](UE) gfn[%llu] vfn[%llu] expired. Latest page "
				"from kvm[%d] wts %d rts %d type %s\n", kvm->arch.dsm_id,
				req->pages[resp->pages[i].idx].gfn, vfn, dest_id,
				resp->pages[i].wts, resp->pages[i].rts,
				resp->pages[i].length == 0 ? "RENEW_REP" :
				"UPGRADE_REP");
		/*
		 * DEADLOCK pattern:
		 * vCPU 0: acquired lock p0 (#PF) , try lock p1 (renew_expiration)
		 * vCPU 1: acquired lock p1 (#PF) , try lock p0 (renew_expiration)
		 *
		 * Generally speaking, such concurrency control invovling multiple locks
		 * must be assigned a determined order of acquiring the locks, like 2PL
		 * in database systems. But here's a trick, once the rts of p1 has been
		 * updated by vCPU 1 #PF handler, there is no need to manipulate p1 in
		 * renew_expiration. Thus if renew_expiration cannot acquire the lock
		 * for a while, it can just check whether the page has been updated. If
		 * so, the page update can be ignored.
		 */
retry2:
		if (dsm_trylock(kvm, slot, vfn) == -EAGAIN) {
			dsm_get_dsm_state(slot, vfn, &ds);
			/* Oops! Someone has updated this page. */
			if (!is_expired(kvm, &ds, pts) || tpi[i].state_version !=
					dsm_get_state_version(&ds)) {
				continue;
			}
			else {
				goto retry2;
			}
		}

		dsm_get_dsm_state(slot, vfn, &ds);

		if (tpi[resp->pages[i].idx].state_version != dsm_get_state_version(&ds)
				|| dsm_is_owner(kvm, &ds)) {
			dsm_unlock(kvm, slot, vfn);
			continue;
		}

		if (resp->pages[i].length != 0) {
			/* UPDATE_REP */
			/* kthread has no mm */
			kvm_dsm_apply_access_right(kvm, slot, vfn, DSM_INVALID);
			if (current->mm == NULL) {
				ret = kvm_write_guest_page_nonlocal(kvm, memslot,
						req->pages[resp->pages[i].idx].gfn, pages +
						resp->pages[i].pages_offset,
						0, PAGE_SIZE);
			}
			/* Normal QEMU thread. */
			else {
				ret = __kvm_write_guest_page(kvm,memslot,
						req->pages[resp->pages[i].idx].gfn, pages
						+ resp->pages[i].pages_offset, 0, PAGE_SIZE);
			}
			if (ret < 0) {
				dsm_unlock(kvm, slot, vfn);
				goto out_error;
			}
			ds.wts = resp->pages[i].wts;
			ds.rts_wts = resp->pages[i].rts - resp->pages[i].wts;

			updated++;
		}
		else {
			/*
			 * RENEW_REP
			 * Nothing to do but update the lease.
			 */
			ds.wts = resp->pages[i].wts;
			ds.rts_wts = resp->pages[i].rts - resp->pages[i].wts;
		}
		ds.owner = dest_id;

		ds.state_version++;
		dsm_set_dsm_state(slot, vfn, &ds);

		//dsm_set_pts(kvm, max(dsm_get_pts(kvm), resp->pages[i].wts));
		dsm_unlock(kvm, slot, vfn);
	}

	ret = updated;
out_error:
	return ret;
}

static int renew_expiration(struct kvm *kvm, timestamp_t pts)
{
	int ret = 0, i;
	struct tx_page_info *tpi = NULL;
	/* pages[i]: respond pages of i-th node. */
	char *buffers[DSM_MAX_INSTANCES] = { NULL };
	struct dsm_request *req = NULL;
	int resp_len;
	int all, updated = 0;

	tpi = vmalloc(MAX_EXPIRED_PAGES * sizeof(struct tx_page_info));
	if (!tpi) {
		ret = -ENOMEM;
		goto out_error;
	}

	all = construct_batch_request(kvm, &req, tpi, pts);
	if (all < 0) {
		ret = all;
		goto out_error;
	}

	if (req->n == 0) {
		ret = 0;
		goto out_error;
	}

	resp_len = sizeof(struct dsm_response) + sizeof(struct
						page_info_resp) * req->n;

	/* Broadcast the requests. */
	for (i = 0; i < kvm->arch.cluster_iplist_len; i++) {
		struct dsm_response pseudo_resp;
		if (i != kvm->arch.dsm_id) {
			buffers[i] = vmalloc(resp_len + PAGE_SIZE * req->n);
			if (!buffers[i]) {
				ret = -ENOMEM;
				goto out_error;
			}
			ret = kvm_dsm_fetch(kvm, i, false, req, buffers[i], &pseudo_resp);
			if (ret < 0) {
				goto out_error;
			}
		}
	}

	/* Extract the responses information. */
	for (i = 0; i < kvm->arch.cluster_iplist_len; i++) {
		if (buffers[i]) {
			updated = dispose_renewal_response(kvm, req, buffers[i] + resp_len,
					(struct dsm_response *)buffers[i], tpi, i, pts);
			if (updated < 0) {
				ret = updated;
				goto out_error;
			}
		}
	}

	printk("%s: kvm[%d] pts %d all %d expired %d updated %d\n",
			__func__, kvm->arch.dsm_id, pts, all, req->n, updated);
out_error:
	/* Renew expiration timer's timeout. */
	if (unlikely(kvm->arch.expiration_timer.function == NULL)) {
		kvm->arch.expiration_timer.function = renew_expiration_timer;
		kvm->arch.expiration_timer.data = (unsigned long)kvm;
		kvm->arch.expiration_timer.expires = jiffies + TARDIS_LEASE_TIMEOUT;
		add_timer(&kvm->arch.expiration_timer);
	}
	else {
		mod_timer(&kvm->arch.expiration_timer, jiffies + TARDIS_LEASE_TIMEOUT);
	}

	for (i = 0; i < DSM_MAX_INSTANCES; i++) {
		vfree(buffers[i]);
	}
	vfree(req);
	vfree(tpi);
	return ret;
}

static int __renew_expiration_timer(void *data)
{
	struct kvm *kvm = (struct kvm *)data;
	timestamp_t pts;
	int ret = 0;

	while (true) {
		ret = wait_for_completion_timeout(&kvm->arch.expiration_alarm_clock,
				10);
		if (kvm->arch.dsm_stopped) {
			ret = 0;
			break;
		}
		if (ret == 0 && !kthread_should_stop()) {
			continue;
		}
		if (kthread_should_stop()) {
			ret = 0;
			break;
		}

		pts = dsm_get_pts(kvm);
		pts += TARDIS_LEASE * 2;
		dsm_set_pts(kvm, pts);

		dsm_debug_v("kvm[%d] increase pts to %d\n", kvm->arch.dsm_id, pts);

		ret = renew_expiration(kvm, pts);
		if (ret < 0) {
			printk(KERN_ERR "%s: renew_expiration failed with %d\n", __func__,
					ret);
			goto out_error;
		}

	}

out_error:
	return ret;
}

static void renew_expiration_timer(unsigned long ptr)
{
	struct kvm *kvm = (struct kvm *)ptr;

	complete(&kvm->arch.expiration_alarm_clock);
}

int tardis_kvm_dsm_init(struct kvm *kvm)
{
	init_timer(&kvm->arch.expiration_timer);
	init_completion(&kvm->arch.expiration_alarm_clock);
	init_srcu_struct(&kvm->arch.expiration_list_srcu);
	spin_lock_init(&kvm->arch.expiration_list_writer_lock);
	INIT_LIST_HEAD(&kvm->arch.expiration_list);
	atomic_set(&kvm->arch.pts, 0);

	kvm->arch.expiration_timer_thread = kthread_run(__renew_expiration_timer,
			(void*)kvm, "expire_timer/%d", kvm->arch.dsm_id);
	if (IS_ERR(kvm->arch.expiration_timer_thread)) {
		return PTR_ERR(kvm->arch.expiration_timer_thread);
	}

	return 0;
}

int tardis_kvm_dsm_page_fault(struct kvm *kvm, struct kvm_memory_slot *memslot,
		gfn_t gfn, bool is_smm, int write)
{
	struct dsm_state ds;
	int ret = 0, resp_len = 0;
	struct kvm_dsm_memory_slot *slot;
	hfn_t vfn;
	char *page = NULL;
	struct dsm_response resp;
	int owner;
	bool is_owner = false, is_readable = false;
	timestamp_t pts;

	timestamp_t wts, rts;

	BUILD_BUG_ON(sizeof(timestamp_t) != sizeof(kvm->arch.pts));

	vfn = __gfn_to_vfn_memslot(memslot, gfn);
	slot = gfn_to_hvaslot(kvm, memslot, gfn);

	dsm_get_dsm_state(slot, vfn, &ds);
	is_readable = dsm_is_readable(&ds);
	wts = dsm_get_wts(&ds);
	rts = dsm_get_rts(&ds);

	/* Rebuild the dropped spte */
	if (write && dsm_is_modified(&ds))
		return ACC_ALL;
	if (!write && dsm_is_readable(&ds))
		return ACC_EXEC_MASK | ACC_USER_MASK;

	BUG_ON(dsm_is_initial(&ds) && dsm_get_prob_owner(&ds) != 0);

	page = kmalloc(PAGE_SIZE, GFP_KERNEL);
	if (page == NULL) {
		ret = -ENOMEM;
		goto out_error;
	}

	if (write) {
		struct dsm_request req = {
			.req_type = DSM_REQ_WRITE,
			.requester = kvm->arch.dsm_id,
			.msg_sender = kvm->arch.dsm_id,
			.gfn = gfn,
			.is_smm = is_smm,
			.wts = wts,
		};
		if (dsm_is_initial(&ds) && kvm->arch.dsm_id == 0) {
			pts = dsm_get_pts(kvm);
			pts = pts > 1 ? pts : 1;
			dsm_set_pts(kvm, pts);

			ds.wts = pts;
			ds.rts_wts = pts - pts;
			ds.owner = kvm->arch.dsm_id;
			ds.state = DSM_MODIFIED;
			ds.state_version++;
			dsm_set_dsm_state(slot, vfn, &ds);
		}
		else if ((is_owner = dsm_is_owner(kvm, &ds))) {
			pts = max(dsm_get_pts(kvm), rts + 1);
			dsm_set_pts(kvm, pts);

			ds.wts = pts;
			ds.rts_wts = pts - pts;
			ds.owner = kvm->arch.dsm_id;
			ds.state = DSM_MODIFIED;
			ds.state_version++;
			dsm_set_dsm_state(slot, vfn, &ds);
		}
		else {
			owner = dsm_get_prob_owner(&ds);

			ret = resp_len = kvm_dsm_fetch(kvm, owner, false, &req, page,
					&resp);
			if (ret < 0)
				goto out_error;

			/*
			 * Commit 15400879877e5cc5aaa876879490b0b65565aa1d assumes when a
			 * #PF handler on p1 cannot acquire the lock p2, another vCPU
			 * definitely traps on p2 and soon updates p2's lease, leaves #PF on
			 * p1 uncessary to update p2. But what if #PF on p2 cannot make
			 * progress (and thus doesn't release the lock)? Checkout the
			 * following DEADLOCK scenerio:
			 *
			 *   #PF on P2          (lock P1)
			 * kvmX-vcpuX1 (P2) --------------------> kvmX-vcpuX2 (P1)
			 *       ^                                    |
			 *       |                                    |
			 *       |                     (fetching P1)  |
			 *       | (P2 lock)                          |
			 *       |                                    |
			 *       |                                    V
			 * kvmX-server                           kvmY-server
			 *       ^                                    |
			 *       |                                    |
			 *       |                      (P1 lock)     |
			 *       | (fetching P2)                      |
			 *       |                                    |
			 *       |              (lock P2)             V
			 *  kvmY-vcpuY2 (P1)<-------------------- kvmY-vcpuY1 (P1)
			 *                                        #PF on P1
			 *
			 * So aborts should be everywhere. Any transactions waiting for the
			 * locks for too long should be aborted. The notified vCPUs thus
			 * release the lock and retries. This gives the change to other's
			 * renew_expiration to make progress.
			 */
			if (resp.aborted) {
				ret = -EAGAIN;
				goto out_error;
			}

			pts = max(dsm_get_pts(kvm), resp.rts + 1);
			dsm_set_pts(kvm, pts);

			ds.wts = pts;
			ds.rts_wts = pts - pts;
			ds.owner = kvm->arch.dsm_id;
			ds.state = DSM_MODIFIED;

			if (!is_owner && is_readable) {
				ret = delete_from_expiration_list(kvm, memslot, gfn);
				if (unlikely(ret == -ENOENT)) {
					printk(KERN_ERR "%s: kvm[%d] gfn[0x%llx] vfn[%llu] not found in expiration list\n", __func__,
							kvm->arch.dsm_id, gfn, vfn);
					BUG();
				}
			}
			ds.state_version++;
			dsm_set_dsm_state(slot, vfn, &ds);
			/* Update all expired pages */
			ret = renew_expiration(kvm, pts);
			if (ret < 0)
				goto out_error;
		}

		if (resp_len > 0) {
			ret = __kvm_write_guest_page(kvm,memslot, gfn, page, 0, PAGE_SIZE);
			if (ret < 0)
				goto out_error;
		}

		ret = ACC_ALL;
	}
	else {
		struct dsm_request req = {
			.req_type = DSM_REQ_READ,
			.requester = kvm->arch.dsm_id,
			.msg_sender = kvm->arch.dsm_id,
			.gfn = gfn,
			.is_smm = is_smm,
			.wts = wts,
			.pts = dsm_get_pts(kvm),
		};

		if (!dsm_is_initial(&ds) && dsm_is_owner(kvm, &ds)) {
			printk(KERN_ERR "%s: state %d owner %d\n", __func__, ds.state,
					ds.owner);
			BUG();
		}
		BUG_ON(dsm_is_readable(&ds) || dsm_is_modified(&ds) ||
				(!dsm_is_initial(&ds) && dsm_is_owner(kvm, &ds)));

		if (dsm_is_initial(&ds) && kvm->arch.dsm_id == 0) {
			ds.owner = kvm->arch.dsm_id;
			ds.state = DSM_SHARED;
			ds.wts = 1;
			ds.rts_wts = TARDIS_LEASE - 1;
			ds.state_version++;
			dsm_set_dsm_state(slot, vfn, &ds);
		}
		else {
			owner = dsm_get_prob_owner(&ds);

			ret = resp_len = kvm_dsm_fetch(kvm, owner, false, &req, page,
					&resp);
			if (ret < 0)
				goto out_error;

			if (resp.aborted) {
				ret = -EAGAIN;
				goto out_error;
			}

			pts = max(dsm_get_pts(kvm), resp.wts);
			dsm_set_pts(kvm, pts);
			ds.wts = resp.wts;
			ds.rts_wts = resp.rts - resp.wts;
			ds.state = DSM_SHARED;
			ds.owner = resp.owner;

			ds.state_version++;
			dsm_set_dsm_state(slot, vfn, &ds);

			/* Update all expired pages */
			ret = renew_expiration(kvm, pts);
			if (ret < 0)
				goto out_error;

			if (resp_len > 0) {
				ret = __kvm_write_guest_page(kvm,memslot, gfn, page, 0, PAGE_SIZE);
				if (ret < 0)
					goto out_error;
			}
			add_to_expiration_list(kvm, memslot, gfn, is_smm);
		}
		ret = ACC_EXEC_MASK | ACC_USER_MASK;
	}
out_error:
	kvm_dsm_pf_trace(kvm, slot, vfn, write, resp_len);
	kfree(page);
	return ret;
}

static int dsm_handle_write_req(struct kvm *kvm, kconnection_t *conn_sock,
		struct kvm_memory_slot *memslot, struct kvm_dsm_memory_slot *slot,
		const struct dsm_request *req, bool *retry, hfn_t vfn, char *page,
		tx_add_t *tx_add)
{
	struct dsm_state ds;
	int ret = 0, length = 0;
	int owner = -1;
	int retry_cnt = 0;

	bool is_owner = false;
	struct dsm_response resp;

retry:
	if (dsm_trylock(kvm, slot, vfn) == -EAGAIN) {
		retry_cnt++;
		schedule();
		if (retry_cnt > 10240) {
			tx_add->owner = kvm->arch.dsm_id;
			tx_add->aborted = true;
			ret = kvm->arch.dsm_network_ops->send(conn_sock, page, 0, 0, tx_add);
			return ret;
		}
		goto retry;
	}

	dsm_get_dsm_state(slot, vfn, &ds);

	if (dsm_is_pinned(slot, vfn) && !kvm->arch.dsm_stopped) {
		*retry = true;
		dsm_debug("kvm[%d] REQ_WRITE blocked by pinned gfn[%llu,%d], sleep then retry\n",
				kvm->arch.dsm_id, req->gfn, req->is_smm);
		goto out;
	}

	if ((is_owner = dsm_is_owner(kvm, &ds))) {
		/* I'm owner */
		timestamp_t wts;
		timestamp_t rts;

		wts = dsm_get_wts(&ds);
		rts = dsm_get_rts(&ds);
		ds.owner = req->msg_sender;
		ds.state = DSM_INVALID;
		kvm_dsm_apply_access_right(kvm, slot, vfn, DSM_INVALID);

		resp.rts = rts;
		resp.wts = wts;
		resp.owner = kvm->arch.dsm_id;
		resp.aborted = false;

		if (resp.wts != req->wts) {
			length = PAGE_SIZE;
			ret = kvm_read_guest_page_nonlocal(kvm, memslot, req->gfn, page, 0, PAGE_SIZE);
			if (ret < 0)
				goto out;
		}
		else {
			length = 0;
		}
		dsm_debug_v("kvm[%d](M1) changed owner of gfn[%llu,%d] "
				"from kvm[%d] to kvm[%d]\n", kvm->arch.dsm_id, req->gfn,
				req->is_smm, kvm->arch.dsm_id, req->msg_sender);
	}
	else if (dsm_is_initial(&ds) && kvm->arch.dsm_id == 0) {
		timestamp_t wts;
		timestamp_t rts;

		wts = dsm_get_wts(&ds);
		rts = dsm_get_rts(&ds);

		length = PAGE_SIZE;
		ret = kvm_read_guest_page_nonlocal(kvm, memslot, req->gfn, page, 0, PAGE_SIZE);
		if (ret < 0)
			goto out;
		ds.owner = req->msg_sender;
		ds.state = DSM_INVALID;

		resp.wts = 1;
		resp.rts = 0;
		resp.owner = kvm->arch.dsm_id;
		resp.aborted = false;
	}
	else {
		struct dsm_request new_req = {
			.req_type = DSM_REQ_WRITE,
			.requester = kvm->arch.dsm_id,
			.msg_sender = req->msg_sender,
			.gfn = req->gfn,
			.is_smm = req->is_smm,
		};
		owner = dsm_get_prob_owner(&ds);
		ret = length = kvm_dsm_fetch(kvm, owner, true, &new_req, page, &resp);
		if (ret < 0)
			goto out;

		if (!resp.aborted) {
			ds.owner = req->msg_sender;
		}
	}

	ds.state_version++;
	dsm_set_dsm_state(slot, vfn, &ds);

	tx_add->wts = resp.wts;
	tx_add->rts = resp.rts;
	tx_add->owner = resp.owner;
	tx_add->aborted = resp.aborted;
	ret = kvm->arch.dsm_network_ops->send(conn_sock, page, length, 0, tx_add);
	if (ret < 0)
		goto out;
	dsm_debug_v("kvm[%d] sent page[%llu,%d] to kvm[%d] length %d hash: 0x%x "
			"wts %d rts %d\n",
			kvm->arch.dsm_id, req->gfn, req->is_smm, req->requester, length,
			jhash(page, length, JHASH_INITVAL), tx_add->wts, tx_add->rts);
out:
	dsm_unlock(kvm, slot, vfn);
	return ret;
}

static int dsm_handle_read_req(struct kvm *kvm, kconnection_t *conn_sock,
		struct kvm_memory_slot *memslot, struct kvm_dsm_memory_slot *slot,
		const struct dsm_request *req, bool *retry, hfn_t vfn, char *page,
		tx_add_t *tx_add)
{
	struct dsm_state ds;
	int ret = 0, length = 0;
	int owner = -1;
	bool is_owner = false;
	struct dsm_response resp;
	int retry_cnt = 0;

retry:
	if (dsm_trylock(kvm, slot, vfn) == -EAGAIN) {
		retry_cnt++;
		schedule();
		if (retry_cnt > 10240) {
			tx_add->owner = kvm->arch.dsm_id;
			tx_add->aborted = true;
			ret = kvm->arch.dsm_network_ops->send(conn_sock, page, 0, 0, tx_add);
			return ret;
		}
		goto retry;
	}

	dsm_get_dsm_state(slot, vfn, &ds);

	if (dsm_is_pinned_read(slot, vfn) && !kvm->arch.dsm_stopped) {
		*retry = true;
		dsm_debug("kvm[%d] REQ_READ blocked by pinned gfn[%llu,%d], sleep then retry\n",
				kvm->arch.dsm_id, req->gfn, req->is_smm);
		goto out;
	}

	if ((is_owner = dsm_is_owner(kvm, &ds))) {
		timestamp_t wts;
		timestamp_t old_rts, rts;

		wts = dsm_get_wts(&ds);
		old_rts = dsm_get_rts(&ds);

		rts = max(max(old_rts, wts + TARDIS_LEASE),
					req->pts + TARDIS_LEASE);

		if (dsm_is_modified(&ds)) {
			ds.state = DSM_SHARED;
			kvm_dsm_apply_access_right(kvm, slot, vfn, DSM_SHARED);
		}

		if (wts != req->wts) {
			length = PAGE_SIZE;
			ret = kvm_read_guest_page_nonlocal(kvm, memslot, req->gfn, page, 0, PAGE_SIZE);
			if (ret < 0)
				goto out;
		}
		else {
			length = 0;
		}

		ds.wts = wts;
		ds.rts_wts = rts - wts;

		resp.wts = wts;
		resp.rts = rts;
		resp.owner = kvm->arch.dsm_id;
		resp.aborted = false;
	}
	else if (dsm_is_initial(&ds) && kvm->arch.dsm_id == 0) {
		timestamp_t wts;
		timestamp_t rts, old_rts;

		wts = dsm_get_wts(&ds);
		old_rts = dsm_get_rts(&ds);

		rts = max(max(old_rts, wts + TARDIS_LEASE),
					req->pts + TARDIS_LEASE);

		length = PAGE_SIZE;
		ret = kvm_read_guest_page_nonlocal(kvm, memslot, req->gfn, page, 0, PAGE_SIZE);
		if (ret < 0)
			goto out;

		ds.owner = kvm->arch.dsm_id;
		ds.state = DSM_SHARED;
		ds.wts = wts;
		ds.rts_wts = rts - wts;

		resp.wts = wts;
		resp.rts = rts;
		resp.owner = kvm->arch.dsm_id;
		resp.aborted = false;
	}
	else {
		struct dsm_request new_req = {
			.req_type = DSM_REQ_READ,
			.requester = kvm->arch.dsm_id,
			.msg_sender = req->msg_sender,
			.gfn = req->gfn,
			.is_smm = req->is_smm,
			.pts = req->pts,
		};
		owner = dsm_get_prob_owner(&ds);
		ret = length = kvm_dsm_fetch(kvm, owner, true, &new_req, page, &resp);
		if (ret < 0)
			goto out;

		ds.owner = resp.owner;
	}

	ds.state_version++;
	dsm_set_dsm_state(slot, vfn, &ds);

	tx_add->wts = resp.wts;
	tx_add->rts = resp.rts;
	tx_add->owner = resp.owner;
	tx_add->aborted = resp.aborted;
	ret = kvm->arch.dsm_network_ops->send(conn_sock, page, length, 0, tx_add);
	if (ret < 0)
		goto out;
	dsm_debug_v("kvm[%d] sent page[%llu,%d] to kvm[%d] length %d hash: 0x%x "
			"wts %d rts %d\n",
			kvm->arch.dsm_id, req->gfn, req->is_smm, req->requester, length,
			jhash(page, length, JHASH_INITVAL), tx_add->wts, tx_add->rts);

out:
	dsm_unlock(kvm, slot, vfn);
	return ret;
}

static int dsm_handle_renewal_req(struct kvm *kvm, kconnection_t *conn_sock,
		const struct dsm_request *req, bool *retry, tx_add_t *tx_add, int *idx)
{
	struct dsm_state ds;
	int ret = 0, length = 0;
	bool is_owner = false;
	/* |<-dsm_response->|<-pages->| */
	char *buffer = NULL;
	struct dsm_response *resp = NULL;
	int resp_len = 0;
	char *pages = NULL;
	struct kvm_memory_slot *memslot;
	struct kvm_dsm_memory_slot *slot;
	hfn_t vfn;
	int pages_offset = 0;
	int retry_cnt = 0;
	int i;

	resp_len = sizeof(struct dsm_response) + sizeof(struct page_info_resp)
			* req->n;
	buffer = vmalloc(resp_len + PAGE_SIZE * req->n);
	if (!buffer) {
		ret = -ENOMEM;
		goto out;
	}
	resp = (struct dsm_response *)buffer;
	pages = buffer + resp_len;

	resp->n = req->n;

	for (i = 0; i < req->n; i++) {
		resp->pages[i].valid = false;
retry1:
		memslot = __gfn_to_memslot(__kvm_memslots(kvm, req->pages[i].is_smm),
				req->pages[i].gfn);

		/*
		 * We should ignore private memslots since they are not really
		 * visible to guest and thus are not part of guest state that should
		 * be distributedly shared.
		 */
		if (!memslot || memslot->id >= KVM_USER_MEM_SLOTS ||
				memslot->flags & KVM_MEMSLOT_INVALID) {
			srcu_read_unlock(&kvm->srcu, *idx);
			usleep_range(1000, 1000);
			*idx = srcu_read_lock(&kvm->srcu);
			goto retry1;
		}

		vfn = __gfn_to_vfn_memslot(memslot, req->pages[i].gfn);
		slot = gfn_to_hvaslot(kvm, memslot, req->pages[i].gfn);

		retry_cnt = 0;
retry2:
		if (dsm_trylock(kvm, slot, vfn) == -EAGAIN) {
			retry_cnt++;
			schedule();
			if (retry_cnt > 10240) {
				resp->pages[i].valid = true;
				resp->pages[i].aborted = true;
				continue;
			}
			goto retry2;
		}

		if (dsm_is_pinned_read(slot, vfn) && !kvm->arch.dsm_stopped) {
			resp->pages[i].valid = true;
			resp->pages[i].aborted = true;
			dsm_unlock(kvm, slot, vfn);
			continue;
		}

		dsm_get_dsm_state(slot, vfn, &ds);

		if ((is_owner = dsm_is_owner(kvm, &ds))) {
			timestamp_t wts;
			timestamp_t rts, old_rts;


			wts = dsm_get_wts(&ds);
			old_rts = dsm_get_rts(&ds);

			rts = max(max(old_rts, wts + TARDIS_LEASE),
						req->pts + TARDIS_LEASE);

			resp->pages[i].pages_offset = pages_offset;

			if (wts != req->pages[i].wts) {
				ds.state = DSM_SHARED;
				kvm_dsm_apply_access_right(kvm, slot, vfn, DSM_SHARED);
				ret = kvm_read_guest_page_nonlocal(kvm, memslot,
						req->pages[i].gfn, pages + pages_offset, 0, PAGE_SIZE);
				if (ret < 0) {
					dsm_unlock(kvm, slot, vfn);
					goto out;
				}
				pages_offset += PAGE_SIZE;
				length = PAGE_SIZE;
			}
			else {
				BUG_ON(ds.state == DSM_MODIFIED);
				length = 0;
			}

			ds.wts = wts;
			ds.rts_wts = rts - wts;

			resp->pages[i].aborted = false;
			resp->pages[i].valid = true;
			resp->pages[i].length = length;
			resp->pages[i].wts = wts;
			resp->pages[i].rts = rts;
			resp->pages[i].idx = i;

			ds.state_version++;
			dsm_set_dsm_state(slot, vfn, &ds);
		}
		dsm_unlock(kvm, slot, vfn);
	}
	ret = kvm->arch.dsm_network_ops->send(conn_sock, buffer, resp_len + pages_offset, 0, tx_add);
out:
	vfree(buffer);
	return ret;
}

int tardis_kvm_dsm_handle_req(void *data)
{
	int ret = 0, idx;

	struct dsm_conn *conn = (struct dsm_conn *)data;
	struct kvm *kvm = conn->kvm;
	kconnection_t *conn_sock = conn->sock;

	struct kvm_memory_slot *memslot = NULL;
	struct kvm_dsm_memory_slot *slot = NULL;
	struct dsm_request *req = NULL;
	bool retry = false;
	hfn_t vfn = ~0;
	char comm[TASK_COMM_LEN];

	char *page;
	int len;

	/* Size of the maximum buffer is PAGE_SIZE */
	page = kmalloc(PAGE_SIZE, GFP_KERNEL);
	if (page == NULL)
		return -ENOMEM;

	req = kmalloc(sizeof(struct dsm_request) + sizeof(struct page_info) *
			MAX_EXPIRED_PAGES, GFP_KERNEL);
	if (req == NULL) {
		ret = -EPIPE;
		goto out;
	}

	while (1) {
		tx_add_t tx_add = {
			/* Accept any incoming requests. */
			.txid = 0xFF,
		};

		if (kthread_should_stop()) {
			ret = -EPIPE;
			goto out;
		}

		len = kvm->arch.dsm_network_ops->receive(conn_sock, (char*)req, 0, &tx_add);
		if (len != -EAGAIN && len <= 0) {
			ret = len;
			goto out;
		}

		BUG_ON(req->requester == kvm->arch.dsm_id ||
				req->msg_sender == kvm->arch.dsm_id);

retry_handle_req:
		idx = srcu_read_lock(&kvm->srcu);

		if (req->req_type != DSM_REQ_RENEWAL) {
			memslot = __gfn_to_memslot(__kvm_memslots(kvm, req->is_smm), req->gfn);
			/*
			 * We should ignore private memslots since they are not really
			 * visible to guest and thus are not part of guest state that should
			 * be distributedly shared.
			 */
			if (!memslot || memslot->id >= KVM_USER_MEM_SLOTS ||
					memslot->flags & KVM_MEMSLOT_INVALID) {
				srcu_read_unlock(&kvm->srcu, idx);
				usleep_range(1000, 1000);
				goto retry_handle_req;
			}

			vfn = __gfn_to_vfn_memslot(memslot, req->gfn);
			slot = gfn_to_hvaslot(kvm, memslot, req->gfn);
			if (!slot) {
				printk(KERN_WARNING "%s: kvm %d slot of gfn 0x%llx doesn't exist!\n",
						__func__, kvm->arch.dsm_id, req->gfn);
				srcu_read_unlock(&kvm->srcu, idx);
				schedule();
				goto retry_handle_req;
			}
		}

		dsm_debug_v("kvm[%d] received request[0x%x] from kvm[%d->%d] req_type[%s] "
				"gfn[%llu,%d] vfn[%llu] wts %d\n",
				kvm->arch.dsm_id, tx_add.txid, req->msg_sender, req->requester,
				req_desc[req->req_type], req->gfn, req->is_smm, vfn, req->wts);

		switch (req->req_type) {
		case DSM_REQ_WRITE:
			ret = dsm_handle_write_req(kvm, conn_sock, memslot, slot, req,
					&retry, vfn, page, &tx_add);
			if (ret < 0)
				goto out_unlock;
			break;

		case DSM_REQ_READ:
			ret = dsm_handle_read_req(kvm, conn_sock, memslot, slot, req,
					&retry, vfn, page, &tx_add);
			if (ret < 0)
				goto out_unlock;
			break;

		case DSM_REQ_RENEWAL:
			ret = dsm_handle_renewal_req(kvm, conn_sock, req, &retry, &tx_add,
					&idx);
			if (ret < 0)
				goto out_unlock;
			break;

		default:
			BUG();
		}

		srcu_read_unlock(&kvm->srcu, idx);

		if (retry) {
			retry = false;
			schedule();
			goto retry_handle_req;
		}
	}
out_unlock:
	srcu_read_unlock(&kvm->srcu, idx);
out:
	kfree(req);
	kfree(page);
	/* return zero since we quit voluntarily */
	if (kvm->arch.dsm_stopped) {
		ret = 0;
	}
	else {
		get_task_comm(comm, current);
		dsm_debug("kvm[%d] %s exited server loop, error %d\n",
				kvm->arch.dsm_id, comm, ret);
	}

	while (!kthread_should_stop()) {
		set_current_state(TASK_INTERRUPTIBLE);
		schedule();
	}
	return ret;
}
