/*
 * Support KVM software distributed memory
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

#include <linux/kvm_host.h>
#include <linux/kvm.h>
#include "dsm.h"
#include "mmu.h"
#include "ioapic.h"
#include "gvm-shm.h"
#include "gvm-irq.h"

#include <linux/kthread.h>
#include <linux/moduleparam.h>
#include <linux/mmu_context.h>
#include "smm.h"

#ifdef KVM_DSM_DEBUG
bool kvm_dsm_dbg_verbose = 0;
#endif

/* Sized at connection creation; changing this requires reloading KVM. */
static unsigned int dsm_conn_threads = 16;

static int dsm_conn_threads_set(const char *val, const struct kernel_param *kp)
{
	unsigned int n;
	int ret = kstrtouint(val, 0, &n);

	if (ret)
		return ret;
	if (!n || n > 256)
		return -EINVAL;
	*(unsigned int *)kp->arg = n;
	return 0;
}

static const struct kernel_param_ops dsm_conn_threads_ops = {
	.set = dsm_conn_threads_set,
	.get = param_get_uint,
};
module_param_cb(dsm_conn_threads, &dsm_conn_threads_ops, &dsm_conn_threads, 0444);
MODULE_PARM_DESC(dsm_conn_threads,
	"DSM request handlers per accepted RDMA/TCP connection (1-256, default 16; load-time only)");

static int kvm_dsm_page_fault(struct kvm *kvm, struct kvm_memory_slot *memslot,
		gfn_t gfn, bool is_smm, int write);

/*
 * The old dsm_memslots are free here rather than kvm_dsm_remove_memslot.
 */
int kvm_dsm_register_memslot_hva(struct kvm *kvm, struct kvm_memory_slot *slot,
		unsigned long npages)
{
	int ret, i;
	hfn_t base_vfn, start, end;
	struct kvm_dsm_memslots *slots = NULL, *old_slots = __kvm_hvaslots(kvm);
	struct kvm_dsm_memory_slot *old_slot;

	if (!kvm->arch.dsm_enabled || slot->id >= KVM_USER_MEM_SLOTS)
		return 0;

	slots = kvm_kvzalloc(sizeof(struct kvm_dsm_memslots));
	if (!slots)
		return -ENOMEM;
	memcpy(slots, old_slots, sizeof(struct kvm_dsm_memslots));

	base_vfn = slot->userspace_addr >> PAGE_SHIFT;
	for (i = 0; i < old_slots->used_slots; i++) {
		if (base_vfn >= old_slots->memslots[i].base_vfn)
			continue;
		if (i == 0) {
			start = base_vfn;
			end = min(base_vfn + npages, old_slots->memslots[i].base_vfn);
		} else {
			old_slot = &old_slots->memslots[i - 1];
			if (base_vfn + npages <= old_slot->base_vfn + old_slot->npages)
				continue;
			start = max(base_vfn, old_slot->base_vfn + old_slot->npages);
			end = min(base_vfn + npages, old_slots->memslots[i].base_vfn);
			if (start == end)
				continue;
		}
		ret = insert_hvaslot(slots, i, start, end - start);
		if (ret < 0)
			goto out_free;
	}

	if (old_slots->used_slots == 0) {
		start = base_vfn;
		end = base_vfn + npages;
	} else {
		old_slot = &old_slots->memslots[old_slots->used_slots - 1];
		start = max(base_vfn, old_slot->base_vfn + old_slot->npages);
		end = base_vfn + npages;
	}
	if (end > start) {
		ret = insert_hvaslot(slots, old_slots->used_slots, start, end - start);
		if (ret < 0)
			goto out_free;
	}

	rcu_assign_pointer(kvm->arch.dsm_hvaslots, slots);
	synchronize_srcu_expedited(&kvm->srcu);
	kvfree(old_slots);
	return 0;

out_free:
	kvfree(slots);
	return ret;
}

/* This should happen before the new memslot is added to kvm_memslots */
int kvm_dsm_add_memslot(struct kvm *kvm, struct kvm_memory_slot *slot,
		int as_id)
{
	// printk("kvm-dsm: add memslot %llx-%llx\n", slot->base_gfn,
			// slot->base_gfn + slot->npages);
	struct kvm_dsm_memslots *slots;
	struct kvm_dsm_memory_slot *hvaslot, *new_hvaslot;
	unsigned long npages;
	gfn_t gfn, gfn_end, gfn_iter;
	hfn_t vfn;
	int ret = 0, i, iter_idx;
	bool flag;

	if (!kvm->arch.dsm_enabled)
		return 0;

	gfn_end = slot->base_gfn + slot->npages;
	slots = __kvm_hvaslots(kvm);
	for (gfn = slot->base_gfn; gfn < gfn_end; gfn += npages) {
		flag = false;
		npages = 1;
		for (i = 0; i < slots->used_slots; i++) {
			hvaslot = &slots->memslots[i];
			iter_idx = 0;
			while (iter_idx >= 0) {
				bool is_smm;
				gfn_iter = __kvm_dsm_vfn_to_gfn(hvaslot, true, hvaslot->base_vfn,
						&is_smm, &iter_idx,NULL);
				if (!!is_smm == !!as_id && gfn_iter <= gfn && gfn_iter +
						hvaslot->npages > gfn) {
					flag = true;
					break;
				}
			}
			if (flag)
				break;
		}
		if (!flag)
			continue;
		vfn = __gfn_to_vfn_memslot(slot, gfn);
		new_hvaslot = gfn_to_hvaslot(kvm, slot, gfn);
		if (new_hvaslot == hvaslot)
			continue;
		npages = min(gfn_end - gfn, min(hvaslot->npages - (gfn - gfn_iter),
					new_hvaslot->npages - (vfn - new_hvaslot->base_vfn)));
		/* Retreive dsm state from backup in case of gfn->vfn mapping changes. */
		for (i = 0; i < npages; i++) {
			new_hvaslot->vfn_dsm_state[i + (vfn - new_hvaslot->base_vfn)].state
				= hvaslot->vfn_dsm_state[i + (gfn - gfn_iter)].state;
#ifdef IVY_KVM_DSM
			memcpy(new_hvaslot->vfn_dsm_state[i + (vfn -
					new_hvaslot->base_vfn)].copyset,
					hvaslot->vfn_dsm_state[i + (gfn - gfn_iter)].copyset,
					sizeof(copyset_t));
#endif
		}
		kvm_dsm_rmap_remove(kvm,hvaslot, true, (gfn << 1) | GFN_PRESENT_MASK |
				(as_id ? GFN_SMM_MASK : 0), hvaslot->base_vfn + (gfn -
				gfn_iter), npages);
	}

	for (gfn = slot->base_gfn; gfn < gfn_end; gfn += npages) {
		vfn = __gfn_to_vfn_memslot(slot, gfn);
		hvaslot = gfn_to_hvaslot(kvm, slot, gfn);
		/* ignore private memslots, they have no corresponding hvaslots */
		if (!hvaslot)
			return 0;
		npages = min(gfn_end - gfn, hvaslot->base_vfn + hvaslot->npages - vfn);
		ret = kvm_dsm_rmap_add(kvm,hvaslot, false, (gfn << 1) | GFN_PRESENT_MASK |
				(as_id ? GFN_SMM_MASK : 0), vfn, npages);
		if (ret < 0)
			goto out_free;
	}
	return ret;

out_free:
	gfn_end = gfn;
	for (gfn = slot->base_gfn; gfn < gfn_end; gfn += npages) {
		vfn = __gfn_to_vfn_memslot(slot, gfn);
		hvaslot = gfn_to_hvaslot(kvm, slot, gfn);
		npages = min(gfn_end - gfn, hvaslot->base_vfn + hvaslot->npages - vfn);
		kvm_dsm_rmap_remove(kvm, hvaslot, false, (gfn << 1) | GFN_PRESENT_MASK |
				(as_id ? GFN_SMM_MASK : 0), vfn, npages);
	}
	return ret;
}

/* This should happen after the old memslot is marked invalid in kvm_memslots */
void kvm_dsm_remove_memslot(struct kvm *kvm, struct kvm_memory_slot *slot)
{
	struct kvm_memslots *memslots;
	struct kvm_memory_slot *memslot;
	struct kvm_dsm_memory_slot *hvaslot;
	unsigned long npages;
	gfn_t gfn, gfn_end;
	hfn_t vfn;
	int i,bkt;

	if (!kvm->arch.dsm_enabled)
		return;

	/*
	 * The slot passed in is exactly the memory slot marked invalid in the
	 * current kvm_memslots, so we can find if the slot is in smm space.
	 *
	 * XXX: Or maybe we can use KVM_MEMSLOT_INVALID as the indicator of the
	 * matching memslot, as there should be only one slot that is invalid at a
	 * given time.
	 */
	for (i = 0; i < KVM_ADDRESS_SPACE_NUM; i++) {
		memslots = __kvm_memslots(kvm, i);
		kvm_for_each_memslot(memslot, bkt,memslots) {
			if (memslot == slot)
				goto out;
		}
	}
out:
	if (i == KVM_ADDRESS_SPACE_NUM) {
		return;
	}

	gfn_end = slot->base_gfn + slot->npages;
	for (gfn = slot->base_gfn; gfn < gfn_end; gfn += npages) {
		vfn = __gfn_to_vfn_memslot(slot, gfn);
		hvaslot = gfn_to_hvaslot(kvm, slot, gfn);
		/* ignore private memslots, they have no corresponding hvaslots */
		if (!hvaslot)
			return;
		npages = min(gfn_end - gfn, hvaslot->base_vfn + hvaslot->npages - vfn);
		kvm_dsm_rmap_remove(kvm, hvaslot, false, (gfn << 1) | GFN_PRESENT_MASK |
				(i ? GFN_SMM_MASK : 0), vfn, npages);
		/* Backup dsm state. */
		kvm_dsm_rmap_add(kvm,hvaslot, true, (gfn << 1) | GFN_PRESENT_MASK |
				(i ? GFN_SMM_MASK : 0), vfn, npages);
	}
}

/*
 * Should be called inside kvm->srcu or kvm->slots_lock, and paired with
 * kvm_dsm_release_page.
 */
static int __kvm_dsm_acquire_page(struct kvm *kvm,
		struct kvm_memory_slot *slot, gfn_t gfn, bool is_smm, bool write, struct kvm_vcpu *vcpu)
{
	struct kvm_dsm_memory_slot *hvaslot;
	hfn_t vfn;
	int dsm_access;
	// printk("__kvm_dsm_acquire_page");

	if (!kvm->arch.dsm_enabled)
		return ACC_ALL;

	if (WARN_ON(kvm->mm != current->mm)){
		printk("dsm_acquire_abnormal");
		return -EINVAL;
	}

	/*
	 * We should ignore private memslots since they are not really visible
	 * to guest and thus are not part of guest state that should be
	 * distributedly shared.
	 */
	if (!slot || slot->id >= KVM_USER_MEM_SLOTS ||
			slot->flags & KVM_MEMSLOT_INVALID)
	{
		// printk("ignore private memslots");
		return ACC_ALL;
	}

	vfn = __gfn_to_vfn_memslot(slot, gfn);


	// gfn_t gfn = __kvm_dsm_vfn_to_gfn(slot, false, vfn, NULL, NULL);
	hvaslot = gfn_to_hvaslot(kvm, slot, gfn);
// printk("before dsm_lock, get vfn %llx and hvaslot(dsm_memslot)_base_vfn %llx by gfn %llx and slot_base_gfn %llx slot_user_space %llx", 
	// vfn,hvaslot->base_vfn,gfn,slot->base_gfn,slot->userspace_addr);
// 
// printk("then get vfn_to_gfn: %llx",__kvm_dsm_vfn_to_gfn(hvaslot, false, vfn, NULL, NULL,NULL));
	if (!hvaslot)
	{
		printk("!hvaslot");
		return ACC_ALL;
	}
	// printk("dsm_lock vfn %llx, hvaslot_vfn %llx", vfn, hvaslot->base_vfn);

	dsm_lock(kvm, hvaslot, vfn, NULL);
	// printk("dsm_lock end");
 dsm_access = kvm_dsm_page_fault(kvm, slot, gfn, is_smm, write);
	if (dsm_access < 0) {
		dsm_unlock(kvm, hvaslot, vfn,NULL);
	}
	return dsm_access;
}

int kvm_dsm_acquire_page(struct kvm *kvm, struct kvm_memory_slot **slot,
		gfn_t gfn, bool write)
{
	struct kvm_memory_slot *memslot;
	memslot = gfn_to_memslot(kvm, gfn);
	if (slot)
		*slot = memslot;
	return __kvm_dsm_acquire_page(kvm, memslot, gfn, 0, write, NULL);
}

int kvm_dsm_vcpu_acquire_page(struct kvm_vcpu *vcpu,
		struct kvm_memory_slot **slot, gfn_t gfn, bool write)
{
	// printk("kvm_dsm_vcpu_acquire_page");
	struct kvm_memory_slot *memslot;
	memslot = kvm_vcpu_gfn_to_memslot(vcpu, gfn);
	// printk("kvm_dsm_vcpu_acquire_page call kvm_vcpu_gfn_to_memslot end");
	if (slot)
		*slot = memslot;
	return __kvm_dsm_acquire_page(vcpu->kvm, memslot,
			gfn, is_smm(vcpu), write, vcpu);
	// return __kvm_dsm_acquire_page(vcpu->kvm, *slot,
		// gfn, is_smm(vcpu), write, vcpu);
}

/*
 * Should be called inside kvm->srcu or kvm->slots_lock, and paired with
 * kvm_dsm_acquire_page.
 */
void kvm_dsm_release_page(struct kvm *kvm, struct kvm_memory_slot *slot,
		gfn_t gfn)
{
	// printk("kvm_dsm_release_page 321");
	struct kvm_dsm_memory_slot *hvaslot;
	hfn_t vfn;

	if(WARN_ON(kvm->mm != current->mm))
		return;

	if (!kvm->arch.dsm_enabled || !slot || slot->id >= KVM_USER_MEM_SLOTS ||
					slot->flags & KVM_MEMSLOT_INVALID)
		return;

	vfn = __gfn_to_vfn_memslot(slot, gfn);
	hvaslot = gfn_to_hvaslot(kvm, slot, gfn);
	if (!hvaslot)
		return;
	// printk("kvm_dsm_release_page 336");
	dsm_unlock_fast_path(hvaslot, vfn, false);
	dsm_unlock(kvm, hvaslot, vfn,NULL);
}

void kvm_dsm_vcpu_release_page(struct kvm_vcpu *vcpu,
		struct kvm_memory_slot *slot, gfn_t gfn)
{
	kvm_dsm_release_page(vcpu->kvm, slot, gfn);
}

int kvm_dsm_acquire(struct kvm *kvm, struct kvm_memslots **slots, gpa_t gpa,
		unsigned long len, bool write)
{
	struct kvm_memslots *memslots;
	struct kvm_memory_slot *slot;
	gfn_t gfn, gfn_end = (gpa + len - 1) >> PAGE_SHIFT;
	int ret = ACC_ALL;
	printk("dsm_acq");

	memslots = __kvm_memslots(kvm, 0);
	if (slots)
		*slots = memslots;
	for (gfn = gpa >> PAGE_SHIFT; gfn <= gfn_end; gfn++) {
		slot = __gfn_to_memslot(memslots, gfn);
		ret = __kvm_dsm_acquire_page(kvm, slot, gfn, 0, write, NULL);
		if (ret < 0)
			goto out_release;
	}
	return ret;

out_release:
	while (--gfn >= (gpa >> PAGE_SHIFT)) {
		slot = __gfn_to_memslot(memslots, gfn);
		kvm_dsm_release_page(kvm, slot, gfn);
	}
	return ret;
}

int kvm_dsm_vcpu_acquire(struct kvm_vcpu *vcpu, struct kvm_memslots **slots,
		gpa_t gpa, unsigned long len, bool write)
{
	struct kvm_memslots *memslots;
	struct kvm_memory_slot *slot;
	gfn_t gfn, gfn_end = (gpa + len - 1) >> PAGE_SHIFT;
	int ret = ACC_ALL;


	// printk("vcpu_acquire\n");
	memslots = kvm_vcpu_memslots(vcpu);
	if (slots)
		*slots = memslots;
	for (gfn = gpa >> PAGE_SHIFT; gfn <= gfn_end; gfn++) {
		slot = __gfn_to_memslot(memslots, gfn);
		ret = __kvm_dsm_acquire_page(vcpu->kvm, slot,
				gfn, is_smm(vcpu), write, vcpu);
		if (ret < 0)
			goto out_release;
	}
	return ret;

out_release:
	while (--gfn >= (gpa >> PAGE_SHIFT)) {
		slot = __gfn_to_memslot(memslots, gfn);
		kvm_dsm_vcpu_release_page(vcpu, slot, gfn);
	}
	return ret;
}

void kvm_dsm_release(struct kvm *kvm, struct kvm_memslots *slots, gpa_t gpa,
		unsigned long len)
{
	struct kvm_memory_slot *slot;
	gfn_t gfn, gfn_end = (gpa + len - 1) >> PAGE_SHIFT;
	printk("dsm_release");
	BUG_ON(!slots);
	for (gfn = gpa >> PAGE_SHIFT; gfn <= gfn_end; gfn++) {
		slot = __gfn_to_memslot(slots, gfn);
		kvm_dsm_release_page(kvm, slot, gfn);
	}
}

void kvm_dsm_vcpu_release(struct kvm_vcpu *vcpu, struct kvm_memslots *slots,
		gpa_t gpa, unsigned long len)
{
	struct kvm_memory_slot *slot;
	gfn_t gfn, gfn_end = (gpa + len - 1) >> PAGE_SHIFT;
	// printk("vcpu_release\n");

	BUG_ON(!slots);
	for (gfn = gpa >> PAGE_SHIFT; gfn <= gfn_end; gfn++) {
		slot = __gfn_to_memslot(slots, gfn);
		kvm_dsm_vcpu_release_page(vcpu, slot, gfn);
	}
}

/* DSM server functions entry. */
static int kvm_dsm_handle_req(void *data)
{
#ifdef IVY_KVM_DSM
	return ivy_kvm_dsm_handle_req(data);
#endif
}

/*
 * kvm_dsm_init: init
 * kvm_dsm_threadfn: kvm-dsm
 * kvm_dsm_handle_req: dsm-conn
 *
 * init spanws one kvm-dsm.
 * Upon accepting any incoming connections, kvm-dsm spawns dsm_conn_threads
 * dsm-conn.
 * Invariant: Inv request should not be blocked. The multiple server threads
 * help.
 */
static int kvm_dsm_threadfn(void *data)
{
	int ret;

	kconnection_t *listen_sock = NULL;
	kconnection_t *accept_sock = NULL;
	struct dsm_address addr;
	struct dsm_conn *conn;
	struct list_head conn_list;
	struct task_struct *thread;
	int i, count;
	char comm[TASK_COMM_LEN];

	struct kvm *kvm = (struct kvm *)data;

	allow_signal(SIGKILL);
	INIT_LIST_HEAD(&conn_list);

	ret = get_dsm_address(kvm, kvm->arch.dsm_id, &addr);
	if (ret < 0)
		return ret;
	ret = kvm->arch.dsm_network_ops->listen(addr.host, addr.port, &listen_sock);
	if (ret < 0)
		return ret;

	dsm_debug_v("kvm[%d] started dsm server on %s:%s\n", kvm->arch.dsm_id,
			addr.host, addr.port);
	printk("kvm[%d] started dsm server on %s:%s\n", kvm->arch.dsm_id,
			addr.host, addr.port);
	count = 0;
	while (1) {
		if (kthread_should_stop()) {
			ret = 0;
			goto out_listen_sock;
		}
		ret = kvm->arch.dsm_network_ops->accept(listen_sock, &accept_sock, 0);
		if (ret < 0) {
			/* We only exit with -ERESTARTSYS when the kthread should stop. */
			if (ret == -ERESTARTSYS)
				ret = 0;
			goto out_listen_sock;
		}
		conn = kzalloc(struct_size(conn, threads, dsm_conn_threads), GFP_KERNEL);
		if (conn == NULL) {
			ret = -ENOMEM;
			goto out_accept_sock;
		}
		pr_info("kvm-dsm: node-%d accepted connection, handlers=%u\n",
			kvm->arch.dsm_id, dsm_conn_threads);
		conn->kvm = kvm;
		conn->sock = accept_sock;
		/* Include partial pools in the normal shutdown/unwind path. */
		list_add_tail(&conn->link, &conn_list);

		for (i = 0; i < dsm_conn_threads; i++) {
			/*
			 * The count is somewhat meaningless since it doesn't contain
			 * information about which remote node it connects to.
			 */
			thread = kthread_run(kvm_dsm_handle_req, (void*)conn, "dsm-conn/%d:%d",
					kvm->arch.dsm_id, count++);
			if (IS_ERR(thread)) {
				printk(KERN_ERR "kvm-dsm: failed to start kernel thread for dsm connection\n");
				ret = PTR_ERR(thread);
				goto out_listen_sock;
			}
			conn->threads[conn->nr_threads++] = thread;
		}
	}

out_accept_sock:
	kvm->arch.dsm_network_ops->release(accept_sock);
out_listen_sock:
	/* Workers can still be waiting for a forwarded reply. Join them
	 * before releasing the outbound QPs and their completion queues.
	 */
	while (!list_empty(&conn_list)) {
		conn = list_first_entry(&conn_list, struct dsm_conn, link);
		list_del(&conn->link);
		for (i = 0; i < conn->nr_threads; i++) {
			int status;

			get_task_comm(comm, conn->threads[i]);
			send_sig(SIGKILL, conn->threads[i], 1);
			status = kthread_stop(conn->threads[i]);
			if (status && !ret) {
				pr_err("kvm-dsm: node-%d worker %s failed: %d\n",
				       kvm->arch.dsm_id, comm, status);
				ret = status;
			}
		}
		kvm->arch.dsm_network_ops->release(conn->sock);
		kfree(conn);
	}

	for (i = 0; i < DSM_MAX_INSTANCES; i++) {
		if (kvm->arch.dsm_conn_socks[i]) {
			kvm->arch.dsm_network_ops->release(kvm->arch.dsm_conn_socks[i]);
		}
		if (kvm->arch.dsm_conn_socks[DSM_MAX_INSTANCES + i]) {
			kvm->arch.dsm_network_ops->release(kvm->arch.dsm_conn_socks[DSM_MAX_INSTANCES + i]);
		}
	}
	kfree(kvm->arch.dsm_conn_socks);

	kvm->arch.dsm_network_ops->release(listen_sock);

	kvm_dsm_report_profile(kvm);
	clean_couter();
// printk("544 ,%d\n",ret);
	return ret;
}

static int kvm_dsm_init(struct kvm *kvm, struct kvm_dsm_params *params)
// without qemu test
// int kvm_dsm_init(struct kvm *kvm, struct kvm_dsm_params *params)
{
	// printk("kvm_dsm_init");/
	int ret = 0;
	struct task_struct *thread;
	int i;
	char **user_cluster_iplist;

	if (params->dsm_id >= DSM_MAX_INSTANCES)
		return -EINVAL;

	if (READ_ONCE(kvm->arch.gvm_shm))
		return -EBUSY;
	if (kvm->arch.dsm_enabled)
		return ret;

	dsm_debug("Enable kvm dsm mode, this kvm instance will be node-%u\n",
			params->dsm_id);

	if (!kvm->arch.dsm_transport)
		kvm->arch.dsm_transport = kvm_dsm_network_ops(KVM_DSM_TRANSPORT_RDMA) ?
			KVM_DSM_TRANSPORT_RDMA : KVM_DSM_TRANSPORT_TCP;
	kvm->arch.dsm_network_ops = kvm_dsm_network_ops(kvm->arch.dsm_transport);
	if (!kvm->arch.dsm_network_ops)
		return -EOPNOTSUPP;

	/* Deep copy cluster_iplist from user space. */
	kvm->arch.cluster_iplist_len = params->cluster_iplist_len;
	kvm->arch.cluster_iplist = (char **)kzalloc(sizeof(void *) *
			params->cluster_iplist_len, GFP_KERNEL);
	if (!kvm->arch.cluster_iplist)
		return -ENOMEM;
	user_cluster_iplist = (char **)kzalloc(sizeof(void *) *
			params->cluster_iplist_len, GFP_KERNEL);
	if (!user_cluster_iplist) {
		ret = -ENOMEM;
		goto out_free_cluster_iplist;
	}
	WARN_ON(copy_from_user(user_cluster_iplist, params->cluster_iplist, sizeof(void *) *
			params->cluster_iplist_len) != 0);
	for (i = 0; i < params->cluster_iplist_len; i++) {
		kvm->arch.cluster_iplist[i] = (char *)kmalloc(20, GFP_KERNEL);
		if (!kvm->arch.cluster_iplist[i]) {
			ret = -ENOMEM;
			goto out_free_cluster_iplist;
		}
		if (strncpy_from_user(kvm->arch.cluster_iplist[i], user_cluster_iplist[i], 20) == 20) {
			ret = -EINVAL;
			goto out_free_cluster_iplist;
		}
	}

	mutex_init(&kvm->arch.conn_init_lock);

	pr_info("kvm-dsm: node %u method=%s\n", params->dsm_id,
		kvm->arch.dsm_transport == KVM_DSM_TRANSPORT_TCP ? "tcp" : "rdma");

	kvm->arch.dsm_conn_socks = kzalloc(DSM_MAX_INSTANCES * 2 *
			sizeof(kconnection_t *), GFP_KERNEL);
	if (kvm->arch.dsm_conn_socks == NULL) {
		ret = -ENOMEM;
		goto out;
	}

	/* Ordinary VMs and SHM sessions need no DSM page directory. */
	kvm->arch.dsm_hvaslots = kvm_kvzalloc(sizeof(struct kvm_dsm_memslots));
	if (!kvm->arch.dsm_hvaslots) {
		ret = -ENOMEM;
		goto out;
	}
	/* A VM ioctl can fetch a page without a running vCPU. */
	mutex_lock(&kvm->lock);
	if (kvm->dirty_ring_size) {
		mutex_unlock(&kvm->lock);
		ret = -EOPNOTSUPP;
		goto out;
	}
	WRITE_ONCE(kvm->arch.dsm_enabled, true);
	mutex_unlock(&kvm->lock);
	kvm->arch.dsm_id = params->dsm_id;
	thread = kthread_create(kvm_dsm_threadfn, (void *)kvm, "kvm-dsm/%d",
			kvm->arch.dsm_id);
// printk("kvm_dsm_init 628, %d\n",ret);
	if (IS_ERR(thread)) {

		printk(KERN_ERR "kvm-dsm: failed to start kernel thread for dsm server\n");
		ret = PTR_ERR(thread);
		goto out;
	}
	kvm->arch.dsm_thread = thread;
	wake_up_process(thread);
	kfree(user_cluster_iplist);
	return 0;

out:
	kfree(kvm->arch.dsm_conn_socks);
	kvm->arch.dsm_conn_socks = NULL;
	kvm->arch.dsm_thread = NULL;
	mutex_lock(&kvm->lock);
	WRITE_ONCE(kvm->arch.dsm_enabled, false);
	mutex_unlock(&kvm->lock);
	kvfree(kvm->arch.dsm_hvaslots);
	kvm->arch.dsm_hvaslots = NULL;
out_free_cluster_iplist:
	for (i = 0; i < params->cluster_iplist_len; i++)
		kfree(kvm->arch.cluster_iplist[i]);
	kfree(kvm->arch.cluster_iplist);
	kvm->arch.cluster_iplist = NULL;
	kvm->arch.cluster_iplist_len = 0;
	kfree(user_cluster_iplist);
// printk("kvm_dsm_init 647\n");
	return ret;
}

void kvm_dsm_free(struct kvm *kvm)
{
	int ret, i;
	struct kvm_dsm_memslots *slots;

	if (kvm->arch.dsm_enabled && kvm->arch.dsm_thread != NULL) {
		printk(KERN_INFO "kvm-dsm: node-%d stopping dsm server\n", kvm->arch.dsm_id);
		WRITE_ONCE(kvm->arch.dsm_stopped, true);
		smp_mb();
		send_sig(SIGKILL, kvm->arch.dsm_thread, 1);
		ret = kthread_stop(kvm->arch.dsm_thread);
		if (ret < 0) {
			printk(KERN_ERR "%s: node-%d dsm root server exited with %d\n",
					__func__, kvm->arch.dsm_id, ret);
		}
	}

	kvm_gvm_shm_leave(kvm);

	if (kvm->arch.dsm_enabled && kvm->arch.dsm_thread != NULL) {
		for (i = 0; i < kvm->arch.cluster_iplist_len; i ++)
			kfree(kvm->arch.cluster_iplist[i]);
		kfree(kvm->arch.cluster_iplist);
	}

	slots = kvm->arch.dsm_hvaslots;
	if (!slots)
		return;

	for (i = 0; i < KVM_MEM_SLOTS_NUM; i++) {
		kvfree(slots->memslots[i].vfn_dsm_state);
		kvm_dsm_free_rmap(kvm,&slots->memslots[i]);
		kvfree(slots->memslots[i].rmap);
		kvfree(slots->memslots[i].backup_rmap);
		kvfree(slots->memslots[i].rmap_lock);
	}
	kvfree(slots);
}

static int kvm_dsm_page_fault(struct kvm *kvm, struct kvm_memory_slot *memslot,
		gfn_t gfn, bool is_smm, int write)
{
	int ret;
	// printk("kvm_dsm_page_fault");
#ifdef KVM_DSM_PF_PROFILE
	struct timespec64 ts;
	ulong start;
	
	ktime_get_real_ts64(&ts);
	start = ts.tv_sec * 1000 * 1000 + ts.tv_nsec / 1000;
#endif

#ifdef IVY_KVM_DSM
	// struct kvm_dsm_memory_slot *slot;
	// slot = gfn_to_hvaslot(kvm, memslot, gfn);
	ret = ivy_kvm_dsm_page_fault(kvm, memslot, gfn, is_smm, write);
	// printk("ivy_page_fault_handle: gfn %llx , dsm_access %d,dsm_memslot_base_vfn %llx,memslot_base_gfn %llx\n"
		// ,gfn,ret,slot->base_vfn,memslot->base_gfn);
#endif

#ifdef KVM_DSM_PF_PROFILE
	ktime_get_real_ts64(&ts);
	kvm->stat.total_tx_latency += ts.tv_sec * 1000 * 1000 + ts.tv_nsec / 1000
		- start;
#endif
	return ret;
}

int kvm_dsm_memcpy(struct kvm *kvm, unsigned long host_virt_addr,
		unsigned long userspace_addr, unsigned long length, bool write)
{
	struct kvm_dsm_memory_slot *slot;
	struct kvm_memory_slot *memslot;
	hfn_t vfn, vfn_end;
	gfn_t gfn;
	bool is_smm;
	unsigned long npages, gfn_npages, i, j;
	unsigned long hva_start, hva_end, l;
	void *user_buf;
	int idx, ret = 0;

	if (current->mm != kvm->mm)
		return -EFAULT;
	if (!kvm->arch.dsm_enabled)
		return -EINVAL;

	dsm_debug_v("hva %lx, length %lu, write %d\n", host_virt_addr, length, write);
	idx = srcu_read_lock(&kvm->srcu);

	vfn_end = ((host_virt_addr + length - 1) >> PAGE_SHIFT) + 1;
	for (vfn = host_virt_addr >> PAGE_SHIFT; vfn < vfn_end; vfn += npages) {
		slot = vfn_to_hvaslot(kvm, vfn);
		/* for private memslots, do memcpy directly without DSM fetching */
		if (!slot) {
			npages = 1;
			goto do_memcpy;
		}
		npages = min(vfn_end - vfn, slot->base_vfn + slot->npages - vfn);

		mutex_lock(&kvm->arch.dsm_lock);
		for (i = 0; i < npages; i++) {
			dsm_lock(kvm, slot, vfn + i,NULL);
		}

		for (i = 0; i < npages; i += gfn_npages) {
			gfn = __kvm_dsm_vfn_to_gfn(slot, false, vfn + i, &is_smm, NULL,NULL);
			memslot = __gfn_to_memslot(__kvm_memslots(kvm, is_smm), gfn);
			gfn_npages = min(npages - i, (unsigned long)(memslot->base_gfn +
						memslot->npages - gfn));
			for (j = 0; j < gfn_npages; j++) {
				ret = kvm_dsm_page_fault(kvm, memslot, gfn + j, is_smm, write);
				if (ret < 0)
					goto out_unlock;
			}
		}

do_memcpy:
		hva_start = max(host_virt_addr, (unsigned long)(vfn << PAGE_SHIFT));
		user_buf = (void *)(userspace_addr + hva_start - host_virt_addr);
		if (slot) {
			hva_end = min(host_virt_addr + length, (unsigned long)
					(slot->base_vfn + slot->npages) << PAGE_SHIFT);
		} else {
			hva_end = min(host_virt_addr + length, (unsigned long)
					(vfn + 1) << PAGE_SHIFT);
		}
		/* This is actually an user-to-user memcpy, but as we are sure that
		 * hva is valid, we can treat it as kernel memory. */
		l = hva_end - hva_start;
		if (write)
			ret = __copy_from_user((void *)hva_start, user_buf, l);
		else
			ret = __copy_to_user(user_buf, (void *)hva_start, l);
		if (!slot)
			continue;

out_unlock:
		for (i = 0; i < npages; i++) {
			dsm_unlock_fast_path(slot, vfn + i, false);
			dsm_unlock(kvm, slot, vfn + i,NULL);
		}
		mutex_unlock(&kvm->arch.dsm_lock);
		if (ret < 0)
			goto out;
	}
out:
	srcu_read_unlock(&kvm->srcu, idx);
	return ret;
}

int kvm_dsm_mempin(struct kvm *kvm, unsigned long host_virt_addr,
		unsigned long length, bool write, bool unpin)
{
	struct kvm_dsm_memory_slot *slot;
	struct kvm_memory_slot *memslot;
	hfn_t vfn, vfn_end;
	gfn_t gfn;
	bool is_smm;
	unsigned long npages, gfn_npages, i, j;
	int idx, ret = 0;

	if (current->mm != kvm->mm)
		return -EFAULT;
	if (!kvm->arch.dsm_enabled)
		return -EINVAL;

	dsm_debug_v("hva %lx, length %lu, write %d unpin %d\n", host_virt_addr, length, write, unpin);
	idx = srcu_read_lock(&kvm->srcu);

	vfn_end = ((host_virt_addr + length - 1) >> PAGE_SHIFT) + 1;
	for (vfn = host_virt_addr >> PAGE_SHIFT; vfn < vfn_end; vfn += npages) {
		slot = vfn_to_hvaslot(kvm, vfn);
		/* ignore private memslots, they have no corresponding hvaslots */
		if (!slot) {
			npages = 1;
			continue;
		}
		npages = min(vfn_end - vfn, slot->base_vfn + slot->npages - vfn);

		if (unpin) {
			/*
			 * A fault may hold the page lock while waiting for a remote
			 * request blocked by this DMA pin. Release the atomic pin
			 * reference without either DSM mutex so completion can run.
			 * SRCU keeps the pin-state storage alive; dsm_unpin() uses
			 * release ordering to publish completed DMA writes.
			 */
			for (i = 0; i < npages; i++)
				dsm_unpin(slot, vfn + i, write);
			continue;
		}

		mutex_lock(&kvm->arch.dsm_lock);
		for (i = 0; i < npages; i++) {
			dsm_lock(kvm, slot, vfn + i,NULL);
		}

		for (i = 0; i < npages; i += gfn_npages) {
			gfn = __kvm_dsm_vfn_to_gfn(slot, false, vfn + i, &is_smm, NULL,NULL);
			memslot = __gfn_to_memslot(__kvm_memslots(kvm, is_smm), gfn);
			gfn_npages = min(npages - i, (unsigned long)(memslot->base_gfn +
						memslot->npages - gfn));
			for (j = 0; j < gfn_npages; j++) {
				/*
				 * Even a DMA read must pin the local owner exclusively.
				 * A shared read pin can otherwise block the invalidate
				 * needed by a later write mapping on the same page.
				 * Keep the original DMA direction for pin accounting.
				 */
				ret = kvm_dsm_page_fault(kvm, memslot, gfn + j, is_smm, true);
				if (ret < 0)
					goto out_unlock;
			}
		}

		for (i = 0; i < npages; i++) {
			dsm_pin(slot, vfn + i, write);
		}

out_unlock:
		for (i = 0; i < npages; i++) {
			dsm_unlock_fast_path(slot, vfn + i, false);
			dsm_unlock(kvm, slot, vfn + i,NULL);
		}
		mutex_unlock(&kvm->arch.dsm_lock);
		if (ret < 0)
			goto out;
	}
out:
	srcu_read_unlock(&kvm->srcu, idx);
	return ret;
}

/*
 * Transient DMA mappings may use a direct pointer only if the whole range
 * is already exclusive here. No partial pin survives a miss. Do not hold
 * the VM-wide DSM mutex while the device or a remote worker runs.
 */
static int dma_try_pin(struct kvm *kvm, const struct kvm_dsm_mempin *pin)
{
	unsigned long hva = pin->host_virt_addr, bytes = pin->length;
	hfn_t first = hva >> PAGE_SHIFT;
	struct kvm_dsm_memory_slot *slot;
	unsigned long i, pages;
	int idx, ret = -EAGAIN;

	if (current->mm != kvm->mm || !kvm->arch.dsm_enabled ||
	    !bytes || pin->unpin || !access_ok((void __user *)hva, bytes))
		return -EINVAL;
	pages = DIV_ROUND_UP(offset_in_page(hva) + bytes, PAGE_SIZE);
	idx = srcu_read_lock(&kvm->srcu);
	slot = vfn_to_hvaslot(kvm, first);
	if (!slot || pages > slot->npages - (first - slot->base_vfn)) {
		ret = -EXDEV;
		goto out;
	}
	for (i = 0; i < pages; i++) {
		hfn_t vfn = first + i;
		struct kvm_dsm_info *info = &slot->vfn_dsm_state[vfn - slot->base_vfn];

		if (!mutex_trylock(&info->lock)) {
			ret = -EXDEV;
			goto rollback;
		}
		if (!dsm_is_modified(slot, vfn) || !dsm_is_owner(slot, vfn)) {
			if ((info->state >> DSM_STATE_SHIFT) == kvm->arch.dsm_id)
				ret = -EXDEV;
			mutex_unlock(&info->lock);
			goto rollback;
		}
		dsm_pin(slot, vfn, pin->write);
		mutex_unlock(&info->lock);
	}
	ret = 0;
	goto out;
rollback:
	while (i)
		dsm_unpin(slot, first + --i, pin->write);
out:
	srcu_read_unlock(&kvm->srcu, idx);
	return ret;
}

static int dma_copy_range(struct kvm *kvm, const struct kvm_dsm_memcpy *copy)
{
	unsigned long hva = copy->host_virt_addr;
	unsigned long buf = copy->userspace_addr, left = copy->length;

	if (current->mm != kvm->mm || !kvm->arch.dsm_enabled ||
	    !access_ok((void __user *)hva, left) ||
	    !access_ok((void __user *)buf, left))
		return -EINVAL;

	while (left) {
		size_t n = min_t(size_t, left, DSM_DMA_MAX);
		int idx = srcu_read_lock(&kvm->srcu);
		int ret = ivy_dma_copy(kvm, hva, (void __user *)buf, n, copy->write);

		srcu_read_unlock(&kvm->srcu, idx);
		/* Only a definite decline is replayable. Transport errors and
		 * partial writes must propagate to the device.
		 */
		if (ret > 0)
			ret = kvm_dsm_memcpy(kvm, hva, buf, n, copy->write);
		if (ret)
			return ret < 0 ? ret : -EFAULT;
		hva += n;
		buf += n;
		left -= n;
	}
	return 0;
}


extern int exit_flag;

/*
 * The VMX PID table includes parked vCPU replicas. Hardware IPI delivery
 * would post to the replica, bypassing the distributed ICR interception.
 * Inhibit per VM before the first KVM_RUN, including same-host SHM.
 */
static void gvm_inhibit_apicv(struct kvm *kvm)
{
	kvm_set_apicv_inhibit(kvm, APICV_INHIBIT_REASON_DISABLE);
}

long kvm_vm_ioctl_dsm(struct kvm *kvm, unsigned ioctl,
				  unsigned long arg)
{
	void __user *argp = (void __user *)arg;
	int r;

	switch (ioctl) {
	case KVM_GVM_IRQ_RDMA_LINKS:
	case KVM_GVM_IRQ_LINKS:
		mutex_lock(&kvm->arch.dsm_lock);
		r = gvm_irq_attach(kvm, argp, ioctl == KVM_GVM_IRQ_RDMA_LINKS);
		mutex_unlock(&kvm->arch.dsm_lock);
		return r;
	case KVM_GVM_SHM_ENABLE: {
		struct kvm_gvm_shm p;

		if (copy_from_user(&p, argp, sizeof(p)))
			return -EFAULT;
		mutex_lock(&kvm->arch.dsm_lock);
		r = kvm_gvm_shm_enable(kvm, &p);
		if (!r)
			gvm_inhibit_apicv(kvm);
		mutex_unlock(&kvm->arch.dsm_lock);
		return r;
	}
	case KVM_DSM_IPI : {
		struct kvm_dipi_params params;
		struct kvm_vcpu *vcpu = NULL;
		r = -EFAULT;
		if (copy_from_user(&params, argp, sizeof(params)))
			goto out;
	
		/* Wire IDs are architectural vCPU/APIC IDs, not array indices. */
		vcpu = kvm_get_vcpu_by_id(kvm, params.vcpu_id);
		r = -EINVAL;
		if (!vcpu || !vcpu->arch.apic)
			goto out;
		r = 0;
		exit_flag = 1;
		kvm_lapic_reg_write_remote(vcpu->arch.apic, params.val, params.val2,params.dest_id);
		exit_flag = 0;
		break;
	}
	case KVM_DSM_X2APIC : {
		struct kvm_x2apic_params params;
		struct kvm_vcpu *vcpu = NULL;
		r = -EFAULT;
		if (copy_from_user(&params, argp, sizeof(params)))
			goto out;

		/* Wire IDs are architectural vCPU/APIC IDs, not array indices. */
		vcpu = kvm_get_vcpu_by_id(kvm, params.vcpu_id);
		r = -EINVAL;
		if (!vcpu || !vcpu->arch.apic)
			goto out;
		r = 0;
		kvm_x2apic_icr_write(vcpu->arch.apic, params.data);
		break;
	}
	case KVM_DSM_APIC_BASE: {
		struct kvm_apic_base_params params;
		struct kvm_vcpu *vcpu = NULL;
		r = -EFAULT;
		if (copy_from_user(&params, argp, sizeof(params)))
			goto out;
		
		/* Wire IDs are architectural vCPU/APIC IDs, not array indices. */
		vcpu = kvm_get_vcpu_by_id(kvm, params.vcpu_id);
		r = -EINVAL;
		if (!vcpu || !vcpu->arch.apic)
			goto out;
		r = 0;
		struct msr_data msr_info =
		{
			.host_initiated = params.host,
			.index = params.index,
			.data = params.data,
		};
		
		/* APIC mode changes touch VMCS state. This VM ioctl runs on
		 * a forwarding thread, outside the normal vCPU ioctl context. */
		r = mutex_lock_killable(&vcpu->mutex);
		if (r)
			goto out;
		vcpu_load(vcpu);
		kvm_vcpu_srcu_read_lock(vcpu);
		r = kvm_set_apic_base(vcpu, &msr_info) ? -EINVAL : 0;
		kvm_vcpu_srcu_read_unlock(vcpu);
		vcpu_put(vcpu);
		mutex_unlock(&vcpu->mutex);
		break;
	}
	case KVM_DSM_SET_TRANSPORT: {
		u32 method;
		if (copy_from_user(&method, argp, sizeof(method))) {
			r = -EFAULT;
			break;
		}
		if (method != KVM_DSM_TRANSPORT_TCP && method != KVM_DSM_TRANSPORT_RDMA) {
			r = -EINVAL;
			break;
		}
		if (!kvm_dsm_network_ops(method)) {
			r = -EOPNOTSUPP;
			break;
		}
		mutex_lock(&kvm->arch.dsm_lock);
		if (kvm_gvm_active(kvm)) {
			r = -EBUSY;
		} else {
			kvm->arch.dsm_transport = method;
			r = 0;
		}
		mutex_unlock(&kvm->arch.dsm_lock);
		break;
	}
	case KVM_DSM_ENABLE: {
		struct kvm_dsm_params params;
		r = -EFAULT;
		if (copy_from_user(&params, argp, sizeof(params)))
			goto out;

		mutex_lock(&kvm->arch.dsm_lock);
		r = kvm_dsm_init(kvm, &params);
		if (!r)
			gvm_inhibit_apicv(kvm);
		mutex_unlock(&kvm->arch.dsm_lock);
		return r;
	}
	case KVM_GVM_DMA_TRY_PIN: {
		struct kvm_dsm_mempin pin;

		if (copy_from_user(&pin, argp, sizeof(pin)))
			return -EFAULT;
		return dma_try_pin(kvm, &pin);
	}
	case KVM_GVM_DMA_COPY: {
		struct kvm_dsm_memcpy copy;

		if (copy_from_user(&copy, argp, sizeof(copy)))
			return -EFAULT;
		return dma_copy_range(kvm, &copy);
	}
	case KVM_DSM_MEMCPY: {
		struct kvm_dsm_memcpy cpy;
		r = -EFAULT;
		if (copy_from_user(&cpy, argp, sizeof(cpy)))
			goto out;
		r = kvm_dsm_memcpy(kvm, cpy.host_virt_addr, cpy.userspace_addr,
				cpy.length, cpy.write);
		if (r)
			goto out;
		break;
	}
	case KVM_DSM_MEMPIN: {
		struct kvm_dsm_mempin pin;
		r = -EFAULT;
		if (copy_from_user(&pin, argp, sizeof(pin)))
			goto out;
		r = kvm_dsm_mempin(kvm, pin.host_virt_addr, pin.length, pin.write,
				pin.unpin);
		if (r)
			goto out;
		break;
	}
	default:
		r = -ENOTTY;
		break;
	}
out:
	// printk("kvm_vm_ioctl_dsm 950, %d\n",r);
	return r;
}
