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
#include "gvm-memory.h"
#include <linux/kthread.h>
#include <linux/moduleparam.h>
#include <linux/mmu_context.h>

#ifdef KVM_DSM_DEBUG
bool kvm_dsm_dbg_verbose = 0;
#endif

/* Sized at connection creation; changing this requires reloading kvm-gvm. */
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

/*
 * Should be called inside kvm->srcu or kvm->slots_lock, and paired with
 * kvm_dsm_release_page.
 */
static int __kvm_dsm_acquire_page(struct kvm *kvm,
		struct kvm_memory_slot *slot, gfn_t gfn, bool write)
{
	struct kvm_dsm_memory_slot *hvaslot;
	hfn_t vfn;
	int dsm_access;


	if (!kvm->arch.dsm_enabled)
		return GVM_ACCESS_WRITE;

	if (WARN_ON(kvm->mm != current->mm)){

		return -EINVAL;
	}

	if (!gvm_dsm_slot(slot))
		return GVM_ACCESS_WRITE;

	vfn = __gfn_to_vfn_memslot(slot, gfn);
	hvaslot = gfn_to_hvaslot(kvm, slot, gfn);
	if (!hvaslot)
		return -EFAULT;

	dsm_lock(kvm, hvaslot, vfn, NULL);

	dsm_access = kvm_dsm_page_fault(kvm, slot, gfn, slot->as_id, write);
	if (dsm_access < 0) {
		dsm_unlock(kvm, hvaslot, vfn, NULL);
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
	return __kvm_dsm_acquire_page(kvm, memslot, gfn, write);
}

int kvm_dsm_vcpu_acquire_page(struct kvm_vcpu *vcpu,
		struct kvm_memory_slot **slot, gfn_t gfn, bool write)
{
	struct kvm_memory_slot *memslot = kvm_vcpu_gfn_to_memslot(vcpu, gfn);

	if (slot)
		*slot = memslot;
	return __kvm_dsm_acquire_page(vcpu->kvm, memslot, gfn, write);
}

/*
 * Should be called inside kvm->srcu or kvm->slots_lock, and paired with
 * kvm_dsm_acquire_page.
 */
void kvm_dsm_release_page(struct kvm *kvm, struct kvm_memory_slot *slot,
		gfn_t gfn)
{

	struct kvm_dsm_memory_slot *hvaslot;
	hfn_t vfn;

	if (WARN_ON(kvm->mm != current->mm))
		return;

	if (!kvm->arch.dsm_enabled || !gvm_dsm_slot(slot))
		return;

	vfn = __gfn_to_vfn_memslot(slot, gfn);
	hvaslot = gfn_to_hvaslot(kvm, slot, gfn);
	if (!hvaslot)
		return;

	dsm_unlock_fast_path(hvaslot, vfn, false);
	dsm_unlock(kvm, hvaslot, vfn, NULL);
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
	int ret = GVM_ACCESS_WRITE;


	memslots = __kvm_memslots(kvm, 0);
	if (slots)
		*slots = memslots;
	for (gfn = gpa >> PAGE_SHIFT; gfn <= gfn_end; gfn++) {
		slot = __gfn_to_memslot(memslots, gfn);
		ret = __kvm_dsm_acquire_page(kvm, slot, gfn, write);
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
	int ret = GVM_ACCESS_WRITE;

	memslots = kvm_vcpu_memslots(vcpu);
	if (slots)
		*slots = memslots;
	for (gfn = gpa >> PAGE_SHIFT; gfn <= gfn_end; gfn++) {
		slot = __gfn_to_memslot(memslots, gfn);
		ret = __kvm_dsm_acquire_page(vcpu->kvm, slot,
				gfn, write);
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
	ret = kvm->arch.gvm->dsm_network_ops->listen(addr.host, addr.port, &listen_sock);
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
		ret = kvm->arch.gvm->dsm_network_ops->accept(listen_sock, &accept_sock, 0);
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
	kvm->arch.gvm->dsm_network_ops->release(accept_sock);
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
		kvm->arch.gvm->dsm_network_ops->release(conn->sock);
		kfree(conn);
	}

	for (i = 0; i < DSM_MAX_INSTANCES; i++) {
		if (kvm->arch.gvm->dsm_conn_socks[i]) {
			kvm->arch.gvm->dsm_network_ops->release(kvm->arch.gvm->dsm_conn_socks[i]);
		}
		if (kvm->arch.gvm->dsm_conn_socks[DSM_MAX_INSTANCES + i]) {
			kvm->arch.gvm->dsm_network_ops->release(kvm->arch.gvm->dsm_conn_socks[DSM_MAX_INSTANCES + i]);
		}
	}
	kfree(kvm->arch.gvm->dsm_conn_socks);

	kvm->arch.gvm->dsm_network_ops->release(listen_sock);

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

	if (!params->cluster_iplist_len || params->cluster_iplist_len > DSM_MAX_INSTANCES ||
	    params->dsm_id >= params->cluster_iplist_len)
		return -EINVAL;

	if (gvm_uses_shm(kvm))
		return -EBUSY;
	if (kvm->arch.dsm_enabled)
		return ret;

	dsm_debug("Enable kvm dsm mode, this kvm instance will be node-%u\n",
			params->dsm_id);

	if (!kvm->arch.gvm->dsm_transport)
		kvm->arch.gvm->dsm_transport = kvm_dsm_network_ops(KVM_DSM_TRANSPORT_RDMA) ?
			KVM_DSM_TRANSPORT_RDMA : KVM_DSM_TRANSPORT_TCP;
	kvm->arch.gvm->dsm_network_ops = kvm_dsm_network_ops(kvm->arch.gvm->dsm_transport);
	if (!kvm->arch.gvm->dsm_network_ops)
		return -EOPNOTSUPP;

	/* Deep copy cluster_iplist from user space. */
	kvm->arch.gvm->cluster_iplist_len = params->cluster_iplist_len;
	kvm->arch.gvm->cluster_iplist = (char **)kzalloc(sizeof(void *) *
			params->cluster_iplist_len, GFP_KERNEL);
	if (!kvm->arch.gvm->cluster_iplist)
		return -ENOMEM;
	user_cluster_iplist = (char **)kzalloc(sizeof(void *) *
			params->cluster_iplist_len, GFP_KERNEL);
	if (!user_cluster_iplist) {
		ret = -ENOMEM;
		goto out_free_cluster_iplist;
	}
	if (copy_from_user(user_cluster_iplist, params->cluster_iplist,
			   sizeof(void *) * params->cluster_iplist_len)) {
		ret = -EFAULT;
		goto out_free_cluster_iplist;
	}
	for (i = 0; i < params->cluster_iplist_len; i++) {
		kvm->arch.gvm->cluster_iplist[i] = (char *)kmalloc(20, GFP_KERNEL);
		if (!kvm->arch.gvm->cluster_iplist[i]) {
			ret = -ENOMEM;
			goto out_free_cluster_iplist;
		}
		ret = strncpy_from_user(kvm->arch.gvm->cluster_iplist[i], user_cluster_iplist[i], 20);
		if (ret < 0)
			goto out_free_cluster_iplist;
		if (ret == 20) {
			ret = -EINVAL;
			goto out_free_cluster_iplist;
		}
	}

	mutex_init(&kvm->arch.gvm->conn_init_lock);

	pr_info("kvm-dsm: node %u method=%s\n", params->dsm_id,
		kvm->arch.gvm->dsm_transport == KVM_DSM_TRANSPORT_TCP ? "tcp" : "rdma");

	kvm->arch.gvm->dsm_conn_socks = kzalloc(DSM_MAX_INSTANCES * 2 *
			sizeof(kconnection_t *), GFP_KERNEL);
	if (kvm->arch.gvm->dsm_conn_socks == NULL) {
		ret = -ENOMEM;
		goto out;
	}

	/* Ordinary VMs and SHM sessions need no DSM page directory. */
	ret = 0;
	kvm->arch.gvm->dsm_hvaslots = kvm_kvzalloc(sizeof(struct kvm_dsm_memslots));
	if (!kvm->arch.gvm->dsm_hvaslots) {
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
	kvm->arch.gvm->dsm_thread = thread;
	wake_up_process(thread);
	kfree(user_cluster_iplist);
	return 0;

out:
	kfree(kvm->arch.gvm->dsm_conn_socks);
	kvm->arch.gvm->dsm_conn_socks = NULL;
	kvm->arch.gvm->dsm_thread = NULL;
	mutex_lock(&kvm->lock);
	WRITE_ONCE(kvm->arch.dsm_enabled, false);
	mutex_unlock(&kvm->lock);
	kvfree(kvm->arch.gvm->dsm_hvaslots);
	kvm->arch.gvm->dsm_hvaslots = NULL;
out_free_cluster_iplist:
	for (i = 0; i < params->cluster_iplist_len; i++)
		kfree(kvm->arch.gvm->cluster_iplist[i]);
	kfree(kvm->arch.gvm->cluster_iplist);
	kvm->arch.gvm->cluster_iplist = NULL;
	kvm->arch.gvm->cluster_iplist_len = 0;
	kfree(user_cluster_iplist);
// printk("kvm_dsm_init 647\n");
	return ret;
}

void kvm_dsm_stop(struct kvm *kvm)
{
	struct task_struct *thread = xchg(&kvm->arch.gvm->dsm_thread, NULL);
	int ret;

	if (thread) {
		printk(KERN_INFO "kvm-dsm: node-%d stopping dsm server\n", kvm->arch.dsm_id);
		WRITE_ONCE(kvm->arch.gvm->dsm_stopped, true);
		smp_mb();
		send_sig(SIGKILL, thread, 1);
		ret = kthread_stop(thread);
		if (ret < 0) {
			printk(KERN_ERR "%s: node-%d dsm root server exited with %d\n",
					__func__, kvm->arch.dsm_id, ret);
		}
	}

}

void kvm_dsm_free(struct kvm *kvm)
{
	struct kvm_dsm_memslots *slots;
	int i;

	kvm_dsm_stop(kvm);
	if (kvm->arch.dsm_enabled) {
		for (i = 0; i < kvm->arch.gvm->cluster_iplist_len; i ++)
			kfree(kvm->arch.gvm->cluster_iplist[i]);
		kfree(kvm->arch.gvm->cluster_iplist);
	}

	slots = kvm->arch.gvm->dsm_hvaslots;
	if (!slots)
		return;

	for (i = 0; i < slots->used_slots; i++) {
		kvfree(slots->memslots[i].vfn_dsm_state);
		kvm_dsm_free_rmap(kvm,&slots->memslots[i]);
		kvfree(slots->memslots[i].rmap);
		kvfree(slots->memslots[i].backup_rmap);
		kvfree(slots->memslots[i].rmap_lock);
	}
	kvfree(slots);
}

int kvm_dsm_page_fault(struct kvm *kvm, struct kvm_memory_slot *memslot,
		gfn_t gfn, u8 as_id, int write)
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
	ret = ivy_kvm_dsm_page_fault(kvm, memslot, gfn, as_id, write);
	// printk("ivy_page_fault_handle: gfn %llx , dsm_access %d,dsm_memslot_base_vfn %llx,memslot_base_gfn %llx\n"
		// ,gfn,ret,slot->base_vfn,memslot->base_gfn);
#endif

#ifdef KVM_DSM_PF_PROFILE
	ktime_get_real_ts64(&ts);
	kvm->arch.gvm->total_tx_latency += ts.tv_sec * 1000 * 1000 + ts.tv_nsec / 1000
		- start;
#endif
	return ret;
}

long kvm_vm_ioctl_dsm(struct kvm *kvm, unsigned ioctl,
				  unsigned long arg)
{
	void __user *argp = (void __user *)arg;
	int r;

	switch (ioctl) {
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
		mutex_lock(&kvm->arch.gvm->dsm_lock);
		if (kvm_gvm_active(kvm)) {
			r = -EBUSY;
		} else {
			kvm->arch.gvm->dsm_transport = method;
			r = 0;
		}
		mutex_unlock(&kvm->arch.gvm->dsm_lock);
		break;
	}
	case KVM_DSM_ENABLE: {
		struct kvm_dsm_params params;
		r = -EFAULT;
		if (copy_from_user(&params, argp, sizeof(params)))
			goto out;

		mutex_lock(&kvm->arch.gvm->dsm_lock);
		r = kvm_dsm_init(kvm, &params);
		mutex_unlock(&kvm->arch.gvm->dsm_lock);
		return r;
	}
	default:
		return gvm_dma_ioctl(kvm, ioctl, argp);
	}
out:
	return r;
}
