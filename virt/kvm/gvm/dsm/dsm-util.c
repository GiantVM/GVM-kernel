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

#include <linux/kvm_host.h>
#include <linux/kvm.h>
#include "dsm.h"
#include "dsm-util.h"

#include <linux/kthread.h>
#include <linux/mmu_context.h>

int get_dsm_address(struct kvm *kvm, int dsm_id, struct dsm_address *addr)
{
	if (addr == NULL) {
		return -EINVAL;
	}
	sprintf(addr->port, "%d", 37710 + dsm_id);
	addr->host = kvm->arch.gvm->cluster_iplist[dsm_id];

	return 0;
}

int dsm_encode_diff(struct kvm_dsm_memory_slot *slot, hfn_t vfn,
		int msg_sender, char *page, struct kvm_memory_slot *memslot, gfn_t gfn,
		uint16_t version)
{
	int length = PAGE_SIZE;

#ifdef KVM_DSM_W_SHARED
	/* Suppress the payload only after the initial version window. */
	if (version >= 20 && version == dsm_get_version(slot, vfn)) {
		return 0;
	}
#endif

	return length;
}

void dsm_decode_diff(char *page, int resp_len,
		struct kvm_memory_slot *memslot, gfn_t gfn)
{
	BUG_ON(resp_len != 0 && resp_len != PAGE_SIZE);
}

int kvm_dsm_connect(struct kvm *kvm, int dest_id, kconnection_t **conn_sock)
{
	int ret;
	struct dsm_address addr;

	ret = get_dsm_address(kvm, dest_id, &addr);
	if (ret < 0) {
		printk(KERN_ERR "kvm-dsm: address not configured properly for node-%d\n", dest_id);
		return ret;
	}

	ret = kvm->arch.gvm->dsm_network_ops->connect(addr.host, addr.port, conn_sock);
	if (ret < 0) {
		printk(KERN_ERR "kvm-dsm: node-%d failed to connect to node-%d\n",
				kvm->arch.dsm_id, dest_id);
		return ret;
	}
	return 0;
}

int kvm_read_guest_page_nonlocal(struct kvm *kvm,
		struct kvm_memory_slot *slot, gfn_t gfn,
		void *data, int offset, int len)
{
	int ret = 0;

	kthread_use_mm(kvm->mm);
	ret = __kvm_read_guest_page(slot, gfn, data, offset, len);
	kthread_unuse_mm(kvm->mm);
	return ret;
}

int kvm_write_guest_page_nonlocal(struct kvm *kvm,
		struct kvm_memory_slot *slot, gfn_t gfn,
		const void *data, int offset, int len)
{
	int ret = 0;

	kthread_use_mm(kvm->mm);
	ret = __kvm_write_guest_page(kvm,slot, gfn, data, offset, len);
	kthread_unuse_mm(kvm->mm);
	return ret;
}
