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

static int dsm_create_memslot(struct kvm_dsm_memory_slot *slot,
		unsigned long npages)
{
	unsigned long i;
	int ret = 0;

	slot->vfn_dsm_state = kvm_kvzalloc(npages * sizeof(*slot->vfn_dsm_state));
	if (!slot->vfn_dsm_state)
		return -ENOMEM;

	slot->rmap = kvm_kvzalloc(npages * sizeof(*slot->rmap));
	if (!slot->rmap) {
		ret = -ENOMEM;
		goto out_free_dsm_state;
	}

	slot->backup_rmap = kvm_kvzalloc(npages * sizeof(*slot->backup_rmap));
	if (!slot->backup_rmap) {
		ret = -ENOMEM;
		goto out_free_rmap;
	}

	slot->rmap_lock = kmalloc(sizeof(*slot->rmap_lock), GFP_KERNEL);
	if (!slot->rmap_lock) {
		ret = -ENOMEM;
		goto out_free_backup_rmap;
	}
	mutex_init(slot->rmap_lock);

	for (i = 0; i < npages; i++) {
#ifdef IVY_KVM_DSM
		mutex_init(&slot->vfn_dsm_state[i].fast_path_lock);
#endif
		mutex_init(&slot->vfn_dsm_state[i].lock);
	}

	return ret;

out_free_backup_rmap:
	kvfree(slot->backup_rmap);
out_free_rmap:
	kvfree(slot->rmap);
out_free_dsm_state:
	kvfree(slot->vfn_dsm_state);
	return ret;
}

/* Preserve the DSM state of existing HVA ranges across moves and aliases.
 * Build a sorted directory privately, filling only the gaps in the new range.
 */
static int kvm_dsm_register_memslot_hva(struct kvm *kvm,
					const struct kvm_memory_slot *slot)
{
	struct kvm_dsm_memslots *old = __kvm_hvaslots(kvm), *slots;
	hfn_t cur = slot->userspace_addr >> PAGE_SHIFT;
	hfn_t end = cur + slot->npages;
	int i, j, ret;

	slots = kvm_kvzalloc(sizeof(*slots));
	if (!slots)
		return -ENOMEM;

	for (i = 0; i <= old->used_slots; i++) {
		struct kvm_dsm_memory_slot *next =
			i < old->used_slots ? &old->memslots[i] : NULL;
		hfn_t stop = next ? min(end, next->base_vfn) : end;

		if (cur < stop) {
			struct kvm_dsm_memory_slot *gap;

			if (slots->used_slots + old->used_slots - i >=
			    ARRAY_SIZE(slots->memslots)) {
				ret = -ENOSPC;
				goto fail;
			}
			gap = &slots->memslots[slots->used_slots];
			gap->base_vfn = cur;
			gap->npages = stop - cur;
			ret = dsm_create_memslot(gap, gap->npages);
			if (ret)
				goto fail;
			slots->used_slots++;
			cur = stop;
		}
		if (next) {
			slots->memslots[slots->used_slots++] = *next;
			cur = max(cur, next->base_vfn + next->npages);
		}
	}
	if (slots->used_slots == old->used_slots) {
		kvfree(slots);
		return 0;
	}
	rcu_assign_pointer(kvm->arch.gvm->dsm_hvaslots, slots);
	synchronize_srcu_expedited(&kvm->srcu);
	kvfree(old);
	return 0;

fail:
	/* Entries copied from the active directory remain owned by it. */
	for (j = 0; j < slots->used_slots; j++) {
		struct kvm_dsm_memory_slot *gap = &slots->memslots[j];

		if (search_hvaslots(old, gap->base_vfn))
			continue;
		kvfree(gap->vfn_dsm_state);
		kvfree(gap->rmap);
		kvfree(gap->backup_rmap);
		kfree(gap->rmap_lock);
	}
	kvfree(slots);
	return ret;
}

/* This should happen before the new memslot is added to kvm_memslots */
static int kvm_dsm_add_memslot(struct kvm *kvm, struct kvm_memory_slot *slot,
		u8 as_id)
{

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
				u8 mapped_as;
				gfn_iter = __kvm_dsm_vfn_to_gfn(hvaslot, true, hvaslot->base_vfn,
						&mapped_as, &iter_idx, NULL);
				if (gfn_iter == ~0ULL)
					break;
				if (mapped_as == as_id && gfn_iter <= gfn && gfn_iter +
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
		if (!new_hvaslot || new_hvaslot == hvaslot)
			continue;
		npages = min(gfn_end - gfn, min(hvaslot->npages - (gfn - gfn_iter),
					new_hvaslot->npages - (vfn - new_hvaslot->base_vfn)));
		/* Retrieve DSM state from backup in case of gfn->vfn mapping changes. */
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
		kvm_dsm_rmap_remove(kvm, hvaslot, true,
				gvm_encode_gfn(gfn, slot->as_id),
				hvaslot->base_vfn + gfn - gfn_iter, npages);
	}

	for (gfn = slot->base_gfn; gfn < gfn_end; gfn += npages) {
		vfn = __gfn_to_vfn_memslot(slot, gfn);
		hvaslot = gfn_to_hvaslot(kvm, slot, gfn);
		if (!hvaslot) {
			ret = -EFAULT;
			goto out_free;
		}
		npages = min(gfn_end - gfn, hvaslot->base_vfn + hvaslot->npages - vfn);
		ret = kvm_dsm_rmap_add(kvm, hvaslot, false,
				gvm_encode_gfn(gfn, slot->as_id), vfn, npages);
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
		kvm_dsm_rmap_remove(kvm, hvaslot, false,
				gvm_encode_gfn(gfn, slot->as_id), vfn, npages);
	}
	return ret;
}

/* This should happen after the old memslot is marked invalid in kvm_memslots */
static void kvm_dsm_remove_memslot(struct kvm *kvm, const struct kvm_memory_slot *slot)
{
	struct kvm_dsm_memory_slot *hvaslot;
	unsigned long npages;
	gfn_t gfn, gfn_end;
	hfn_t vfn;

	gfn_end = slot->base_gfn + slot->npages;
	for (gfn = slot->base_gfn; gfn < gfn_end; gfn += npages) {
		vfn = __gfn_to_vfn_memslot(slot, gfn);
		hvaslot = gfn_to_hvaslot(kvm, slot, gfn);
		if (!hvaslot)
			return;
		npages = min(gfn_end - gfn, hvaslot->base_vfn + hvaslot->npages - vfn);
		kvm_dsm_rmap_remove(kvm, hvaslot, false,
				gvm_encode_gfn(gfn, slot->as_id), vfn, npages);
		/* Backup dsm state. */
		kvm_dsm_rmap_add(kvm, hvaslot, true,
				gvm_encode_gfn(gfn, slot->as_id), vfn, npages);
	}
}

int kvm_dsm_prepare_memslot(struct kvm *kvm, const struct kvm_memory_slot *old,
			    struct kvm_memory_slot *new)
{
	int ret;

	/* KVM has invalidated the old slot. Preserve its rmap until all
	 * fallible setup for the replacement has succeeded.
	 */
	if (gvm_dsm_slot(new)) {
		ret = kvm_dsm_register_memslot_hva(kvm, new);
		if (ret)
			return ret;
		ret = kvm_dsm_add_memslot(kvm, new, new->as_id);
		if (ret)
			return ret;
	}
	if (gvm_dsm_slot(old))
		kvm_dsm_remove_memslot(kvm, old);
	return 0;
}
