// SPDX-License-Identifier: GPL-2.0
#include <linux/kvm_host.h>
#include "../../kvm_mm.h"
#include "gvm-ops.h"

/*
 * GFNs come in shifted left by one. Store the common single mapping
 * inline with bit 0 set. Only aliases need an allocation. A zero value
 * ends the chain, otherwise an untagged value is an aligned pointer.
 * All access is serialized by the slot's rmap_lock.
 */
struct gvm_alias {
	gfn_t encoded;
	kvm_dsm_rmap_t next;
};

static struct gvm_alias *rmap_alias(kvm_dsm_rmap_t map)
{
	return map.value & 1 ? NULL : (struct gvm_alias *)(uintptr_t)map.value;
}

static gfn_t rmap_pop(kvm_dsm_rmap_t *iter)
{
	struct gvm_alias *alias = rmap_alias(*iter);
	gfn_t encoded = iter->value & ~1ULL;

	if (alias) {
		*iter = alias->next;
		return alias->encoded;
	}
	iter->value = 0;
	return encoded;
}

static kvm_dsm_rmap_t *kvm_dsm_rmap_head(struct kvm_dsm_memory_slot *slot,
					    bool backup, hfn_t vfn)
{
	unsigned long idx;

	if (!slot || vfn < slot->base_vfn ||
	    vfn >= slot->base_vfn + slot->npages)
		return NULL;

	idx = vfn - slot->base_vfn;
	if (backup && !slot->backup_rmap)
		return NULL;
	if (!backup && !slot->rmap)
		return NULL;

	return backup ? &slot->backup_rmap[idx] : &slot->rmap[idx];
}

static gfn_t kvm_dsm_decode_gfn(gfn_t encoded, u8 *as_id)
{
	if (as_id)
		*as_id = FIELD_GET(GFN_AS_MASK, encoded);

	return (encoded & ~(GFN_PRESENT_MASK | GFN_AS_MASK)) >> 1;
}

static int kvm_dsm_gfn_list_add(gfn_t gfn, kvm_dsm_rmap_t *head)
{
	struct gvm_alias *alias;
	kvm_dsm_rmap_t iter = *head;

	if (!head->value) {
		head->value = gfn | 1;
		return 0;
	}
	while (iter.value)
		if (rmap_pop(&iter) == gfn)
			return 0;

	alias = kmalloc(sizeof(*alias), GFP_KERNEL);
	if (!alias)
		return -ENOMEM;
	alias->encoded = gfn;
	alias->next = *head;
	head->value = (uintptr_t)alias;
	return 0;
}

static void kvm_dsm_gfn_list_remove(gfn_t gfn, kvm_dsm_rmap_t *head)
{
	struct gvm_alias *alias;

	while ((alias = rmap_alias(*head))) {
		if (alias->encoded == gfn) {
			*head = alias->next;
			kfree(alias);
			return;
		}
		head = &alias->next;
	}
	if (head->value == (gfn | 1))
		head->value = 0;
}

int kvm_dsm_rmap_add(struct kvm *kvm, struct kvm_dsm_memory_slot *slot,
		     bool backup, gfn_t gfn, hfn_t vfn, unsigned long npages)
{
	kvm_dsm_rmap_t *head;
	unsigned long i;
	int ret = 0;

	if (!slot || !slot->rmap_lock)
		return -EINVAL;

	mutex_lock(slot->rmap_lock);
	for (i = 0; i < npages; i++, gfn += 2, vfn++) {
		head = kvm_dsm_rmap_head(slot, backup, vfn);
		if (!head) {
			ret = -EINVAL;
			break;
		}

		ret = kvm_dsm_gfn_list_add(gfn, head);
		if (ret)
			break;
	}

	if (!ret)
		goto out;

	while (i--) {
		gfn -= 2;
		vfn--;
		head = kvm_dsm_rmap_head(slot, backup, vfn);
		if (head)
			kvm_dsm_gfn_list_remove(gfn, head);
	}

out:
	mutex_unlock(slot->rmap_lock);
	return ret;
}

void kvm_dsm_rmap_remove(struct kvm *kvm, struct kvm_dsm_memory_slot *slot,
			 bool backup, gfn_t gfn, hfn_t vfn,
			 unsigned long npages)
{
	kvm_dsm_rmap_t *head;
	unsigned long i;

	if (!slot || !slot->rmap_lock)
		return;

	mutex_lock(slot->rmap_lock);
	for (i = 0; i < npages; i++, gfn += 2, vfn++) {
		head = kvm_dsm_rmap_head(slot, backup, vfn);
		if (head)
			kvm_dsm_gfn_list_remove(gfn, head);
	}
	mutex_unlock(slot->rmap_lock);
}

static void rmap_free_aliases(kvm_dsm_rmap_t head)
{
	struct gvm_alias *alias;

	while ((alias = rmap_alias(head))) {
		head = alias->next;
		kfree(alias);
	}
}

void kvm_dsm_free_rmap(struct kvm *kvm, struct kvm_dsm_memory_slot *slot)
{
	unsigned long i;

	for (i = 0; i < slot->npages; i++) {
		if (slot->rmap)
			rmap_free_aliases(slot->rmap[i]);
		if (slot->backup_rmap)
			rmap_free_aliases(slot->backup_rmap[i]);
	}
}

gfn_t __kvm_dsm_vfn_to_gfn(struct kvm_dsm_memory_slot *slot, bool backup,
			   hfn_t vfn, u8 *as_id, int *iter_idx,
			   struct kvm_memory_slot *memslot)
{
	kvm_dsm_rmap_t iter;
	kvm_dsm_rmap_t *head;
	gfn_t gfn = ~0ULL;
	int count = 0;

	head = kvm_dsm_rmap_head(slot, backup, vfn);
	if (!head) {
		if (iter_idx)
			*iter_idx = -1;
		goto fallback;
	}

	mutex_lock(slot->rmap_lock);
	for (iter = *head; iter.value;) {
		gfn_t encoded = rmap_pop(&iter);
		if (!iter_idx || count++ == *iter_idx) {
			gfn = kvm_dsm_decode_gfn(encoded, as_id);
			if (iter_idx)
				*iter_idx = count;
			goto out_unlock;
		}
	}

	if (iter_idx)
		*iter_idx = -1;
out_unlock:
	mutex_unlock(slot->rmap_lock);

	if (gfn != ~0ULL)
		return gfn;

fallback:
	if (memslot) {
		if (as_id)
			*as_id = memslot->as_id;
		return vfn - slot->base_vfn + memslot->base_gfn;
	}
	return ~0ULL;
}

/* One pending access-right change, queued on the waiter's stack. */
struct gvm_apply {
	struct llist_node node;
	struct kvm_dsm_memory_slot *slot;
	hfn_t vfn;
	unsigned long access;
	bool done;
};

/* Up to this many memslots' rmap locks are held by one pass. */
#define GVM_APPLY_SLOTS 8

/* Called with a->slot->rmap_lock and the MMU lock held. */
static bool gvm_apply_one(struct kvm *kvm, struct gvm_apply *a)
{
	kvm_dsm_rmap_t iter;
	struct kvm_memslots *memslots;
	struct kvm_memory_slot *target_slot;
	kvm_dsm_rmap_t *head = kvm_dsm_rmap_head(a->slot, false, a->vfn);
	bool flush = false;

	if (a->access != DSM_INVALID && a->access != DSM_MODIFIED &&
	    a->access != DSM_SHARED)
		return false;
	for (iter = *head; iter.value;) {
		gfn_t encoded = rmap_pop(&iter);
		u8 as_id = 0;
		gfn_t gfn = kvm_dsm_decode_gfn(encoded, &as_id);

		memslots = __kvm_memslots(kvm, as_id);
		target_slot = __gfn_to_memslot(memslots, gfn);
		if (!target_slot || target_slot->flags & KVM_MEMSLOT_INVALID)
			continue;
		if (gfn_to_hvaslot(kvm, target_slot, gfn) != a->slot ||
		    __gfn_to_vfn_memslot(target_slot, gfn) != a->vfn)
			continue;
		flush |= kvm_gvm_restrict(kvm, target_slot, gfn,
					  a->access == DSM_SHARED);
	}
	return flush;
}

/*
 * Apply queued changes under one MMU lock and one remote TLB flush.
 * Entries whose slot did not fit are returned for another pass.
 */
static struct llist_node *gvm_apply_pass(struct kvm *kvm,
					 struct llist_node *batch)
{
	struct kvm_dsm_memory_slot *locked[GVM_APPLY_SLOTS];
	struct llist_node *node, *next, *rest = NULL, *done = NULL;
	struct gvm_apply *a;
	bool flush = false;
	int n = 0, i;

	for (node = batch; node; node = node->next) {
		a = llist_entry(node, struct gvm_apply, node);
		for (i = 0; i < n && locked[i] != a->slot; i++)
			;
		if (i == n && n < GVM_APPLY_SLOTS)
			locked[n++] = a->slot;
	}
	/* Only the combiner ever holds more than one rmap lock. */
	for (i = 0; i < n; i++)
		mutex_lock(locked[i]->rmap_lock);
	KVM_MMU_LOCK(kvm);
	for (node = batch; node; node = next) {
		next = node->next;
		a = llist_entry(node, struct gvm_apply, node);
		for (i = 0; i < n && locked[i] != a->slot; i++)
			;
		if (i == n) {
			node->next = rest;
			rest = node;
			continue;
		}
		flush |= gvm_apply_one(kvm, a);
		node->next = done;
		done = node;
	}
	if (flush)
		kvm_flush_remote_tlbs(kvm);
	KVM_MMU_UNLOCK(kvm);
	for (i = 0; i < n; i++)
		mutex_unlock(locked[i]->rmap_lock);
	/* A waiter may return once it sees done, so touch each entry last. */
	for (node = done; node; node = next) {
		next = node->next;
		a = llist_entry(node, struct gvm_apply, node);
		smp_store_release(&a->done, true);
	}
	return rest;
}

/*
 * Server threads queue their changes and whoever takes apply_lock first
 * applies the whole queue. Each caller still returns only after its own
 * change and the TLB flush covering it are complete, so a page is never
 * handed to another node before its local mappings are revoked.
 */
void kvm_dsm_apply_access_right(struct kvm *kvm,
		struct kvm_dsm_memory_slot *slot, hfn_t vfn, unsigned long dsm_access)
{
	struct kvm_gvm *gvm = kvm->arch.gvm;
	struct gvm_apply self = {
		.slot = slot,
		.vfn = vfn,
		.access = dsm_access,
	};
	struct llist_node *batch;

	/*
	 * This should rarely race since we almost always do the memslot
	 * manipulation at the initialization stage and never modify them
	 * afterwards. The most likely cause of race would be concurrent accesses
	 * to a dual-port MMIO device.
	 */
	if (!kvm_dsm_rmap_head(slot, false, vfn)) {
		printk_ratelimited(KERN_ERR "GVM DSM apply_access: node=%u vfn=0x%llx access=0x%lx no_rmap_head base_vfn=0x%llx npages=%lu\n",
				   READ_ONCE(kvm->arch.dsm_id),
				   (unsigned long long)vfn, dsm_access,
				   (unsigned long long)slot->base_vfn,
				   slot->npages);
		return;
	}

	llist_add(&self.node, &gvm->apply_pending);
	mutex_lock(&gvm->apply_lock);
	if (!smp_load_acquire(&self.done)) {
		batch = llist_del_all(&gvm->apply_pending);
		while (batch)
			batch = gvm_apply_pass(kvm, batch);
	}
	mutex_unlock(&gvm->apply_lock);
}
