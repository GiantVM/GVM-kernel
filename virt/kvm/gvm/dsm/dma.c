// SPDX-License-Identifier: GPL-2.0
#include "dsm.h"

/* Both the guest RAM mapping and the device buffer belong to QEMU.
 * Neither is a kernel pointer, including on hosts with privileged access
 * to user mappings disabled.
 */
static int dsm_copy_user(void __user *dst, const void __user *src, size_t len)
{
	char buf[256];

	while (len) {
		size_t n = min(len, sizeof(buf));

		if (copy_from_user(buf, src, n) || copy_to_user(dst, buf, n))
			return -EFAULT;
		dst += n;
		src += n;
		len -= n;
	}
	return 0;
}

static int kvm_dsm_memcpy(struct kvm *kvm, unsigned long host_virt_addr,
		unsigned long userspace_addr, unsigned long length, bool write)
{
	struct kvm_dsm_memory_slot *slot;
	struct kvm_memory_slot *memslot;
	hfn_t vfn, vfn_end;
	gfn_t gfn;
	u8 as_id;
	unsigned long npages, gfn_npages, i, j;
	unsigned long hva_start, hva_end, l;
	void __user *user_buf, *ram;
	int idx, ret = 0;

	if (!length || !access_ok((void __user *)host_virt_addr, length) ||
	    !access_ok((void __user *)userspace_addr, length))
		return -EINVAL;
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

		mutex_lock(&kvm->arch.gvm->dsm_lock);
		for (i = 0; i < npages; i++) {
			dsm_lock(kvm, slot, vfn + i,NULL);
		}

		for (i = 0; i < npages; i += gfn_npages) {
			gfn = __kvm_dsm_vfn_to_gfn(slot, false, vfn + i, &as_id, NULL,NULL);
			memslot = gfn == (gfn_t)-1 ? NULL :
				__gfn_to_memslot(__kvm_memslots(kvm, as_id), gfn);
			if (!gvm_dsm_slot(memslot) ||
			    __gfn_to_vfn_memslot(memslot, gfn) != vfn + i) {
				ret = -EFAULT;
				goto out_unlock;
			}
			gfn_npages = min(npages - i, (unsigned long)(memslot->base_gfn +
						memslot->npages - gfn));
			for (j = 0; j < gfn_npages; j++) {
				ret = kvm_dsm_page_fault(kvm, memslot, gfn + j, as_id, write);
				if (ret < 0)
					goto out_unlock;
			}
		}

do_memcpy:
		hva_start = max(host_virt_addr, (unsigned long)(vfn << PAGE_SHIFT));
		user_buf = (void __user *)(userspace_addr + hva_start - host_virt_addr);
		if (slot) {
			hva_end = min(host_virt_addr + length, (unsigned long)
					(slot->base_vfn + slot->npages) << PAGE_SHIFT);
		} else {
			hva_end = min(host_virt_addr + length, (unsigned long)
					(vfn + 1) << PAGE_SHIFT);
		}
		l = hva_end - hva_start;
		ram = (void __user *)hva_start;
		ret = write ? dsm_copy_user(ram, user_buf, l) :
			      dsm_copy_user(user_buf, ram, l);
		if (!slot) {
			if (ret)
				goto out;
			continue;
		}

out_unlock:
		for (i = 0; i < npages; i++) {
			dsm_unlock_fast_path(slot, vfn + i, false);
			dsm_unlock(kvm, slot, vfn + i,NULL);
		}
		mutex_unlock(&kvm->arch.gvm->dsm_lock);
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
	u8 as_id;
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

		mutex_lock(&kvm->arch.gvm->dsm_lock);
		for (i = 0; i < npages; i++) {
			dsm_lock(kvm, slot, vfn + i,NULL);
		}

		for (i = 0; i < npages; i += gfn_npages) {
			gfn = __kvm_dsm_vfn_to_gfn(slot, false, vfn + i, &as_id, NULL,NULL);
			memslot = gfn == (gfn_t)-1 ? NULL :
				__gfn_to_memslot(__kvm_memslots(kvm, as_id), gfn);
			if (!gvm_dsm_slot(memslot) ||
			    __gfn_to_vfn_memslot(memslot, gfn) != vfn + i) {
				ret = -EFAULT;
				goto out_unlock;
			}
			gfn_npages = min(npages - i, (unsigned long)(memslot->base_gfn +
						memslot->npages - gfn));
			for (j = 0; j < gfn_npages; j++) {
				/*
				 * Even a DMA read must pin the local owner exclusively.
				 * A shared read pin can otherwise block the invalidate
				 * needed by a later write mapping on the same page.
				 * Keep the original DMA direction for pin accounting.
				 */
				ret = kvm_dsm_page_fault(kvm, memslot, gfn + j, as_id, true);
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
		mutex_unlock(&kvm->arch.gvm->dsm_lock);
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

long gvm_dma_ioctl(struct kvm *kvm, unsigned int ioctl, void __user *argp)
{
	int r;

	switch (ioctl) {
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
	return r;
}
