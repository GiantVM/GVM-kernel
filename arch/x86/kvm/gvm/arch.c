// SPDX-License-Identifier: GPL-2.0
#include "gvm-ops.h"
#include "x86.h"
#include "lapic.h"

static bool gvm_vcpu_local(struct kvm_lapic *apic)
{
	return apic && READ_ONCE(apic->vcpu->arch.gvm_runs_here);
}

/*
 * True only when an x2APIC ICR write is a FIXED IPI and every destination
 * vCPU has entered KVM_RUN on this host. Remote vCPUs are parked by QEMU and
 * never run here, so they are never classified local; a local vCPU that has
 * not run yet, an empty destination set, broadcasts, INIT/SIPI/NMI/SMI and
 * all-including/all-but-self shorthands all return false and keep the
 * original forward-to-every-peer path. The peer's replay of a local-only IPI
 * only reaches its parked copies, so skipping it changes no guest-visible
 * delivery. Destinations are computed with the same map lookup used by
 * kvm_irq_delivery_to_apic_fast(); if the map cannot answer, every vCPU is
 * matched with kvm_apic_match_dest(), the reference semantics.
 */
bool gvm_ipi_targets_local(struct kvm_lapic *src, u64 icr)
{
	struct kvm *kvm = src->vcpu->kvm;
	struct kvm_lapic_irq irq = {
		.vector = (u32)icr & APIC_VECTOR_MASK,
		.delivery_mode = (u32)icr & APIC_MODE_MASK,
		.dest_mode = (u32)icr & APIC_DEST_MASK,
		.level = ((u32)icr & APIC_INT_ASSERT) != 0,
		.trig_mode = (u32)icr & APIC_INT_LEVELTRIG,
		.shorthand = (u32)icr & APIC_SHORT_MASK,
		.dest_id = (u32)(icr >> 32),
	};
	struct kvm_lapic **dst = NULL, *map_src = src;
	struct kvm_apic_map *map;
	struct kvm_vcpu *vcpu;
	unsigned long bitmap, i;
	bool ok, found = false;

	if (!apic_x2apic_mode(src) || irq.delivery_mode != APIC_DM_FIXED)
		return false;
	if (irq.shorthand == APIC_DEST_SELF)
		return true;	/* the sender is executing on this host */
	if (irq.shorthand != APIC_DEST_NOSHORT || irq.dest_id == X2APIC_BROADCAST)
		return false;

	rcu_read_lock();
	map = rcu_dereference(kvm->arch.apic_map);
	ok = kvm_apic_map_get_dest_lapic(kvm, &map_src, &irq, map, &dst, &bitmap);
	if (ok) {
		for_each_set_bit(i, &bitmap, 16) {
			if (!dst[i])
				continue;
			if (!gvm_vcpu_local(dst[i])) {
				rcu_read_unlock();
				return false;
			}
			found = true;
		}
	}
	rcu_read_unlock();
	if (ok)
		return found;

	kvm_for_each_vcpu(i, vcpu, kvm) {
		if (!lapic_in_kernel(vcpu) ||
		    !kvm_apic_match_dest(vcpu, src, irq.shorthand, irq.dest_id,
					 irq.dest_mode))
			continue;
		if (!gvm_vcpu_local(vcpu->arch.apic))
			return false;
		found = true;
	}
	return found;
}

long gvm_arch_ioctl(struct kvm *kvm, unsigned int ioctl, unsigned long arg)
{
	void __user *argp = (void __user *)arg;
	int r;

	switch (ioctl) {
	case KVM_GVM_SET_TSC:
		return gvm_set_tsc(kvm, argp);
	case KVM_GVM_SHM_ENABLE: {
		struct kvm_gvm_shm p;

		if (copy_from_user(&p, argp, sizeof(p)))
			return -EFAULT;
		mutex_lock(&kvm->arch.gvm->dsm_lock);
		r = kvm_gvm_shm_enable(kvm, &p);
		mutex_unlock(&kvm->arch.gvm->dsm_lock);
		return r;
	}
	case KVM_DSM_IPI: {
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
		kvm_lapic_reg_write_remote(vcpu->arch.apic, params.val, params.val2, params.dest_id);
		break;
	}
	case KVM_DSM_X2APIC: {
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
	default:
		return kvm_vm_ioctl_dsm(kvm, ioctl, arg);
	}
out:
	return r;
}

void gvm_arch_init(struct kvm_gvm_ops *ops)
{
	ops->caps |= KVM_GVM_CAP_SHM | KVM_GVM_CAP_SHM_IRQ;
	ops->arch.ipi_targets_local = gvm_ipi_targets_local;
	ops->arch.irq_apic_base = gvm_irq_apic_base;
	ops->arch.irq_apic_write = gvm_irq_apic_write;
	ops->arch.irq_remote = gvm_irq_remote;
	ops->arch.irq_send = gvm_irq_send;
	ops->arch.irq_eoi = gvm_irq_eoi;
	ops->arch.irq_bus_read = gvm_irq_bus_read;
	ops->arch.irq_bus_write = gvm_irq_bus_write;
}

void gvm_arch_destroy(struct kvm *kvm)
{
	kvm_gvm_shm_leave(kvm);
}
