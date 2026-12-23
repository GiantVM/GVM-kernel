// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include "gvm-ops.h"
#include <kvm/arm_psci.h>
#include "vgic/vgic.h"

void kvm_gvm_forward(struct kvm_vcpu *vcpu, u32 kind, u32 target,
		     u64 addr, u64 value, u32 flags)
{
	vcpu->arch.gvm_event = (struct kvm_gvm_arm_event) {
		.kind = kind, .source = vcpu->vcpu_id, .target = target,
		.address = addr, .value = value, .flags = flags,
	};
	kvm_make_request(KVM_REQ_GVM_FORWARD, vcpu);
}

int kvm_gvm_send_event(struct kvm *kvm, const struct kvm_gvm_arm_event *event)
{
	if (!smp_load_acquire(&kvm->arch.gvm_irqs))
		return -ENOTCONN;
	return kvm->arch.gvm_ops->arch.send_event(kvm, event);
}

EXPORT_SYMBOL_NS_GPL(kvm_dsm_vgic_mmio_write, KVM_GVM);
EXPORT_SYMBOL_NS_GPL(vgic_v3_dispatch_sgi, KVM_GVM);
EXPORT_SYMBOL_NS_GPL(kvm_psci_start_cpu, KVM_GVM);
EXPORT_SYMBOL_NS_GPL(kvm_vgic_inject_irq, KVM_GVM);
