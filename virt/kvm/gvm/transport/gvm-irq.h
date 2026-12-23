/* SPDX-License-Identifier: GPL-2.0 */
#ifndef KVM_GVM_IRQ_H
#define KVM_GVM_IRQ_H
#include <linux/kvm_host.h>
int gvm_irq_attach(struct kvm *kvm, void __user *arg, bool rdma);
void gvm_irq_stop(struct kvm *kvm);
void gvm_irq_free(struct kvm *kvm);
#include "gvm-arch-irq.h"
#endif
