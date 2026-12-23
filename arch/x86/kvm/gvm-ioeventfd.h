// SPDX-License-Identifier: GPL-2.0
#ifndef KVM_X86_GVM_IOEVENTFD_H
#define KVM_X86_GVM_IOEVENTFD_H
#include <linux/kvm_host.h>
int gvm_notify_attach(struct kvm *kvm, void __user *arg);
int gvm_notify_export(struct kvm *kvm, void __user *arg);
void gvm_notify_stop(struct kvm *kvm);
void gvm_notify_free(struct kvm *kvm);
#endif
