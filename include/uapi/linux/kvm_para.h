/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef _UAPI__LINUX_KVM_PARA_H
#define _UAPI__LINUX_KVM_PARA_H

/*
 * This header file provides a method for making a hypercall to the host
 * Architectures should define:
 * - kvm_hypercall0, kvm_hypercall1...
 * - kvm_arch_para_features
 * - kvm_para_available
 */

/* Return values for hypercalls */
#define KVM_ENOSYS		1000
#define KVM_EFAULT		EFAULT
#define KVM_EINVAL		EINVAL
#define KVM_E2BIG		E2BIG
#define KVM_EPERM		EPERM
#define KVM_EOPNOTSUPP		95

#define KVM_HC_VAPIC_POLL_IRQ		1
#define KVM_HC_MMU_OP			2
#define KVM_HC_FEATURES			3
#define KVM_HC_PPC_MAP_MAGIC_PAGE	4
#define KVM_HC_KICK_CPU			5
#define KVM_HC_MIPS_GET_CLOCK_FREQ	6
#define KVM_HC_MIPS_EXIT_VM		7
#define KVM_HC_MIPS_CONSOLE_OUTPUT	8
#define KVM_HC_CLOCK_PAIRING		9
#define KVM_HC_SEND_IPI		10
#define KVM_HC_SCHED_YIELD		11
#define KVM_HC_MAP_GPA_RANGE		12

/* Private GiantVM ABI, x86-64 CPL0 only. No guest memory operands.
 * RAX: call number -> signed status; RBX: operation -> result;
 * RCX: publication value. QUERY returns the ABI magic in RBX.
 */
#define KVM_HC_GVM_JIFFIES       0x47564d10
#define KVM_GVM_JIFFIES_MAGIC    0x47564d4a49460001ULL
#define KVM_GVM_JIFFIES_QUERY    0
#define KVM_GVM_JIFFIES_READ     1
#define KVM_GVM_JIFFIES_PUBLISH  2
#define KVM_GVM_JIFFIES_INVALIDATE 3

/* Coarse realtime: RAX=status, RBX=seconds/magic, RCX=nanoseconds.
 * Input RBX=operation, RCX=seconds, RDX=nanoseconds. No guest pointers.
 * Network operation numbers are distinct from the jiffies ABI.
 */
#define KVM_GVM_PVTIME_QUERY 0x17
#define KVM_GVM_PVTIME_MAGIC 0x47564d5056540001ULL
#define KVM_GVM_COARSE_PAGE_QUERY 0x14
#define KVM_GVM_COARSE_PAGE_PREPARE 0x15
#define KVM_GVM_COARSE_PAGE_COMMIT 0x16

#define KVM_HC_GVM_COARSE_TIME       0x47564d12
#define KVM_GVM_COARSE_MAGIC         0x47564d4352530001ULL
#define KVM_GVM_COARSE_QUERY         0x10
#define KVM_GVM_COARSE_READ          0x11
#define KVM_GVM_COARSE_PUBLISH       0x12
#define KVM_GVM_COARSE_INVALIDATE    0x13

/*
 * hypercalls use architecture specific
 */
#include <asm/kvm_para.h>

#endif /* _UAPI__LINUX_KVM_PARA_H */
