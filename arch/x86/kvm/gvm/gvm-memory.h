/* SPDX-License-Identifier: GPL-2.0 */
#include "mmu.h"
#include "smm.h"
#include "gvm-shm.h"

static inline bool gvm_uses_shm(struct kvm *kvm)
{
	return READ_ONCE(kvm->arch.gvm_shm);
}
