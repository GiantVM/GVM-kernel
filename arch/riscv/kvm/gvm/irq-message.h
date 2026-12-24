// SPDX-License-Identifier: GPL-2.0
#include "gvm-arch-irq.h"
struct irq_msg {
	struct gvm_riscv_event event;
	s32 status;
	u32 reply;
};

struct gvm_irq_arch {};
