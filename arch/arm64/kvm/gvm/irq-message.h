/* SPDX-License-Identifier: GPL-2.0 */
struct irq_msg {
	struct kvm_gvm_arm_event event;
	s32 status;
	u32 reply;
};

struct gvm_irq_arch {
	/* The GIC needs no extra per-router state. */
};
