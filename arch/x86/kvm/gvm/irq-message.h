/* SPDX-License-Identifier: GPL-2.0 */
enum { INJECT = 1, EOI, IO_READ, IO_WRITE, IO_REPLY, APIC_STATE, APIC_BASE_UPDATE };
struct irq_msg {
	u32 type, id;
	u16 mode;
	u8 vector, level, trigger, rtc, bus, len;
	u64 addr, data;
};

struct gvm_irq_arch {
	u8 owner[KVM_MAX_VCPU_IDS];
	unsigned long eoi[KVM_MAX_VCPUS][BITS_TO_LONGS(256)];
};
