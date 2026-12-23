// SPDX-License-Identifier: GPL-2.0
/* GiantVM x86 interrupt routing. No sleeping or socket I/O under APIC locks. */
#include <linux/kvm_host.h>
#include "gvm-types.h"
#include <linux/kthread.h>
#include <linux/kfifo.h>
#include <linux/net.h>
#include <linux/tcp.h>
#include <net/sock.h>
#include "irq.h"
#include "lapic.h"
#include "ioapic.h"
#include "gvm-irq.h"
#include "gvm-irq-rdma.h"

#include "irq-link.h"

bool gvm_irq_remote(struct kvm_vcpu *v)
{
	/* Pair with publication of the immutable owner map in gvm_irq_attach(). */
	struct gvm_irq_router *r = smp_load_acquire(&v->kvm->arch.gvm_irqs);

	return r && r->arch.owner[v->vcpu_id] < DSM_MAX_INSTANCES &&
	       r->arch.owner[v->vcpu_id] != v->kvm->arch.dsm_id;
}

static bool routing_reg(u64 reg)
{
	return reg == APIC_ID || reg == APIC_LDR || reg == APIC_DFR ||
	       reg == APIC_SPIV;
}

/* Keep mode changes ordered with the other LAPIC routing registers. */
static void replicate_apic(struct kvm_vcpu *v, struct irq_msg *m)
{
	struct gvm_irq_router *r = smp_load_acquire(&v->kvm->arch.gvm_irqs);
	int i;

	if (!r || gvm_irq_remote(v))
		return;
	for (i = 0; i < v->kvm->arch.gvm->cluster_iplist_len; i++)
		if (i != v->kvm->arch.dsm_id)
			gvm_irq_enqueue(&r->peer[i], m);
}

void gvm_irq_apic_write(struct kvm_vcpu *v, u32 reg, u32 val)
{
	struct irq_msg m = { .type = APIC_STATE, .id = v->vcpu_id,
			     .addr = reg, .data = val };

	if (routing_reg(reg))
		replicate_apic(v, &m);
}

void gvm_irq_apic_base(struct kvm_vcpu *v, u64 base)
{
	struct irq_msg m = { .type = APIC_BASE_UPDATE, .id = v->vcpu_id,
			     .data = base };

	replicate_apic(v, &m);
}

/* Only the owner can update its parked copy. Acquire the vCPU mutex
 * outside SRCU, as in the vCPU ioctl path. Mode changes may touch VMCS.
 */
static int apply_apic_base(struct irq_peer *p, const struct irq_msg *m)
{
	struct kvm *kvm = p->kvm;
	struct msr_data msr = { .index = MSR_IA32_APICBASE, .data = m->data };
	struct kvm_vcpu *v;
	int ret;

	if (m->id >= KVM_MAX_VCPU_IDS || kvm->arch.gvm_irqs->arch.owner[m->id] != p->id)
		return -EINVAL;
	v = kvm_get_vcpu_by_id(kvm, m->id);
	if (!v || !lapic_in_kernel(v))
		return -EINVAL;
	mutex_lock(&v->mutex);
	if (READ_ONCE(v->arch.gvm_runs_here)) {
		mutex_unlock(&v->mutex);
		return -EINVAL;
	}
	vcpu_load(v);
	kvm_vcpu_srcu_read_lock(v);
	ret = kvm_set_apic_base(v, &msr);
	kvm_vcpu_srcu_read_unlock(v);
	vcpu_put(v);
	mutex_unlock(&v->mutex);
	if (!ret)
		p->base_updates++;
	return ret ? -EINVAL : 0;
}

int gvm_irq_send(struct kvm_vcpu *v, const struct kvm_lapic_irq *irq,
		 struct dest_map *map)
{
	struct gvm_irq_router *r = v->kvm->arch.gvm_irqs;
	struct irq_msg m = {
		.type = INJECT, .id = v->vcpu_id, .mode = irq->delivery_mode,
		.vector = irq->vector, .level = irq->level,
		.trigger = !!irq->trig_mode, .rtc = !!map,
	};

	/* KVM_HC_KICK_CPU uses APIC_DM_REMRD for PV unhalt. */
	if (m.mode == APIC_DM_EXTINT ||
	    gvm_irq_enqueue(&r->peer[r->arch.owner[m.id]], &m))
		return 0;
	if (map) {
		__set_bit(m.id, map->map);
		map->vectors[m.id] = m.vector;
	}
	return 1;
}

/* Owner zero maintains the full in-kernel IOAPIC, including remote IRR. */
bool gvm_irq_eoi(struct kvm_vcpu *v, int vector, bool level)
{
	/* Pair with publication of the immutable owner map in gvm_irq_attach(). */
	struct gvm_irq_router *r = smp_load_acquire(&v->kvm->arch.gvm_irqs);
	struct irq_msg m = { .type = EOI, .id = v->vcpu_id, .vector = vector };

	if (!r || !v->kvm->arch.dsm_id || !ioapic_in_kernel(v->kvm) ||
	    !test_and_clear_bit(vector, r->arch.eoi[v->vcpu_idx]))
		return false;
	m.trigger = level;
	gvm_irq_enqueue(&r->peer[0], &m);
	return true;
}

static bool chip_access(u8 bus, u64 a, int n)
{
	if (bus == KVM_MMIO_BUS)
		return (n == 1 || n == 2 || n == 4 || n == 8) &&
		       a >= IOAPIC_DEFAULT_BASE_ADDRESS &&
		       a < IOAPIC_DEFAULT_BASE_ADDRESS + IOAPIC_MEM_LENGTH &&
		       !(a & 15);
	return bus == KVM_PIO_BUS && n == 1 &&
	       (a == 0x20 || a == 0x21 || a == 0xa0 || a == 0xa1 ||
		a == 0x4d0 || a == 0x4d1 || (a >= 0x40 && a <= 0x43) || a == 0x61);
}

static int chip_io(struct kvm_vcpu *v, enum kvm_bus bus, gpa_t a, int n,
		   void *val, bool write)
{
	/* Pair with publication of the immutable owner map in gvm_irq_attach(). */
	struct gvm_irq_router *r = smp_load_acquire(&v->kvm->arch.gvm_irqs);
	struct irq_msg m = { .type = write ? IO_WRITE : IO_READ, .addr = a,
			     .len = n, .bus = bus, .id = v->vcpu_id };
	struct irq_peer *p;
	int ret;

	if (!r || !v->kvm->arch.dsm_id || !ioapic_in_kernel(v->kvm) ||
	    !chip_access(bus, a, n))
		return write ? kvm_io_bus_write(v, bus, a, n, val) :
			       kvm_io_bus_read(v, bus, a, n, val);
	p = &r->peer[0];
	if (write)
		memcpy(&m.data, val, n);
	mutex_lock(&p->rpc);
	reinit_completion(&p->done);
	ret = gvm_irq_enqueue(p, &m);
	if (!ret && (!wait_for_completion_timeout(&p->done, 5 * HZ) ||
		     READ_ONCE(p->failed))) {
		gvm_irq_fail(p);
		ret = -EIO;
	}
	if (!ret)
		ret = p->io_result;
	if (!ret && !write)
		memcpy(val, &p->reply, n);
	mutex_unlock(&p->rpc);
	return ret;
}

int gvm_irq_bus_read(struct kvm_vcpu *v, enum kvm_bus bus, gpa_t a,
		     int n, void *val)
{
	return chip_io(v, bus, a, n, val, false);
}

int gvm_irq_bus_write(struct kvm_vcpu *v, enum kvm_bus bus, gpa_t a,
		      int n, const void *val)
{
	return chip_io(v, bus, a, n, (void *)val, true);
}

static int receive_irq(struct irq_peer *p, struct irq_msg *m)
{
	struct kvm *kvm = p->kvm;
	struct gvm_irq_router *r = kvm->arch.gvm_irqs;
	struct kvm_vcpu *v;
	struct kvm_lapic_irq irq = {
		.delivery_mode = m->mode, .vector = m->vector,
		.level = !!m->level, .trig_mode = m->trigger ? APIC_INT_LEVELTRIG : 0,
	};
	int owner, ret;

	if (m->id >= KVM_MAX_VCPU_IDS)
		return -EINVAL;
	v = kvm_get_vcpu_by_id(kvm, m->id);
	if (!v || !lapic_in_kernel(v))
		return -EINVAL;
	owner = r->arch.owner[m->id];
	if (m->type == APIC_STATE) {
		if (owner != p->id || !routing_reg(m->addr))
			return -EINVAL;
		kvm_lapic_reg_write_remote(v->arch.apic, m->addr, m->data, 0);
		return 0;
	}
	if (m->type == INJECT) {
		if (owner != kvm->arch.dsm_id || (m->mode & ~APIC_MODE_MASK) ||
		    m->mode == APIC_DM_EXTINT)
			return -EINVAL;
		if ((m->mode == APIC_DM_FIXED || m->mode == APIC_DM_LOWEST) &&
		    m->vector < 16)
			return 0;
		if (ioapic_in_kernel(kvm) && !p->id && (m->rtc || m->trigger))
			set_bit(m->vector, r->arch.eoi[v->vcpu_idx]);
		kvm_apic_set_irq(v, &irq, NULL);
		return 0;
	}
	if (!ioapic_in_kernel(kvm))
		return -EINVAL;
	if (m->type == IO_REPLY && !p->id && owner == kvm->arch.dsm_id) {
		p->reply = m->data;
		p->io_result = m->level ? -EOPNOTSUPP : 0;
		complete(&p->done);
		return 0;
	}
	if (kvm->arch.dsm_id || owner != p->id)
		return -EINVAL;
	if (m->type == EOI) {
		kvm_ioapic_update_eoi(v, m->vector, m->trigger ?
				       IOAPIC_LEVEL_TRIG : IOAPIC_EDGE_TRIG);
		return 0;
	}
	if (!chip_access(m->bus, m->addr, m->len))
		return -EINVAL;
	if (m->type == IO_READ)
		ret = kvm_io_bus_read(v, m->bus, m->addr, m->len, &m->data);
	else if (m->type == IO_WRITE)
		ret = kvm_io_bus_write(v, m->bus, m->addr, m->len, &m->data);
	else
		return -EINVAL;
	m->level = !!ret;
	m->type = IO_REPLY;
	return gvm_irq_enqueue(p, m);
}

int gvm_irq_receive(struct irq_peer *p, struct irq_msg *m)
{
	int idx, ret;

	if (m->type == APIC_BASE_UPDATE)
		return apply_apic_base(p, m);
	idx = srcu_read_lock(&p->kvm->srcu);
	ret = receive_irq(p, m);
	srcu_read_unlock(&p->kvm->srcu, idx);
	return ret;
}

int gvm_irq_validate(struct kvm *kvm, struct gvm_irq_router *r, u32 *ids, u32 cpus)
{
	int i;

	if (!irqchip_in_kernel(kvm))
		return -EINVAL;
	memset(r->arch.owner, 0xff, sizeof(r->arch.owner));
	for (i = 0; i < cpus; i++) {
		struct kvm_vcpu *v;

		if (ids[i] >= KVM_MAX_VCPU_IDS || r->arch.owner[ids[i]] != 0xff ||
		    ids[i] >= kvm->arch.max_vcpu_ids)
			return -EINVAL;
		v = kvm_get_vcpu_by_id(kvm, ids[i]);
		if (!v || !lapic_in_kernel(v) || READ_ONCE(v->arch.gvm_runs_here))
			return -EINVAL;
		r->arch.owner[ids[i]] = i / (cpus / kvm->arch.gvm->cluster_iplist_len);
	}
	return 0;
}
