// SPDX-License-Identifier: GPL-2.0
/* Guest-authoritative jiffies in VM-private host memory, never DSM RAM. */
#include <linux/kvm_host.h>
#include <linux/kvm_para.h>
#include <linux/slab.h>
#include <linux/xarray.h>
#include <linux/moduleparam.h>
#include <linux/file.h>
#include <linux/fs.h>
#include "gvm-time.h"
#include "x86.h"
#include "dsm.h"
#include "mmu.h"

/* Native-only read replicas; the DSM configuration keeps its host-local page. */
static unsigned int gvm_time_numa_nodes = 1;
module_param(gvm_time_numa_nodes, uint, 0444);
MODULE_PARM_DESC(gvm_time_numa_nodes, "Single-VM PV time replicas on host NUMA nodes 0..1");
static unsigned long long gvm_coarse_page_gpa;
module_param(gvm_coarse_page_gpa, ullong, 0444);
MODULE_PARM_DESC(gvm_coarse_page_gpa, "Boot-reserved CPU-only PV coarse-time page; zero disables");

/* Same-host instances join by an open shared-session inode, never by a
 * userspace pointer. Publication and writer lock stay entirely kernel-owned. */
struct gvm_shm_group {
    struct list_head link;
    struct file *file;
    unsigned long members;
    spinlock_t writer_lock;
    struct gvm_time_publication publication;
};
static LIST_HEAD(gvm_shm_groups);
static DEFINE_MUTEX(gvm_shm_groups_lock);

struct kvm_gvm_time {
    struct kvm *kvm;
    struct gvm_shm_group *shm;
    unsigned int shm_node;
	spinlock_t writer_lock;
	struct gvm_time_publication *publication;
	struct gvm_time_net *net, *coarse_net;
	/* Node 0: one client per node k >= 1 (coarse_nets[k]); node k: its listener. */
	struct gvm_time_net *coarse_nets[DSM_MAX_INSTANCES];
	struct gvm_coarse_slot *coarse_page;
    struct gvm_coarse_slot *numa_pages[2];
    unsigned int numa_page_count;
	struct mutex coarse_lock;
};

/* Keep host-visible struct kvm ABI unchanged for live module replacement.
 * The VM owns this entry: vCPUs and transport workers stop before erasure. */
static DEFINE_XARRAY(gvm_times);

static struct kvm_gvm_time *gvm_time_for(struct kvm *kvm)
{
	return xa_load(&gvm_times, (unsigned long)kvm);
}

/* Called before KVM_RUN. Memory sharing and CPU coordination are independent:
 * this does not enable DSM, create DSM slots, or start any network service. */
int kvm_gvm_shm_enable(struct kvm *kvm, const struct kvm_gvm_shm *p)
{
    struct kvm_gvm_time *t = gvm_time_for(kvm);
    struct gvm_shm_group *g, *found = NULL;
    struct file *file;
    int ret = 0;
    if (!t || p->nodes != 2 || p->node >= p->nodes || p->flags)
        return -EINVAL;
    file = fget(p->fd);
    if (!file) return -EBADF;
    if (!S_ISREG(file_inode(file)->i_mode) ||
        (file->f_mode & (FMODE_READ | FMODE_WRITE)) != (FMODE_READ | FMODE_WRITE)) {
        fput(file);
        return -EINVAL;
    }
    mutex_lock(&gvm_shm_groups_lock);
    if (t->shm || kvm->arch.dsm_enabled) { ret = -EBUSY; goto out; }
    list_for_each_entry(g, &gvm_shm_groups, link)
        if (file_inode(g->file) == file_inode(file)) { found = g; break; }
    if (!found) {
        found = kzalloc(sizeof(*found), GFP_KERNEL);
        if (!found) { ret = -ENOMEM; goto out; }
        found->file = get_file(file);
        spin_lock_init(&found->writer_lock);
        list_add_tail(&found->link, &gvm_shm_groups);
    }
    if (test_bit(p->node, &found->members)) { ret = -EEXIST; goto out; }
    __set_bit(p->node, &found->members);
    t->shm_node = p->node;
    kvm->arch.dsm_id = p->node;
    WRITE_ONCE(t->shm, found);
    WRITE_ONCE(kvm->arch.gvm_shm_enabled, true);
    pr_info("kvm-gvm-shm: node %u joined; DSM disabled, time publication shared\n",
            p->node);
out:
    mutex_unlock(&gvm_shm_groups_lock);
    fput(file);
    return ret;
}

static void gvm_shm_leave(struct kvm_gvm_time *t)
{
    struct gvm_shm_group *g = t->shm;
    if (!g) return;
    mutex_lock(&gvm_shm_groups_lock);
    __clear_bit(t->shm_node, &g->members);
    if (!g->members) {
        list_del(&g->link);
        fput(g->file);
        kfree(g);
    }
    WRITE_ONCE(t->kvm->arch.gvm_shm_enabled, false);
    t->shm = NULL;
    mutex_unlock(&gvm_shm_groups_lock);
}

static int kvm_gvm_time_alloc(struct kvm *kvm)
{
	struct kvm_gvm_time *t = kzalloc(sizeof(*t), GFP_KERNEL);
	int ret, i;

	if (!t)
		return -ENOMEM;
	BUILD_BUG_ON(sizeof(struct gvm_time_publication) > PAGE_SIZE);
	t->publication = (void *)get_zeroed_page(GFP_KERNEL);
	if (!t->publication) {
		kfree(t);
		return -ENOMEM;
	}
    if (gvm_time_numa_nodes < 1 || gvm_time_numa_nodes > 2 ||
        (gvm_time_numa_nodes > 1 && !gvm_coarse_page_gpa)) {
        ret = -EINVAL;
        goto fail_pages;
    }
    BUILD_BUG_ON(GVM_PVTIME_OFFSET + sizeof(struct gvm_pvtime_page) > GVM_TIME_DATA_OFFSET);
    BUILD_BUG_ON(GVM_TIME_DATA_OFFSET + sizeof(struct kvm_gvm_time_page) > PAGE_SIZE);
    if (gvm_coarse_page_gpa) {
        if ((gvm_coarse_page_gpa & (PAGE_SIZE - 1)) ||
            gvm_coarse_page_gpa < (gvm_time_numa_nodes - 1) * PAGE_SIZE) {
            ret = -EINVAL;
            goto fail_pages;
        }
        for (i = 0; i < gvm_time_numa_nodes; i++) {
            struct page *page;
            struct gvm_pvtime_page *p;
            if (!node_online(i)) {
                ret = -EINVAL;
                goto fail_pages;
            }
            page = alloc_pages_node(i, GFP_KERNEL | __GFP_ZERO | __GFP_THISNODE, 0);
            if (!page) {
                ret = -ENOMEM;
                goto fail_pages;
            }
            t->numa_pages[t->numa_page_count++] = page_address(page);
            p = (void *)page_address(page) + GVM_PVTIME_OFFSET;
            memset(p->tsc_offset, 0xff, sizeof(p->tsc_offset));
        }
        t->coarse_page = t->numa_pages[0];
    }
	mutex_init(&t->coarse_lock);
	t->kvm = kvm;
	spin_lock_init(&t->writer_lock);
	ret = xa_err(xa_store(&gvm_times, (unsigned long)kvm, t, GFP_KERNEL));
	if (!ret)
        return 0;
fail_pages:
    free_page((unsigned long)t->publication);
    for (i = 0; i < t->numa_page_count; i++)
        free_page((unsigned long)t->numa_pages[i]);
    kfree(t);
    return ret;
}

/* A plain VM must not reserve a guest page just because another VM
 * uses the host's PV time service. Publish state only on explicit opt-in.
 * Entries stay valid until VM destruction.
 */
int kvm_gvm_time_ensure(struct kvm *kvm)
{
	int ret = 0;

	if (gvm_time_for(kvm))
		return 0;
	mutex_lock(&kvm->arch.dsm_lock);
	if (!gvm_time_for(kvm))
		ret = kvm_gvm_time_alloc(kvm);
	mutex_unlock(&kvm->arch.dsm_lock);
	return ret;
}

void kvm_gvm_time_free(struct kvm *kvm)
{
	struct kvm_gvm_time *t = gvm_time_for(kvm);

	if (!t)
		return;
	/* VM destruction has already stopped and destroyed all vCPUs. */
    gvm_time_net_stop(t->net);
    {
        unsigned int k;
        for (k = 0; k < DSM_MAX_INSTANCES; k++) {
            gvm_time_net_stop(t->coarse_nets[k]);
            t->coarse_nets[k] = NULL;
        }
        t->coarse_net = NULL;
    }
    {
        unsigned int i;
        for (i = 0; i < t->numa_page_count; i++)
            free_page((unsigned long)t->numa_pages[i]);
    }
    gvm_shm_leave(t);
	free_page((unsigned long)t->publication);
	xa_erase(&gvm_times, (unsigned long)kvm);
	kfree(t);
}

static void gvm_time_publish(struct kvm_gvm_time *t, u64 value, bool valid)
{
	struct gvm_time_publication *p = t->shm ? &t->shm->publication :
        (gvm_time_net_publication(t->net) ?: t->publication);
	struct gvm_time_slot *s;
	unsigned long flags;
	u64 seq;

	spinlock_t *lock = t->shm ? &t->shm->writer_lock : &t->writer_lock;

	spin_lock_irqsave(lock, flags);
	seq = READ_ONCE(p->latest) + 1;
	if (unlikely(!seq))
		seq = 1;
	s = &p->slots[seq % GVM_TIME_SLOTS];
	WRITE_ONCE(s->sequence, 0);
	dma_wmb();
	WRITE_ONCE(s->jiffies, value);
	WRITE_ONCE(s->valid, valid);
	dma_wmb();
	smp_store_release(&s->sequence, seq);
	dma_wmb();
	smp_store_release(&p->latest, seq);
	spin_unlock_irqrestore(lock, flags);
}

int kvm_gvm_time_start(struct kvm *kvm)
{
    struct kvm_gvm_time *t = gvm_time_for(kvm);
    int ret;
    if (kvm->arch.dsm_enabled && t->numa_page_count > 1)
        return -EINVAL;
    ret = gvm_time_net_start(kvm, &t->net);

    if (ret)
        return ret;
    if (t->coarse_page && kvm->arch.dsm_enabled) {
        unsigned int k, nodes = kvm->arch.cluster_iplist_len;

        ret = 0;
        if (kvm->arch.dsm_id == 0) {
            for (k = 1; k < nodes && !ret; k++)
                ret = gvm_coarse_page_net_start(kvm, k, &t->coarse_nets[k]);
        } else {
            ret = gvm_coarse_page_net_start(kvm, kvm->arch.dsm_id,
                                            &t->coarse_nets[kvm->arch.dsm_id]);
        }
        if (ret) {
            for (k = 0; k < DSM_MAX_INSTANCES; k++) {
                gvm_time_net_stop(t->coarse_nets[k]);
                t->coarse_nets[k] = NULL;
            }
            gvm_time_net_stop(t->net);
            t->net = NULL;
            return ret;
        }
        /* Two nodes: keep the legacy single handle pointing at the peer. */
        t->coarse_net = t->coarse_nets[kvm->arch.dsm_id ? kvm->arch.dsm_id : 1];
    }
    return 0;
}

long kvm_gvm_time_update(struct kvm *kvm, u64 value, bool valid)
{
	if (!gvm_time_for(kvm))
		return -EOPNOTSUPP;
	gvm_time_publish(gvm_time_for(kvm), value, valid);
	return 0;
}

static long gvm_time_read(struct kvm_gvm_time *t, u64 *value)
{
	struct gvm_time_publication *p = t->shm ? &t->shm->publication :
        (gvm_time_net_publication(t->net) ?: t->publication);
	int attempt;

	for (attempt = 0; attempt < 4; attempt++) {
		u64 seq = smp_load_acquire(&p->latest);
		struct gvm_time_slot *s = &p->slots[seq % GVM_TIME_SLOTS];
		u64 before = smp_load_acquire(&s->sequence);
		u64 ticks = READ_ONCE(s->jiffies);
		u64 valid = READ_ONCE(s->valid);

		if (!seq)
			return -ENODATA;
		smp_rmb();
		if (before != seq || READ_ONCE(s->sequence) != seq)
			continue;
		if (!valid)
			return -ENODATA;
		*value = ticks;
		return 0;
	}
	return -EAGAIN;
}

long kvm_gvm_time_read(struct kvm *kvm, u64 *value)
{
    struct kvm_gvm_time *t = gvm_time_for(kvm);
    return t ? gvm_time_read(t, value) : -EOPNOTSUPP;
}

long kvm_gvm_time_hypercall(struct kvm_vcpu *vcpu, u64 op, u64 value)
{
	struct kvm *kvm = vcpu->kvm;
	struct kvm_gvm_time *t = gvm_time_for(kvm);
	u64 result = 0;
	long ret = 0;

	if (!t)
		return -EOPNOTSUPP;
	if (kvm->arch.dsm_enabled && kvm->arch.dsm_id != 0) {
		ret = gvm_time_net_call(t->net, vcpu->vcpu_id, op, value, &result);
		kvm_rbx_write(vcpu, result);
		return ret;
	}
	switch (op) {
	case KVM_GVM_JIFFIES_QUERY:
		result = KVM_GVM_JIFFIES_MAGIC;
		break;
	case KVM_GVM_JIFFIES_READ:
		ret = gvm_time_read(t, &result);
		break;
	case KVM_GVM_JIFFIES_PUBLISH:
		gvm_time_publish(t, value, true);
		break;
	case KVM_GVM_JIFFIES_INVALIDATE:
		gvm_time_publish(t, 0, false);
		break;
	default:
		ret = -EINVAL;
		break;
	}
	kvm_rbx_write(vcpu, result);
	return ret;
}


/* Independent snapshot: reads never acquire guest DSM pages. */
static struct gvm_time_publication *gvm_coarse_publication(struct kvm_gvm_time *t)
{
	return t->shm ? &t->shm->publication :
		(gvm_time_net_publication(t->net) ?: t->publication);
}

static long gvm_coarse_publication_update(struct kvm *kvm, u64 sec, u64 nsec, bool valid)
{
	struct kvm_gvm_time *t = gvm_time_for(kvm);
	struct gvm_time_publication *p;
	struct gvm_coarse_slot *s;
	spinlock_t *lock;
	unsigned long flags;
	u64 seq;

	if (!t)
		return -EOPNOTSUPP;
	if (valid && nsec >= NSEC_PER_SEC)
		return -EINVAL;
	p = gvm_coarse_publication(t);
	lock = t->shm ? &t->shm->writer_lock : &t->writer_lock;
	spin_lock_irqsave(lock, flags);
	seq = READ_ONCE(p->coarse_latest) + 1;
	if (!seq)
		seq = 1;
	s = &p->coarse_slots[seq % GVM_COARSE_SLOTS];
	WRITE_ONCE(s->sequence, 0);
	dma_wmb();
	WRITE_ONCE(s->seconds, sec);
	WRITE_ONCE(s->nanoseconds, nsec);
	WRITE_ONCE(s->valid, valid);
	dma_wmb();
	smp_store_release(&s->sequence, seq);
	dma_wmb();
	smp_store_release(&p->coarse_latest, seq);
	spin_unlock_irqrestore(lock, flags);
	return 0;
}


/*
 * The page is reserved before the first vCPU runs and lives until VM teardown.
 * It has different backing on each host and must NEVER enter DSM or DMA paths.
 * Both copies become unreadable (odd sequence) before either exposes new data.
 */
bool kvm_gvm_coarse_page(struct kvm *kvm, gfn_t gfn)
{
	struct kvm_gvm_time *t = gvm_time_for(kvm);

	gfn_t base = gvm_coarse_page_gpa >> PAGE_SHIFT;
    return t && t->coarse_page && gfn <= base &&
           base - gfn < t->numa_page_count;
}

int kvm_gvm_coarse_page_level(struct kvm *kvm, gfn_t gfn)
{
	struct kvm_gvm_time *t = gvm_time_for(kvm);
	gfn_t target = gvm_coarse_page_gpa >> PAGE_SHIFT;

	if (!t || !t->coarse_page)
		return KVM_MAX_HUGEPAGE_LEVEL;
	if ((gfn >> 9) == (target >> 9))
		return PG_LEVEL_4K;
	if ((gfn >> 18) == (target >> 18))
		return PG_LEVEL_2M;
	return KVM_MAX_HUGEPAGE_LEVEL;
}

kvm_pfn_t kvm_gvm_coarse_page_pfn(struct kvm *kvm, gfn_t gfn)
{
    struct kvm_gvm_time *t = gvm_time_for(kvm);
    unsigned int index = (gvm_coarse_page_gpa >> PAGE_SHIFT) - gfn;
    struct page *page = virt_to_page(t->numa_pages[index]);
    get_page(page);
    return page_to_pfn(page);
}

long kvm_gvm_coarse_page_receive(struct kvm *kvm, u64 op,
				u64 sec, u64 nsec, bool valid)
{
	struct kvm_gvm_time *t = gvm_time_for(kvm);
	struct gvm_coarse_slot *p;
	u64 seq;

	if (!t || !t->coarse_page || (valid && nsec >= NSEC_PER_SEC))
		return -EINVAL;
	p = t->coarse_page;
	seq = READ_ONCE(p->sequence);
	if (op == KVM_GVM_COARSE_PAGE_PREPARE) {
		if (seq & 1)
			return -EBUSY;
		{
            unsigned int i;
            for (i = 0; i < t->numa_page_count; i++)
                WRITE_ONCE(t->numa_pages[i]->sequence, seq + 1);
        }
        smp_wmb();
		return 0;
	}
	if (op != KVM_GVM_COARSE_PAGE_COMMIT || !(seq & 1))
		return -EINVAL;
	{
        unsigned int i;
        for (i = 0; i < t->numa_page_count; i++) {
            p = t->numa_pages[i];
            WRITE_ONCE(p->seconds, sec);
            WRITE_ONCE(p->nanoseconds, nsec);
            WRITE_ONCE(p->valid, valid);
            smp_store_release(&p->sequence, seq + 1);
        }
    }
	return 0;
}

static long gvm_coarse_page_publish(struct kvm_gvm_time *t,
				  u64 sec, u64 nsec, bool valid)
{
	long ret;
	u64 unused_sec, unused_nsec;

	unsigned int k;

	ret = kvm_gvm_coarse_page_receive(t->kvm,
			KVM_GVM_COARSE_PAGE_PREPARE, 0, 0, false);
	if (t->kvm->arch.dsm_id != 0) {
		/* Non-master nodes: unchanged single-peer behaviour. */
		if (!ret && t->coarse_net)
			ret = gvm_coarse_net_call(t->coarse_net, 0,
					KVM_GVM_COARSE_PAGE_PREPARE, 0, 0,
					&unused_sec, &unused_nsec);
		if (ret)
			return ret;
		if (t->coarse_net)
			ret = gvm_coarse_net_call(t->coarse_net, 0,
					KVM_GVM_COARSE_PAGE_COMMIT, sec,
					valid ? nsec : U64_MAX, &unused_sec, &unused_nsec);
	} else {
		/* Node 0 is a client of every other node: invalidate every remote
		 * copy before any copy commits, then let all slaves commit first.
		 * The local master stays odd until all ACKs, so a reader can never
		 * observe new time and then an old copy. */
		for (k = 1; !ret && k < DSM_MAX_INSTANCES; k++)
			if (t->coarse_nets[k])
				ret = gvm_coarse_net_call(t->coarse_nets[k], 0,
						KVM_GVM_COARSE_PAGE_PREPARE, 0, 0,
						&unused_sec, &unused_nsec);
		if (ret)
			return ret;
		for (k = 1; !ret && k < DSM_MAX_INSTANCES; k++)
			if (t->coarse_nets[k])
				ret = gvm_coarse_net_call(t->coarse_nets[k], 0,
						KVM_GVM_COARSE_PAGE_COMMIT, sec,
						valid ? nsec : U64_MAX, &unused_sec, &unused_nsec);
	}
	if (!ret)
		ret = kvm_gvm_coarse_page_receive(t->kvm,
				KVM_GVM_COARSE_PAGE_COMMIT, sec, nsec, valid);
	return ret;
}

long kvm_gvm_coarse_update(struct kvm *kvm, u64 sec, u64 nsec, bool valid)
{
	struct kvm_gvm_time *t = gvm_time_for(kvm);
	long ret;

	if (!t || !t->coarse_page)
		return gvm_coarse_publication_update(kvm, sec, nsec, valid);
	if (valid && nsec >= NSEC_PER_SEC)
		return -EINVAL;
	mutex_lock(&t->coarse_lock);
	ret = gvm_coarse_page_publish(t, sec, nsec, valid);
	if (!ret)
		ret = gvm_coarse_publication_update(kvm, sec, nsec, valid);
	mutex_unlock(&t->coarse_lock);
	return ret;
}

long kvm_gvm_coarse_read(struct kvm *kvm, u64 *sec, u64 *nsec)
{
	struct kvm_gvm_time *t = gvm_time_for(kvm);
	struct gvm_time_publication *p;
	int attempt;

	if (!t)
		return -EOPNOTSUPP;
	p = gvm_coarse_publication(t);
	for (attempt = 0; attempt < 4; attempt++) {
		u64 seq = smp_load_acquire(&p->coarse_latest);
		struct gvm_coarse_slot *s =
			&p->coarse_slots[seq % GVM_COARSE_SLOTS];
		u64 before = smp_load_acquire(&s->sequence);
		u64 seconds = READ_ONCE(s->seconds);
		u64 nanoseconds = READ_ONCE(s->nanoseconds);
		u64 valid = READ_ONCE(s->valid);

		if (!seq)
			return -ENODATA;
		smp_rmb();
		if (before != seq || READ_ONCE(s->sequence) != seq)
			continue;
		if (!valid)
			return -ENODATA;
		if (nanoseconds >= NSEC_PER_SEC)
			return -EPROTO;
		*sec = seconds;
		*nsec = nanoseconds;
		return 0;
	}
	return -EAGAIN;
}


/* Writer calls only: guest readers perform ordinary read-only EPT loads.
 * The publisher must PREPARE all replicas, then COMMIT the peer before self. */
int kvm_gvm_time_data_update(struct kvm *kvm, const struct kvm_gvm_time_data *v)
{
    struct kvm_gvm_time *t = gvm_time_for(kvm);
    struct kvm_gvm_time_page *p;
    unsigned int i;
    u64 seq;
    int ret = 0;

    if (!t || !t->coarse_page)
        return -ENODEV;
    if ((v->command != GVM_TIME_DATA_PREPARE &&
         v->command != GVM_TIME_DATA_COMMIT) || (v->flags & ~31ULL))
        return -EINVAL;
    mutex_lock(&t->coarse_lock);
    p = (void *)t->coarse_page + GVM_TIME_DATA_OFFSET;
    seq = READ_ONCE(p->sequence);
    if ((v->command == GVM_TIME_DATA_PREPARE && (seq & 1)) ||
        (v->command == GVM_TIME_DATA_COMMIT && !(seq & 1))) {
        ret = -EBUSY;
        goto out;
    }
    for (i = 0; i < t->numa_page_count; i++) {
        p = (void *)t->numa_pages[i] + GVM_TIME_DATA_OFFSET;
        if (READ_ONCE(p->sequence) != seq) {
            ret = -EIO;
            goto out;
        }
    }
    for (i = 0; i < t->numa_page_count; i++) {
        p = (void *)t->numa_pages[i] + GVM_TIME_DATA_OFFSET;
        if (v->command == GVM_TIME_DATA_PREPARE) {
            WRITE_ONCE(p->sequence, seq + 1);
        } else {
            memcpy(&p->data, v, sizeof(*v));
            WRITE_ONCE(p->magic, GVM_TIME_DATA_MAGIC);
            smp_store_release(&p->sequence, seq + 1);
        }
    }
    smp_wmb();
out:
    mutex_unlock(&t->coarse_lock);
    return ret;
}

/* Only the publisher takes this mutex; readers never enter KVM. */
int kvm_gvm_pvtime_update(struct kvm *kvm, const struct kvm_gvm_pvtime *v)
{
    struct kvm_gvm_time *t = gvm_time_for(kvm);
    struct gvm_pvtime_page *p;
    unsigned int i;
    u64 seq;

    if (!t || !t->coarse_page)
        return -ENODEV;
    if (v->valid > 1 || (v->valid && (!v->mult || v->mult > (16ULL << 32) ||
        !v->period_ns || v->period_ns > NSEC_PER_SEC)))
        return -EINVAL;
    mutex_lock(&t->coarse_lock);
    p = (void *)t->coarse_page + GVM_PVTIME_OFFSET;
    seq = READ_ONCE(p->sequence);
    for (i = 0; i < t->numa_page_count; i++) {
        p = (void *)t->numa_pages[i] + GVM_PVTIME_OFFSET;
        WRITE_ONCE(p->sequence, seq + 1);
    }
    smp_wmb();
    for (i = 0; i < t->numa_page_count; i++) {
        p = (void *)t->numa_pages[i] + GVM_PVTIME_OFFSET;
        WRITE_ONCE(p->tsc_base, v->tsc_base);
        WRITE_ONCE(p->ns_base, v->ns_base);
        WRITE_ONCE(p->mult, v->mult);
        WRITE_ONCE(p->generation, v->generation);
        WRITE_ONCE(p->period_ns, v->period_ns);
        WRITE_ONCE(p->valid, v->valid);
        smp_store_release(&p->sequence, seq + 2);
    }
    mutex_unlock(&t->coarse_lock);
    return 0;
}

void kvm_gvm_pvtime_vcpu(struct kvm_vcpu *vcpu)
{
    struct kvm_gvm_time *t = gvm_time_for(vcpu->kvm);
    unsigned int i;
    u64 offset;

    if (!t || !t->coarse_page || vcpu->vcpu_id >= GVM_PVTIME_VCPUS)
        return;
    offset = !is_guest_mode(vcpu) &&
             vcpu->arch.l1_tsc_scaling_ratio == kvm_caps.default_tsc_scaling_ratio ?
             vcpu->arch.l1_tsc_offset : U64_MAX;
    for (i = 0; i < t->numa_page_count; i++) {
        struct gvm_pvtime_page *p = (void *)t->numa_pages[i] + GVM_PVTIME_OFFSET;
        if (READ_ONCE(p->tsc_offset[vcpu->vcpu_id]) != offset)
            WRITE_ONCE(p->tsc_offset[vcpu->vcpu_id], offset);
    }
}

long kvm_gvm_coarse_hypercall(struct kvm_vcpu *vcpu, u64 op,
			     u64 sec, u64 nsec)
{
	struct kvm *kvm = vcpu->kvm;
	struct kvm_gvm_time *t = gvm_time_for(kvm);
	u64 seconds = 0, nanoseconds = 0;
	long ret = -EINVAL;

	if (!t)
		return -EOPNOTSUPP;

    if (op == KVM_GVM_PVTIME_QUERY) {
        if (!t->coarse_page || sec >= t->numa_page_count)
            return -EOPNOTSUPP;
        kvm_rbx_write(vcpu, gvm_coarse_page_gpa - sec * PAGE_SIZE);
        kvm_rcx_write(vcpu, KVM_GVM_PVTIME_MAGIC);
        return 0;
    }
	if (op == KVM_GVM_COARSE_PAGE_QUERY) {
		if (!t->coarse_page)
			return -EOPNOTSUPP;
		kvm_rbx_write(vcpu, gvm_coarse_page_gpa);
		kvm_rcx_write(vcpu, KVM_GVM_COARSE_MAGIC);
		return 0;
	}
	if (kvm->arch.dsm_enabled && kvm->arch.dsm_id != 0) {
		ret = gvm_coarse_net_call(t->net, vcpu->vcpu_id, op, sec, nsec,
					  &seconds, &nanoseconds);
		goto out;
	}
	switch (op) {
	case KVM_GVM_COARSE_QUERY:
		seconds = KVM_GVM_COARSE_MAGIC;
		ret = 0;
		break;
	case KVM_GVM_COARSE_READ:
		ret = kvm_gvm_coarse_read(kvm, &seconds, &nanoseconds);
		break;
	case KVM_GVM_COARSE_PUBLISH:
	case KVM_GVM_COARSE_INVALIDATE:
		ret = kvm_gvm_coarse_update(kvm, sec, nsec,
					    op == KVM_GVM_COARSE_PUBLISH);
		break;
	}
out:
	kvm_rbx_write(vcpu, seconds);
	kvm_rcx_write(vcpu, nanoseconds);
	return ret;
}
