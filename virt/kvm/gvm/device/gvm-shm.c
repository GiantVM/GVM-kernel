// SPDX-License-Identifier: GPL-2.0
/* Same-host CPU ownership, keyed by the shared session inode. */
#include <linux/file.h>
#include <linux/fs.h>
#include "gvm-shm.h"
#include "gvm-types.h"
#include "irq-link.h"
#include "gvm-arch-irq.h"

struct gvm_shm_group {
	struct list_head link;
	struct file *file;
	unsigned long members;
	bool kernel_irq, split;
	struct gvm_irq_pair pair;
};

static LIST_HEAD(gvm_shm_groups);
static DEFINE_MUTEX(gvm_shm_groups_lock);

int kvm_gvm_shm_enable(struct kvm *kvm, const struct kvm_gvm_shm *p)
{
	struct gvm_shm_group *g;
	struct file *file;
	int ret = 0;

	lockdep_assert_held(&kvm->arch.gvm->dsm_lock);
	if (p->nodes != 2 || p->node >= p->nodes || (p->flags & ~KVM_GVM_SHM_IRQ))
		return -EINVAL;
	if (kvm_gvm_active(kvm))
		return -EBUSY;
	file = fget(p->fd);
	if (!file)
		return -EBADF;
	if (!S_ISREG(file_inode(file)->i_mode) ||
	    (file->f_mode & (FMODE_READ | FMODE_WRITE)) != (FMODE_READ | FMODE_WRITE)) {
		fput(file);
		return -EINVAL;
	}

	mutex_lock(&gvm_shm_groups_lock);
	list_for_each_entry(g, &gvm_shm_groups, link)
		if (file_inode(g->file) == file_inode(file))
			goto join;
	g = kzalloc(sizeof(*g), GFP_KERNEL);
	if (!g) {
		ret = -ENOMEM;
		goto out;
	}
	g->kernel_irq = p->flags & KVM_GVM_SHM_IRQ;
	if (g->kernel_irq) {
		g->split = gvm_arch_irq_split(kvm);
		mutex_init(&g->pair.lock);
		ret = gvm_irq_fifo_init(&g->pair.to[0]);
		if (!ret)
			ret = gvm_irq_fifo_init(&g->pair.to[1]);
		if (ret) {
			kfifo_free(&g->pair.to[0].queue);
			kfree(g);
			goto out;
		}
	}
	g->file = get_file(file);
	list_add_tail(&g->link, &gvm_shm_groups);
join:
	if (g->kernel_irq != !!(p->flags & KVM_GVM_SHM_IRQ) ||
	    (g->kernel_irq && g->split != gvm_arch_irq_split(kvm))) {
		ret = -EINVAL;
		goto out;
	}
	if (g->kernel_irq && READ_ONCE(g->pair.to[p->node].closed)) {
		ret = -ESHUTDOWN;
		goto out;
	}
	if (test_bit(p->node, &g->members)) {
		ret = -EEXIST;
		goto out;
	}
	__set_bit(p->node, &g->members);
	kvm->arch.dsm_id = p->node;
	if (g->kernel_irq)
		kvm->arch.gvm->shm_irqs = &g->pair;
	WRITE_ONCE(gvm_shm_slot(kvm), g);
out:
	mutex_unlock(&gvm_shm_groups_lock);
	fput(file);
	return ret;
}

void kvm_gvm_shm_leave(struct kvm *kvm)
{
	struct gvm_shm_group *g = gvm_shm_slot(kvm);

	if (!g)
		return;
	mutex_lock(&gvm_shm_groups_lock);
	WRITE_ONCE(gvm_shm_slot(kvm), NULL);
	if (g->kernel_irq) {
		int i;

		kvm->arch.gvm->shm_irqs = NULL;
		for (i = 0; i < 2; i++) {
			WRITE_ONCE(g->pair.to[i].closed, true);
			wake_up(&g->pair.to[i].wait);
		}
	}
	__clear_bit(kvm->arch.dsm_id, &g->members);
	if (!g->members) {
		list_del(&g->link);
		kfifo_free(&g->pair.to[0].queue);
		kfifo_free(&g->pair.to[1].queue);
		kfree(g->pair.ids);
		fput(g->file);
		kfree(g);
	}
	mutex_unlock(&gvm_shm_groups_lock);
}
