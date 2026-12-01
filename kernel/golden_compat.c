/*
 * GOLDEN_COMPAT: syscalls newer userspace expects, for the GT-I8190 3.0 kernel.
 *  - process_vm_readv/writev (3.2): implemented for the calling process only
 *    (ART SafeCopy); other pids get -ENOSYS so callers use their fallbacks.
 *  - finit_module (3.8): reads the file and calls sys_init_module.
 */
#include <linux/kernel.h>
#include <linux/syscalls.h>
#include <linux/uio.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/vmalloc.h>
#include <linux/err.h>
#include <linux/string.h>
#include <asm/uaccess.h>

static ssize_t golden_pvm_rw(pid_t pid, const struct iovec __user *lvec,
			     unsigned long liovcnt, const struct iovec __user *rvec,
			     unsigned long riovcnt, unsigned long flags, int write)
{
	struct iovec *liov = NULL, *riov = NULL;
	char *buf = NULL;
	ssize_t done = 0, ret = 0;
	unsigned long li = 0, ri = 0;
	size_t loff = 0, roff = 0;

	if (flags)
		return -EINVAL;
	if (pid != task_tgid_vnr(current))
		return -ENOSYS;
	if (liovcnt > UIO_MAXIOV || riovcnt > UIO_MAXIOV)
		return -EINVAL;
	if (!liovcnt || !riovcnt)
		return 0;

	liov = kmalloc(liovcnt * sizeof(*liov), GFP_KERNEL);
	riov = kmalloc(riovcnt * sizeof(*riov), GFP_KERNEL);
	buf = (char *)__get_free_page(GFP_KERNEL);
	if (!liov || !riov || !buf) {
		ret = -ENOMEM;
		goto out;
	}
	if (copy_from_user(liov, lvec, liovcnt * sizeof(*liov)) ||
	    copy_from_user(riov, rvec, riovcnt * sizeof(*riov))) {
		ret = -EFAULT;
		goto out;
	}

	while (li < liovcnt && ri < riovcnt) {
		size_t n;
		char __user *lp, *rp, *from, *to;

		if (loff >= liov[li].iov_len) { li++; loff = 0; continue; }
		if (roff >= riov[ri].iov_len) { ri++; roff = 0; continue; }
		n = min(liov[li].iov_len - loff, riov[ri].iov_len - roff);
		n = min_t(size_t, n, PAGE_SIZE);
		lp = (char __user *)liov[li].iov_base + loff;
		rp = (char __user *)riov[ri].iov_base + roff;
		from = write ? lp : rp;
		to = write ? rp : lp;
		if (copy_from_user(buf, from, n)) {
			if (!done)
				ret = -EFAULT;
			break;
		}
		if (copy_to_user(to, buf, n)) {
			if (!done)
				ret = -EFAULT;
			break;
		}
		done += n;
		loff += n;
		roff += n;
	}
	if (!ret)
		ret = done;
out:
	kfree(liov);
	kfree(riov);
	if (buf)
		free_page((unsigned long)buf);
	return ret;
}

SYSCALL_DEFINE6(process_vm_readv, pid_t, pid, const struct iovec __user *, lvec,
		unsigned long, liovcnt, const struct iovec __user *, rvec,
		unsigned long, riovcnt, unsigned long, flags)
{
	return golden_pvm_rw(pid, lvec, liovcnt, rvec, riovcnt, flags, 0);
}

SYSCALL_DEFINE6(process_vm_writev, pid_t, pid, const struct iovec __user *, lvec,
		unsigned long, liovcnt, const struct iovec __user *, rvec,
		unsigned long, riovcnt, unsigned long, flags)
{
	return golden_pvm_rw(pid, lvec, liovcnt, rvec, riovcnt, flags, 1);
}

SYSCALL_DEFINE3(finit_module, int, fd, const char __user *, uargs, int, flags)
{
	struct file *file;
	loff_t size;
	void *buf;
	char *args;
	mm_segment_t old_fs;
	long ret;
	int got;

	if (flags)
		return -EINVAL;
	file = fget(fd);
	if (!file)
		return -EBADF;
	size = i_size_read(file->f_path.dentry->d_inode);
	if (size <= 0 || size > 64 * 1024 * 1024) {
		fput(file);
		return -EINVAL;
	}
	buf = vmalloc(size);
	if (!buf) {
		fput(file);
		return -ENOMEM;
	}
	got = kernel_read(file, 0, buf, size);
	fput(file);
	if (got != size) {
		vfree(buf);
		return got < 0 ? got : -EIO;
	}
	args = strndup_user(uargs, ~0UL >> 1);
	if (IS_ERR(args)) {
		vfree(buf);
		return PTR_ERR(args);
	}
	old_fs = get_fs();
	set_fs(KERNEL_DS);
	ret = sys_init_module((void __user *)buf, size, (const char __user *)args);
	set_fs(old_fs);
	kfree(args);
	vfree(buf);
	return ret;
}
