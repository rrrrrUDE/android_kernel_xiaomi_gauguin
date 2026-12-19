// SPDX-License-Identifier: GPL-2.0-only
/*
 * Local message queue for the Xiaomi xlog service on gauguin.
 * Record format and kernel writer ABI from MiCode gauguin-r-oss.
 */
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/poll.h>
#include <linux/sizes.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <linux/xlogchar.h>

#define XLOG_SIZE	SZ_1M
#define XLOG_RECORD	512

static DEFINE_MUTEX(xlog_lock);
static DECLARE_WAIT_QUEUE_HEAD(xlog_wait);
static char *xlog_buf;
static size_t xlog_head;
static size_t xlog_used;

static ssize_t xlog_read(struct file *file, char __user *buf, size_t len,
			 loff_t *pos)
{
	size_t first;
	int ret;

	if (!len)
		return 0;
	if (len > XLOG_SIZE || len % XLOG_RECORD)
		return -EBADMSG;

	for (;;) {
		if (mutex_lock_interruptible(&xlog_lock))
			return -ERESTARTSYS;
		if (xlog_used >= len)
			break;
		mutex_unlock(&xlog_lock);

		if (file->f_flags & O_NONBLOCK)
			return -EAGAIN;
		ret = wait_event_interruptible(xlog_wait,
					      READ_ONCE(xlog_used) >= len);
		if (ret)
			return ret;
	}

	first = min(len, XLOG_SIZE - xlog_head);
	if (copy_to_user(buf, xlog_buf + xlog_head, first) ||
	    copy_to_user(buf + first, xlog_buf, len - first)) {
		mutex_unlock(&xlog_lock);
		return -EFAULT;
	}

	xlog_head = (xlog_head + len) % XLOG_SIZE;
	WRITE_ONCE(xlog_used, xlog_used - len);
	mutex_unlock(&xlog_lock);
	wake_up_interruptible(&xlog_wait);
	return len;
}

static ssize_t xlog_enqueue(const char *data, const char __user *user,
			    size_t len)
{
	size_t tail, first;
	int ret = 0;

	if (!len)
		return 0;
	if (len > XLOG_SIZE || len % XLOG_RECORD)
		return -EBADMSG;
	if (!data && !user)
		return -EFAULT;

	mutex_lock(&xlog_lock);
	if (!xlog_buf) {
		ret = -ENODEV;
		goto out;
	}
	if (XLOG_SIZE - xlog_used < len) {
		ret = -EIO;
		goto out;
	}

	tail = (xlog_head + xlog_used) % XLOG_SIZE;
	first = min(len, XLOG_SIZE - tail);
	if (data) {
		memcpy(xlog_buf + tail, data, first);
		memcpy(xlog_buf, data + first, len - first);
	} else if (copy_from_user(xlog_buf + tail, user, first) ||
		   copy_from_user(xlog_buf, user + first, len - first)) {
		ret = -EFAULT;
		goto out;
	}

	/* Only publish complete records, including a wrapped write. */
	WRITE_ONCE(xlog_used, xlog_used + len);
out:
	mutex_unlock(&xlog_lock);
	if (ret)
		return ret;
	wake_up_interruptible(&xlog_wait);
	return len;
}

ssize_t xlogchar_kwrite(const char *buf, size_t count)
{
	return xlog_enqueue(buf, NULL, count);
}
EXPORT_SYMBOL(xlogchar_kwrite);

static ssize_t xlog_write(struct file *file, const char __user *buf,
			  size_t len, loff_t *pos)
{
	return xlog_enqueue(NULL, buf, len);
}

static __poll_t xlog_poll(struct file *file, poll_table *wait)
{
	__poll_t mask = 0;
	size_t used;

	poll_wait(file, &xlog_wait, wait);
	used = READ_ONCE(xlog_used);
	if (used)
		mask |= EPOLLIN | EPOLLRDNORM;
	if (used < XLOG_SIZE)
		mask |= EPOLLOUT | EPOLLWRNORM;
	return mask;
}

static const struct file_operations xlog_fops = {
	.owner = THIS_MODULE,
	.open = nonseekable_open,
	.read = xlog_read,
	.write = xlog_write,
	.poll = xlog_poll,
	.llseek = no_llseek,
};

static struct miscdevice xlog_device = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "xlog",
	.fops = &xlog_fops,
	.mode = 0600,
};

static int __init xlog_init(void)
{
	char *buf;
	int ret;

	buf = vzalloc(XLOG_SIZE);
	if (!buf)
		return -ENOMEM;

	mutex_lock(&xlog_lock);
	xlog_buf = buf;
	ret = misc_register(&xlog_device);
	if (ret) {
		vfree(buf);
		xlog_buf = NULL;
	}
	mutex_unlock(&xlog_lock);
	return ret;
}
module_init(xlog_init);

static void __exit xlog_exit(void)
{
	misc_deregister(&xlog_device);
	vfree(xlog_buf);
}
module_exit(xlog_exit);

MODULE_DESCRIPTION("Xiaomi xlog message queue");
MODULE_LICENSE("GPL");
