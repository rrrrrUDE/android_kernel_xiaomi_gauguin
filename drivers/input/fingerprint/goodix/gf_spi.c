// SPDX-License-Identifier: GPL-2.0
/*
 * TEE driver for goodix fingerprint sensor
 * Copyright (C) 2016 Goodix
 * Copyright (C) 2022 Jebaitedneko <Jebaitedneko@gmail.com>
 */

#include <drm/drm_panel.h>
#include <linux/delay.h>
#include <linux/device.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/gpio.h>
#include <linux/init.h>
#include <linux/input.h>
#include <linux/interrupt.h>
#include <linux/ioctl.h>
#include <linux/irq.h>
#include <linux/kref.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/of_gpio.h>
#include <linux/platform_device.h>
#include <linux/regulator/consumer.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <net/netlink.h>
#include <net/sock.h>

#define GF_SPIDEV_NAME "goodix,fingerprint"
#define GF_DEV_NAME "goodix_fp"
#define GF_INPUT_NAME "uinput-goodix"
#define CHRD_DRIVER_NAME "goodix_fp_spi"
#define NETLINK_TEST 25
#define GF_WAKE_MS 2000

#define GF_NET_EVENT_IRQ 1
#define GF_NET_EVENT_FB_BLACK 2
#define GF_NET_EVENT_FB_UNBLACK 3

struct gf_dev {
	struct notifier_block notifier;
	struct drm_panel *panel;
	struct device *dev;
	struct kref ref;
	struct regulator *vreg;
	int irq_gpio;
	int rst_gpio;
	int irq;
	unsigned int users;
	bool powered;
	bool irq_enabled;
	bool wake_enabled;
};

static DEFINE_MUTEX(gf_lock);
static struct gf_dev *sensor;
static struct class *gf_class;
static int gf_major;
static struct sock *nl_sk;
static u32 gf_portid;

static void nl_data_ready(struct sk_buff *skb)
{
	WRITE_ONCE(gf_portid, NETLINK_CB(skb).portid);
}

static void gf_notify(u8 event)
{
	struct sk_buff *skb;
	struct nlmsghdr *nlh;
	u32 portid = READ_ONCE(gf_portid);
	const u8 msg[] = { event, 0 };

	if (!portid)
		return;

	skb = nlmsg_new(sizeof(msg), GFP_KERNEL);
	if (!skb)
		return;

	nlh = nlmsg_put(skb, 0, 0, 0, sizeof(msg), 0);
	if (!nlh) {
		kfree_skb(skb);
		return;
	}

	memcpy(nlmsg_data(nlh), msg, sizeof(msg));
	netlink_unicast(nl_sk, skb, portid, MSG_DONTWAIT);
}

static irqreturn_t gf_irq(int irq, void *handle)
{
	struct gf_dev *gf = handle;

	pm_wakeup_event(gf->dev, GF_WAKE_MS);
	gf_notify(GF_NET_EVENT_IRQ);
	return IRQ_HANDLED;
}

static int gf_panel_event(struct notifier_block *nb, unsigned long event,
			  void *data)
{
	struct drm_panel_notifier *ev = data;
	struct gf_dev *gf = container_of(nb, struct gf_dev, notifier);

	if (event != DRM_PANEL_EVENT_BLANK || !ev || !ev->data ||
	    !READ_ONCE(gf->powered))
		return NOTIFY_DONE;

	switch (*(int *)ev->data) {
	case DRM_PANEL_BLANK_POWERDOWN:
		gf_notify(GF_NET_EVENT_FB_BLACK);
		break;
	case DRM_PANEL_BLANK_UNBLANK:
		gf_notify(GF_NET_EVENT_FB_UNBLACK);
		break;
	default:
		return NOTIFY_DONE;
	}

	return NOTIFY_OK;
}

static void gf_register_panel(struct gf_dev *gf)
{
	struct device_node *np, *node;
	struct drm_panel *panel;
	int count, i;

	/* Both gauguin DTs list the candidate panels on the MSM notifier. */
	np = of_find_compatible_node(NULL, NULL, "qcom,msm-notifier");
	if (!np)
		return;

	gf->notifier.notifier_call = gf_panel_event;
	count = of_count_phandle_with_args(np, "panel", NULL);
	for (i = 0; i < count; i++) {
		node = of_parse_phandle(np, "panel", i);
		if (!node)
			continue;
		panel = of_drm_find_panel(node);
		of_node_put(node);
		if (IS_ERR_OR_NULL(panel))
			continue;

		if (!drm_panel_notifier_register(panel, &gf->notifier))
			gf->panel = panel;
		break;
	}
	of_node_put(np);
}

static void gf_reset(struct gf_dev *gf)
{
	gpio_set_value_cansleep(gf->rst_gpio, 0);
	usleep_range(3000, 3500);
	gpio_set_value_cansleep(gf->rst_gpio, 1);
	usleep_range(3000, 3500);
}

static void gf_set_irq(struct gf_dev *gf, bool enable)
{
	if (gf->irq_enabled == enable)
		return;

	if (enable) {
		enable_irq(gf->irq);
		if (!gf->wake_enabled && !enable_irq_wake(gf->irq))
			gf->wake_enabled = true;
	} else {
		if (gf->wake_enabled && !disable_irq_wake(gf->irq))
			gf->wake_enabled = false;
		disable_irq(gf->irq);
	}
	gf->irq_enabled = enable;
}

static int gf_set_power(struct gf_dev *gf, bool enable)
{
	int ret;

	if (gf->powered == enable)
		return 0;

	if (enable) {
		ret = regulator_enable(gf->vreg);
		if (ret)
			return ret;

		usleep_range(10000, 11000);
		gf_reset(gf);
	} else {
		bool enabled = gf->irq_enabled;

		gf_set_irq(gf, false);
		gpio_set_value_cansleep(gf->rst_gpio, 0);
		ret = regulator_disable(gf->vreg);
		if (ret) {
			gf_reset(gf);
			gf_set_irq(gf, enabled);
			return ret;
		}
	}
	WRITE_ONCE(gf->powered, enable);
	return 0;
}

/* Both fingerprint variants use the same pins. Claim them on demand. */
static int gf_setup(struct gf_dev *gf)
{
	int ret;

	ret = gpio_request_one(gf->rst_gpio, GPIOF_OUT_INIT_LOW, "gpio-reset");
	if (ret)
		return ret;

	ret = gpio_request_one(gf->irq_gpio, GPIOF_IN, "gpio-irq");
	if (ret)
		goto free_reset;

	ret = gf_set_power(gf, true);
	if (ret)
		goto free_gpio;

	ret = request_threaded_irq(gf->irq, NULL, gf_irq,
				   IRQF_TRIGGER_RISING | IRQF_ONESHOT,
				   "gf", gf);
	if (ret)
		goto power_off;

	gf->irq_enabled = true;
	gf->wake_enabled = !enable_irq_wake(gf->irq);
	if (IS_REACHABLE(CONFIG_DRM_PANEL))
		gf_register_panel(gf);
	return 0;

power_off:
	gf_set_power(gf, false);
free_gpio:
	gpio_free(gf->irq_gpio);
free_reset:
	gpio_free(gf->rst_gpio);
	return ret;
}

static void gf_cleanup(struct gf_dev *gf)
{
	if (IS_REACHABLE(CONFIG_DRM_PANEL) && gf->panel) {
		drm_panel_notifier_unregister(gf->panel, &gf->notifier);
		gf->panel = NULL;
	}
	gf_set_irq(gf, false);
	if (gf->wake_enabled)
		disable_irq_wake(gf->irq);
	free_irq(gf->irq, gf);
	if (gf_set_power(gf, false))
		dev_warn(gf->dev, "Failed to release fingerprint supply\n");
	gpio_free(gf->irq_gpio);
	gpio_free(gf->rst_gpio);
}

#define GF_IOC_MAGIC 'g'
#define GF_IOC_INIT _IOR(GF_IOC_MAGIC, 0, u8)
#define GF_IOC_RESET _IO(GF_IOC_MAGIC, 2)
#define GF_IOC_ENABLE_IRQ _IO(GF_IOC_MAGIC, 3)
#define GF_IOC_DISABLE_IRQ _IO(GF_IOC_MAGIC, 4)
#define GF_IOC_ENABLE_POWER _IO(GF_IOC_MAGIC, 7)
#define GF_IOC_DISABLE_POWER _IO(GF_IOC_MAGIC, 8)

static long gf_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
	struct gf_dev *gf = filp->private_data;
	int ret = 0;

	mutex_lock(&gf_lock);
	if (gf != sensor) {
		ret = -ENODEV;
		goto out;
	}

	switch (cmd) {
	case GF_IOC_INIT:
		ret = put_user(NETLINK_TEST, (u8 __user *)arg);
		break;
	case GF_IOC_DISABLE_IRQ:
		gf_set_irq(gf, false);
		break;
	case GF_IOC_ENABLE_IRQ:
		if (!gf->powered)
			ret = -EHOSTDOWN;
		else
			gf_set_irq(gf, true);
		break;
	case GF_IOC_RESET:
		if (!gf->powered)
			ret = -EHOSTDOWN;
		else
			gf_reset(gf);
		break;
	case GF_IOC_ENABLE_POWER:
	case GF_IOC_DISABLE_POWER:
		ret = gf_set_power(gf, cmd == GF_IOC_ENABLE_POWER);
		break;
	default:
		/* Keep the vendor TEE's optional commands as no-ops. */
		break;
	}
out:
	mutex_unlock(&gf_lock);
	return ret;
}

static void gf_free(struct kref *ref)
{
	kfree(container_of(ref, struct gf_dev, ref));
}

static int gf_open(struct inode *inode, struct file *filp)
{
	int ret = -ENODEV;

	mutex_lock(&gf_lock);
	if (!sensor || iminor(inode))
		goto out;

	if (!sensor->users) {
		ret = gf_setup(sensor);
		if (ret)
			goto out;
	}
	kref_get(&sensor->ref);
	sensor->users++;
	filp->private_data = sensor;
	ret = nonseekable_open(inode, filp);
out:
	mutex_unlock(&gf_lock);
	return ret;
}

static int gf_release(struct inode *inode, struct file *filp)
{
	struct gf_dev *gf = filp->private_data;

	mutex_lock(&gf_lock);
	if (!--gf->users && gf == sensor)
		gf_cleanup(gf);
	mutex_unlock(&gf_lock);
	kref_put(&gf->ref, gf_free);
	return 0;
}

static const struct file_operations gf_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = gf_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
	.open = gf_open,
	.release = gf_release,
};

static int gf_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct input_dev *input;
	struct device *node;
	struct gf_dev *gf;
	int ret;

	gf = kzalloc(sizeof(*gf), GFP_KERNEL);
	if (!gf)
		return -ENOMEM;

	gf->dev = dev;
	kref_init(&gf->ref);
	ret = of_get_named_gpio(dev->of_node, "goodix,gpio-reset", 0);
	if (ret < 0)
		goto free_dev;
	gf->rst_gpio = ret;
	ret = of_get_named_gpio(dev->of_node, "goodix,gpio-irq", 0);
	if (ret < 0)
		goto free_dev;
	gf->irq_gpio = ret;
	ret = gpio_to_irq(gf->irq_gpio);
	if (ret < 0)
		goto free_dev;
	gf->irq = ret;
	gf->vreg = devm_regulator_get(dev, "fp_vdd_vreg");
	if (IS_ERR(gf->vreg)) {
		ret = PTR_ERR(gf->vreg);
		goto free_dev;
	}

	ret = regulator_set_load(gf->vreg, 100000);
	if (ret < 0)
		dev_dbg(dev, "Supply load vote unavailable: %d\n", ret);

	input = devm_input_allocate_device(dev);
	if (!input) {
		ret = -ENOMEM;
		goto free_dev;
	}
	input->name = GF_INPUT_NAME;
	ret = input_register_device(input);
	if (ret)
		goto free_dev;

	ret = device_init_wakeup(dev, true);
	if (ret)
		goto free_dev;

	mutex_lock(&gf_lock);
	node = device_create(gf_class, dev, MKDEV(gf_major, 0), gf, GF_DEV_NAME);
	if (IS_ERR(node)) {
		mutex_unlock(&gf_lock);
		device_init_wakeup(dev, false);
		ret = PTR_ERR(node);
		goto free_dev;
	}
	sensor = gf;
	mutex_unlock(&gf_lock);
	return 0;

free_dev:
	kref_put(&gf->ref, gf_free);
	return ret;
}

static int gf_remove(struct platform_device *pdev)
{
	struct gf_dev *gf;

	mutex_lock(&gf_lock);
	gf = sensor;
	sensor = NULL;
	if (gf->users)
		gf_cleanup(gf);
	device_destroy(gf_class, MKDEV(gf_major, 0));
	mutex_unlock(&gf_lock);
	device_init_wakeup(&pdev->dev, false);
	kref_put(&gf->ref, gf_free);
	return 0;
}

static const struct of_device_id gx_match_table[] = {
	{ .compatible = GF_SPIDEV_NAME },
	{},
};

static struct platform_driver gf_driver = {
	.driver = {
		.name = GF_DEV_NAME,
		.of_match_table = gx_match_table,
	},
	.probe = gf_probe,
	.remove = gf_remove,
};

static int __init gf_init(void)
{
	struct netlink_kernel_cfg cfg = { .input = nl_data_ready };
	int ret;

	gf_major = register_chrdev(0, CHRD_DRIVER_NAME, &gf_fops);
	if (gf_major < 0)
		return gf_major;

	gf_class = class_create(THIS_MODULE, GF_DEV_NAME);
	if (IS_ERR(gf_class)) {
		ret = PTR_ERR(gf_class);
		goto unregister_chrdev;
	}
	nl_sk = netlink_kernel_create(&init_net, NETLINK_TEST, &cfg);
	if (!nl_sk) {
		ret = -ENOMEM;
		goto destroy_class;
	}
	ret = platform_driver_register(&gf_driver);
	if (!ret)
		return 0;

	netlink_kernel_release(nl_sk);
destroy_class:
	class_destroy(gf_class);
unregister_chrdev:
	unregister_chrdev(gf_major, CHRD_DRIVER_NAME);
	return ret;
}
module_init(gf_init);

static void __exit gf_exit(void)
{
	platform_driver_unregister(&gf_driver);
	netlink_kernel_release(nl_sk);
	class_destroy(gf_class);
	unregister_chrdev(gf_major, CHRD_DRIVER_NAME);
}
module_exit(gf_exit);

MODULE_AUTHOR("Jiangtao Yi, <yijiangtao@goodix.com>");
MODULE_AUTHOR("Jandy Gou, <gouqingsong@goodix.com>");
MODULE_AUTHOR("Jebaitedneko, <Jebaitedneko@gmail.com>");
MODULE_DESCRIPTION("goodix fingerprint sensor device driver");
MODULE_LICENSE("GPL");
