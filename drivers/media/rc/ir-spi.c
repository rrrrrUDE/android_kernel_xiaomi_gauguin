// SPDX-License-Identifier: GPL-2.0
// SPI driven IR LED device driver
//
// Copyright (c) 2016 Samsung Electronics Co., Ltd.
// Copyright (c) Andi Shyti <andi@etezian.org>

#include <linux/delay.h>
#include <linux/fs.h>
#include <linux/kref.h>
#include <linux/lirc.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/of_gpio.h>
#include <linux/regulator/consumer.h>
#include <linux/spi/spi.h>
#include <linux/uaccess.h>
#include <media/rc-core.h>

#define IR_SPI_DRIVER_NAME		"ir-spi"

#define IR_SPI_DEFAULT_FREQUENCY	38000
#define IR_SPI_MAX_BUFSIZE		32768

struct ir_spi_data {
	u32 freq;
	bool negated;

	u16 tx_buf[IR_SPI_MAX_BUFSIZE];
	u16 pulse;
	u16 space;

	struct rc_dev *rc;
	struct spi_device *spi;
	struct regulator *regulator;
};

static int ir_spi_send(struct ir_spi_data *idata, struct spi_transfer *xfer)
{
	int ret;

	if (idata->regulator) {
		ret = regulator_enable(idata->regulator);
		if (ret)
			return ret;
	}

	ret = spi_sync_transfer(idata->spi, xfer, 1);
	if (ret)
		dev_err(&idata->spi->dev, "unable to deliver the signal\n");

	if (idata->regulator)
		regulator_disable(idata->regulator);
	return ret;
}

static int ir_spi_tx(struct rc_dev *dev,
		     unsigned int *buffer, unsigned int count)
{
	int i;
	int ret;
	unsigned int len = 0;
	struct ir_spi_data *idata = dev->priv;
	struct spi_transfer xfer;

	/* convert the pulse/space signal to raw binary signal */
	for (i = 0; i < count; i++) {
		unsigned int periods;
		int j;
		u16 val;

		periods = DIV_ROUND_CLOSEST(buffer[i] * idata->freq, 1000000);

		if (len + periods >= IR_SPI_MAX_BUFSIZE)
			return -EINVAL;

		/*
		 * the first value in buffer is a pulse, so that 0, 2, 4, ...
		 * contain a pulse duration. On the contrary, 1, 3, 5, ...
		 * contain a space duration.
		 */
		val = (i % 2) ? idata->space : idata->pulse;
		for (j = 0; j < periods; j++)
			idata->tx_buf[len++] = val;
	}

	memset(&xfer, 0, sizeof(xfer));

	xfer.speed_hz = idata->freq * 16;
	xfer.len = len * sizeof(*idata->tx_buf);
	xfer.tx_buf = idata->tx_buf;

	ret = ir_spi_send(idata, &xfer);
	return ret ? ret : count;
}

#ifdef CONFIG_IR_SPI_XIAOMI
/* The Xiaomi HAL supplies carrier-modulated, 32-bit SPI words. */
#define IR_SPI_XIAOMI_HZ	1920000
#define IR_SPI_XIAOMI_MAX	150000

struct ir_spi_raw {
	struct miscdevice misc;
	struct mutex lock;
	struct kref ref;
	struct ir_spi_data *idata;
};

struct ir_spi_file {
	struct ir_spi_raw *raw;
	u32 length;
};

static void ir_spi_raw_free(struct kref *ref)
{
	kfree(container_of(ref, struct ir_spi_raw, ref));
}

static int ir_spi_raw_open(struct inode *inode, struct file *file)
{
	struct miscdevice *misc = file->private_data;
	struct ir_spi_file *ctx;

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return -ENOMEM;

	ctx->raw = container_of(misc, struct ir_spi_raw, misc);
	kref_get(&ctx->raw->ref);
	file->private_data = ctx;
	return nonseekable_open(inode, file);
}

static int ir_spi_raw_release(struct inode *inode, struct file *file)
{
	struct ir_spi_file *ctx = file->private_data;

	kref_put(&ctx->raw->ref, ir_spi_raw_free);
	kfree(ctx);
	return 0;
}

static long ir_spi_raw_ioctl(struct file *file, unsigned int cmd,
			     unsigned long arg)
{
	struct ir_spi_file *ctx = file->private_data;
	u32 length;

	/* The vendor ABI uses this command to set the next frame size. */
	if (cmd != LIRC_SET_SEND_MODE)
		return -ENOTTY;
	if (get_user(length, (u32 __user *)arg))
		return -EFAULT;
	if (length > IR_SPI_XIAOMI_MAX || length % sizeof(u32))
		return -EINVAL;

	WRITE_ONCE(ctx->length, length);
	return 0;
}

static ssize_t ir_spi_raw_write(struct file *file, const char __user *buf,
				size_t count, loff_t *pos)
{
	struct ir_spi_file *ctx = file->private_data;
	struct ir_spi_raw *raw = ctx->raw;
	struct spi_transfer xfer = {
		.speed_hz = IR_SPI_XIAOMI_HZ,
		.bits_per_word = 32,
	};
	u32 length = READ_ONCE(ctx->length);
	int ret = -ENODEV;
	void *tx;

	if (!count)
		return 0;
	if (count > IR_SPI_XIAOMI_MAX || count % sizeof(u32) ||
	    (length && length != count))
		return -EINVAL;

	tx = memdup_user(buf, count);
	if (IS_ERR(tx))
		return PTR_ERR(tx);

	xfer.tx_buf = tx;
	xfer.len = count;
	mutex_lock(&raw->lock);
	if (raw->idata)
		ret = ir_spi_send(raw->idata, &xfer);
	mutex_unlock(&raw->lock);
	kfree(tx);
	return ret ? ret : count;
}

static const struct file_operations ir_spi_raw_fops = {
	.owner = THIS_MODULE,
	.open = ir_spi_raw_open,
	.release = ir_spi_raw_release,
	.write = ir_spi_raw_write,
	.unlocked_ioctl = ir_spi_raw_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
	.llseek = no_llseek,
};

static int ir_spi_raw_register(struct ir_spi_data *idata)
{
	struct ir_spi_raw *raw;
	int ret;

	raw = kzalloc(sizeof(*raw), GFP_KERNEL);
	if (!raw)
		return -ENOMEM;

	mutex_init(&raw->lock);
	kref_init(&raw->ref);
	raw->idata = idata;
	raw->misc.minor = MISC_DYNAMIC_MINOR;
	raw->misc.name = "ir_spi";
	raw->misc.parent = &idata->spi->dev;
	raw->misc.fops = &ir_spi_raw_fops;
	raw->misc.mode = 0660;
	ret = misc_register(&raw->misc);
	if (ret) {
		kref_put(&raw->ref, ir_spi_raw_free);
		return ret;
	}

	spi_set_drvdata(idata->spi, raw);
	return 0;
}

static void ir_spi_raw_unregister(struct spi_device *spi)
{
	struct ir_spi_raw *raw = spi_get_drvdata(spi);

	if (!raw)
		return;

	misc_deregister(&raw->misc);
	mutex_lock(&raw->lock);
	raw->idata = NULL;
	mutex_unlock(&raw->lock);
	kref_put(&raw->ref, ir_spi_raw_free);
}
#endif

static int ir_spi_set_tx_carrier(struct rc_dev *dev, u32 carrier)
{
	struct ir_spi_data *idata = dev->priv;

	if (!carrier)
		return -EINVAL;

	idata->freq = carrier;

	return 0;
}

static int ir_spi_set_duty_cycle(struct rc_dev *dev, u32 duty_cycle)
{
	struct ir_spi_data *idata = dev->priv;
	int bits = (duty_cycle * 15) / 100;

	idata->pulse = GENMASK(bits, 0);

	if (idata->negated) {
		idata->pulse = ~idata->pulse;
		idata->space = 0xffff;
	} else {
		idata->space = 0;
	}

	return 0;
}

static int ir_spi_probe(struct spi_device *spi)
{
	int ret;
	u8 dc;
	struct ir_spi_data *idata;

	idata = devm_kzalloc(&spi->dev, sizeof(*idata), GFP_KERNEL);
	if (!idata)
		return -ENOMEM;

	/* The stock gauguin node has no switchable LED supply. */
	if (!of_device_is_compatible(spi->dev.of_node, "ir-spi")) {
		idata->regulator = devm_regulator_get(&spi->dev,
						      "irda_regulator");
		if (IS_ERR(idata->regulator))
			return PTR_ERR(idata->regulator);
	}

	idata->rc = devm_rc_allocate_device(&spi->dev, RC_DRIVER_IR_RAW_TX);
	if (!idata->rc)
		return -ENOMEM;

	idata->rc->tx_ir           = ir_spi_tx;
	idata->rc->s_tx_carrier    = ir_spi_set_tx_carrier;
	idata->rc->s_tx_duty_cycle = ir_spi_set_duty_cycle;
	idata->rc->device_name	   = "IR SPI";
	idata->rc->driver_name     = IR_SPI_DRIVER_NAME;
	idata->rc->priv            = idata;
	idata->spi                 = spi;

	idata->negated = of_property_read_bool(spi->dev.of_node,
							"led-active-low");
	ret = of_property_read_u8(spi->dev.of_node, "duty-cycle", &dc);
	if (ret)
		dc = 50;

	/* ir_spi_set_duty_cycle cannot fail,
	 * it returns int to be compatible with the
	 * rc->s_tx_duty_cycle function
	 */
	ir_spi_set_duty_cycle(idata->rc, dc);

	idata->freq = IR_SPI_DEFAULT_FREQUENCY;

	ret = devm_rc_register_device(&spi->dev, idata->rc);
	if (ret)
		return ret;

#ifdef CONFIG_IR_SPI_XIAOMI
	ret = ir_spi_raw_register(idata);
	if (ret)
		dev_warn(&spi->dev, "Cannot register ir_spi: %d\n", ret);
#endif
	return 0;
}

static int ir_spi_remove(struct spi_device *spi)
{
#ifdef CONFIG_IR_SPI_XIAOMI
	ir_spi_raw_unregister(spi);
#endif
	return 0;
}

static const struct of_device_id ir_spi_of_match[] = {
	{ .compatible = "ir-spi-led" },
#ifdef CONFIG_IR_SPI_XIAOMI
	{ .compatible = "ir-spi" },
#endif
	{},
};
MODULE_DEVICE_TABLE(of, ir_spi_of_match);

static struct spi_driver ir_spi_driver = {
	.probe = ir_spi_probe,
	.remove = ir_spi_remove,
	.driver = {
		.name = IR_SPI_DRIVER_NAME,
		.of_match_table = ir_spi_of_match,
	},
};

module_spi_driver(ir_spi_driver);

MODULE_AUTHOR("Andi Shyti <andi@etezian.org>");
MODULE_DESCRIPTION("SPI IR LED");
MODULE_LICENSE("GPL v2");
