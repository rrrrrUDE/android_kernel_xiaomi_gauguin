// SPDX-License-Identifier: GPL-2.0
/*
 * Xiaomi touch HAL interface for the gauguin NT36672C.
 * Mode and command numbers follow MiCode gauguin-r-oss.
 */
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/module.h>

#include "nt36xxx.h"

enum xiaomi_touch_cmd {
	MI_SET,
	MI_GET,
	MI_DEFAULT,
	MI_MIN,
	MI_MAX,
	MI_GET_ALL,
	MI_RESET,
};

enum xiaomi_touch_mode {
	MI_GAME = 0,
	MI_ACTIVE = 1,
	MI_THRESHOLD = 2,
	MI_TOLERANCE = 3,
	MI_EDGE = 7,
	MI_ORIENTATION = 8,
	MI_RF = 12,
	MI_DOUBLETAP = 14,
};

struct nvt_mode {
	u8 maximum;
	u8 initial;
	u8 command;
};

static const struct nvt_mode modes[] = {
	[MI_GAME]	= { 1 },
	[MI_ACTIVE]	= { 1 },
	[MI_THRESHOLD]	= { 2, 0, 0x71 },
	[MI_TOLERANCE]	= { 2, 0, 0x70 },
	[MI_EDGE]	= { 3, 2, 0x72 },
	[MI_ORIENTATION] = { 3, 0, 0xba },
	[MI_RF]		= { 1, 0, 0x76 },
	[MI_DOUBLETAP]	= { 1 },
};

/* An open misc fd can outlive the SPI binding. */
static DEFINE_MUTEX(interface_lock);
static struct nvt_ts_data *controller;
static struct class *touch_class;

static int nvt_send_mode(struct nvt_ts_data *data, int mode, int value)
{
	static const u8 rotation[] = { 0xba, 0xbc, 0xba, 0xbb };
	u8 buf[] = { EVENT_MAP_HOST_CMD, modes[mode].command, value };
	int ret;

	if (mode == MI_ORIENTATION) {
		buf[1] = rotation[value];
		buf[2] = 0;
	} else if (mode == MI_RF) {
		buf[1] = value ? 0x75 : 0x76;
		buf[2] = 0;
	}

	ret = nvt_set_page(data->mmap->EVENT_BUF_ADDR | EVENT_MAP_HOST_CMD);
	if (ret)
		return ret;

	ret = CTP_SPI_WRITE(data->client, buf, sizeof(buf));
	if (!ret)
		msleep(35);
	return ret;
}

static bool nvt_mode_busy(struct nvt_ts_data *data)
{
	return data->dev_pm_suspend || data->ic_state == NVT_IC_SUSPEND_IN ||
	       data->ic_state == NVT_IC_SUSPEND_OUT ||
	       data->ic_state == NVT_IC_RESUME_IN;
}

static int nvt_set_palm(struct nvt_ts_data *data, bool enable)
{
	u8 buf[] = { EVENT_MAP_HOST_CMD, enable ? 0x73 : 0x74 };
	int ret;

	msleep(35);
	ret = nvt_set_page(data->mmap->EVENT_BUF_ADDR | EVENT_MAP_HOST_CMD);
	if (ret)
		return ret;
	return CTP_SPI_WRITE(data->client, buf, sizeof(buf));
}

/* The threaded IRQ, PM paths and sysfs stores hold data->lock. */
static void nvt_report_palm(struct nvt_ts_data *data, bool detected)
{
	if (!data->mi_device || data->palm_detected == detected)
		return;

	data->palm_detected = detected;
	sysfs_notify(&data->mi_device->kobj, NULL, "palm_sensor");
}

bool nvt_palm_packet(struct nvt_ts_data *data, const u8 *point)
{
	if ((point[1] >> 3) != DATA_PROTOCOL || point[2] != FUNCPAGE_PALM)
		return false;

	/* Palm packets never contain coordinates or wake gestures. */
	if (data->palm_enabled && !nvt_mode_busy(data)) {
		if (point[3] == PACKET_PALM_ON)
			nvt_report_palm(data, true);
		else if (point[3] == PACKET_PALM_OFF)
			nvt_report_palm(data, false);
	}
	return true;
}

void nvt_palm_suspend(struct nvt_ts_data *data)
{
	if (!data->palm_enabled)
		return;

	nvt_report_palm(data, false);
	if (nvt_set_palm(data, false))
		dev_warn(&data->client->dev, "Failed to suspend palm detection\n");
}

/* Caller holds the controller lock throughout the firmware download. */
void nvt_restore_modes(struct nvt_ts_data *data)
{
	unsigned int i;

	for_each_set_bit(i, &data->mi_programmed, ARRAY_SIZE(modes)) {
		if (nvt_send_mode(data, i, data->mi_values[i]))
			dev_warn(&data->client->dev,
				 "Failed to restore mode %u\n", i);
	}
	if (data->palm_enabled && nvt_set_palm(data, true))
		dev_warn(&data->client->dev, "Failed to restore palm detection\n");
}

static int nvt_set_mode(struct nvt_ts_data *data, int mode, int value)
{
	int ret;

	value = clamp_val(value, 0, modes[mode].maximum);
	if (mode == MI_DOUBLETAP) {
		nvt_set_double_tap(data, value);
		return 0;
	}

	if (modes[mode].command) {
		if (nvt_mode_busy(data))
			return -EAGAIN;

		ret = nvt_send_mode(data, mode, value);
		if (ret)
			return ret;
		__set_bit(mode, &data->mi_programmed);
	}
	data->mi_values[mode] = value;
	return 0;
}

static int nvt_reset_modes(struct nvt_ts_data *data, int mode)
{
	int i, ret;

	if (mode != MI_GAME)
		return nvt_set_mode(data, mode, modes[mode].initial);

	/* Reset the game settings while preserving screen orientation. */
	for (i = MI_GAME; i <= MI_EDGE; i++) {
		if (!modes[i].maximum)
			continue;
		ret = nvt_set_mode(data, i, modes[i].initial);
		if (ret)
			return ret;
	}
	return 0;
}

static int nvt_mode_cmd(struct nvt_ts_data *data, unsigned int cmd, int *buf)
{
	int mode = buf[0];
	int values[4];

	if (mode < 0 || mode >= ARRAY_SIZE(modes) || !modes[mode].maximum)
		return -EINVAL;

	values[0] = mode == MI_DOUBLETAP ? nvt_get_double_tap(data) :
		    data->mi_values[mode];
	values[1] = modes[mode].initial;
	values[2] = 0;
	values[3] = modes[mode].maximum;

	switch (cmd) {
	case MI_SET:
		buf[0] = nvt_set_mode(data, mode, buf[1]);
		break;
	case MI_GET ... MI_MAX:
		buf[0] = values[cmd - MI_GET];
		break;
	case MI_GET_ALL:
		memcpy(buf, values, sizeof(values));
		break;
	case MI_RESET:
		buf[0] = nvt_reset_modes(data, mode);
		break;
	default:
		return -ENOTTY;
	}
	return 0;
}

static long nvt_mi_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	void __user *argp = (void __user *)arg;
	int buf[4];
	int ret = -ENODEV;

	/* Only the first two words are inputs. Leave the HAL tail intact. */
	if (copy_from_user(buf, argp, 2 * sizeof(int)))
		return -EFAULT;

	mutex_lock(&interface_lock);
	if (controller) {
		mutex_lock(&controller->lock);
		ret = nvt_mode_cmd(controller, _IOC_NR(cmd), buf);
		mutex_unlock(&controller->lock);
	}
	mutex_unlock(&interface_lock);
	if (ret)
		return ret;

	if (copy_to_user(argp, buf, _IOC_NR(cmd) == MI_GET_ALL ?
			 sizeof(buf) : sizeof(int)))
		return -EFAULT;
	return 0;
}

static const struct file_operations nvt_mi_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = nvt_mi_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
	.llseek = no_llseek,
};

static struct miscdevice nvt_mi_device = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "xiaomi-touch",
	.fops = &nvt_mi_fops,
};

static ssize_t touch_vendor_show(struct device *dev,
				 struct device_attribute *attr, char *buf)
{
	buf[0] = '4';
	return 1;
}
static DEVICE_ATTR_RO(touch_vendor);

static ssize_t panel_id_show(struct device *dev, struct device_attribute *attr,
			     char *buf)
{
	struct nvt_ts_data *data = dev_get_drvdata(dev);

	flush_delayed_work(&data->nvt_lockdown_work);
	buf[0] = data->lockdown_info[1];
	return 1;
}
static DEVICE_ATTR(panel_vendor, 0444, panel_id_show, NULL);
static DEVICE_ATTR(panel_display, 0444, panel_id_show, NULL);

static ssize_t panel_color_show(struct device *dev,
			       struct device_attribute *attr, char *buf)
{
	struct nvt_ts_data *data = dev_get_drvdata(dev);

	flush_delayed_work(&data->nvt_lockdown_work);
	buf[0] = data->lockdown_info[2];
	return 1;
}
static DEVICE_ATTR_RO(panel_color);

static ssize_t palm_sensor_show(struct device *dev,
				struct device_attribute *attr, char *buf)
{
	struct nvt_ts_data *data = dev_get_drvdata(dev);
	bool detected;

	mutex_lock(&data->lock);
	detected = data->palm_detected;
	mutex_unlock(&data->lock);

	return scnprintf(buf, PAGE_SIZE, "%d\n", detected);
}

static ssize_t palm_sensor_store(struct device *dev,
				 struct device_attribute *attr,
				 const char *buf, size_t count)
{
	struct nvt_ts_data *data = dev_get_drvdata(dev);
	bool enable;
	int ret;

	ret = kstrtobool(buf, &enable);
	if (ret)
		return ret;

	mutex_lock(&data->lock);
	if (!data->mi_device) {
		ret = -ENODEV;
		goto out;
	}

	/* A firmware reload on resume replays the requested state. */
	if (!nvt_mode_busy(data)) {
		ret = nvt_set_palm(data, enable);
		if (ret)
			goto out;
	}
	data->palm_enabled = enable;
	if (!enable)
		nvt_report_palm(data, false);
out:
	mutex_unlock(&data->lock);
	return ret ? ret : count;
}
static DEVICE_ATTR(palm_sensor, 0664, palm_sensor_show, palm_sensor_store);

static struct attribute *nvt_mi_attrs[] = {
	&dev_attr_palm_sensor.attr,
	&dev_attr_touch_vendor.attr,
	&dev_attr_panel_vendor.attr,
	&dev_attr_panel_display.attr,
	&dev_attr_panel_color.attr,
	NULL,
};
ATTRIBUTE_GROUPS(nvt_mi);

int nvt_mi_register(struct nvt_ts_data *data)
{
	struct device_node *np;
	struct device *dev;
	int ret;

	np = of_find_compatible_node(NULL, NULL, "xiaomi-touch");
	if (!of_device_is_available(np)) {
		of_node_put(np);
		return 0;
	}
	of_node_put(np);

	BUILD_BUG_ON(ARRAY_SIZE(modes) != ARRAY_SIZE(data->mi_values));
	data->mi_values[MI_EDGE] = modes[MI_EDGE].initial;
	touch_class = class_create(THIS_MODULE, "touch");
	if (IS_ERR(touch_class))
		return PTR_ERR(touch_class);

	dev = device_create_with_groups(touch_class, NULL, 0, data,
					nvt_mi_groups, "touch_dev");
	if (IS_ERR(dev)) {
		ret = PTR_ERR(dev);
		goto destroy_class;
	}

	mutex_lock(&interface_lock);
	ret = misc_register(&nvt_mi_device);
	if (!ret) {
		mutex_lock(&data->lock);
		data->mi_device = dev;
		mutex_unlock(&data->lock);
		controller = data;
	}
	mutex_unlock(&interface_lock);
	if (!ret)
		return 0;

	device_destroy(touch_class, 0);
destroy_class:
	class_destroy(touch_class);
	return ret;
}

void nvt_mi_unregister(void)
{
	mutex_lock(&interface_lock);
	if (!controller) {
		mutex_unlock(&interface_lock);
		return;
	}
	mutex_lock(&controller->lock);
	controller->mi_device = NULL;
	controller->palm_enabled = false;
	mutex_unlock(&controller->lock);
	controller = NULL;
	mutex_unlock(&interface_lock);

	misc_deregister(&nvt_mi_device);
	device_destroy(touch_class, 0);
	class_destroy(touch_class);
}
