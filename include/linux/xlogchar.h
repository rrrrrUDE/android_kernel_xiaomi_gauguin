/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_XLOGCHAR_H
#define _LINUX_XLOGCHAR_H

#include <linux/types.h>

ssize_t xlogchar_kwrite(const char *buf, size_t count);

#endif
