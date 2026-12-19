/*******************************************************************************
* Copyright (C) 2017 Maxim Integrated Products, Inc., All Rights Reserved.
* Copyright (C) 2021 XiaoMi, Inc.
*
* Permission is hereby granted, free of charge, to any person obtaining a
* copy of this software and associated documentation files (the "Software"),
* to deal in the Software without restriction, including without limitation
* the rights to use, copy, modify, merge, publish, distribute, sublicense,
* and/or sell copies of the Software, and to permit persons to whom the
* Software is furnished to do so, subject to the following conditions:
*
* The above copyright notice and this permission notice shall be included
* in all copies or substantial portions of the Software.
*
* THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
* OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
* MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
* IN NO EVENT SHALL MAXIM INTEGRATED BE LIABLE FOR ANY CLAIM, DAMAGES
* OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,
* ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
* OTHER DEALINGS IN THE SOFTWARE.
*
* Except as contained in this notice, the name of Maxim Integrated
* Products, Inc. shall not be used except as stated in the Maxim Integrated
* Products, Inc. Branding Policy.
*
* The mere transfer of this software does not imply any licenses
* of trade secrets, proprietary technology, copyrights, patents,
* trademarks, maskwork rights, or any other form of intellectual
* property whatsoever. Maxim Integrated Products, Inc. retains all
* ownership rights.
*******************************************************************************
*/
//  SHA3_HMAC - HMAC using SHA3-256
#include "ucl_sha3.h"
#include <linux/string.h>
#define SHA3_256_HMAC
#include "sha384_software.h"

//---------------------------------------------------------------------------
/// Compute HMAC using SHA3-256.
///
/// @param[in] key
/// buffer for key
/// @param[in] ken_len
/// length of key
/// @param[in] message
/// buffer for message
/// @param[in] msg_len
/// length of message
/// @param[out] mac
/// 32 byte output mac
///
/// Restrictions:
///  Key length limited to 32 bytes.
///  Message Length is limited to 512 bytes.
///
/// @return
/// TRUE - command successful @n
/// FALSE - command failed
///
int sha3_256_hmac(unsigned char *key, int key_len, unsigned char *message, int msg_len, unsigned char *mac)
{
	enum { blocksize = 136, hashsize = UCL_SHA3_256_HASHSIZE };
	enum { max_msg_len = 512 };
	/* ucl_sha3_finish() writes the full state before truncation. */
	unsigned char digest[SHA3_SPONGE_WORDS * 8];
	unsigned char input[blocksize + max_msg_len];
	unsigned char opad[blocksize];
	unsigned char ipad[blocksize];
	int i;

	memset(opad, 0x5C, blocksize);
	memset(ipad, 0x36, blocksize);

	if (key_len < 0 || key_len > blocksize ||
	    msg_len < 0 || msg_len > max_msg_len)
		return 0;

	// Loop through bytes of ipad/opad and XOR with key
	for (i = 0; i < key_len; i++) {
		// XOR ipad with key
		ipad[i] ^= key[i];
		// XOR opad with key
		opad[i] ^= key[i];
	}

	// thash = hash(ipad || message)
	memcpy(input, ipad, blocksize);
	memcpy(&input[blocksize], message, msg_len);

	ucl_sha3_256(digest, input, blocksize + msg_len);

	// return hash(opad || thash)
	memcpy(input, opad, blocksize);
	memcpy(&input[blocksize], digest, hashsize);

	ucl_sha3_256(digest, input, blocksize + hashsize);

	memcpy(mac, digest, hashsize);

	return 1;
}
