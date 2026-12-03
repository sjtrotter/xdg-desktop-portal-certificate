/* SPDX-License-Identifier: LGPL-2.1-or-later */
#define _GNU_SOURCE 1
#include "pin-fd-reader.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

#define SECRETMEM_MAGIC 0x5345434d

static void wipe_memfd(int fd, gsize size)
{
	static const guint8 zeros[511];
	gsize offset = 0;
	while (offset < size)
	{
		ssize_t count = pwrite(fd, zeros + offset, size - offset, offset);
		if (count < 0 && errno == EINTR)
			continue;
		if (count <= 0)
		{
			g_message("pin-transport-wipe detail=pwrite-failed");
			return;
		}
		offset += count;
	}
}

XccSecret* certificate_pin_fd_read(GUnixFDList* list, gint index)
{
	if (list == NULL || g_unix_fd_list_get_length(list) != 1 || index != 0)
		return NULL;
	int fd = g_unix_fd_list_get(list, index, NULL);
	if (fd < 0)
		return NULL;
	XccSecret* secret = NULL;
	struct stat stat;
	struct statfs fs;
	void* mapping = MAP_FAILED;
	gsize size = 0;
	/* The core does not record ulMaxPinLen; its existing transport bound is 511. */
	if (fstat(fd, &stat) != 0 || !S_ISREG(stat.st_mode) || stat.st_size < 1 || stat.st_size > 511 ||
		fstatfs(fd, &fs) != 0)
		goto out;
	size = stat.st_size;
	gboolean secretmem = fs.f_type == SECRETMEM_MAGIC;
	if (!secretmem)
	{
		int seals = fcntl(fd, F_GET_SEALS);
		int required = F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL;
		if (seals < 0 || (seals & required) != required)
			goto out;
	}
	secret = xcc_secret_new();
	if (secret == NULL)
		goto out;
	guint8* buffer = xcc_secret_data(secret, NULL);
	if (secretmem)
	{
		mapping = mmap(NULL, size, PROT_READ, MAP_SHARED, fd, 0);
		if (mapping == MAP_FAILED)
			goto invalid;
		memcpy(buffer, mapping, size);
		if (mprotect(mapping, size, PROT_READ | PROT_WRITE) == 0)
			explicit_bzero(mapping, size);
		else
			g_message("pin-transport-wipe detail=secretmem-read-only");
		munmap(mapping, size);
		mapping = MAP_FAILED;
	}
	else
	{
		gsize offset = 0;
		while (offset < size)
		{
			ssize_t count = pread(fd, buffer + offset, size - offset, offset);
			if (count < 0 && errno == EINTR)
				continue;
			if (count <= 0)
			{
				wipe_memfd(fd, size);
				goto invalid;
			}
			offset += count;
		}
		wipe_memfd(fd, size);
	}
	if (xcc_secret_set_length(secret, size))
		goto out;
invalid:
	xcc_secret_free(secret);
	secret = NULL;
out:
	if (mapping != MAP_FAILED)
		munmap(mapping, size);
	close(fd);
	return secret;
}

