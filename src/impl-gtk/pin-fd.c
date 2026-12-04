/* SPDX-License-Identifier: LGPL-2.1-or-later */
#define _GNU_SOURCE 1
#include "pin-fd.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

int certificate_pin_fd_new(XccSecret* secret)
{
	int fd = -1;
	void* mapping = MAP_FAILED;
	size_t size = xcc_secret_length(secret);
	const char* pin = xcc_secret_view(secret);

	if (size < 1 || size > 511 || pin == NULL || memchr(pin, '\0', size) != NULL)
		goto fail;
#ifdef SYS_memfd_secret
	fd = syscall(SYS_memfd_secret, O_CLOEXEC);
	if (fd >= 0)
	{
		if (ftruncate(fd, size) != 0)
			goto fail;
		mapping = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
		if (mapping == MAP_FAILED)
			goto fail;
		memcpy(mapping, pin, size);
		xcc_secret_free(secret);
		secret = NULL;
		if (munmap(mapping, size) != 0)
			goto fail;
		return fd;
	}
	/* Unavailable or denied (ENOSYS, EPERM, or an LSM's EACCES): use a sealed memfd. */
#endif
	fd = memfd_create("certificate-pin", MFD_CLOEXEC | MFD_ALLOW_SEALING);
	if (fd < 0)
		goto fail;
	size_t offset = 0;
	while (offset < size)
	{
		ssize_t count = write(fd, pin + offset, size - offset);
		if (count < 0 && errno == EINTR)
			continue;
		if (count <= 0)
			goto fail;
		offset += count;
	}
	if (fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL) != 0)
		goto fail;
	xcc_secret_free(secret);
	return fd;
fail:
	if (mapping != MAP_FAILED)
	{
		explicit_bzero(mapping, size);
		munmap(mapping, size);
	}
	if (fd >= 0)
		close(fd);
	xcc_secret_free(secret);
	return -1;
}
