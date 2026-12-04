/* SPDX-License-Identifier: LGPL-2.1-or-later */
#define _GNU_SOURCE 1
#include "pin-fd-faults.h"
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

PinFdBackend pin_fd_backend;
PinFdFault pin_fd_fault;
guint pin_fd_writes;
guint pin_fd_creates;
static int tracked = -1;

long __real_syscall(long number, ...);
long __wrap_syscall(long number, ...);
int __real_memfd_create(const char* name, unsigned int flags);
int __wrap_memfd_create(const char* name, unsigned int flags);
int __real_ftruncate64(int fd, off_t length);
int __wrap_ftruncate64(int fd, off_t length);
void* __real_mmap64(void* address, size_t length, int prot, int flags, int fd, off_t offset);
void* __wrap_mmap64(void* address, size_t length, int prot, int flags, int fd, off_t offset);
ssize_t __real_write(int fd, const void* buffer, size_t count);
ssize_t __wrap_write(int fd, const void* buffer, size_t count);
int __real_fcntl64(int fd, int command, ...);
int __wrap_fcntl64(int fd, int command, ...);

void pin_fd_faults_reset(void)
{
	pin_fd_backend = PIN_FD_MEMFD;
	pin_fd_fault = PIN_FD_OK;
	pin_fd_writes = pin_fd_creates = 0;
	tracked = -1;
}
guint pin_fd_count(void)
{
	GDir* directory = g_dir_open("/proc/self/fd", 0, NULL);
	guint count = 0;
	g_assert_nonnull(directory);
	while (g_dir_read_name(directory) != NULL)
		count++;
	g_dir_close(directory);
	return count;
}
long __wrap_syscall(long number, ...)
{
#ifdef SYS_memfd_secret
	g_assert_cmpint(number, ==, SYS_memfd_secret);
	va_list args;
	va_start(args, number);
	int flags = va_arg(args, int);
	va_end(args);
	g_assert_cmpint(flags, ==, O_CLOEXEC);
	if (pin_fd_backend == PIN_FD_REAL_SECRET)
		tracked = __real_syscall(number, flags);
	else if (pin_fd_backend == PIN_FD_SIMULATED_SECRET)
		/* Exercise secretmem's sizing/mapping failures even on older kernels. */
		tracked = __real_memfd_create("test-secretmem", MFD_CLOEXEC | MFD_ALLOW_SEALING);
	else
	{
		errno = pin_fd_backend == PIN_FD_DENIED_SECRET       ? EPERM
		        : pin_fd_backend == PIN_FD_LSM_DENIED_SECRET ? EACCES
		                                                     : ENOSYS;
		return -1;
	}
	pin_fd_creates++;
	return tracked;
#else
	g_assert_not_reached();
#endif
}
int __wrap_memfd_create(const char* name, unsigned int flags)
{
	pin_fd_creates++;
	if (pin_fd_fault == PIN_FD_CREATE_FAIL)
	{
		errno = EMFILE;
		return -1;
	}
	tracked = __real_memfd_create(name, flags);
	return tracked;
}
int __wrap_ftruncate64(int fd, off_t length)
{
	if (fd == tracked && pin_fd_fault == PIN_FD_TRUNCATE_FAIL)
	{
		errno = ENOSPC;
		return -1;
	}
	return __real_ftruncate64(fd, length);
}
void* __wrap_mmap64(void* address, size_t length, int prot, int flags, int fd, off_t offset)
{
	if (fd == tracked && pin_fd_fault == PIN_FD_MAP_FAIL)
	{
		errno = ENOMEM;
		return MAP_FAILED;
	}
	return __real_mmap64(address, length, prot, flags, fd, offset);
}
ssize_t __wrap_write(int fd, const void* buffer, size_t count)
{
	if (fd != tracked)
		return __real_write(fd, buffer, count);
	pin_fd_writes++;
	if (pin_fd_fault == PIN_FD_INTERRUPTED_WRITE && pin_fd_writes == 1)
	{
		errno = EINTR;
		return -1;
	}
	if (pin_fd_fault == PIN_FD_WRITE_FAIL && pin_fd_writes > 1)
		return 0;
	if (pin_fd_fault == PIN_FD_SHORT_WRITE || pin_fd_fault == PIN_FD_WRITE_FAIL)
		count = MIN(count, 1);
	return __real_write(fd, buffer, count);
}
int __wrap_fcntl64(int fd, int command, ...)
{
	if (command == F_GET_SEALS || command == F_GETFD)
		return __real_fcntl64(fd, command);
	g_assert_cmpint(command, ==, F_ADD_SEALS);
	va_list args;
	va_start(args, command);
	int seals = va_arg(args, int);
	va_end(args);
	if (fd == tracked && pin_fd_fault == PIN_FD_SEAL_FAIL)
	{
		errno = EPERM;
		return -1;
	}
	return __real_fcntl64(fd, command, seals);
}
