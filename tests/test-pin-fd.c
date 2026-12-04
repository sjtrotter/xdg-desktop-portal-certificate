/* SPDX-License-Identifier: LGPL-2.1-or-later */
#define _GNU_SOURCE 1
#include "impl-gtk/pin-fd.h"
#include "pin-fd-reader.h"
#include "pin-fd-faults.h"
#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <unistd.h>

#define SECRETMEM_MAGIC 0x5345434d

#ifdef SYS_memfd_secret
long __real_syscall(long number, ...);
#endif

static XccSecret* input(gsize length)
{
	XccSecret* secret = xcc_secret_new();
	g_assert_nonnull(secret);
	memset(xcc_secret_data(secret, NULL), '7', length);
	g_assert_true(xcc_secret_set_length(secret, length));
	return secret;
}
static void roundtrip(gconstpointer data)
{
	gsize size = GPOINTER_TO_UINT(data);
	pin_fd_faults_reset();
	int fd = certificate_pin_fd_new(input(size));
	g_assert_cmpint(fd, >=, 0);
	struct stat st;
	g_assert_cmpint(fstat(fd, &st), ==, 0);
	g_assert_true(S_ISREG(st.st_mode));
	g_assert_cmpint(st.st_size, ==, size);
	g_assert_cmpint(fcntl(fd, F_GETFD) & FD_CLOEXEC, ==, FD_CLOEXEC);
	int seals = fcntl(fd, F_GET_SEALS);
	int required = F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL;
	g_assert_cmpint(seals & required, ==, required);
	g_assert_cmpint(seals & F_SEAL_WRITE, ==, 0);
	g_autoptr(GUnixFDList) fds = g_unix_fd_list_new();
	g_assert_cmpint(g_unix_fd_list_append(fds, fd, NULL), ==, 0);
	XccSecret* secret = certificate_pin_fd_read(fds, 0);
	g_assert_nonnull(secret);
	g_assert_cmpuint(xcc_secret_length(secret), ==, size);
	for (gsize i = 0; i < size; i++)
		g_assert_cmpint(xcc_secret_view(secret)[i], ==, '7');
	xcc_secret_free(secret);
	char zeros[511];
	g_assert_cmpint(pread(fd, zeros, size, 0), ==, size);
	for (gsize i = 0; i < size; i++)
		g_assert_cmpint(zeros[i], ==, 0);
	close(fd);
}
static void secretmem(void)
{
	pin_fd_faults_reset();
	/* Probe the kernel directly so writer regressions cannot turn into skips. */
	gboolean available = FALSE;
#ifdef SYS_memfd_secret
	int probe = __real_syscall(SYS_memfd_secret, O_CLOEXEC);
	if (probe >= 0)
	{
		long page_size = sysconf(_SC_PAGESIZE);
		g_assert_cmpint(page_size, >, 0);
		if (ftruncate(probe, page_size) == 0)
		{
			void* mapped = mmap(NULL, page_size, PROT_READ | PROT_WRITE, MAP_SHARED, probe, 0);
			if (mapped != MAP_FAILED)
			{
				available = TRUE;
				g_assert_cmpint(munmap(mapped, page_size), ==, 0);
			}
		}
		g_assert_cmpint(close(probe), ==, 0);
	}
#endif
	if (!available)
	{
		g_test_skip("memfd_secret unavailable or cannot be mapped");
		return;
	}
	pin_fd_backend = PIN_FD_REAL_SECRET;
	int fd = certificate_pin_fd_new(input(4));
	g_assert_cmpint(fd, >=, 0);
	struct statfs fs;
	g_assert_cmpint(fstatfs(fd, &fs), ==, 0);
	g_assert_cmpint(fs.f_type, ==, SECRETMEM_MAGIC);
	g_assert_cmpuint(pin_fd_writes, ==, 0);
	g_autoptr(GUnixFDList) fds = g_unix_fd_list_new();
	g_assert_cmpint(g_unix_fd_list_append(fds, fd, NULL), ==, 0);
	XccSecret* secret = certificate_pin_fd_read(fds, 0);
	g_assert_nonnull(secret);
	g_assert_cmpstr(xcc_secret_view(secret), ==, "7777");
	xcc_secret_free(secret);
	char* mapped = mmap(NULL, 4, PROT_READ, MAP_SHARED, fd, 0);
	g_assert_true(mapped != MAP_FAILED);
	for (guint i = 0; i < 4; i++)
		g_assert_cmpint(mapped[i], ==, 0);
	munmap(mapped, 4);
	close(fd);
}
static void failure(gconstpointer data)
{
	pin_fd_faults_reset();
	pin_fd_fault = GPOINTER_TO_INT(data);
	if (pin_fd_fault == PIN_FD_TRUNCATE_FAIL || pin_fd_fault == PIN_FD_MAP_FAIL)
	{
#ifndef SYS_memfd_secret
		g_test_skip("No memfd_secret syscall number");
		return;
#endif
		pin_fd_backend = PIN_FD_SIMULATED_SECRET;
	}
	guint before = pin_fd_count();
	g_assert_cmpint(certificate_pin_fd_new(input(4)), ==, -1);
	g_assert_cmpuint(pin_fd_count(), ==, before);
	if (pin_fd_backend == PIN_FD_SIMULATED_SECRET)
		g_assert_cmpuint(pin_fd_writes, ==, 0);
}
static void partial(gconstpointer data)
{
	pin_fd_faults_reset();
	pin_fd_fault = GPOINTER_TO_INT(data);
	int fd = certificate_pin_fd_new(input(4));
	g_assert_cmpint(fd, >=, 0);
	g_assert_cmpuint(pin_fd_writes, >, 1);
	g_autoptr(GUnixFDList) fds = g_unix_fd_list_new();
	g_assert_cmpint(g_unix_fd_list_append(fds, fd, NULL), ==, 0);
	XccSecret* secret = certificate_pin_fd_read(fds, 0);
	g_assert_nonnull(secret);
	g_assert_cmpstr(xcc_secret_view(secret), ==, "7777");
	xcc_secret_free(secret);
	close(fd);
}
static void fallback(gconstpointer data)
{
	pin_fd_faults_reset();
	pin_fd_backend = GPOINTER_TO_INT(data);
	int fd = certificate_pin_fd_new(input(4));
	g_assert_cmpint(fd, >=, 0);
	g_assert_cmpint(fcntl(fd, F_GET_SEALS), >=, 0);
	close(fd);
}
static void invalid(void)
{
	const gsize sizes[] = {0, 3, 512};
	pin_fd_faults_reset();
	guint before = pin_fd_count();
	for (guint i = 0; i < G_N_ELEMENTS(sizes); i++)
	{
		XccSecret* secret = xcc_secret_new();
		g_assert_nonnull(secret);
		guint8* bytes = xcc_secret_data(secret, NULL);
		memset(bytes, '7', 512);
		if (sizes[i] == 3)
			bytes[1] = 0;
		g_assert_false(xcc_secret_set_length(secret, sizes[i]));
		g_assert_cmpint(certificate_pin_fd_new(secret), ==, -1);
	}
	g_assert_cmpuint(pin_fd_creates, ==, 0);
	g_assert_cmpuint(pin_fd_count(), ==, before);
}
int main(int argc, char** argv)
{
	g_test_init(&argc, &argv, NULL);
	g_test_add_data_func("/pin-fd/memfd", GUINT_TO_POINTER(4), roundtrip);
	g_test_add_data_func("/pin-fd/511", GUINT_TO_POINTER(511), roundtrip);
	g_test_add_func("/pin-fd/secretmem", secretmem);
	g_test_add_func("/pin-fd/invalid", invalid);
	g_test_add_data_func("/pin-fd/eperm-fallback", GINT_TO_POINTER(PIN_FD_DENIED_SECRET), fallback);
	/* SELinux denies secretmem to some domains, for example container_t. */
	g_test_add_data_func("/pin-fd/eacces-fallback",
		GINT_TO_POINTER(PIN_FD_LSM_DENIED_SECRET), fallback);
	g_test_add_data_func("/pin-fd/create-failure", GINT_TO_POINTER(PIN_FD_CREATE_FAIL), failure);
	g_test_add_data_func("/pin-fd/truncate-failure",
		GINT_TO_POINTER(PIN_FD_TRUNCATE_FAIL), failure);
	g_test_add_data_func("/pin-fd/map-failure", GINT_TO_POINTER(PIN_FD_MAP_FAIL), failure);
	g_test_add_data_func("/pin-fd/write-failure", GINT_TO_POINTER(PIN_FD_WRITE_FAIL), failure);
	g_test_add_data_func("/pin-fd/seal-failure", GINT_TO_POINTER(PIN_FD_SEAL_FAIL), failure);
	g_test_add_data_func("/pin-fd/short-write", GINT_TO_POINTER(PIN_FD_SHORT_WRITE), partial);
	g_test_add_data_func("/pin-fd/interrupted-write",
		GINT_TO_POINTER(PIN_FD_INTERRUPTED_WRITE), partial);
	return g_test_run();
}
