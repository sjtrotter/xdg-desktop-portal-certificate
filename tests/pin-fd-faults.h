/* SPDX-License-Identifier: LGPL-2.1-or-later */
#ifndef TEST_PIN_FD_FAULTS_H
#define TEST_PIN_FD_FAULTS_H
#include <glib.h>

typedef enum
{
	PIN_FD_MEMFD,
	PIN_FD_REAL_SECRET,
	PIN_FD_SIMULATED_SECRET,
	PIN_FD_DENIED_SECRET,
	PIN_FD_LSM_DENIED_SECRET
} PinFdBackend;
typedef enum
{
	PIN_FD_OK,
	PIN_FD_CREATE_FAIL,
	PIN_FD_TRUNCATE_FAIL,
	PIN_FD_MAP_FAIL,
	PIN_FD_WRITE_FAIL,
	PIN_FD_SEAL_FAIL,
	PIN_FD_SHORT_WRITE,
	PIN_FD_INTERRUPTED_WRITE
} PinFdFault;
extern PinFdBackend pin_fd_backend;
extern PinFdFault pin_fd_fault;
extern guint pin_fd_writes;
extern guint pin_fd_creates;
void pin_fd_faults_reset(void);
guint pin_fd_count(void);
#endif
