/* SPDX-License-Identifier: LGPL-2.1-or-later */
#ifndef CERTIFICATE_PIN_FD_READER_H
#define CERTIFICATE_PIN_FD_READER_H
#include <gio/gunixfdlist.h>
#include "core/secret.h"

/* Duplicates and closes the listed fd; wipes its contents after copying. */
XccSecret* certificate_pin_fd_read(GUnixFDList* list, gint index);
#endif
