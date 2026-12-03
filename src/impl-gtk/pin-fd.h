/* SPDX-License-Identifier: LGPL-2.1-or-later */
#ifndef CERTIFICATE_GTK_PIN_FD_H
#define CERTIFICATE_GTK_PIN_FD_H
#include "../core/secret.h"

/* Consumes and wipes secret on every path. Returns an owned fd or -1. */
int certificate_pin_fd_new(XccSecret* secret);
#endif
