/* SPDX-License-Identifier: LGPL-2.1-or-later */
#ifndef CERTIFICATE_GTK_IMPL_H
#define CERTIFICATE_GTK_IMPL_H
#include <gio/gio.h>
#include "../core/ui.h"

#define CERTIFICATE_GTK_BUS_NAME "org.freedesktop.impl.portal.desktop.certificate.gtk"
#define CERTIFICATE_GTK_INTERFACE_VERSION 2u

typedef struct CertificateGtkImpl CertificateGtkImpl;
CertificateGtkImpl* certificate_gtk_impl_new(GDBusConnection* connection, GError** error);
void certificate_gtk_impl_free(CertificateGtkImpl* impl);
void certificate_gtk_impl_choose(CertificateGtkImpl* impl, XccUiId id, guint64 revision,
								 guint64 candidate);
void certificate_gtk_impl_cancel(CertificateGtkImpl* impl, XccUiId id, const char* reason);
#endif
