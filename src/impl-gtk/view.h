/* SPDX-License-Identifier: LGPL-2.1-or-later */
#ifndef CERTIFICATE_GTK_VIEW_H
#define CERTIFICATE_GTK_VIEW_H
#include <gio/gio.h>
#include "../core/ui.h"

typedef struct
{
	XccChooserView view;
	XccChooserCandidateView* candidates;
	GPtrArray* text;
} CertificateGtkView;

CertificateGtkView* certificate_gtk_view_decode(GVariant* dict);
void certificate_gtk_view_free(CertificateGtkView* view);
G_DEFINE_AUTOPTR_CLEANUP_FUNC(CertificateGtkView, certificate_gtk_view_free)
#endif
