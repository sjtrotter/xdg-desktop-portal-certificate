/* SPDX-License-Identifier: LGPL-2.1-or-later */
#ifndef CERTIFICATE_GTK_PROVIDER_H
#define CERTIFICATE_GTK_PROVIDER_H
#include "dialog-impl.h"
#include "view.h"
#include "../ui/pin-provider.h"

void certificate_gtk_provider_attach(CertificateGtkImpl* impl);
PinPrompt* certificate_gtk_pin_new(CertificateGtkImpl* impl, XccUiId id,
		const CertificatePinProvider* provider, CertificateGtkPinView* view);
void certificate_gtk_pin_show(PinPrompt* prompt);
void certificate_gtk_pin_update(PinPrompt* prompt, CertificateGtkPinView* view);
const CertificateGtkPinView* certificate_gtk_pin_view(PinPrompt* prompt);
void certificate_gtk_pin_begin(PinPrompt* prompt, guint64 serial, gboolean input,
		gboolean confirming);
void certificate_gtk_pin_end(PinPrompt* prompt);
void certificate_gtk_pin_busy(PinPrompt* prompt, gboolean busy);
gboolean certificate_gtk_pin_ready(PinPrompt* prompt);
void certificate_gtk_pin_warn(PinPrompt* prompt);
void certificate_gtk_pin_close(PinPrompt* prompt);
#endif
