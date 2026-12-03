/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "provider.h"
#include "../ui/chooser-provider.h"
#include "../ui/pin-private.h"
#include "../ui/pin-provider.h"

static CertificateGtkImpl* adapter;
static CertificateChooserProvider chooser;
static CertificatePinProvider pin;
static gboolean has_display;

void certificate_gtk_provider_attach(CertificateGtkImpl* impl)
{
	adapter = impl;
}
void certificate_chooser_set_provider(const CertificateChooserProvider* provider)
{
	chooser = provider != NULL ? *provider : (CertificateChooserProvider){0};
}
const CertificateChooserProvider* certificate_chooser_get_provider(void)
{
	return &chooser;
}

void certificate_pin_set_provider(const CertificatePinProvider* provider)
{
	pin = provider != NULL ? *provider : (CertificatePinProvider){0};
}
const CertificatePinProvider* certificate_pin_get_provider(void)
{
	return &pin;
}
void certificate_ui_set_has_display(gboolean value)
{
	has_display = value;
}
gboolean certificate_ui_has_display(void)
{
	return has_display;
}
void certificate_chooser_choose(XccUiId id, guint64 revision, guint64 candidate)
{
	certificate_gtk_impl_choose(adapter, id, revision, candidate);
}
void certificate_chooser_cancel(XccUiId id)
{
	certificate_gtk_impl_cancel(adapter, id, NULL);
}
void certificate_chooser_fail(XccUiId id, int error)
{
	certificate_gtk_impl_cancel(adapter, id,
								error == XCC_ERROR_NO_DISPLAY ? "no_display" : "device_error");
}

/* PIN handles carry no worker state. */
struct _PinPrompt
{
	gint refs;
	gpointer data;
	GDestroyNotify destroy;
	gboolean finished, busy;
};

gpointer certificate_pin_prompt_get_data(PinPrompt* prompt)
{
	return prompt->data;
}
void certificate_pin_prompt_set_data(PinPrompt* prompt, gpointer data, GDestroyNotify destroy)
{
	prompt->data = data;
	prompt->destroy = destroy;
}
gboolean certificate_pin_prompt_finished(PinPrompt* prompt)
{
	return prompt->finished;
}
gboolean certificate_pin_prompt_waiting(PinPrompt* prompt)
{
	return prompt->busy;
}
PinPrompt* certificate_pin_prompt_ref(PinPrompt* prompt)
{
	g_atomic_int_inc(&prompt->refs);
	return prompt;
}
void certificate_pin_prompt_unref(PinPrompt* prompt)
{
	if (prompt == NULL || !g_atomic_int_dec_and_test(&prompt->refs))
		return;
	if (prompt->destroy != NULL)
		prompt->destroy(prompt->data);
	g_free(prompt);
}
gboolean certificate_pin_prompt_hold(PinPrompt* prompt, XccSecret* secret, size_t length)
{
	xcc_secret_free(secret);
	return FALSE;
}
void certificate_pin_prompt_ready(PinPrompt* prompt)
{
}
void certificate_pin_prompt_submit(PinPrompt* prompt)
{
}
void certificate_pin_prompt_warning_reply(PinPrompt* prompt, gboolean accepted)
{
}
void certificate_pin_prompt_answer(PinPrompt* prompt, CertificatePinOutcome outcome)
{
}
