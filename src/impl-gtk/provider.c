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

/* PIN handles carry no worker state. Async providers retain closed handles. */
struct _PinPrompt
{
	gint refs;
	CertificateGtkImpl* impl;
	XccUiId id;
	guint64 serial;
	CertificatePinProvider provider;
	CertificateGtkPinView* view;
	XccSecret* secret;
	gpointer data;
	GDestroyNotify destroy;
	gboolean finished, cancelled, busy, ready, input, confirming;
};

PinPrompt* certificate_gtk_pin_new(CertificateGtkImpl* impl, XccUiId id,
		const CertificatePinProvider* provider, CertificateGtkPinView* view)
{
	PinPrompt* prompt = g_new0(PinPrompt, 1);
	prompt->refs = 1;
	prompt->impl = impl;
	prompt->id = id;
	prompt->provider = *provider;
	prompt->view = view;
	prompt->busy = view->view.busy;
	return prompt;
}
void certificate_gtk_pin_show(PinPrompt* prompt)
{
	prompt->provider.pin_show(prompt->provider.user_data, prompt, &prompt->view->view);
	if (!certificate_pin_prompt_finished(prompt) && prompt->view->view.status != NULL &&
		prompt->provider.pin_update != NULL)
		prompt->provider.pin_update(prompt->provider.user_data, prompt, &prompt->view->view);
}
void certificate_gtk_pin_update(PinPrompt* prompt, CertificateGtkPinView* view)
{
	CertificateGtkPinView* old = prompt->view;
	prompt->view = view;
	prompt->busy = view->view.busy;
	if (prompt->provider.pin_update != NULL)
		prompt->provider.pin_update(prompt->provider.user_data, prompt, &view->view);
	certificate_gtk_pin_view_free(old);
}
const CertificateGtkPinView* certificate_gtk_pin_view(PinPrompt* prompt)
{
	return prompt->view;
}
void certificate_gtk_pin_begin(PinPrompt* prompt, guint64 serial, gboolean input,
		gboolean confirming)
{
	prompt->serial = serial;
	prompt->input = input;
	prompt->confirming = confirming;
}
void certificate_gtk_pin_end(PinPrompt* prompt)
{
	prompt->serial = 0;
	prompt->input = FALSE;
	prompt->confirming = FALSE;
	g_clear_pointer(&prompt->secret, xcc_secret_free);
}
void certificate_gtk_pin_busy(PinPrompt* prompt, gboolean busy)
{
	prompt->busy = busy;
	prompt->view->view.busy = busy;
	prompt->view->view.status = NULL;
	prompt->view->view.status_code = XCC_PIN_STATUS_NONE;
	if (prompt->provider.pin_update != NULL)
		prompt->provider.pin_update(prompt->provider.user_data, prompt, &prompt->view->view);
}
gboolean certificate_gtk_pin_ready(PinPrompt* prompt)
{
	return prompt->ready;
}
void certificate_gtk_pin_warn(PinPrompt* prompt)
{
	if (prompt->provider.warning != NULL)
		prompt->provider.warning(prompt->provider.user_data, prompt, prompt->view->message);
	else
		certificate_pin_prompt_answer(prompt, CERTIFICATE_PIN_NO_DISPLAY);
}
void certificate_gtk_pin_close(PinPrompt* prompt)
{
	prompt->finished = TRUE;
	prompt->impl = NULL;
	certificate_gtk_pin_end(prompt);
	if (prompt->provider.close != NULL)
		prompt->provider.close(prompt->provider.user_data, prompt);
	certificate_pin_prompt_unref(prompt);
}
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
	return prompt->finished || prompt->cancelled;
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
	xcc_secret_free(prompt->secret);
	certificate_gtk_pin_view_free(prompt->view);
	g_free(prompt);
}
gboolean certificate_pin_prompt_hold(PinPrompt* prompt, XccSecret* secret, size_t length)
{
	if (certificate_pin_prompt_finished(prompt) || prompt->busy || !prompt->input ||
		prompt->serial == 0 || prompt->view->view.locked)
	{
		xcc_secret_free(secret);
		return FALSE;
	}
	g_clear_pointer(&prompt->secret, xcc_secret_free);
	if (secret == NULL || !xcc_secret_set_length(secret, length))
	{
		XccPinView* view = &prompt->view->view;
		view->status_code = secret == NULL ? XCC_PIN_STATUS_MEMORY_UNAVAILABLE
			: length == 0 ? XCC_PIN_STATUS_REQUIRED : XCC_PIN_STATUS_TOO_LONG;
		view->status = secret == NULL ? "Could not allocate memory for the PIN."
			: length == 0 ? "Enter the PIN for this token." : "PIN exceeds the supported length.";
		xcc_secret_free(secret);
		if (prompt->provider.pin_update != NULL)
			prompt->provider.pin_update(prompt->provider.user_data, prompt, view);
		return FALSE;
	}
	prompt->secret = secret;
	return TRUE;
}
void certificate_pin_prompt_ready(PinPrompt* prompt)
{
	if (certificate_pin_prompt_finished(prompt))
		return;
	prompt->ready = TRUE;
	certificate_gtk_impl_pin_ready(prompt->impl, prompt->id, prompt->serial);
}
void certificate_pin_prompt_submit(PinPrompt* prompt)
{
	if (certificate_pin_prompt_finished(prompt) || !prompt->input || prompt->busy ||
		prompt->secret == NULL || prompt->view->view.locked)
	{
		g_clear_pointer(&prompt->secret, xcc_secret_free);
		return;
	}
	prompt->input = FALSE;
	certificate_gtk_impl_pin_submit(prompt->impl, prompt->id, prompt->serial,
		g_steal_pointer(&prompt->secret));
	certificate_gtk_pin_busy(prompt, TRUE);
}
void certificate_pin_prompt_warning_reply(PinPrompt* prompt, gboolean accepted)
{
	if (certificate_pin_prompt_finished(prompt) || prompt->serial == 0)
		return;
	if (!accepted)
		certificate_pin_prompt_answer(prompt, CERTIFICATE_PIN_CANCELLED);
	else
		certificate_gtk_impl_pin_confirm(prompt->impl, prompt->id, prompt->serial);
}
void certificate_pin_prompt_answer(PinPrompt* prompt, CertificatePinOutcome outcome)
{
	if (certificate_pin_prompt_finished(prompt))
		return;
	prompt->cancelled = TRUE;
	g_clear_pointer(&prompt->secret, xcc_secret_free);
	certificate_gtk_impl_cancel(prompt->impl, prompt->id,
		outcome == CERTIFICATE_PIN_CANCELLED ? NULL :
		outcome == CERTIFICATE_PIN_NO_DISPLAY ? "no_display" : "device_error");
}

const char* certificate_pin_prompt_warning_text(PinPrompt* prompt, const char* message)
{
	return message;
}

gboolean certificate_pin_prompt_confirming(PinPrompt* prompt)
{
	return prompt->confirming;
}
