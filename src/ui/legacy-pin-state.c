/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "../core/pin-internal.h"

gpointer certificate_pin_prompt_get_data(PinPrompt* prompt)
{
	return prompt->impl_data;
}
void certificate_pin_prompt_set_data(PinPrompt* prompt, gpointer data, GDestroyNotify destroy)
{
	prompt->impl_data = data;
	prompt->impl_data_free = destroy;
}
gboolean certificate_pin_prompt_finished(PinPrompt* prompt)
{
	return prompt->finished;
}
gboolean certificate_pin_prompt_waiting(PinPrompt* prompt)
{
	return prompt->busy || prompt->login_in_flight;
}

const char* certificate_pin_prompt_warning_text(PinPrompt* prompt, const char* message)
{
	return prompt->protected_path ? "Continue to enter the PIN on the reader, or Cancel." : message;
}

gboolean certificate_pin_prompt_confirming(PinPrompt* prompt)
{
	/* The legacy provider opens before the core issues its warning. */
	return FALSE;
}
