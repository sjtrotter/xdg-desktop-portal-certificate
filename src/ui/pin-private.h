/* SPDX-License-Identifier: LGPL-2.1-or-later */
#ifndef CERTIFICATE_UI_PIN_PRIVATE_H
#define CERTIFICATE_UI_PIN_PRIVATE_H
#include "pin-provider.h"

gpointer certificate_pin_prompt_get_data(PinPrompt* prompt);
void certificate_pin_prompt_set_data(PinPrompt* prompt, gpointer data, GDestroyNotify destroy);
gboolean certificate_pin_prompt_finished(PinPrompt* prompt);
gboolean certificate_pin_prompt_waiting(PinPrompt* prompt);
gboolean certificate_pin_prompt_confirming(PinPrompt* prompt);
const char* certificate_pin_prompt_retry_hint(const XccPinView* view);
const char* certificate_pin_prompt_final_try_warning(void);
const char* certificate_pin_prompt_warning_text(PinPrompt* prompt, const char* message);
const char* certificate_pin_prompt_heading(const XccPinView* view);
const char* certificate_pin_prompt_protected_note(void);
#endif
