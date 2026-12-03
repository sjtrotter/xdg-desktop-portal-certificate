/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "certificate.h"

#define CERTIFICATE_SANITIZE_MAX_MARK_RUN 4

char* certificate_sanitize_untrusted_text(const char* text, gsize max_chars)
{
	g_autofree char* valid = NULL;
	g_autoptr(GString) out = NULL;
	const char* p = NULL;
	gboolean pending_space = FALSE;
	gsize count = 0;

	gsize marks = 0;

	if (text == NULL || *text == '\0')
		return NULL;

	valid = g_utf8_make_valid(text, -1);
	out = g_string_new(NULL);

	for (p = valid; *p != '\0'; p = g_utf8_next_char(p))
	{
		gunichar c = g_utf8_get_char(p);

		/* Remove controls and directional formatting to keep external text within a single display line. */
		if (g_unichar_iscntrl(c) || g_unichar_type(c) == G_UNICODE_FORMAT ||
		    g_unichar_type(c) == G_UNICODE_LINE_SEPARATOR ||
		    g_unichar_type(c) == G_UNICODE_PARAGRAPH_SEPARATOR)
		{
			pending_space = out->len > 0;
			continue;
		}

		if (g_unichar_isspace(c))
		{
			pending_space = out->len > 0;
			continue;
		}

		/* Cap combining-mark runs to prevent text from overlapping adjacent lines. */
		switch (g_unichar_type(c))
		{
			case G_UNICODE_NON_SPACING_MARK:
			case G_UNICODE_SPACING_MARK:
			case G_UNICODE_ENCLOSING_MARK:
				if (marks >= CERTIFICATE_SANITIZE_MAX_MARK_RUN)
					continue;
				marks++;
				break;
			default:
				marks = 0;
				break;
		}

		if (pending_space)
		{
			g_string_append_c(out, ' ');
			pending_space = FALSE;
			count++;
		}

		g_string_append_unichar(out, c);
		count++;

		if (count >= max_chars)
		{
			g_string_append(out, "\xe2\x80\xa6");
			break;
		}
	}

	if (out->len == 0)
		return NULL;

	return g_strdup(out->str);
}

char* certificate_display_text(const char* text, gsize max_chars, const char* fallback)
{
	char* clean = certificate_sanitize_untrusted_text(text, max_chars);

	if (clean != NULL)
		return clean;

	return fallback != NULL ? g_strdup(fallback) : NULL;
}
