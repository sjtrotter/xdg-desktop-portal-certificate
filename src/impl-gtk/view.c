/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "view.h"
#include "../certificate.h"
#include "../object-limits.h"

/* Zero caps identify routing fields, which are never displayed. */
typedef struct
{
	const char* key;
	const char* type;
	gsize offset;
	gsize cap;
} Field;

#define FIELD(type, member, signature, cap) {#member, signature, G_STRUCT_OFFSET(type, member), cap}
#define CH(member, signature, cap) FIELD(XccChooserView, member, signature, cap)
#define ROW(member, signature, cap) FIELD(XccChooserCandidateView, member, signature, cap)
static const Field chooser_fields[] = {
	CH(revision, "t", 0),
	CH(caller_name, "s", CERTIFICATE_DISPLAY_MAX_APP_ID),
	CH(app_id, "s", CERTIFICATE_DISPLAY_MAX_APP_ID),
	CH(identity_level, "u", 0),
	CH(identity_detail, "s", CERTIFICATE_DISPLAY_MAX_PURPOSE),
	CH(purpose, "u", 0),
	CH(purpose_text, "s", CERTIFICATE_DISPLAY_MAX_PURPOSE),
	CH(purpose_detail, "s", CERTIFICATE_DISPLAY_MAX_PURPOSE),
	CH(may_sign, "b", 0),
	CH(may_decrypt, "b", 0),
	CH(operation_scope, "s", CERTIFICATE_DISPLAY_MAX_PURPOSE),
	CH(lifetime_seconds, "u", 0),
	CH(duration, "s", CERTIFICATE_DISPLAY_MAX_PURPOSE),
	CH(later_prompt, "s", CERTIFICATE_DISPLAY_MAX_PURPOSE),
	CH(reason_label, "s", CERTIFICATE_DISPLAY_MAX_PURPOSE),
	CH(untrusted_reason, "s", CERTIFICATE_DISPLAY_MAX_PURPOSE),
	CH(tokens_present, "b", 0),
	CH(parent_window, "s", 0),
	CH(activation_token, "s", 0),
	CH(generic_purpose, "b", 0),
	CH(display_flags, "u", 0),
	CH(tokens_reading, "b", 0),
	CH(session_id, "s", 0),
	CH(operation_id, "s", 0),
};
static const Field candidate_fields[] = {
	ROW(id, "t", 0),
	ROW(subject, "s", CERTIFICATE_DISPLAY_MAX_SUBJECT),
	ROW(issuer, "s", CERTIFICATE_DISPLAY_MAX_ISSUER),
	ROW(token, "s", CERTIFICATE_DISPLAY_MAX_TOKEN_LABEL),
	ROW(reader, "s", CERTIFICATE_DISPLAY_MAX_READER),
	ROW(expiry, "s", CERTIFICATE_DISPLAY_MAX_PURPOSE),
	/* The core joins expiry, key, token label and reader text. */
	ROW(detail, "s", CERTIFICATE_DISPLAY_MAX_PURPOSE + CERTIFICATE_DISPLAY_MAX_TOKEN_LABEL +
						 CERTIFICATE_DISPLAY_MAX_READER),
	ROW(fingerprint, "s", CERTIFICATE_DISPLAY_MAX_TOKEN_LABEL),
	ROW(invalid, "b", 0),
	ROW(not_before, "x", 0),
	ROW(not_after, "x", 0),
	ROW(validity, "u", 0),
	ROW(key_type, "s", CERTIFICATE_DISPLAY_MAX_PURPOSE),
	ROW(key_size, "u", 0),
	ROW(display_flags, "u", 0),
};
#undef CH
#undef ROW
#undef FIELD

static gboolean decode_fields(GPtrArray* text_storage, GVariant* dict, gpointer target,
							  const Field* fields, gsize n_fields)
{
	for (gsize i = 0; i < n_fields; i++)
	{
		const Field* field = &fields[i];
		g_autoptr(GVariant) value = g_variant_lookup_value(dict, field->key, NULL);
		gpointer out = (char*)target + field->offset;

		if (value != NULL && !g_variant_is_of_type(value, G_VARIANT_TYPE(field->type)))
			return FALSE;
		switch (*field->type)
		{
		case 's':
		{
			const char* text = value != NULL ? g_variant_get_string(value, NULL) : "";
			/* Preserve already formatted text exactly when it is within the cap. */
			char* copy = field->cap != 0 && (gsize)g_utf8_strlen(text, -1) > field->cap
							 ? g_utf8_substring(text, 0, field->cap)
							 : g_strdup(text);

			g_ptr_array_add(text_storage, copy);
			*(const char**)out = copy;
			break;
		}
		case 'b':
			*(bool*)out = value != NULL && g_variant_get_boolean(value);
			break;
		case 'u':
			*(guint32*)out = value != NULL ? g_variant_get_uint32(value) : 0;
			break;
		case 't':
			*(guint64*)out = value != NULL ? g_variant_get_uint64(value) : 0;
			break;
		case 'x':
			*(gint64*)out = value != NULL ? g_variant_get_int64(value) : 0;
			break;
		}
	}
	return TRUE;
}

CertificateGtkView* certificate_gtk_view_decode(GVariant* dict)
{
	g_autoptr(CertificateGtkView) owned = g_new0(CertificateGtkView, 1);
	g_autoptr(GVariant) candidates = g_variant_lookup_value(dict, "candidates", NULL);

	owned->text = g_ptr_array_new_with_free_func(g_free);
	owned->view.struct_size = sizeof(owned->view);
	owned->view.abi_version = XCC_ABI_VERSION;
	if (!decode_fields(owned->text, dict, &owned->view, chooser_fields,
					   G_N_ELEMENTS(chooser_fields)))
		return NULL;
	/* The wire uses empty strings for absent optional display fields. */
	if (*owned->view.untrusted_reason == '\0')
		owned->view.untrusted_reason = NULL;
	if (*owned->view.app_id == '\0')
		owned->view.app_id = NULL;
	if (candidates != NULL)
	{
		if (!g_variant_is_of_type(candidates, G_VARIANT_TYPE("aa{sv}")) ||
			g_variant_n_children(candidates) > CERTIFICATE_PKCS11_OBJECT_MAX)
			return NULL;
		owned->view.n_candidates = g_variant_n_children(candidates);
	}
	owned->candidates = g_new0(XccChooserCandidateView, owned->view.n_candidates);
	owned->view.candidates = owned->candidates;
	for (gsize i = 0; i < owned->view.n_candidates; i++)
	{
		XccChooserCandidateView* row = &owned->candidates[i];
		g_autoptr(GVariant) entry = g_variant_get_child_value(candidates, i);

		row->struct_size = sizeof(*row);
		row->abi_version = XCC_ABI_VERSION;
		if (!decode_fields(owned->text, entry, row, candidate_fields,
						   G_N_ELEMENTS(candidate_fields)))
			return NULL;
	}
	return g_steal_pointer(&owned);
}

void certificate_gtk_view_free(CertificateGtkView* owned)
{
	if (owned == NULL)
		return;
	g_clear_pointer(&owned->text, g_ptr_array_unref);
	g_free(owned->candidates);
	g_free(owned);
}

#define PIN(member, signature, cap) {#member, signature, G_STRUCT_OFFSET(XccPinView, member), cap}
static const Field pin_fields[] = {
	PIN(token_label, "s", CERTIFICATE_DISPLAY_MAX_TOKEN_LABEL),
	PIN(reader, "s", CERTIFICATE_DISPLAY_MAX_READER),
	PIN(caller_display, "s", CERTIFICATE_DISPLAY_MAX_APP_NAME),
	PIN(purpose_display, "s", CERTIFICATE_DISPLAY_MAX_PURPOSE),
	PIN(context_specific, "b", 0),
	PIN(protected_path, "b", 0),
	PIN(busy, "b", 0),
	PIN(count_low, "b", 0),
	PIN(final_try, "b", 0),
	PIN(locked, "b", 0),
	PIN(status, "s", CERTIFICATE_DISPLAY_MAX_PURPOSE),
	PIN(status_code, "u", 0),
	PIN(purpose, "u", 0),
	PIN(generic_purpose, "b", 0),
	PIN(display_flags, "u", 0),
	PIN(session_id, "s", 0),
	PIN(operation_id, "s", 0),
};
#undef PIN
static const Field warning_fields[] = {
	{"warning_id", "t", G_STRUCT_OFFSET(CertificateGtkPinView, warning_id), 0},
	{"code", "u", G_STRUCT_OFFSET(CertificateGtkPinView, code), 0},
	{"message", "s", G_STRUCT_OFFSET(CertificateGtkPinView, message),
	 CERTIFICATE_DISPLAY_MAX_PURPOSE},
};

CertificateGtkPinView* certificate_gtk_pin_view_decode(GVariant* dict, const char* parent)
{
	g_autoptr(CertificateGtkPinView) owned = g_new0(CertificateGtkPinView, 1);

	owned->text = g_ptr_array_new_with_free_func(g_free);
	owned->view.struct_size = sizeof(owned->view);
	owned->view.abi_version = XCC_ABI_VERSION;
	if (!decode_fields(owned->text, dict, &owned->view, pin_fields, G_N_ELEMENTS(pin_fields)) ||
		!decode_fields(owned->text, dict, owned, warning_fields, G_N_ELEMENTS(warning_fields)))
		return NULL;
	if (*owned->view.status == '\0' && owned->view.status_code == XCC_PIN_STATUS_NONE)
		owned->view.status = NULL;
	owned->view.parent_window = g_strdup(parent);
	g_ptr_array_add(owned->text, (gpointer)owned->view.parent_window);
	return g_steal_pointer(&owned);
}

void certificate_gtk_pin_view_free(CertificateGtkPinView* owned)
{
	if (owned == NULL)
		return;
	g_clear_pointer(&owned->text, g_ptr_array_unref);
	g_free(owned);
}
