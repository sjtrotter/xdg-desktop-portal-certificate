/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "process.h"
#include "redact.h"
#include <adwaita.h>
#include <sys/prctl.h>
#include <sys/resource.h>

/* Disable dumps and same-UID ptrace before handling PINs; see docs/SECURITY.md for limits. */
void certificate_harden(gboolean allow_core)
{
	struct rlimit no_core = { 0, 0 };

	/* Only an explicit command-line debug flag disables hardening; activation environment changes cannot do so. */
	if (allow_core)
	{
		g_message("process-not-hardened detail=debug-allow-core");
		return;
	}

	if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0)
		g_message("process-not-hardened detail=prctl-dumpable-failed");

	if (setrlimit(RLIMIT_CORE, &no_core) != 0)
		g_message("process-not-hardened detail=rlimit-core-failed");
}

static void on_dark_changed(GObject* manager, GParamSpec* spec, gpointer user_data)
{
	certificate_log_debug(CERTIFICATE_REASON_COLOUR_SCHEME,
	                      adw_style_manager_get_dark(ADW_STYLE_MANAGER(manager))
	                          ? "dark"
	                          : "light");
}

static void apply_colour_scheme(GSettings* settings, const char* key, gpointer user_data)
{
	g_autofree char* scheme = g_settings_get_string(settings, "color-scheme");
	AdwColorScheme wanted = ADW_COLOR_SCHEME_DEFAULT;

	if (g_strcmp0(scheme, "prefer-dark") == 0)
		wanted = ADW_COLOR_SCHEME_PREFER_DARK;
	else if (g_strcmp0(scheme, "prefer-light") == 0)
		wanted = ADW_COLOR_SCHEME_PREFER_LIGHT;

	adw_style_manager_set_color_scheme(adw_style_manager_get_default(), wanted);
}

/* Dump hardening prevents portal PID lookup, so read the optional desktop color-scheme schema directly. */
void certificate_follow_colour_scheme(void)
{
	GSettingsSchemaSource* source = g_settings_schema_source_get_default();
	g_autoptr(GSettingsSchema) schema = NULL;
	AdwStyleManager* manager = adw_style_manager_get_default();

	g_signal_connect(manager, "notify::dark", G_CALLBACK(on_dark_changed), NULL);

	/* Preserve libadwaita's explicit color-scheme override. */
	{
		const char* forced = g_getenv("ADW_DEBUG_COLOR_SCHEME");

		if (forced != NULL && *forced != '\0')
		{
			certificate_log_debug(CERTIFICATE_REASON_COLOUR_SCHEME, "forced");
			on_dark_changed(G_OBJECT(manager), NULL, NULL);
			return;
		}
	}

	if (source != NULL)
		schema = g_settings_schema_source_lookup(source, "org.gnome.desktop.interface", TRUE);

	if (schema != NULL && g_settings_schema_has_key(schema, "color-scheme"))
	{
		/* Process-lifetime settings reference keeps the change handler active. */
		GSettings* settings = g_settings_new("org.gnome.desktop.interface");

		g_signal_connect(settings, "changed::color-scheme", G_CALLBACK(apply_colour_scheme),
		                 NULL);
		apply_colour_scheme(settings, "color-scheme", NULL);
	}
	else
	{
		certificate_log_debug(CERTIFICATE_REASON_COLOUR_SCHEME, "no-schema");
	}

	on_dark_changed(G_OBJECT(manager), NULL, NULL);
}

