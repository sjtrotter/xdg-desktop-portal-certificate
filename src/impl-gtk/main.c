/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include <locale.h>
#include <adwaita.h>
#include <glib-unix.h>
#include "dialog-impl.h"
#include "provider.h"
#include "../certificate.h"
#include "../config.h"
#include "../process.h"
#include "../redact.h"
#include "../ui/chooser.h"
#include "../ui/pin-backends.h"

static GMainLoop* loop;
static gboolean opt_replace, opt_allow_replacement, opt_verbose, opt_version, opt_allow_core;
static char* opt_pin_prompt;
static const GOptionEntry entries[] = {
	{"replace", 'r', 0, G_OPTION_ARG_NONE, &opt_replace,
	 "Replace a running instance that permits it", NULL},
	{"allow-replacement", 0, 0, G_OPTION_ARG_NONE, &opt_allow_replacement,
	 "Allow a later instance to replace this one", NULL},
	{"verbose", 'v', 0, G_OPTION_ARG_NONE, &opt_verbose, "Log debug events to stderr", NULL},
	{"debug-allow-core", 0, 0, G_OPTION_ARG_NONE, &opt_allow_core,
	 "Leave core dumps and ptrace enabled for debugging", NULL},
	{"pin-prompt", 0, 0, G_OPTION_ARG_STRING, &opt_pin_prompt, "PIN prompt: auto, gtk, or system",
	 "WHICH"},
	{"version", 0, 0, G_OPTION_ARG_NONE, &opt_version, "Print the version and exit", NULL},
	{NULL},
};

static gboolean on_signal(gpointer data)
{
	g_main_loop_quit(loop);
	return G_SOURCE_CONTINUE;
}
static void name_lost(GDBusConnection* connection, const char* name, gpointer data)
{
	g_main_loop_quit(loop);
}

int main(int argc, char** argv)
{
	g_autoptr(GOptionContext) options = g_option_context_new("- Certificate portal dialogs");
	g_autoptr(GError) error = NULL;
	g_autoptr(GDBusConnection) connection = NULL;
	CertificateGtkImpl* impl;
	guint owner, sigint, sigterm;

	setlocale(LC_ALL, "");
	g_set_prgname("xdg-desktop-portal-certificate-gtk");
	g_unsetenv("GTK_USE_PORTAL");
	g_setenv("GDK_DEBUG", "no-portals", TRUE);
	g_setenv("ADW_DISABLE_PORTAL", "1", TRUE);
	g_option_context_add_main_entries(options, entries, NULL);
	if (!g_option_context_parse(options, &argc, &argv, &error))
	{
		g_printerr("%s\n", error->message);
		return CERTIFICATE_EXIT_USAGE;
	}
	certificate_harden(opt_allow_core);
	if (opt_version)
	{
		g_print("xdg-desktop-portal-certificate-gtk " PACKAGE_VERSION
				" (impl interface version %u)\n",
				CERTIFICATE_GTK_INTERFACE_VERSION);
		return CERTIFICATE_EXIT_SUCCESS;
	}
	certificate_log_set_verbose(opt_verbose);
#if !HAVE_GCR
	if (opt_pin_prompt != NULL && g_ascii_strcasecmp(opt_pin_prompt, "system") == 0)
	{
		g_printerr("--pin-prompt=system requires gcr-4\n");
		return CERTIFICATE_EXIT_USAGE;
	}
#endif
	if (!certificate_pin_set_prompt_kind(opt_pin_prompt != NULL ? opt_pin_prompt : "auto", &error))
	{
		g_printerr("%s\n", error->message);
		return CERTIFICATE_EXIT_USAGE;
	}
	certificate_chooser_set_provider(certificate_chooser_provider_gtk());
	certificate_ui_set_has_display(gtk_init_check());
	if (certificate_ui_has_display())
	{
		adw_init();
		certificate_follow_colour_scheme();
	}
	connection = g_bus_get_sync(G_BUS_TYPE_SESSION, NULL, &error);
	if (connection == NULL)
	{
		g_printerr("No session bus: %s\n", error->message);
		return CERTIFICATE_EXIT_UNAVAILABLE;
	}
	impl = certificate_gtk_impl_new(connection, &error);
	if (impl == NULL)
	{
		g_printerr("Interface export failed: %s\n", error->message);
		return CERTIFICATE_EXIT_INTERNAL;
	}
	loop = g_main_loop_new(NULL, FALSE);
	owner = g_bus_own_name_on_connection(
		connection, CERTIFICATE_GTK_BUS_NAME,
		(opt_replace ? G_BUS_NAME_OWNER_FLAGS_REPLACE : 0) |
			(opt_allow_replacement ? G_BUS_NAME_OWNER_FLAGS_ALLOW_REPLACEMENT : 0),
		NULL, name_lost, NULL, NULL);
	sigint = g_unix_signal_add(SIGINT, on_signal, NULL);
	sigterm = g_unix_signal_add(SIGTERM, on_signal, NULL);
	g_main_loop_run(loop);
	certificate_gtk_impl_free(impl);
	g_dbus_connection_flush_sync(connection, NULL, NULL);
	g_bus_unown_name(owner);
	g_source_remove(sigint);
	g_source_remove(sigterm);
	g_main_loop_unref(loop);
	g_free(opt_pin_prompt);
	return CERTIFICATE_EXIT_SUCCESS;
}
