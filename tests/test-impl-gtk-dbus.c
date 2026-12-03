/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include <adwaita.h>
#include "impl-gtk/dialog-impl.h"
#include "impl-gtk/view.h"
#include "certificate.h"
#include "limits.h"
#include "fake-chooser-provider.h"
#include "ui/chooser.h"
#include "ui/pin-provider.h"

#define PATH "/org/freedesktop/portal/desktop"
#define DIALOG PATH "/dialog/test"
#define HANDLE PATH "/request/test"
#define IFACE CERTIFICATE_IMPL_INTERFACE

typedef struct
{
	GVariant* reply;
	GError* error;
	gboolean done;
} Call;
typedef struct
{
	GTestDBus* bus;
	GDBusConnection* backend;
	GDBusConnection* frontend;
	GDBusConnection* stranger;
	CertificateGtkImpl* impl;
	FakeChooserProvider chooser;
	gint new_replies;
	guint filter;
} Fixture;

/* Suppress watch delivery to exercise a stale cached owner deterministically. */
static gboolean suppress_watch;
static guint owner_lookups;
static char* watched_owner;
static char* saved_display;
static char* saved_xauthority;
static GBusNameAppearedCallback appeared;
static GBusNameVanishedCallback vanished;
static gpointer watch_data;

guint __real_g_bus_watch_name_on_connection(GDBusConnection*, const gchar*, GBusNameWatcherFlags,
											GBusNameAppearedCallback, GBusNameVanishedCallback,
											gpointer, GDestroyNotify);
guint __wrap_g_bus_watch_name_on_connection(GDBusConnection*, const gchar*, GBusNameWatcherFlags,
											GBusNameAppearedCallback, GBusNameVanishedCallback,
											gpointer, GDestroyNotify);
static void watch_appeared(GDBusConnection* c, const char* n, const char* o, gpointer data)
{
	if (!suppress_watch)
	{
		g_free(watched_owner);
		watched_owner = g_strdup(o);
		appeared(c, n, o, watch_data);
	}
}
static void watch_vanished(GDBusConnection* c, const char* n, gpointer data)
{
	if (!suppress_watch)
	{
		g_clear_pointer(&watched_owner, g_free);
		vanished(c, n, watch_data);
	}
}
guint __wrap_g_bus_watch_name_on_connection(GDBusConnection* c, const gchar* n,
											GBusNameWatcherFlags f, GBusNameAppearedCallback a,
											GBusNameVanishedCallback v, gpointer d,
											GDestroyNotify destroy)
{
	appeared = a;
	vanished = v;
	watch_data = d;
	g_assert_null(destroy);
	return __real_g_bus_watch_name_on_connection(c, n, f, watch_appeared, watch_vanished, NULL,
												 NULL);
}
GVariant* __real_g_dbus_connection_call_sync(GDBusConnection*, const gchar*, const gchar*,
											 const gchar*, const gchar*, GVariant*,
											 const GVariantType*, GDBusCallFlags, gint,
											 GCancellable*, GError**);
GVariant* __wrap_g_dbus_connection_call_sync(GDBusConnection*, const gchar*, const gchar*,
											 const gchar*, const gchar*, GVariant*,
											 const GVariantType*, GDBusCallFlags, gint,
											 GCancellable*, GError**);
GVariant* __wrap_g_dbus_connection_call_sync(GDBusConnection* c, const gchar* bus,
											 const gchar* path, const gchar* iface,
											 const gchar* method, GVariant* parameters,
											 const GVariantType* type, GDBusCallFlags flags,
											 gint timeout, GCancellable* cancel, GError** error)
{
	if (g_str_equal(method, "GetNameOwner"))
		owner_lookups++;
	return __real_g_dbus_connection_call_sync(c, bus, path, iface, method, parameters, type, flags,
											  timeout, cancel, error);
}

static GVariant* empty(void)
{
	return g_variant_new_array(G_VARIANT_TYPE("{sv}"), NULL, 0);
}
static GVariant* sample(guint64 revision)
{
	GVariantBuilder view, rows, row;
	g_variant_builder_init(&view, G_VARIANT_TYPE_VARDICT);
	g_variant_builder_add(&view, "{sv}", "revision", g_variant_new_uint64(revision));
	g_variant_builder_add(&view, "{sv}", "caller_name", g_variant_new_string("<b>Plain text</b>"));
	g_variant_builder_add(&view, "{sv}", "future_key", g_variant_new_int32(7));
	g_variant_builder_init(&rows, G_VARIANT_TYPE("aa{sv}"));
	for (guint i = 0; i < 2; i++)
	{
		g_variant_builder_init(&row, G_VARIANT_TYPE_VARDICT);
		g_variant_builder_add(&row, "{sv}", "id", g_variant_new_uint64(41 + i));
		g_variant_builder_add(&row, "{sv}", "subject", g_variant_new_string("Certificate"));
		g_variant_builder_add(&row, "{sv}", "issuer", g_variant_new_string("Issuer"));
		g_variant_builder_add(&row, "{sv}", "detail", g_variant_new_string("Valid until tomorrow"));
		g_variant_builder_add_value(&rows, g_variant_builder_end(&row));
	}
	g_variant_builder_add(&view, "{sv}", "candidates", g_variant_builder_end(&rows));
	return g_variant_builder_end(&view);
}
static void done(GObject* object, GAsyncResult* result, gpointer data)
{
	Call* call = data;
	call->reply = g_dbus_connection_call_finish(G_DBUS_CONNECTION(object), result, &call->error);
	call->done = TRUE;
}
static void start(Fixture* f, GDBusConnection* c, const char* path, const char* iface,
				  const char* method, GVariant* parameters, Call* call)
{
	g_dbus_connection_call(c, g_dbus_connection_get_unique_name(f->backend), path, iface, method,
						   parameters, NULL, G_DBUS_CALL_FLAGS_NONE, 5000, NULL, done, call);
}
static void wait_call(Call* call)
{
	while (!call->done)
		g_main_context_iteration(NULL, TRUE);
}
static GVariant* invoke(Fixture* f, GDBusConnection* c, const char* method, GVariant* parameters)
{
	Call call = {0};
	start(f, c, PATH, IFACE, method, parameters, &call);
	wait_call(&call);
	g_assert_no_error(call.error);
	return call.reply;
}
static void expect(Call* call, guint expected, const char* reason)
{
	guint response;
	g_autoptr(GVariant) results = NULL;
	const char* actual = NULL;
	wait_call(call);
	g_assert_no_error(call->error);
	g_variant_get(call->reply, "(u@a{sv})", &response, &results);
	g_assert_cmpuint(response, ==, expected);
	if (reason != NULL)
	{
		g_assert_true(g_variant_lookup(results, "reason", "&s", &actual));
		g_assert_cmpstr(actual, ==, reason);
	}
	g_clear_pointer(&call->reply, g_variant_unref);
}
static GVariant* parameters(const char* method, guint64 revision)
{
	if (g_str_equal(method, "GetCapabilities"))
		return g_variant_new("(s@a{sv})", "", empty());
	if (g_str_equal(method, "CloseDialog"))
		return g_variant_new("(o)", DIALOG);
	if (g_str_equal(method, "UpdateChooser") || g_str_equal(method, "UpdateDialog"))
		return g_variant_new("(o@a{sv})", DIALOG, sample(revision));
	if (g_str_equal(method, "ConfirmFinalTry"))
		return g_variant_new("(oo@a{sv})", HANDLE, DIALOG, empty());
	return g_variant_new("(ooss@a{sv})", HANDLE, DIALOG, "org.example.App", "", sample(revision));
}
static void begin(Fixture* f, Call* call, guint64 revision)
{
	guint shows = f->chooser.shows, updates = f->chooser.updates;
	start(f, f->frontend, PATH, IFACE, "ChooseCertificate",
		  parameters("ChooseCertificate", revision), call);
	while (!call->done && f->chooser.shows == shows && f->chooser.updates == updates)
		g_main_context_iteration(NULL, TRUE);
	g_assert_false(call->done);
}
static GDBusConnection* connection(GTestDBus* bus)
{
	g_autoptr(GError) error = NULL;
	GDBusConnection* c =
		g_dbus_connection_new_for_address_sync(g_test_dbus_get_bus_address(bus),
											   G_DBUS_CONNECTION_FLAGS_AUTHENTICATION_CLIENT |
												   G_DBUS_CONNECTION_FLAGS_MESSAGE_BUS_CONNECTION,
											   NULL, NULL, &error);
	g_assert_no_error(error);
	return c;
}
static void own(GDBusConnection* c, guint flags)
{
	g_autoptr(GError) error = NULL;
	g_autoptr(GVariant) reply = g_dbus_connection_call_sync(
		c, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "RequestName",
		g_variant_new("(su)", CERTIFICATE_FRONTEND_BUS_NAME, flags), G_VARIANT_TYPE("(u)"),
		G_DBUS_CALL_FLAGS_NONE, 5000, NULL, &error);
	guint result;
	g_assert_no_error(error);
	g_variant_get(reply, "(u)", &result);
	g_assert_cmpuint(result, ==, 1);
}
static GDBusMessage* observe_replies(GDBusConnection* c, GDBusMessage* message, gboolean incoming,
									 gpointer data)
{
	Fixture* f = data;
	if (incoming && g_dbus_message_get_message_type(message) == G_DBUS_MESSAGE_TYPE_METHOD_RETURN &&
		g_strcmp0(g_dbus_message_get_signature(message), "ua{sv}") == 0)
		g_atomic_int_inc(&f->new_replies);
	return message;
}
static void wait_owner(GDBusConnection* connection)
{
	const char* expected = g_dbus_connection_get_unique_name(connection);
	while (g_strcmp0(watched_owner, expected) != 0)
		g_main_context_iteration(NULL, TRUE);
}
static void setup(Fixture* f, gconstpointer data)
{
	g_autoptr(GError) error = NULL;
	suppress_watch = FALSE;
	g_clear_pointer(&watched_owner, g_free);
	f->bus = g_test_dbus_new(G_TEST_DBUS_NONE);
	g_test_dbus_up(f->bus);
	if (saved_display != NULL)
		g_setenv("DISPLAY", saved_display, TRUE);
	if (saved_xauthority != NULL)
		g_setenv("XAUTHORITY", saved_xauthority, TRUE);
	f->backend = connection(f->bus);
	f->frontend = connection(f->bus);
	f->stranger = connection(f->bus);
	f->filter = g_dbus_connection_add_filter(f->stranger, observe_replies, f, NULL);
	own(f->frontend, 1u);
	fake_chooser_provider_init(&f->chooser);
	certificate_chooser_set_provider(&f->chooser.provider);
	certificate_ui_set_has_display(FALSE);
	f->impl = certificate_gtk_impl_new(f->backend, &error);
	g_assert_no_error(error);
	g_assert_nonnull(f->impl);
	wait_owner(f->frontend);
	g_autoptr(GVariant) caps =
		invoke(f, f->frontend, "GetCapabilities", parameters("GetCapabilities", 0));
}
static void teardown(Fixture* f, gconstpointer data)
{
	certificate_gtk_impl_free(f->impl);
	g_clear_pointer(&watched_owner, g_free);
	g_dbus_connection_remove_filter(f->stranger, f->filter);
	fake_chooser_provider_clear(&f->chooser);
	GDBusConnection* connections[] = {f->frontend, f->stranger, f->backend};
	for (guint i = 0; i < G_N_ELEMENTS(connections); i++)
	{
		g_dbus_connection_close_sync(connections[i], NULL, NULL);
		g_object_unref(connections[i]);
	}
	g_test_dbus_down(f->bus);
	g_object_unref(f->bus);
}
static void test_authorization(Fixture* f, gconstpointer data)
{
	const char* methods[] = {"ChooseCertificate", "UpdateChooser",	 "RequestPin",
							 "ShowPinPad",		  "ConfirmFinalTry", "UpdateDialog",
							 "CloseDialog",		  "GetCapabilities"};
	for (guint i = 0; i < G_N_ELEMENTS(methods); i++)
	{
		Call call = {0};
		guint before = owner_lookups;
		start(f, f->stranger, PATH, IFACE, methods[i], parameters(methods[i], 1), &call);
		wait_call(&call);
		g_assert_error(call.error, G_DBUS_ERROR, G_DBUS_ERROR_ACCESS_DENIED);
		g_clear_error(&call.error);
		g_assert_cmpuint(owner_lookups, ==, before);
	}
	guint before = owner_lookups;
	g_autoptr(GVariant) caps =
		invoke(f, f->frontend, "GetCapabilities", parameters("GetCapabilities", 0));
	g_assert_cmpuint(owner_lookups, ==, before + 1);
	/* Keep the old owner cached after replacement; only the bus lookup can reject it. */
	suppress_watch = TRUE;
	own(f->stranger, 3u);
	Call call = {0};
	start(f, f->frontend, PATH, IFACE, "GetCapabilities", parameters("GetCapabilities", 0), &call);
	wait_call(&call);
	g_assert_error(call.error, G_DBUS_ERROR, G_DBUS_ERROR_ACCESS_DENIED);
	g_clear_error(&call.error);
	g_assert_cmpuint(owner_lookups, ==, before + 2);
}
static void test_chooser(Fixture* f, gconstpointer data)
{
	Call call = {0};
	begin(f, &call, 4);
	g_assert_cmpstr(f->chooser.view.caller_name, ==, "<b>Plain text</b>");
	fake_chooser_provider_choose(&f->chooser, 1);
	wait_call(&call);
	g_autoptr(GVariant) results = NULL;
	guint response;
	guint64 candidate, revision;
	g_variant_get(call.reply, "(u@a{sv})", &response, &results);
	g_assert_cmpuint(response, ==, 0);
	g_assert_true(g_variant_lookup(results, "candidate_id", "t", &candidate));
	g_assert_true(g_variant_lookup(results, "revision", "t", &revision));
	g_assert_cmpuint(candidate, ==, 42);
	g_assert_cmpuint(revision, ==, 4);
	g_variant_unref(call.reply);
	g_assert_cmpuint(f->chooser.closes, ==, 0);
	call = (Call){0};
	begin(f, &call, 5);
	g_assert_cmpuint(f->chooser.shows, ==, 1);
	g_assert_cmpuint(f->chooser.updates, ==, 1);
	g_autoptr(GVariant) updated =
		invoke(f, f->frontend, "UpdateChooser", parameters("UpdateChooser", 3));
	g_assert_cmpuint(f->chooser.updates, ==, 1);
	g_assert_cmpuint(f->chooser.view.revision, ==, 5);
	g_autoptr(GVariant) updated2 =
		invoke(f, f->frontend, "UpdateDialog", parameters("UpdateDialog", 6));
	g_assert_cmpuint(f->chooser.view.revision, ==, 6);
	/* A different kind cannot take over a live chooser. */
	Call pin = {0};
	start(f, f->frontend, PATH, IFACE, "RequestPin", parameters("RequestPin", 0), &pin);
	expect(&pin, 2, "invalid_request");
	fake_chooser_provider_cancel(&f->chooser);
	expect(&call, 1, NULL);
	g_assert_cmpuint(f->chooser.closes, ==, 1);
}
static void test_close(Fixture* f, gconstpointer data)
{
	const char* mode = data;
	Call call = {0};
	begin(f, &call, 1);
	if (g_str_equal(mode, "request"))
	{
		Call stranger = {0};
		start(f, f->stranger, HANDLE, "org.freedesktop.impl.portal.Request", "Close", NULL,
			  &stranger);
		wait_call(&stranger);
		g_assert_error(stranger.error, G_DBUS_ERROR, G_DBUS_ERROR_ACCESS_DENIED);
		g_clear_error(&stranger.error);
		Call close = {0};
		start(f, f->frontend, HANDLE, "org.freedesktop.impl.portal.Request", "Close", NULL, &close);
		wait_call(&close);
		g_assert_no_error(close.error);
		g_variant_unref(close.reply);
	}
	else if (g_str_equal(mode, "user"))
		fake_chooser_provider_cancel(&f->chooser);
	else
	{
		g_autoptr(GVariant) closed =
			invoke(f, f->frontend, "CloseDialog", parameters("CloseDialog", 0));
	}
	expect(&call, 1, NULL);
	g_assert_cmpuint(f->chooser.closes, ==, 1);
	g_autoptr(GVariant) unknown =
		invoke(f, f->frontend, "CloseDialog", parameters("CloseDialog", 0));
	g_autoptr(GVariant) unknown2 =
		invoke(f, f->frontend, "UpdateChooser", parameters("UpdateChooser", 0));
}
static void test_owner_change(Fixture* f, gconstpointer data)
{
	Call call = {0};
	begin(f, &call, 1);
	if (GPOINTER_TO_INT(data))
		own(f->stranger, 3u);
	else
	{
		g_autoptr(GVariant) released = g_dbus_connection_call_sync(
			f->frontend, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
			"ReleaseName", g_variant_new("(s)", CERTIFICATE_FRONTEND_BUS_NAME), NULL,
			G_DBUS_CALL_FLAGS_NONE, 5000, NULL, NULL);
	}
	expect(&call, 2, "frontend_gone");
	g_assert_cmpuint(f->chooser.closes, ==, 1);
	g_assert_cmpint(g_atomic_int_get(&f->new_replies), ==, 0);
	if (!GPOINTER_TO_INT(data))
		own(f->stranger, 3u);
	wait_owner(f->stranger);
	/* Bus messages addressed to the new owner must not include the old method reply. */
	g_autoptr(GVariant) caps =
		invoke(f, f->stranger, "GetCapabilities", parameters("GetCapabilities", 0));
	call = (Call){0};
	guint shows = f->chooser.shows;
	start(f, f->stranger, PATH, IFACE, "ChooseCertificate", parameters("ChooseCertificate", 2),
		  &call);
	while (!call.done && f->chooser.shows == shows)
		g_main_context_iteration(NULL, TRUE);
	g_assert_false(call.done);
	fake_chooser_provider_cancel(&f->chooser);
	expect(&call, 1, NULL);
}
static void test_quiet_dismiss(Fixture* f, gconstpointer data)
{
	Call call = {0};
	begin(f, &call, 1);
	fake_chooser_provider_choose(&f->chooser, 0);
	expect(&call, 0, NULL);
	g_assert_cmpuint(f->chooser.closes, ==, 0);
	fake_chooser_provider_cancel(&f->chooser);
	while (f->chooser.closes == 0)
		g_main_context_iteration(NULL, TRUE);
	g_assert_cmpuint(f->chooser.closes, ==, 1);
}
static void test_inline_cancel(Fixture* f, gconstpointer data)
{
	f->chooser.cancel_on_show = TRUE;
	Call call = {0};
	start(f, f->frontend, PATH, IFACE, "ChooseCertificate", parameters("ChooseCertificate", 1),
		  &call);
	expect(&call, 1, NULL);
	g_assert_cmpuint(f->chooser.closes, ==, 1);
}
static void test_views(Fixture* f, gconstpointer data)
{
	const char* keys[] = {"revision", "caller_name", "may_sign", "candidates"};
	for (guint i = 0; i < G_N_ELEMENTS(keys); i++)
	{
		GVariantBuilder dict;
		g_variant_builder_init(&dict, G_VARIANT_TYPE_VARDICT);
		g_variant_builder_add(&dict, "{sv}", keys[i], g_variant_new_int32(7));
		Call call = {0};
		start(f, f->frontend, PATH, IFACE, "ChooseCertificate",
			  g_variant_new("(ooss@a{sv})", HANDLE, DIALOG, "", "", g_variant_builder_end(&dict)),
			  &call);
		expect(&call, 2, "invalid_request");
	}
	/* Validate row fields too, and keep literal markup as plain display text. */
	g_autoptr(GVariant) malformed_row = g_variant_parse(
		G_VARIANT_TYPE_VARDICT, "{'candidates': <[{'id': <'wrong'>}]>}", NULL, NULL, NULL);
	Call malformed = {0};
	start(f, f->frontend, PATH, IFACE, "ChooseCertificate",
		  g_variant_new("(ooss@a{sv})", HANDLE, DIALOG, "", "", malformed_row),
		  &malformed);
	expect(&malformed, 2, "invalid_request");
	GVariantBuilder capped, candidates, candidate;
	g_variant_builder_init(&capped, G_VARIANT_TYPE_VARDICT);
	g_variant_builder_init(&candidates, G_VARIANT_TYPE("aa{sv}"));
	g_variant_builder_init(&candidate, G_VARIANT_TYPE_VARDICT);
	g_autofree char* subject = g_strnfill(CERTIFICATE_DISPLAY_MAX_SUBJECT + 50, 'a');
	g_variant_builder_add(&candidate, "{sv}", "subject", g_variant_new_string(subject));
	g_variant_builder_add_value(&candidates, g_variant_builder_end(&candidate));
	g_variant_builder_add(&capped, "{sv}", "candidates", g_variant_builder_end(&candidates));
	g_autoptr(GVariant) capped_dict = g_variant_ref_sink(g_variant_builder_end(&capped));
	g_autoptr(CertificateGtkView) decoded = certificate_gtk_view_decode(capped_dict);
	g_assert_nonnull(decoded);
	g_assert_null(decoded->view.untrusted_reason);
	g_assert_cmpuint(g_utf8_strlen(decoded->candidates[0].subject, -1), ==,
					 CERTIFICATE_DISPLAY_MAX_SUBJECT);
	GVariantBuilder dict, rows;
	g_variant_builder_init(&dict, G_VARIANT_TYPE_VARDICT);
	g_variant_builder_init(&rows, G_VARIANT_TYPE("aa{sv}"));
	for (guint i = 0; i <= CERTIFICATE_PKCS11_OBJECT_MAX; i++)
		g_variant_builder_add_value(&rows, empty());
	g_variant_builder_add(&dict, "{sv}", "candidates", g_variant_builder_end(&rows));
	Call call = {0};
	start(f, f->frontend, PATH, IFACE, "ChooseCertificate",
		  g_variant_new("(ooss@a{sv})", HANDLE, DIALOG, "", "", g_variant_builder_end(&dict)),
		  &call);
	expect(&call, 2, "invalid_request");
	g_assert_cmpuint(f->chooser.shows, ==, 0);
}
static void test_no_display(Fixture* f, gconstpointer data)
{
	f->chooser.provider.needs_display = TRUE;
	certificate_chooser_set_provider(&f->chooser.provider);
	Call call = {0};
	start(f, f->frontend, PATH, IFACE, "ChooseCertificate", parameters("ChooseCertificate", 1),
		  &call);
	expect(&call, 2, "no_display");
	g_autoptr(GVariant) reply =
		invoke(f, f->frontend, "GetCapabilities", parameters("GetCapabilities", 0));
	g_autoptr(GVariant) caps = NULL;
	gboolean display = TRUE;
	guint version = 0;
	const char* kind;
	g_variant_get(reply, "(@a{sv})", &caps);
	g_assert_true(g_variant_lookup(caps, "has_display", "b", &display));
	g_assert_false(display);
	g_assert_true(g_variant_lookup(caps, "version", "u", &version));
	g_assert_cmpuint(version, ==, 2);
	g_assert_true(g_variant_lookup(caps, "pin_prompt", "&s", &kind));
	g_assert_cmpstr(kind, ==, "gtk");
}
static void test_unsupported(Fixture* f, gconstpointer data)
{
	const char* methods[] = {"RequestPin", "ShowPinPad", "ConfirmFinalTry"};
	for (guint i = 0; i < G_N_ELEMENTS(methods); i++)
	{
		Call call = {0};
		start(f, f->frontend, PATH, IFACE, methods[i], parameters(methods[i], 0), &call);
		expect(&call, 2, "unsupported");
	}
	Call call = {0};
	start(f, f->frontend, PATH, IFACE, "CreateSession",
		  g_variant_new("(oos@a{sv})", HANDLE, DIALOG, "", empty()), &call);
	wait_call(&call);
	g_assert_error(call.error, G_DBUS_ERROR, G_DBUS_ERROR_UNKNOWN_METHOD);
	g_clear_error(&call.error);
}
static gboolean find_plain_caller(GtkWidget* widget)
{
	gboolean found = FALSE;

	if (GTK_IS_LABEL(widget) &&
		g_strcmp0(gtk_label_get_text(GTK_LABEL(widget)), "<b>Plain text</b>") == 0)
	{
		g_assert_false(gtk_label_get_use_markup(GTK_LABEL(widget)));
		found = TRUE;
	}
	for (GtkWidget* child = gtk_widget_get_first_child(widget); child != NULL;
		 child = gtk_widget_get_next_sibling(child))
		found |= find_plain_caller(child);
	return found;
}
static void test_real_gtk(Fixture* f, gconstpointer data)
{
	if (g_getenv("XVFB") == NULL)
	{
		g_test_skip("XVFB is not set");
		return;
	}
	if (!gtk_init_check())
	{
		g_test_skip("No display; run under Xvfb");
		return;
	}
	adw_init();
	certificate_ui_set_has_display(TRUE);
	certificate_chooser_set_provider(certificate_chooser_provider_gtk());
	Call call = {0};
	start(f, f->frontend, PATH, IFACE, "ChooseCertificate", parameters("ChooseCertificate", 1),
		  &call);
	while (g_list_model_get_n_items(gtk_window_get_toplevels()) == 0 && !call.done)
		g_main_context_iteration(NULL, TRUE);
	g_assert_false(call.done);
	g_autoptr(GtkWindow) window = g_list_model_get_item(gtk_window_get_toplevels(), 0);
	g_assert_true(find_plain_caller(GTK_WIDGET(window)));
	g_autoptr(GVariant) closed =
		invoke(f, f->frontend, "CloseDialog", parameters("CloseDialog", 0));
	expect(&call, 1, NULL);
	g_assert_cmpuint(g_list_model_get_n_items(gtk_window_get_toplevels()), ==, 0);
}
int main(int argc, char** argv)
{
	saved_display = g_strdup(g_getenv("DISPLAY"));
	saved_xauthority = g_strdup(g_getenv("XAUTHORITY"));
	/* Keep accessibility off the private bus. */
	g_setenv("GTK_A11Y", "test", TRUE);
	g_setenv("GDK_DEBUG", "no-portals", TRUE);
	g_setenv("ADW_DISABLE_PORTAL", "1", TRUE);
	g_test_init(&argc, &argv, NULL);
#define TEST(name, data, func) g_test_add("/impl-gtk/" name, Fixture, data, setup, func, teardown)
	TEST("authorization", NULL, test_authorization);
	TEST("chooser", NULL, test_chooser);
	TEST("request-close", "request", test_close);
	TEST("user-cancel", "user", test_close);
	TEST("dialog-close", "dialog", test_close);
	TEST("owner-replaced", GINT_TO_POINTER(1), test_owner_change);
	TEST("owner-gone", NULL, test_owner_change);
	TEST("quiet-dismiss", NULL, test_quiet_dismiss);
	TEST("inline-cancel", NULL, test_inline_cancel);
	TEST("views", NULL, test_views);
	TEST("no-display", NULL, test_no_display);
	TEST("unsupported", NULL, test_unsupported);
	TEST("real-gtk", NULL, test_real_gtk);
#undef TEST
	int result = g_test_run();
	g_free(saved_display);
	g_free(saved_xauthority);
	return result;
}
