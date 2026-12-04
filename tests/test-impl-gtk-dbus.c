/* SPDX-License-Identifier: LGPL-2.1-or-later */
#define _GNU_SOURCE 1
#include <adwaita.h>
#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <unistd.h>
#include "pin-fd-faults.h"
#include "ui/pin-private.h"
#include "ui/pin-backends.h"
#if HAVE_GCR
#include "pin-prompter.h"
#endif
#include "impl-gtk/dialog-impl.h"
#include "impl-gtk/view.h"
#include "certificate.h"
#include "object-limits.h"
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
	GUnixFDList* fds;
	GError* error;
	gboolean done;
} Call;
typedef struct
{
	CertificatePinProvider provider;
	PinPrompt* prompt;
	XccPinView view;
	guint shows, updates, warnings, closes;
	gboolean delay_ready, cancel_on_show;
	char* message;
} PinProvider;

static void pin_show(gpointer data, PinPrompt* prompt, const XccPinView* view)
{
	PinProvider* pin = data;
	pin->prompt = prompt;
	pin->view = *view;
	pin->shows++;
	if (pin->cancel_on_show)
		certificate_pin_prompt_answer(prompt, CERTIFICATE_PIN_CANCELLED);
	else if (!pin->delay_ready)
		certificate_pin_prompt_ready(prompt);
}
static void pin_update(gpointer data, PinPrompt* prompt, const XccPinView* view)
{
	PinProvider* pin = data;
	g_assert_true(pin->prompt == prompt);
	pin->view = *view;
	pin->updates++;
}
static void pin_warning(gpointer data, PinPrompt* prompt, const char* message)
{
	PinProvider* pin = data;
	g_assert_true(pin->prompt == prompt);
	pin->warnings++;
	g_free(pin->message);
	pin->message = g_strdup(message);
}
static void pin_close(gpointer data, PinPrompt* prompt)
{
	PinProvider* pin = data;
	g_assert_true(pin->prompt == prompt || pin->prompt == NULL);
	pin->prompt = NULL;
	pin->closes++;
}
static void pin_submit(PinPrompt* prompt, const void* data, gsize length)
{
	XccSecret* secret = xcc_secret_new();
	g_assert_nonnull(secret);
	if (length <= 511)
		memcpy(xcc_secret_data(secret, NULL), data, length);
	if (certificate_pin_prompt_hold(prompt, secret, length))
		certificate_pin_prompt_submit(prompt);
}

typedef struct
{
	GTestDBus* bus;
	GDBusConnection* backend;
	GDBusConnection* frontend;
	GDBusConnection* stranger;
	CertificateGtkImpl* impl;
	FakeChooserProvider chooser;
	PinProvider pin;
	guint subscriptions[2];
	gint dismissals[2];
	gint signals_addressed, signals_misdirected;
	guint backend_filter;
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
	call->reply = g_dbus_connection_call_with_unix_fd_list_finish(
		G_DBUS_CONNECTION(object), &call->fds, result, &call->error);
	call->done = TRUE;
}
static void start(Fixture* f, GDBusConnection* c, const char* path, const char* iface,
				  const char* method, GVariant* parameters, Call* call)
{
	g_dbus_connection_call_with_unix_fd_list(c, g_dbus_connection_get_unique_name(f->backend),
		path, iface, method, parameters, NULL, G_DBUS_CALL_FLAGS_NONE, 5000,
		NULL, NULL, done, call);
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
	g_clear_object(&call.fds);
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
	g_clear_object(&call->fds);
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
	if (!incoming && g_strcmp0(g_dbus_message_get_member(message), "DialogDismissed") == 0)
	{
		if (g_strcmp0(g_dbus_message_get_destination(message),
			g_dbus_connection_get_unique_name(f->frontend)) == 0)
			g_atomic_int_inc(&f->signals_addressed);
		else
			g_atomic_int_inc(&f->signals_misdirected);
	}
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
static void dismissed(GDBusConnection* c, const char* sender, const char* path,
		const char* iface, const char* signal, GVariant* parameters, gpointer data)
{
	Fixture* f = data;
	const char* dialog;
	g_variant_get(parameters, "(&o)", &dialog);
	g_assert_cmpstr(dialog, ==, DIALOG);
	g_atomic_int_inc(&f->dismissals[c == f->frontend ? 0 : 1]);
}

static void setup(Fixture* f, gconstpointer data)
{
	g_autoptr(GError) error = NULL;
	pin_fd_faults_reset();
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
	f->backend_filter = g_dbus_connection_add_filter(f->backend, observe_replies, f, NULL);
	GDBusConnection* listeners[] = {f->frontend, f->stranger};
	for (guint i = 0; i < G_N_ELEMENTS(listeners); i++)
		f->subscriptions[i] = g_dbus_connection_signal_subscribe(listeners[i],
			g_dbus_connection_get_unique_name(f->backend), IFACE, "DialogDismissed", PATH,
			NULL, G_DBUS_SIGNAL_FLAGS_NONE, dismissed, f, NULL);
	own(f->frontend, 1u);
	fake_chooser_provider_init(&f->chooser);
	certificate_chooser_set_provider(&f->chooser.provider);
	f->pin.provider = (CertificatePinProvider){.name = "fake", .user_data = &f->pin,
		.pin_show = pin_show, .pin_update = pin_update, .warning = pin_warning, .close = pin_close};
	certificate_pin_set_provider(&f->pin.provider);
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
	g_dbus_connection_remove_filter(f->backend, f->backend_filter);
	fake_chooser_provider_clear(&f->chooser);
	certificate_pin_set_provider(NULL);
	g_free(f->pin.message);
	g_dbus_connection_signal_unsubscribe(f->frontend, f->subscriptions[0]);
	g_dbus_connection_signal_unsubscribe(f->stranger, f->subscriptions[1]);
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
	Call call = {0};
	start(f, f->frontend, PATH, IFACE, "CreateSession",
		  g_variant_new("(oos@a{sv})", HANDLE, DIALOG, "", empty()), &call);
	wait_call(&call);
	g_assert_error(call.error, G_DBUS_ERROR, G_DBUS_ERROR_UNKNOWN_METHOD);
	g_clear_error(&call.error);
}
static GVariant* pin_view(gboolean pad, gboolean retry)
{
	GVariantBuilder view;
	g_variant_builder_init(&view, G_VARIANT_TYPE_VARDICT);
	g_variant_builder_add(&view, "{sv}", "token_label", g_variant_new_string("<b>Token</b>"));
	g_variant_builder_add(&view, "{sv}", "reader", g_variant_new_string("Reader"));
	g_variant_builder_add(&view, "{sv}", "caller_display", g_variant_new_string("Application"));
	g_variant_builder_add(&view, "{sv}", "purpose_display", g_variant_new_string("Sign data"));
	g_variant_builder_add(&view, "{sv}", "protected_path", g_variant_new_boolean(pad));
	g_variant_builder_add(&view, "{sv}", "final_try", g_variant_new_boolean(pad));
	g_variant_builder_add(&view, "{sv}", "status_code", g_variant_new_uint32(retry ? 1 : 0));
	g_variant_builder_add(&view, "{sv}", "status",
		g_variant_new_string(retry ? "That PIN was not accepted. Try again." : ""));
	g_variant_builder_add(&view, "{sv}", "warning_id", g_variant_new_uint64(21));
	g_variant_builder_add(&view, "{sv}", "code", g_variant_new_uint32(0));
	g_variant_builder_add(&view, "{sv}", "message", g_variant_new_string("Final attempt warning"));
	/* This is unknown: it must not replace the method's parent argument. */
	g_variant_builder_add(&view, "{sv}", "parent_window", g_variant_new_string("untrusted"));
	g_variant_builder_add(&view, "{sv}", "future", g_variant_new_int32(17));
	return g_variant_builder_end(&view);
}
static void start_pin(Fixture* f, const char* method, GVariant* view, Call* call)
{
	GVariant* args = g_str_equal(method, "ConfirmFinalTry")
		? g_variant_new("(oo@a{sv})", HANDLE, DIALOG, view)
		: g_variant_new("(ooss@a{sv})", HANDLE, DIALOG, "org.example.App", "x11:42", view);
	start(f, f->frontend, PATH, IFACE, method, args, call);
}
static void begin_pin(Fixture* f, const char* method, gboolean retry, Call* call)
{
	guint shows = f->pin.shows, updates = f->pin.updates;
	start_pin(f, method, pin_view(!g_str_equal(method, "RequestPin"), retry), call);
	while (!call->done && f->pin.shows == shows && f->pin.updates == updates)
		g_main_context_iteration(NULL, TRUE);
	g_assert_false(call->done);
}
static void expect_pin(Call* call)
{
	guint response;
	gint index = -1;
	g_autoptr(GVariant) results = NULL;
	wait_call(call);
	g_assert_no_error(call->error);
	g_variant_get(call->reply, "(u@a{sv})", &response, &results);
	g_assert_cmpuint(response, ==, 0);
	g_assert_cmpuint(g_variant_n_children(results), ==, 1);
	g_assert_true(g_variant_lookup(results, "pin", "h", &index));
	g_assert_cmpint(index, ==, 0);
	g_assert_nonnull(call->fds);
	g_assert_cmpint(g_unix_fd_list_get_length(call->fds), ==, 1);
	int fd = g_unix_fd_list_get(call->fds, index, NULL);
	g_assert_cmpint(fd, >=, 0);
	struct stat st;
	struct statfs fs;
	g_assert_cmpint(fstat(fd, &st), ==, 0);
	g_assert_true(S_ISREG(st.st_mode));
	g_assert_cmpint(st.st_size, ==, 4);
	g_assert_cmpint(fstatfs(fd, &fs), ==, 0);
	if (fs.f_type == 0x5345434d)
	{
		char* mapped = mmap(NULL, 4, PROT_READ, MAP_SHARED, fd, 0);
		g_assert_true(mapped != MAP_FAILED);
		g_assert_cmpmem(mapped, 4, "1234", 4);
		munmap(mapped, 4);
	}
	else
	{
		int required = F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL;
		int seals = fcntl(fd, F_GET_SEALS);
		g_assert_cmpint(seals & required, ==, required);
		g_assert_cmpint(seals & F_SEAL_WRITE, ==, 0);
		char bytes[4];
		g_assert_cmpint(pread(fd, bytes, sizeof(bytes), 0), ==, 4);
		g_assert_cmpmem(bytes, 4, "1234", 4);
		explicit_bzero(bytes, sizeof(bytes));
	}
	close(fd);
	g_clear_object(&call->fds);
	g_clear_pointer(&call->reply, g_variant_unref);
}
static void test_pin_rounds(Fixture* f, gconstpointer data)
{
	Call call = {0};
	begin_pin(f, "RequestPin", FALSE, &call);
	g_assert_cmpstr(f->pin.view.token_label, ==, "<b>Token</b>");
	g_assert_cmpstr(f->pin.view.parent_window, ==, "x11:42");
	pin_submit(f->pin.prompt, "1234", 4);
	/* Duplicate submit cannot produce a second reply. */
	certificate_pin_prompt_submit(f->pin.prompt);
	expect_pin(&call);
	g_assert_true(f->pin.view.busy);
	g_assert_cmpuint(f->pin.closes, ==, 0);
	call = (Call){0};
	begin_pin(f, "RequestPin", TRUE, &call);
	g_assert_cmpuint(f->pin.shows, ==, 1);
	g_assert_cmpuint(f->pin.view.status_code, ==, XCC_PIN_STATUS_INCORRECT);
	g_assert_cmpstr(f->pin.view.status, ==, "That PIN was not accepted. Try again.");
	g_assert_false(f->pin.view.busy);
	pin_submit(f->pin.prompt, "1234", 4);
	expect_pin(&call);
	g_autoptr(GVariant) updated = invoke(f, f->frontend, "UpdateDialog",
		g_variant_new("(o@a{sv})", DIALOG, pin_view(FALSE, TRUE)));
	g_assert_false(f->pin.view.busy);
	g_assert_cmpuint(f->pin.view.status_code, ==, XCC_PIN_STATUS_INCORRECT);
}
static void test_pin_input(Fixture* f, gconstpointer data)
{
	Call call = {0};
	begin_pin(f, "RequestPin", FALSE, &call);
	pin_submit(f->pin.prompt, "", 0);
	g_assert_cmpuint(f->pin.view.status_code, ==, XCC_PIN_STATUS_REQUIRED);
	g_assert_cmpstr(f->pin.view.status, ==, "Enter the PIN for this token.");
	pin_submit(f->pin.prompt, "", 512);
	g_assert_cmpuint(f->pin.view.status_code, ==, XCC_PIN_STATUS_TOO_LONG);
	g_assert_cmpstr(f->pin.view.status, ==, "PIN exceeds the supported length.");
	pin_submit(f->pin.prompt, "1\0x", 3);
	g_assert_cmpuint(f->pin.view.status_code, ==, XCC_PIN_STATUS_TOO_LONG);
	g_assert_cmpuint(pin_fd_creates, ==, 0);
	g_assert_false(call.done);
	pin_submit(f->pin.prompt, "1234", 4);
	expect_pin(&call);
}
static void test_pin_transport_failure(Fixture* f, gconstpointer data)
{
	Call call = {0};
	begin_pin(f, "RequestPin", FALSE, &call);
	pin_fd_fault = GPOINTER_TO_INT(data);
	if (pin_fd_fault == PIN_FD_TRUNCATE_FAIL || pin_fd_fault == PIN_FD_MAP_FAIL)
	{
#ifndef SYS_memfd_secret
		certificate_pin_prompt_answer(f->pin.prompt, CERTIFICATE_PIN_CANCELLED);
		expect(&call, 1, NULL);
		g_test_skip("No memfd_secret syscall number");
		return;
#endif
		pin_fd_backend = PIN_FD_SIMULATED_SECRET;
	}
	guint before = pin_fd_count();
	pin_submit(f->pin.prompt, "1234", 4);
	expect(&call, 2, "pin_transport");
	g_assert_cmpuint(pin_fd_count(), ==, before);
	g_assert_cmpuint(f->pin.closes, ==, 0);
	g_assert_false(f->pin.view.busy);
	pin_fd_faults_reset();
	call = (Call){0};
	/* Transport failure must allow another try with the unchanged, empty status. */
	begin_pin(f, "RequestPin", FALSE, &call);
	g_assert_cmpuint(f->pin.shows, ==, 1);
	g_assert_cmpuint(f->pin.view.status_code, ==, XCC_PIN_STATUS_NONE);
	g_assert_cmpstr(f->pin.view.status, ==, "");
	g_assert_false(f->pin.view.busy);
	pin_submit(f->pin.prompt, "1234", 4);
	expect_pin(&call);
}
static gboolean postpone_delivery(gpointer data)
{
	return G_SOURCE_CONTINUE;
}
static void test_pin_close(Fixture* f, gconstpointer data)
{
	const char* method = data;
	Call call = {0}, close = {0};
	begin_pin(f, "RequestPin", FALSE, &call);
	PinPrompt* late = certificate_pin_prompt_ref(f->pin.prompt);
	/* Keep the adapter's idle replies behind the Close method dispatch. */
	guint guard = g_idle_add_full(G_PRIORITY_DEFAULT, postpone_delivery, NULL, NULL);
	pin_submit(late, "1234", 4);
	if (g_str_equal(method, "request"))
		start(f, f->frontend, HANDLE, "org.freedesktop.impl.portal.Request", "Close", NULL, &close);
	else
		start(f, f->frontend, PATH, IFACE, "CloseDialog", parameters("CloseDialog", 0), &close);
	wait_call(&close);
	g_assert_no_error(close.error);
	g_clear_pointer(&close.reply, g_variant_unref);
	g_clear_object(&close.fds);
	g_source_remove(guard);
	expect(&call, 1, NULL);
	g_assert_cmpuint(f->pin.closes, ==, 1);
	g_assert_true(certificate_pin_prompt_finished(late));
	pin_submit(late, "1234", 4);
	certificate_pin_prompt_submit(late);
	while (g_main_context_pending(NULL))
		g_main_context_iteration(NULL, FALSE);
	g_assert_cmpuint(pin_fd_creates, ==, 0);
	g_assert_cmpint(g_atomic_int_get(&f->dismissals[0]), ==, 0);
	certificate_pin_prompt_unref(late);
}
static void test_pin_dismiss(Fixture* f, gconstpointer data)
{
	gboolean typed = GPOINTER_TO_INT(data);
	Call call = {0};
	begin_pin(f, typed ? "RequestPin" : "ShowPinPad", FALSE, &call);
	if (typed)
	{
		pin_submit(f->pin.prompt, "1234", 4);
		expect_pin(&call);
	}
	else
		expect(&call, 0, NULL);
	certificate_pin_prompt_answer(f->pin.prompt, CERTIFICATE_PIN_CANCELLED);
	while (g_atomic_int_get(&f->dismissals[0]) == 0)
		g_main_context_iteration(NULL, TRUE);
	g_assert_cmpuint(f->pin.closes, ==, 1);
	g_assert_cmpint(g_atomic_int_get(&f->dismissals[0]), ==, 1);
	g_assert_cmpint(g_atomic_int_get(&f->dismissals[1]), ==, 0);
	g_assert_cmpint(g_atomic_int_get(&f->signals_addressed), ==, 1);
	g_assert_cmpint(g_atomic_int_get(&f->signals_misdirected), ==, 0);
	g_autoptr(GVariant) unknown = invoke(f, f->frontend, "UpdateDialog",
		g_variant_new("(o@a{sv})", DIALOG, pin_view(!typed, FALSE)));
	g_autoptr(GVariant) closed =
		invoke(f, f->frontend, "CloseDialog", parameters("CloseDialog", 0));
	g_assert_cmpuint(f->pin.closes, ==, 1);
}
static void test_pad_pending_cancel(Fixture* f, gconstpointer data)
{
	f->pin.delay_ready = TRUE;
	Call call = {0};
	begin_pin(f, "ShowPinPad", FALSE, &call);
	g_assert_false(call.done);
	certificate_pin_prompt_answer(f->pin.prompt, CERTIFICATE_PIN_CANCELLED);
	expect(&call, 1, NULL);
	g_assert_cmpuint(f->pin.closes, ==, 1);
	g_assert_cmpint(g_atomic_int_get(&f->dismissals[0]), ==, 0);
	g_assert_cmpint(g_atomic_int_get(&f->dismissals[1]), ==, 0);
}
static void test_final_try(Fixture* f, gconstpointer data)
{
	guint mode = GPOINTER_TO_UINT(data);
	Call call = {0};
	if (mode < 2)
	{
		begin_pin(f, "ShowPinPad", FALSE, &call);
		expect(&call, 0, NULL);
	}
	f->pin.delay_ready = TRUE;
	call = (Call){0};
	begin_pin(f, "ConfirmFinalTry", FALSE, &call);
	if (mode >= 2)
	{
		g_assert_cmpuint(f->pin.warnings, ==, 0);
		certificate_pin_prompt_ready(f->pin.prompt);
	}
	while (f->pin.warnings == 0 && !call.done)
		g_main_context_iteration(NULL, TRUE);
	g_assert_false(call.done);
	g_assert_cmpstr(f->pin.message, ==, "Final attempt warning");
	g_assert_cmpuint(f->pin.shows, ==, 1);
	certificate_pin_prompt_warning_reply(f->pin.prompt, mode % 2 == 0);
	/* Duplicate confirmation must be harmless. */
	if (mode % 2 == 0)
		certificate_pin_prompt_warning_reply(f->pin.prompt, TRUE);
	expect(&call, mode % 2 == 0 ? 0 : 1, NULL);
	g_assert_cmpint(g_atomic_int_get(&f->dismissals[0]), ==, 0);
}
static void test_pin_invalid_kind(Fixture* f, gconstpointer data)
{
	Call call = {0};
	start_pin(f, "RequestPin", pin_view(TRUE, FALSE), &call);
	expect(&call, 2, "invalid_request");
	call = (Call){0};
	start_pin(f, "ShowPinPad", pin_view(FALSE, FALSE), &call);
	expect(&call, 2, "invalid_request");
	call = (Call){0};
	begin_pin(f, "RequestPin", FALSE, &call);
	Call wrong = {0};
	start_pin(f, "ConfirmFinalTry", pin_view(TRUE, FALSE), &wrong);
	expect(&wrong, 2, "invalid_request");
	wrong = (Call){0};
	start(f, f->frontend, PATH, IFACE, "ChooseCertificate",
		parameters("ChooseCertificate", 3), &wrong);
	expect(&wrong, 2, "invalid_request");
	certificate_pin_prompt_answer(f->pin.prompt, CERTIFICATE_PIN_CANCELLED);
	expect(&call, 1, NULL);
}
static void test_pin_views(Fixture* f, gconstpointer data)
{
	const char* keys[] = {"token_label", "reader", "caller_display", "purpose_display",
		"context_specific", "protected_path", "busy", "count_low", "final_try", "locked",
		"status", "status_code", "purpose", "generic_purpose", "display_flags",
		"session_id", "operation_id", "warning_id", "code", "message"};
	for (guint i = 0; i < G_N_ELEMENTS(keys); i++)
	{
		GVariantBuilder view;
		g_variant_builder_init(&view, G_VARIANT_TYPE_VARDICT);
		g_variant_builder_add(&view, "{sv}", keys[i], g_variant_new_int32(7));
		Call call = {0};
		start_pin(f, "RequestPin", g_variant_builder_end(&view), &call);
		expect(&call, 2, "invalid_request");
	}
	g_autofree char* long_text = g_strnfill(CERTIFICATE_DISPLAY_MAX_PURPOSE + 50, 'x');
	GVariantBuilder view;
	g_variant_builder_init(&view, G_VARIANT_TYPE_VARDICT);
	g_variant_builder_add(&view, "{sv}", "purpose_display", g_variant_new_string(long_text));
	g_variant_builder_add(&view, "{sv}", "status_code", g_variant_new_uint32(1));
	g_variant_builder_add(&view, "{sv}", "future", g_variant_new_boolean(TRUE));
	g_autoptr(GVariant) dict = g_variant_ref_sink(g_variant_builder_end(&view));
	g_autoptr(CertificateGtkPinView) decoded = certificate_gtk_pin_view_decode(dict, "x11:43");
	g_assert_nonnull(decoded);
	g_assert_cmpuint(g_utf8_strlen(decoded->view.purpose_display, -1), ==,
		CERTIFICATE_DISPLAY_MAX_PURPOSE);
	g_assert_cmpstr(decoded->view.parent_window, ==, "x11:43");
	g_assert_nonnull(decoded->view.status);
	g_assert_cmpuint(f->pin.shows, ==, 0);
}
static void test_pin_no_display(Fixture* f, gconstpointer data)
{
	f->pin.provider.needs_display = TRUE;
	certificate_pin_set_provider(&f->pin.provider);
	const char* methods[] = {"RequestPin", "ShowPinPad", "ConfirmFinalTry"};
	for (guint i = 0; i < G_N_ELEMENTS(methods); i++)
	{
		Call call = {0};
		start_pin(f, methods[i], pin_view(i != 0, FALSE), &call);
		expect(&call, 2, "no_display");
	}
	g_assert_cmpuint(f->pin.shows, ==, 0);
}
static void test_pin_owner(Fixture* f, gconstpointer data)
{
	Call call = {0};
	guint mode = GPOINTER_TO_UINT(data);
	gboolean busy = mode == 1 || mode == 4;
	gboolean gone = mode >= 4;
	f->pin.delay_ready = mode == 2 || mode == 3;
	const char* method = mode == 2 ? "ShowPinPad" : mode == 3 ? "ConfirmFinalTry" : "RequestPin";
	begin_pin(f, method, FALSE, &call);
	if (busy)
	{
		pin_submit(f->pin.prompt, "1234", 4);
		expect_pin(&call);
	}
	if (gone)
	{
		g_autoptr(GVariant) released = g_dbus_connection_call_sync(f->frontend,
			"org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "ReleaseName",
			g_variant_new("(s)", CERTIFICATE_FRONTEND_BUS_NAME), NULL,
			G_DBUS_CALL_FLAGS_NONE, 5000, NULL, NULL);
		while (watched_owner != NULL)
			g_main_context_iteration(NULL, TRUE);
	}
	else
	{
		own(f->stranger, 3u);
		wait_owner(f->stranger);
	}
	if (!busy)
		expect(&call, 2, "frontend_gone");
	g_assert_cmpuint(f->pin.closes, ==, 1);
	if (!gone)
	{
		g_autoptr(GVariant) caps =
			invoke(f, f->stranger, "GetCapabilities", parameters("GetCapabilities", 0));
	}
	g_assert_cmpint(g_atomic_int_get(&f->new_replies), ==, 0);
	g_assert_cmpint(g_atomic_int_get(&f->dismissals[0]), ==, 0);
	g_assert_cmpint(g_atomic_int_get(&f->dismissals[1]), ==, 0);
	g_assert_cmpint(g_atomic_int_get(&f->signals_misdirected), ==, 0);
}
static void test_pin_pending_close(Fixture* f, gconstpointer data)
{
	const char* mode = data;
	f->pin.delay_ready = TRUE;
	Call call = {0}, close = {0};
	begin_pin(f, g_str_has_prefix(mode, "pad") ? "ShowPinPad" : "ConfirmFinalTry", FALSE, &call);
	PinPrompt* late = certificate_pin_prompt_ref(f->pin.prompt);
	if (g_str_has_suffix(mode, "request"))
		start(f, f->frontend, HANDLE, "org.freedesktop.impl.portal.Request", "Close", NULL, &close);
	else
		start(f, f->frontend, PATH, IFACE, "CloseDialog", parameters("CloseDialog", 0), &close);
	wait_call(&close);
	g_assert_no_error(close.error);
	g_clear_pointer(&close.reply, g_variant_unref);
	g_clear_object(&close.fds);
	expect(&call, 1, NULL);
	certificate_pin_prompt_ready(late);
	certificate_pin_prompt_warning_reply(late, TRUE);
	certificate_pin_prompt_answer(late, CERTIFICATE_PIN_CANCELLED);
	certificate_pin_prompt_unref(late);
	g_assert_cmpuint(f->pin.closes, ==, 1);
	g_assert_cmpint(g_atomic_int_get(&f->dismissals[0]), ==, 0);
}
static void test_pin_inline_cancel(Fixture* f, gconstpointer data)
{
	f->pin.cancel_on_show = TRUE;
	Call call = {0};
	start_pin(f, "ShowPinPad", pin_view(TRUE, FALSE), &call);
	expect(&call, 1, NULL);
	g_assert_cmpuint(f->pin.closes, ==, 1);
	g_assert_cmpint(g_atomic_int_get(&f->dismissals[0]), ==, 0);
}

#if HAVE_GCR
static void test_system_pin(Fixture* f, gconstpointer data)
{
	certificate_test_prompter_reset();
	certificate_test_prompter_set_default_password(NULL);
	CertificateTestPrompter* prompter = certificate_test_prompter_start(f->backend,
		"org.gnome.keyring.SystemPrompter");
	g_assert_true(certificate_pin_set_prompt_kind("auto", NULL));
	g_assert_cmpstr(certificate_pin_prompt_name(), ==, "system");
	guint mode = GPOINTER_TO_UINT(data);
	Call call = {0};
	if (mode == 2 || mode == 3)
	{
		if (mode == 2)
		{
			start_pin(f, "ShowPinPad", pin_view(TRUE, FALSE), &call);
			expect(&call, 0, NULL);
		}
		g_assert_cmpuint(certificate_test_prompter_password_rounds(), ==, 0);
		g_assert_cmpuint(certificate_test_prompter_confirm_rounds(), ==, 0);
		certificate_test_prompter_expect_confirm(TRUE);
		call = (Call){0};
		g_autoptr(GVariant) view = mode == 2 ? g_variant_ref_sink(pin_view(TRUE, FALSE))
			: g_variant_parse(G_VARIANT_TYPE_VARDICT,
				"{'message': <'Final attempt warning'>}", NULL, NULL, NULL);
		start_pin(f, "ConfirmFinalTry", view, &call);
		expect(&call, 0, NULL);
		g_assert_cmpuint(certificate_test_prompter_confirm_rounds(), ==, 1);
		g_autofree char* warning = certificate_test_prompter_last_warning();
		g_assert_cmpstr(warning, ==, "Final attempt warning");
	}
	else
	{
		/* Empty input is local validation and rearms only one password round. */
		certificate_test_prompter_expect_password("");
		certificate_test_prompter_expect_password("1234");
		if (mode == 4)
			pin_fd_fault = PIN_FD_CREATE_FAIL;
		start_pin(f, "RequestPin", pin_view(FALSE, FALSE), &call);
		if (mode == 4)
		{
			expect(&call, 2, "pin_transport");
			pin_fd_faults_reset();
		}
		else
			expect_pin(&call);
		g_assert_cmpuint(certificate_test_prompter_password_rounds(), ==, 2);
		if (mode == 0 || mode == 4)
		{
			g_autoptr(GVariant) busy_view = g_variant_parse(G_VARIANT_TYPE_VARDICT,
				"{'protected_path': <false>, 'busy': <true>}", NULL, NULL, NULL);
			g_autoptr(GVariant) updated = invoke(f, f->frontend, "UpdateDialog",
				g_variant_new("(o@a{sv})", DIALOG, busy_view));
			g_assert_cmpuint(certificate_test_prompter_password_rounds(), ==, 2);
			certificate_test_prompter_expect_password("1234");
			call = (Call){0};
			/* A transport retry uses the original view, with no incorrect-PIN status. */
			start_pin(f, "RequestPin", pin_view(FALSE, mode == 0), &call);
			expect_pin(&call);
			g_assert_cmpuint(certificate_test_prompter_password_rounds(), ==, 3);
		}
		else
		{
			certificate_test_prompter_dismiss();
			while (g_atomic_int_get(&f->dismissals[0]) == 0)
				g_main_context_iteration(NULL, TRUE);
			g_assert_cmpint(g_atomic_int_get(&f->dismissals[1]), ==, 0);
		}
	}
	g_assert_cmpuint(certificate_test_prompter_prompts_created(), ==, 1);
	g_autoptr(GVariant) closed =
		invoke(f, f->frontend, "CloseDialog", parameters("CloseDialog", 0));
	certificate_test_prompter_stop(prompter);
	certificate_test_prompter_reset();
	g_assert_true(certificate_pin_set_prompt_kind("gtk", NULL));
}
#endif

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
	TEST("pin/rounds", NULL, test_pin_rounds);
	TEST("pin/input", NULL, test_pin_input);
	TEST("pin/close-request", "request", test_pin_close);
	TEST("pin/close-dialog", "dialog", test_pin_close);
	TEST("pin/dismiss-typed", GINT_TO_POINTER(1), test_pin_dismiss);
	TEST("pin/dismiss-pad", NULL, test_pin_dismiss);
	TEST("pin/pad-pending-cancel", NULL, test_pad_pending_cancel);
	TEST("pin/confirm-continue", GUINT_TO_POINTER(0), test_final_try);
	TEST("pin/confirm-cancel", GUINT_TO_POINTER(1), test_final_try);
	TEST("pin/confirm-unknown", GUINT_TO_POINTER(2), test_final_try);
	TEST("pin/confirm-unknown-cancel", GUINT_TO_POINTER(3), test_final_try);
	TEST("pin/invalid-kind", NULL, test_pin_invalid_kind);
	TEST("pin/views", NULL, test_pin_views);
	TEST("pin/no-display", NULL, test_pin_no_display);
	TEST("pin/owner-pending", NULL, test_pin_owner);
	TEST("pin/owner-busy", GUINT_TO_POINTER(1), test_pin_owner);
	TEST("pin/owner-pad", GUINT_TO_POINTER(2), test_pin_owner);
	TEST("pin/owner-confirm", GUINT_TO_POINTER(3), test_pin_owner);
	TEST("pin/owner-gone-busy", GUINT_TO_POINTER(4), test_pin_owner);
	TEST("pin/owner-gone-pending", GUINT_TO_POINTER(5), test_pin_owner);
	TEST("pin/pad-close-request", "pad-request", test_pin_pending_close);
	TEST("pin/pad-close-dialog", "pad-dialog", test_pin_pending_close);
	TEST("pin/confirm-close-request", "confirm-request", test_pin_pending_close);
	TEST("pin/confirm-close-dialog", "confirm-dialog", test_pin_pending_close);
	TEST("pin/inline-cancel", NULL, test_pin_inline_cancel);
	TEST("pin/create-failure", GINT_TO_POINTER(PIN_FD_CREATE_FAIL), test_pin_transport_failure);
	TEST("pin/truncate-failure", GINT_TO_POINTER(PIN_FD_TRUNCATE_FAIL), test_pin_transport_failure);
	TEST("pin/map-failure", GINT_TO_POINTER(PIN_FD_MAP_FAIL), test_pin_transport_failure);
	TEST("pin/write-failure", GINT_TO_POINTER(PIN_FD_WRITE_FAIL), test_pin_transport_failure);
	TEST("pin/seal-failure", GINT_TO_POINTER(PIN_FD_SEAL_FAIL), test_pin_transport_failure);
#if HAVE_GCR
	TEST("pin/system-rounds", GUINT_TO_POINTER(0), test_system_pin);
	TEST("pin/system-dismiss-busy", GUINT_TO_POINTER(1), test_system_pin);
	TEST("pin/system-final-try", GUINT_TO_POINTER(2), test_system_pin);
	TEST("pin/system-confirm-unknown", GUINT_TO_POINTER(3), test_system_pin);
	TEST("pin/system-transport-retry", GUINT_TO_POINTER(4), test_system_pin);
#endif
	TEST("real-gtk", NULL, test_real_gtk);
#undef TEST
	int result = g_test_run();
	g_free(saved_display);
	g_free(saved_xauthority);
	return result;
}
