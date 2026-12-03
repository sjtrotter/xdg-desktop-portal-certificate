/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "certificate-impl.h"

#define PATH CERTIFICATE_IMPL_OBJECT_PATH
#define HANDLE PATH "/request/compat"
#define SESSION PATH "/session/compat"

typedef struct
{
	gboolean done;
	GVariant* reply;
	GError* error;
} Call;
static void done(GObject* object, GAsyncResult* result, gpointer data)
{
	Call* call = data;
	call->reply = g_dbus_connection_call_finish(G_DBUS_CONNECTION(object), result, &call->error);
	call->done = TRUE;
}
static GVariant* invoke(GDBusConnection* frontend, GDBusConnection* backend, const char* interface,
						const char* method, GVariant* parameters, GError** error)
{
	Call call = {0};
	g_dbus_connection_call(frontend, g_dbus_connection_get_unique_name(backend), PATH, interface,
						   method, parameters, NULL, G_DBUS_CALL_FLAGS_NONE, 5000, NULL, done,
						   &call);
	while (!call.done)
		g_main_context_iteration(NULL, TRUE);
	if (call.error != NULL)
		g_propagate_error(error, call.error);
	return call.reply;
}
static GDBusConnection* connect_bus(GTestDBus* bus)
{
	g_autoptr(GError) error = NULL;
	GDBusConnection* connection =
		g_dbus_connection_new_for_address_sync(g_test_dbus_get_bus_address(bus),
											   G_DBUS_CONNECTION_FLAGS_AUTHENTICATION_CLIENT |
												   G_DBUS_CONNECTION_FLAGS_MESSAGE_BUS_CONNECTION,
											   NULL, NULL, &error);
	g_assert_no_error(error);
	return connection;
}
static GVariant* empty(void)
{
	return g_variant_new_array(G_VARIANT_TYPE("{sv}"), NULL, 0);
}
static void test_version_one(void)
{
	g_autoptr(GTestDBus) bus = g_test_dbus_new(G_TEST_DBUS_NONE);
	g_autoptr(GError) error = NULL;
	g_test_dbus_up(bus);
	g_autoptr(GDBusConnection) backend = connect_bus(bus);
	g_autoptr(GDBusConnection) frontend = connect_bus(bus);
	g_autoptr(GVariant) owned = g_dbus_connection_call_sync(
		frontend, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
		"RequestName", g_variant_new("(su)", CERTIFICATE_FRONTEND_BUS_NAME, 0u), NULL,
		G_DBUS_CALL_FLAGS_NONE, 5000, NULL, &error);
	g_assert_no_error(error);
	const char* modules[] = {NULL};
	CertificateTokens* tokens = certificate_tokens_new(modules, &error);
	g_assert_no_error(error);
	CertificateImpl* impl = certificate_impl_new(backend, tokens, &error);
	g_assert_no_error(error);
	g_autoptr(GVariant) properties =
		invoke(frontend, backend, "org.freedesktop.DBus.Properties", "Get",
			   g_variant_new("(ss)", CERTIFICATE_IMPL_INTERFACE, "version"), &error);
	g_assert_no_error(error);
	g_autoptr(GVariant) value = NULL;
	g_variant_get(properties, "(v)", &value);
	g_assert_cmpuint(g_variant_get_uint32(value), ==, 1);
	g_autoptr(GVariant) caps =
		invoke(frontend, backend, CERTIFICATE_IMPL_INTERFACE, "GetCapabilities",
			   g_variant_new("(s@a{sv})", "org.example.App", empty()), &error);
	g_assert_no_error(error);
	g_autoptr(GVariant) created =
		invoke(frontend, backend, CERTIFICATE_IMPL_INTERFACE, "CreateSession",
			   g_variant_new("(oos@a{sv})", HANDLE, SESSION, "org.example.App", empty()), &error);
	g_assert_no_error(error);
	guint response;
	g_autoptr(GVariant) results = NULL;
	g_variant_get(created, "(u@a{sv})", &response, &results);
	g_assert_cmpuint(response, ==, 0);
	/* Invalid sessions still receive the old operation replies, never UnknownMethod. */
	const char* methods[] = {"AcquireCredential", "Sign"};
	for (guint i = 0; i < G_N_ELEMENTS(methods); i++)
	{
		g_autoptr(GVariant) reply =
			invoke(frontend, backend, CERTIFICATE_IMPL_INTERFACE, methods[i],
				   g_variant_new("(ooss@a{sv})", HANDLE, SESSION "_unknown", "org.example.App", "",
								 empty()),
				   &error);
		g_assert_no_error(error);
		g_assert_true(g_variant_is_of_type(reply, G_VARIANT_TYPE("(ua{sv})")));
	}
	g_autoptr(GVariant) dialog =
		invoke(frontend, backend, CERTIFICATE_IMPL_INTERFACE, "ChooseCertificate",
			   g_variant_new("(ooss@a{sv})", HANDLE, PATH "/dialog/compat", "org.example.App", "",
							 empty()),
			   &error);
	g_assert_null(dialog);
	g_assert_error(error, G_DBUS_ERROR, G_DBUS_ERROR_UNKNOWN_METHOD);
	g_clear_error(&error);
	certificate_impl_free(impl);
	certificate_tokens_free(tokens);
	g_dbus_connection_close_sync(frontend, NULL, NULL);
	g_dbus_connection_close_sync(backend, NULL, NULL);
	g_clear_object(&frontend);
	g_clear_object(&backend);
	g_test_dbus_down(bus);
}
int main(int argc, char** argv)
{
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/impl-service/version-one", test_version_one);
	return g_test_run();
}
