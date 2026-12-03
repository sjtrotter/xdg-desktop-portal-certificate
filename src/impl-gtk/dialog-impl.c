/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "dialog-impl.h"
#include <gio/gunixfdlist.h>
#include <unistd.h>
#include "pin-fd.h"
#include "provider.h"
#include "view.h"
#include "../certificate.h"
#include "../ui/pin-private.h"
#include "../ui/chooser-provider.h"
#include "../ui/pin-backends.h"
#include "xdp-impl-dbus.h"

typedef enum
{
	PENDING_NONE,
	PENDING_CHOOSE,
	PENDING_PIN,
	PENDING_PAD,
	PENDING_CONFIRM
} PendingKind;

typedef struct
{
	CertificateGtkImpl* impl;
	char* path;
	char* owner;
	XccUiId id;
	CertificateChooserProvider provider;
	CertificateGtkView* view;
	PinPrompt* pin;
	gboolean pin_pad;
	gboolean warning_shown;
	PendingKind kind;
	guint64 serial;
	gboolean shown;
	GDBusMethodInvocation* pending;
	XdpImplRequest* request;
} Dialog;

typedef enum
{
	REPLY_CANCEL,
	REPLY_CHOOSE,
	REPLY_PIN,
	REPLY_READY,
	REPLY_CONFIRM
} ReplyKind;

typedef struct
{
	XccUiId id;
	guint64 revision, candidate;
	ReplyKind kind;
	guint64 serial;
	XccSecret* secret;
	char* reason;
} Reply;

struct CertificateGtkImpl
{
	GDBusConnection* connection;
	XdpImplExperimentalCertificate1* skeleton;
	GHashTable* dialogs;
	char* owner;
	gboolean resolved;
	gboolean stopping;
	guint watch;
	XccUiId next_id;
	guint64 next_serial;
	GQueue replies;
	guint reply_source;
};

static void answer(GDBusMethodInvocation* invocation, guint response, const char* reason)
{
	GVariantBuilder results;

	g_variant_builder_init(&results, G_VARIANT_TYPE_VARDICT);
	if (reason != NULL)
		g_variant_builder_add(&results, "{sv}", "reason", g_variant_new_string(reason));
	g_dbus_method_invocation_return_value(
		invocation, g_variant_new("(u@a{sv})", response, g_variant_builder_end(&results)));
}

static void clear_request(Dialog* dialog)
{
	if (dialog->request != NULL)
	{
		g_dbus_interface_skeleton_unexport(G_DBUS_INTERFACE_SKELETON(dialog->request));
		g_signal_handlers_disconnect_by_data(dialog->request, dialog);
		g_clear_object(&dialog->request);
	}
}

static void finish(Dialog* dialog, guint response, const char* reason)
{
	clear_request(dialog);
	dialog->kind = PENDING_NONE;
	if (dialog->pin != NULL)
		certificate_gtk_pin_end(dialog->pin);
	if (dialog->pending != NULL)
	{
		answer(dialog->pending, response, reason);
		g_clear_object(&dialog->pending);
	}
}

static void reply_free(Reply* reply);

static void drop_replies(CertificateGtkImpl* impl, XccUiId id)
{
	for (GList* link = impl->replies.head; link != NULL;)
	{
		GList* next = link->next;
		Reply* reply = link->data;
		if (reply->id == id)
		{
			g_queue_delete_link(&impl->replies, link);
			reply_free(reply);
		}
		link = next;
	}
}

static void dialog_free(gpointer data)
{
	Dialog* dialog = data;

	finish(dialog, 1, NULL);
	drop_replies(dialog->impl, dialog->id);
	if (dialog->pin != NULL)
		certificate_gtk_pin_close(dialog->pin);
	else if (dialog->shown && dialog->provider.close != NULL)
		dialog->provider.close(dialog->provider.user_data, dialog->id);
	certificate_gtk_view_free(dialog->view);
	g_free(dialog->owner);
	g_free(dialog->path);
	g_free(dialog);
}

static Dialog* lookup_id(CertificateGtkImpl* impl, XccUiId id)
{
	GHashTableIter iter;
	gpointer value;

	g_hash_table_iter_init(&iter, impl->dialogs);
	while (g_hash_table_iter_next(&iter, NULL, &value))
	{
		Dialog* dialog = value;
		if (dialog->id == id)
			return dialog;
	}
	return NULL;
}

static void set_owner(CertificateGtkImpl* impl, const char* owner)
{
	GHashTableIter iter;
	gpointer value;

	if (g_strcmp0(impl->owner, owner) == 0)
		return;
	g_hash_table_iter_init(&iter, impl->dialogs);
	while (g_hash_table_iter_next(&iter, NULL, &value))
	{
		Dialog* dialog = value;
		/* Method replies retain the original unique destination. */
		finish(dialog, 2, "frontend_gone");
	}
	g_hash_table_remove_all(impl->dialogs);
	g_free(impl->owner);
	impl->owner = g_strdup(owner);
}

static void resolve_owner(CertificateGtkImpl* impl)
{
	g_autoptr(GVariant) reply = g_dbus_connection_call_sync(
		impl->connection, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
		"GetNameOwner", g_variant_new("(s)", CERTIFICATE_FRONTEND_BUS_NAME), G_VARIANT_TYPE("(s)"),
		G_DBUS_CALL_FLAGS_NO_AUTO_START, 1000, NULL, NULL);
	const char* owner = NULL;

	if (reply != NULL)
		g_variant_get(reply, "(&s)", &owner);
	impl->resolved = TRUE;
	set_owner(impl, owner);
}

static gboolean authorized(CertificateGtkImpl* impl, GDBusMethodInvocation* invocation)
{
	const char* sender = g_dbus_method_invocation_get_sender(invocation);

	if (!impl->stopping)
	{
		if (!impl->resolved)
			resolve_owner(impl);
		/* The cache may reject; every acceptance needs a fresh bus snapshot. */
		if (impl->owner != NULL && g_strcmp0(sender, impl->owner) == 0)
		{
			resolve_owner(impl);
			if (impl->owner != NULL && g_strcmp0(sender, impl->owner) == 0)
				return TRUE;
		}
	}
	g_dbus_method_invocation_return_error_literal(
		invocation, G_DBUS_ERROR, G_DBUS_ERROR_ACCESS_DENIED,
		"Only xdg-desktop-portal may call this interface");
	return FALSE;
}

static void frontend_appeared(GDBusConnection* connection, const char* name, const char* owner,
							  gpointer data)
{
	CertificateGtkImpl* impl = data;

	set_owner(impl, owner);
	impl->resolved = TRUE;
}

static void frontend_vanished(GDBusConnection* connection, const char* name, gpointer data)
{
	CertificateGtkImpl* impl = data;
	set_owner(impl, NULL);
	impl->resolved = TRUE;
}

static gboolean request_close(XdpImplRequest* object, GDBusMethodInvocation* invocation,
							  gpointer data)
{
	Dialog* dialog = data;
	CertificateGtkImpl* impl = dialog->impl;
	XccUiId id = dialog->id;
	g_autoptr(XdpImplRequest) request = g_object_ref(object);

	/* Authorization can discover owner loss and destroy the dialog. */
	if (!authorized(impl, invocation))
		return TRUE;
	dialog = lookup_id(impl, id);
	if (dialog != NULL)
		g_hash_table_remove(impl->dialogs, dialog->path);
	xdp_impl_request_complete_close(request, invocation);
	return TRUE;
}

static gboolean handle_in_use(CertificateGtkImpl* impl, const char* handle)
{
	GHashTableIter iter;
	gpointer value;

	g_hash_table_iter_init(&iter, impl->dialogs);
	while (g_hash_table_iter_next(&iter, NULL, &value))
	{
		Dialog* dialog = value;
		if (dialog->request != NULL &&
			g_strcmp0(handle, g_dbus_interface_skeleton_get_object_path(
								  G_DBUS_INTERFACE_SKELETON(dialog->request))) == 0)
			return TRUE;
	}
	return FALSE;
}

static gboolean begin_request(Dialog* dialog, GDBusMethodInvocation* invocation,
		const char* handle, PendingKind kind)
{
	g_autoptr(GError) error = NULL;

	dialog->request = xdp_impl_request_skeleton_new();
	g_signal_connect(dialog->request, "handle-close", G_CALLBACK(request_close), dialog);
	if (!g_dbus_interface_skeleton_export(G_DBUS_INTERFACE_SKELETON(dialog->request),
			dialog->impl->connection, handle, &error))
	{
		g_clear_object(&dialog->request);
		answer(invocation, 2, "invalid_request");
		return FALSE;
	}
	dialog->serial = ++dialog->impl->next_serial;
	dialog->kind = kind;
	dialog->warning_shown = FALSE;
	dialog->pending = g_object_ref(invocation);
	if (dialog->pin != NULL)
		certificate_gtk_pin_begin(dialog->pin, dialog->serial, kind == PENDING_PIN,
								  kind == PENDING_CONFIRM);
	return TRUE;
}

static void update(Dialog* dialog, CertificateGtkView* view)
{
	if (view->view.revision <= dialog->view->view.revision)
	{
		certificate_gtk_view_free(view);
		return;
	}
	certificate_gtk_view_free(dialog->view);
	dialog->view = view;
	if (dialog->provider.chooser_update != NULL)
		dialog->provider.chooser_update(dialog->provider.user_data, dialog->id, &view->view);
}

static gboolean choose_certificate(XdpImplExperimentalCertificate1* object,
								   GDBusMethodInvocation* invocation, const char* handle,
								   const char* path, const char* app_id, const char* parent,
								   GVariant* dict, gpointer data)
{
	CertificateGtkImpl* impl = data;
	g_autoptr(CertificateGtkView) view = NULL;
	Dialog* dialog;
	gboolean created = FALSE;

	if (!authorized(impl, invocation))
		return TRUE;
	dialog = g_hash_table_lookup(impl->dialogs, path);
	if ((dialog != NULL &&
		 (dialog->pin != NULL || dialog->pending != NULL ||
		  g_strcmp0(dialog->owner, g_dbus_method_invocation_get_sender(invocation)) != 0)) ||
		handle_in_use(impl, handle))
	{
		answer(invocation, 2, "invalid_request");
		return TRUE;
	}
	view = certificate_gtk_view_decode(dict);
	if (view == NULL)
	{
		answer(invocation, 2, "invalid_request");
		return TRUE;
	}
	const CertificateChooserProvider* provider = certificate_chooser_get_provider();
	if (provider->chooser_show == NULL ||
		(provider->needs_display && !certificate_ui_has_display()))
	{
		answer(invocation, 2, "no_display");
		return TRUE;
	}
	char* parent_copy = g_strdup(parent);
	g_ptr_array_add(view->text, parent_copy);
	view->view.parent_window = parent_copy;
	if (dialog == NULL)
	{
		dialog = g_new0(Dialog, 1);
		dialog->impl = impl;
		dialog->path = g_strdup(path);
		dialog->owner = g_strdup(g_dbus_method_invocation_get_sender(invocation));
		dialog->id = ++impl->next_id;
		dialog->provider = *provider;
		dialog->view = g_steal_pointer(&view);
		g_hash_table_insert(impl->dialogs, dialog->path, dialog);
		created = TRUE;
	}
	if (!begin_request(dialog, invocation, handle, PENDING_CHOOSE))
	{
		if (created)
			g_hash_table_remove(impl->dialogs, path);
		return TRUE;
	}
	if (created)
	{
		dialog->shown = TRUE;
		dialog->provider.chooser_show(dialog->provider.user_data, dialog->id, &dialog->view->view);
	}
	else
	{
		g_autofree char* activation = g_strdup(view->view.activation_token);
		update(dialog, g_steal_pointer(&view));
		if (dialog->provider.present != NULL)
			dialog->provider.present(dialog->provider.user_data, dialog->id, parent, activation);
	}
	return TRUE;
}

static gboolean update_dialog(XdpImplExperimentalCertificate1* object,
							  GDBusMethodInvocation* invocation, const char* path, GVariant* dict,
							  gpointer data)
{
	CertificateGtkImpl* impl = data;
	Dialog* dialog;

	if (!authorized(impl, invocation))
		return TRUE;
	dialog = g_hash_table_lookup(impl->dialogs, path);
	if (dialog != NULL)
	{
		if (dialog->pin != NULL)
		{
			g_autoptr(CertificateGtkPinView) view = certificate_gtk_pin_view_decode(dict,
				certificate_gtk_pin_view(dialog->pin)->view.parent_window);
			if (view == NULL || view->view.protected_path != dialog->pin_pad ||
				g_str_equal(g_dbus_method_invocation_get_method_name(invocation), "UpdateChooser"))
			{
				g_dbus_method_invocation_return_error_literal(invocation, G_DBUS_ERROR,
					G_DBUS_ERROR_INVALID_ARGS, "Invalid PIN view");
				return TRUE;
			}
			certificate_gtk_pin_update(dialog->pin, g_steal_pointer(&view));
		}
		else
		{
			CertificateGtkView* view = certificate_gtk_view_decode(dict);
			if (view == NULL)
			{
				g_dbus_method_invocation_return_error_literal(invocation, G_DBUS_ERROR,
					G_DBUS_ERROR_INVALID_ARGS, "Invalid chooser view");
				return TRUE;
			}
			update(dialog, view);
		}
	}
	g_dbus_method_invocation_return_value(invocation, NULL);
	return TRUE;
}

static gboolean close_dialog(XdpImplExperimentalCertificate1* object,
							 GDBusMethodInvocation* invocation, const char* path, gpointer data)
{
	CertificateGtkImpl* impl = data;

	if (!authorized(impl, invocation))
		return TRUE;
	g_hash_table_remove(impl->dialogs, path);
	g_dbus_method_invocation_return_value(invocation, NULL);
	return TRUE;
}

static gboolean capabilities(XdpImplExperimentalCertificate1* object,
							 GDBusMethodInvocation* invocation, const char* app_id,
							 GVariant* options, gpointer data)
{
	if (!authorized(data, invocation))
		return TRUE;
	GVariantBuilder result;
	g_variant_builder_init(&result, G_VARIANT_TYPE_VARDICT);
	g_variant_builder_add(&result, "{sv}", "has_display",
						  g_variant_new_boolean(certificate_ui_has_display()));
	g_variant_builder_add(&result, "{sv}", "version",
						  g_variant_new_uint32(CERTIFICATE_GTK_INTERFACE_VERSION));
	g_variant_builder_add(&result, "{sv}", "pin_prompt",
						  g_variant_new_string(certificate_pin_prompt_name()));
	xdp_impl_experimental_certificate1_complete_get_capabilities(object, invocation,
																 g_variant_builder_end(&result));
	return TRUE;
}

static void show_warning(Dialog* dialog)
{
	if (dialog->kind == PENDING_CONFIRM && !dialog->warning_shown &&
		!certificate_pin_prompt_finished(dialog->pin) && certificate_gtk_pin_ready(dialog->pin))
	{
		dialog->warning_shown = TRUE;
		certificate_gtk_pin_warn(dialog->pin);
	}
}

static gboolean pin_call(CertificateGtkImpl* impl, GDBusMethodInvocation* invocation,
		const char* handle, const char* path, const char* parent, GVariant* dict, PendingKind kind)
{
	g_autoptr(CertificateGtkPinView) view = NULL;
	Dialog* dialog;
	gboolean created = FALSE;
	gboolean pad = kind != PENDING_PIN;

	if (!authorized(impl, invocation))
		return TRUE;
	dialog = g_hash_table_lookup(impl->dialogs, path);
	if ((dialog != NULL && (dialog->pin == NULL || dialog->pin_pad != pad ||
		dialog->pending != NULL || certificate_pin_prompt_finished(dialog->pin))) ||
		handle_in_use(impl, handle))
	{
		answer(invocation, 2, "invalid_request");
		return TRUE;
	}
	if (kind == PENDING_CONFIRM && dialog != NULL)
		parent = certificate_gtk_pin_view(dialog->pin)->view.parent_window;
	view = certificate_gtk_pin_view_decode(dict, parent);
	if (view == NULL || (kind != PENDING_CONFIRM && view->view.protected_path != pad))
	{
		answer(invocation, 2, "invalid_request");
		return TRUE;
	}
	const CertificatePinProvider* provider = certificate_pin_get_provider();
	if (provider->pin_show == NULL || (kind == PENDING_CONFIRM && provider->warning == NULL) ||
		(provider->needs_display && !certificate_ui_has_display()))
	{
		answer(invocation, 2, "no_display");
		return TRUE;
	}
	if (kind == PENDING_CONFIRM)
		view->view.protected_path = TRUE;
	if (dialog == NULL)
	{
		dialog = g_new0(Dialog, 1);
		dialog->impl = impl;
		dialog->path = g_strdup(path);
		dialog->owner = g_strdup(g_dbus_method_invocation_get_sender(invocation));
		dialog->id = ++impl->next_id;
		dialog->pin_pad = pad;
		dialog->pin = certificate_gtk_pin_new(impl, dialog->id, provider, g_steal_pointer(&view));
		g_hash_table_insert(impl->dialogs, dialog->path, dialog);
		created = TRUE;
	}
	if (!begin_request(dialog, invocation, handle, kind))
	{
		if (created)
			g_hash_table_remove(impl->dialogs, path);
		return TRUE;
	}
	if (created)
	{
		dialog->shown = TRUE;
		certificate_gtk_pin_show(dialog->pin);
	}
	else
	{
		/* Rearm both providers for a new input round even without a status message. */
		if (kind == PENDING_PIN && view->view.status == NULL)
			view->view.status = "";
		certificate_gtk_pin_update(dialog->pin, g_steal_pointer(&view));
		if (kind == PENDING_PAD && certificate_gtk_pin_ready(dialog->pin))
			certificate_gtk_impl_pin_ready(impl, dialog->id, dialog->serial);
		show_warning(dialog);
	}
	return TRUE;
}

static gboolean request_pin(XdpImplExperimentalCertificate1* object,
		GDBusMethodInvocation* invocation, GUnixFDList* fds, const char* handle,
		const char* path, const char* app_id, const char* parent, GVariant* view, gpointer data)
{
	return pin_call(data, invocation, handle, path, parent, view, PENDING_PIN);
}
static gboolean show_pin_pad(XdpImplExperimentalCertificate1* object,
		GDBusMethodInvocation* invocation, const char* handle, const char* path,
		const char* app_id, const char* parent, GVariant* view, gpointer data)
{
	return pin_call(data, invocation, handle, path, parent, view, PENDING_PAD);
}
static gboolean confirm_final_try(XdpImplExperimentalCertificate1* object,
		GDBusMethodInvocation* invocation, const char* handle, const char* path,
		GVariant* view, gpointer data)
{
	return pin_call(data, invocation, handle, path, "", view, PENDING_CONFIRM);
}

static void reply_free(Reply* reply)
{
	xcc_secret_free(reply->secret);
	g_free(reply->reason);
	g_free(reply);
}
static gboolean deliver_replies(gpointer data)
{
	CertificateGtkImpl* impl = data;
	Reply* reply;

	impl->reply_source = 0;
	resolve_owner(impl);
	while ((reply = g_queue_pop_head(&impl->replies)) != NULL)
	{
		Dialog* dialog = lookup_id(impl, reply->id);
		if (dialog != NULL && reply->kind == REPLY_CHOOSE && dialog->kind == PENDING_CHOOSE &&
			reply->revision == dialog->view->view.revision)
		{
			for (gsize i = 0; i < dialog->view->view.n_candidates; i++)
				if (dialog->view->candidates[i].id == reply->candidate && reply->candidate != 0)
				{
					GVariantBuilder results;
					g_variant_builder_init(&results, G_VARIANT_TYPE_VARDICT);
					g_variant_builder_add(&results, "{sv}", "candidate_id",
										  g_variant_new_uint64(reply->candidate));
					g_variant_builder_add(&results, "{sv}", "revision",
										  g_variant_new_uint64(reply->revision));
					clear_request(dialog);
					dialog->kind = PENDING_NONE;
					g_dbus_method_invocation_return_value(
						dialog->pending,
						g_variant_new("(u@a{sv})", 0u, g_variant_builder_end(&results)));
					g_clear_object(&dialog->pending);
					break;
				}
		}
		else if (dialog != NULL && reply->kind == REPLY_CANCEL)
		{
			if (dialog->pin != NULL && dialog->pending == NULL && reply->reason == NULL &&
				impl->owner != NULL && g_strcmp0(dialog->owner, impl->owner) == 0)
				g_dbus_connection_emit_signal(impl->connection, dialog->owner,
					CERTIFICATE_IMPL_OBJECT_PATH, CERTIFICATE_IMPL_INTERFACE, "DialogDismissed",
					g_variant_new("(o)", dialog->path), NULL);
			finish(dialog, reply->reason != NULL ? 2 : 1, reply->reason);
			g_hash_table_remove(impl->dialogs, dialog->path);
		}
		else if (dialog != NULL && dialog->pin != NULL && dialog->pending != NULL &&
			reply->serial == dialog->serial && !certificate_pin_prompt_finished(dialog->pin))
		{
			if (reply->kind == REPLY_READY)
			{
				if (dialog->kind == PENDING_PAD)
					finish(dialog, 0, NULL);
				else
					show_warning(dialog);
			}
			else if (reply->kind == REPLY_CONFIRM && dialog->kind == PENDING_CONFIRM &&
				dialog->warning_shown)
			{
				certificate_gtk_pin_busy(dialog->pin, TRUE);
				finish(dialog, 0, NULL);
			}
			else if (reply->kind == REPLY_PIN && dialog->kind == PENDING_PIN)
			{
				int fd = certificate_pin_fd_new(g_steal_pointer(&reply->secret));
				g_autoptr(GUnixFDList) fds = g_unix_fd_list_new();
				if (fd < 0 || g_unix_fd_list_append(fds, fd, NULL) != 0)
				{
					finish(dialog, 2, "pin_transport");
					certificate_gtk_pin_busy(dialog->pin, FALSE);
				}
				else
				{
					GVariantBuilder results;
					g_variant_builder_init(&results, G_VARIANT_TYPE_VARDICT);
					g_variant_builder_add(&results, "{sv}", "pin", g_variant_new_handle(0));
					clear_request(dialog);
					dialog->kind = PENDING_NONE;
					certificate_gtk_pin_end(dialog->pin);
					g_dbus_method_invocation_return_value_with_unix_fd_list(dialog->pending,
						g_variant_new("(u@a{sv})", 0u, g_variant_builder_end(&results)), fds);
					g_clear_object(&dialog->pending);
				}
				if (fd >= 0)
					close(fd);
			}
		}
		reply_free(reply);
	}
	return G_SOURCE_REMOVE;
}

static void enqueue(CertificateGtkImpl* impl, Reply* reply)
{
	if (impl == NULL || impl->stopping)
	{
		reply_free(reply);
		return;
	}
	g_queue_push_tail(&impl->replies, reply);
	/* Providers may reply inline; never destroy their window during a callback. */
	if (impl->reply_source == 0)
		impl->reply_source = g_idle_add(deliver_replies, impl);
}
void certificate_gtk_impl_choose(CertificateGtkImpl* impl, XccUiId id, guint64 revision,
								 guint64 candidate)
{
	Reply* reply = g_new0(Reply, 1);
	*reply = (Reply){.id = id, .revision = revision, .candidate = candidate, .kind = REPLY_CHOOSE};
	enqueue(impl, reply);
}
void certificate_gtk_impl_cancel(CertificateGtkImpl* impl, XccUiId id, const char* reason)
{
	Dialog* dialog = impl != NULL ? lookup_id(impl, id) : NULL;
	if (dialog != NULL && dialog->pin != NULL)
		drop_replies(impl, id);
	Reply* reply = g_new0(Reply, 1);
	*reply = (Reply){.id = id, .reason = g_strdup(reason)};
	enqueue(impl, reply);
}

void certificate_gtk_impl_pin_ready(CertificateGtkImpl* impl, XccUiId id, guint64 serial)
{
	Reply* reply = g_new0(Reply, 1);
	*reply = (Reply){.id = id, .serial = serial, .kind = REPLY_READY};
	enqueue(impl, reply);
}
void certificate_gtk_impl_pin_submit(CertificateGtkImpl* impl, XccUiId id, guint64 serial,
		XccSecret* secret)
{
	Reply* reply = g_new0(Reply, 1);
	*reply = (Reply){.id = id, .serial = serial, .kind = REPLY_PIN, .secret = secret};
	enqueue(impl, reply);
}
void certificate_gtk_impl_pin_confirm(CertificateGtkImpl* impl, XccUiId id, guint64 serial)
{
	Reply* reply = g_new0(Reply, 1);
	*reply = (Reply){.id = id, .serial = serial, .kind = REPLY_CONFIRM};
	enqueue(impl, reply);
}

CertificateGtkImpl* certificate_gtk_impl_new(GDBusConnection* connection, GError** error)
{
	CertificateGtkImpl* impl = g_new0(CertificateGtkImpl, 1);

	impl->connection = g_object_ref(connection);
	impl->dialogs = g_hash_table_new_full(g_str_hash, g_str_equal, NULL, dialog_free);
	impl->skeleton = xdp_impl_experimental_certificate1_skeleton_new();
	xdp_impl_experimental_certificate1_set_version(impl->skeleton,
												   CERTIFICATE_GTK_INTERFACE_VERSION);
	g_signal_connect(impl->skeleton, "handle-choose-certificate", G_CALLBACK(choose_certificate),
					 impl);
	g_signal_connect(impl->skeleton, "handle-update-chooser", G_CALLBACK(update_dialog), impl);
	g_signal_connect(impl->skeleton, "handle-update-dialog", G_CALLBACK(update_dialog), impl);
	g_signal_connect(impl->skeleton, "handle-close-dialog", G_CALLBACK(close_dialog), impl);
	g_signal_connect(impl->skeleton, "handle-get-capabilities", G_CALLBACK(capabilities), impl);
	g_signal_connect(impl->skeleton, "handle-request-pin", G_CALLBACK(request_pin), impl);
	g_signal_connect(impl->skeleton, "handle-show-pin-pad", G_CALLBACK(show_pin_pad), impl);
	g_signal_connect(impl->skeleton, "handle-confirm-final-try", G_CALLBACK(confirm_final_try),
					 impl);
	if (!g_dbus_interface_skeleton_export(G_DBUS_INTERFACE_SKELETON(impl->skeleton), connection,
										  CERTIFICATE_IMPL_OBJECT_PATH, error))
	{
		certificate_gtk_impl_free(impl);
		return NULL;
	}
	impl->watch = g_bus_watch_name_on_connection(connection, CERTIFICATE_FRONTEND_BUS_NAME,
												 G_BUS_NAME_WATCHER_FLAGS_NONE, frontend_appeared,
												 frontend_vanished, impl, NULL);
	certificate_gtk_provider_attach(impl);
	return impl;
}

void certificate_gtk_impl_free(CertificateGtkImpl* impl)
{
	if (impl == NULL)
		return;
	impl->stopping = TRUE;
	certificate_gtk_provider_attach(NULL);
	if (impl->watch != 0)
		g_bus_unwatch_name(impl->watch);
	if (impl->reply_source != 0)
		g_source_remove(impl->reply_source);
	g_queue_clear_full(&impl->replies, (GDestroyNotify)reply_free);
	set_owner(impl, NULL);
	g_hash_table_unref(impl->dialogs);
	if (g_dbus_interface_skeleton_get_connection(G_DBUS_INTERFACE_SKELETON(impl->skeleton)) != NULL)
		g_dbus_interface_skeleton_unexport(G_DBUS_INTERFACE_SKELETON(impl->skeleton));
	g_object_unref(impl->skeleton);
	g_object_unref(impl->connection);
	g_free(impl->owner);
	g_free(impl);
}
