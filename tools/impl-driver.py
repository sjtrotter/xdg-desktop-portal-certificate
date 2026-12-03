#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Private-bus GTK impl driver; use --smoke under Xvfb for an update/close round."""
import argparse
import os
from pathlib import Path
import subprocess
import sys

import gi

gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib

NAME = "org.freedesktop.impl.portal.desktop.certificate.gtk"
FRONTEND = "org.freedesktop.portal.Desktop"
PATH = "/org/freedesktop/portal/desktop"
IFACE = "org.freedesktop.impl.portal.experimental.Certificate1"
DIALOG = PATH + "/dialog/driver"
HANDLE = PATH + "/request/driver"


def sample(revision, expired, fallback):
    def variant(signature, value):
        return GLib.Variant(signature, value)

    rows = []
    for index in range(2):
        rows.append({
            "id": variant("t", index + 1),
            "subject": variant("s", "Unnamed certificate" if fallback and index else f"Example {index + 1}"),
            "issuer": variant("s", "Example issuer"),
            "token": variant("s", "Example token"),
            "reader": variant("s", "Example reader"),
            "detail": variant("s", "EXPIRED on 01/01/2020" if expired and index else "Valid until 01/01/2030"),
            "invalid": variant("b", bool(expired and index)),
            "validity": variant("u", 1 if expired and index else 0),
            "display_flags": variant("u", 1 if fallback and index else 0),
        })
    return {
        "revision": variant("t", revision), "candidates": variant("aa{sv}", rows),
        "caller_name": variant("s", "Certificate impl driver"),
        "app_id": variant("s", "org.example.ImplDriver"),
        "identity_level": variant("u", 1),
        "identity_detail": variant("s", "Unsandboxed application. Its identity has not been verified."),
        "purpose_text": variant("s", "wants to use a certificate on your security token to sign data."),
        "purpose_detail": variant("s", "The application cannot read the private key."),
        "duration": variant("s", "5 minutes"), "operation_scope": variant("s", "It allows signing only."),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--impl", type=Path, default=Path(__file__).resolve().parents[1] / "build/src/xdg-desktop-portal-certificate-gtk")
    parser.add_argument("--activate", action="store_true", help="Use the installed D-Bus activation service")
    parser.add_argument("--expired", action="store_true")
    parser.add_argument("--fallback-subject", action="store_true")
    parser.add_argument("--update-after", type=int, default=0, metavar="MS")
    parser.add_argument("--close-after", type=int, default=0, metavar="MS")
    parser.add_argument("--smoke", action="store_true", help="Update and close automatically; require cancellation")
    args = parser.parse_args()
    # GTestDBus clears DISPLAY; restore it for the child impl.
    display = {key: os.environ[key] for key in ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY") if key in os.environ}
    bus = Gio.TestDBus.new(Gio.TestDBusFlags.NONE)
    if args.activate:
        for directory in GLib.get_system_data_dirs():
            bus.add_service_dir(str(Path(directory) / "dbus-1/services"))
    bus.up()
    os.environ.update(display)
    process = None
    connection = None
    try:
        connection = Gio.DBusConnection.new_for_address_sync(
            bus.get_bus_address(), Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT |
            Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION, None, None)
        owned = connection.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                                     "RequestName", GLib.Variant("(su)", (FRONTEND, 1)),
                                     None, Gio.DBusCallFlags.NONE, 5000, None)
        if owned.unpack()[0] != 1:
            raise RuntimeError("Could not own the frontend name")
        if not args.activate:
            process = subprocess.Popen([str(args.impl), "--verbose"])
        loop = GLib.MainLoop()
        answer = {}

        def call(method, parameters):
            return connection.call_sync(NAME, PATH, IFACE, method, parameters, None,
                                        Gio.DBusCallFlags.NONE, 5000, None)

        def ready(_connection, _name, _owner):
            connection.call(NAME, PATH, IFACE, "ChooseCertificate",
                            GLib.Variant("(oossa{sv})", (HANDLE, DIALOG, "org.example.ImplDriver", "",
                                         sample(1, args.expired, args.fallback_subject))),
                            None, Gio.DBusCallFlags.NONE, 300000, None, finished, None)
            if args.update_after or args.smoke:
                GLib.timeout_add(args.update_after or 500, update)
            if args.close_after or args.smoke:
                GLib.timeout_add(args.close_after or 1200, close)

        def finished(conn, result, _data):
            try:
                response = conn.call_finish(result)
                print(response.print_(True), flush=True)
                answer["response"] = response.unpack()[0]
            except GLib.Error as error:
                answer["error"] = error.message
            loop.quit()

        def update():
            call("UpdateChooser", GLib.Variant("(oa{sv})", (DIALOG, sample(2, True, args.fallback_subject))))
            print("UpdateChooser revision=2", flush=True)
            return GLib.SOURCE_REMOVE

        def close():
            call("CloseDialog", GLib.Variant("(o)", (DIALOG,)))
            return GLib.SOURCE_REMOVE

        timer = [0]

        def timeout():
            timer[0] = 0
            answer["error"] = "Timed out waiting for the GTK impl"
            loop.quit()
            return GLib.SOURCE_REMOVE

        watch = Gio.bus_watch_name_on_connection(connection, NAME, Gio.BusNameWatcherFlags.AUTO_START,
                                                 ready, None)
        timer[0] = GLib.timeout_add_seconds(15 if args.smoke else 310, timeout)
        loop.run()
        if timer[0]:
            GLib.source_remove(timer[0])
        Gio.bus_unwatch_name(watch)
        call("CloseDialog", GLib.Variant("(o)", (DIALOG,)))
        if "error" in answer:
            raise RuntimeError(answer["error"])
        if args.smoke and answer.get("response") != 1:
            raise RuntimeError(f"Smoke expected cancellation, got {answer}")
    finally:
        if process is not None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        if connection is not None:
            connection.close_sync(None)
        bus.down()
    # A sanitizer report at exit makes the impl exit nonzero.
    if process is not None and process.returncode != 0:
        raise RuntimeError(f"Impl exited with status {process.returncode}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (GLib.Error, RuntimeError) as error:
        print(error, file=sys.stderr)
        sys.exit(1)
