#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Private-bus GTK impl driver; use --smoke under Xvfb for an update/close round."""
import argparse
import fcntl
import mmap
import os
from pathlib import Path
import subprocess
import stat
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


def pin_sample(pad=False, retry=False, final_try=False):
    return {
        "token_label": GLib.Variant("s", "Example token"),
        "reader": GLib.Variant("s", "Example reader"),
        "caller_display": GLib.Variant("s", "Certificate impl driver"),
        "purpose_display": GLib.Variant("s", "Sign data"),
        "protected_path": GLib.Variant("b", pad),
        "final_try": GLib.Variant("b", final_try),
        "busy": GLib.Variant("b", False),
        "status_code": GLib.Variant("u", 1 if retry else 0),
        "status": GLib.Variant("s", "That PIN was not accepted. Try again." if retry else ""),
        "warning_id": GLib.Variant("t", 1),
        "code": GLib.Variant("u", 0),
        "message": GLib.Variant("s", "Token will lock if this last attempt fails. Continue to enter the PIN on the reader, or Cancel."),
    }


def describe_pin(fd, print_pin):
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or not 1 <= info.st_size <= 511:
        raise RuntimeError("Invalid PIN fd type or size")
    target = os.readlink(f"/proc/self/fd/{fd}")
    kind = "secretmem" if "secretmem" in target else "memfd"
    try:
        seals = fcntl.fcntl(fd, fcntl.F_GET_SEALS)
        names = [name for name in ("SHRINK", "GROW", "SEAL", "WRITE")
                 if seals & getattr(fcntl, "F_SEAL_" + name)]
        seal_text = "|".join(names) or "none"
    except OSError:
        if kind != "secretmem":
            raise
        seal_text = "not applicable"
    print(f"PIN fd size={info.st_size} type={kind} seals={seal_text}", flush=True)
    if print_pin:
        if kind == "secretmem":
            with mmap.mmap(fd, info.st_size, flags=mmap.MAP_SHARED, prot=mmap.PROT_READ) as view:
                print("PIN:", view[:].decode("utf-8"), flush=True)
        else:
            print("PIN:", os.pread(fd, info.st_size, 0).decode("utf-8"), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--impl", type=Path, default=Path(__file__).resolve().parents[1] / "build/src/xdg-desktop-portal-certificate-gtk")
    parser.add_argument("--activate", action="store_true", help="Use the installed D-Bus activation service")
    parser.add_argument("--expired", action="store_true")
    parser.add_argument("--fallback-subject", action="store_true")
    parser.add_argument("--update-after", type=int, default=0, metavar="MS")
    parser.add_argument("--close-after", type=int, default=0, metavar="MS")
    parser.add_argument("--smoke", action="store_true", help="Update and close automatically; require cancellation")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--pin", action="store_true", help="Typed PIN and retry rounds")
    modes.add_argument("--pin-pad", action="store_true", help="Reader notice until dismissal or Enter")
    modes.add_argument("--final-try", action="store_true", help="Reader notice followed by confirmation")
    parser.add_argument("--print-pin", action="store_true", help="Explicitly print returned PIN bytes")
    args = parser.parse_args()
    if args.print_pin and not args.pin:
        parser.error("--print-pin requires --pin")
    if args.smoke and (args.pin_pad or args.final_try):
        parser.error("--smoke supports chooser or --pin")
    if args.pin and args.smoke and not os.environ.get("XDOTOOL"):
        parser.error("--pin --smoke requires XDOTOOL")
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
            process = subprocess.Popen([str(args.impl), "--verbose"] +
                                       (["--pin-prompt=gtk"] if args.smoke else []))
        loop = GLib.MainLoop()
        answer = {}
        rounds = [0]
        sources = []
        started = [False]

        def call(method, parameters):
            return connection.call_sync(NAME, PATH, IFACE, method, parameters, None,
                                        Gio.DBusCallFlags.NONE, 5000, None)

        def request_pin(retry=False):
            connection.call_with_unix_fd_list(
                NAME, PATH, IFACE, "RequestPin",
                GLib.Variant("(oossa{sv})", (HANDLE, DIALOG, "org.example.ImplDriver", "", pin_sample(retry=retry))),
                None, Gio.DBusCallFlags.NONE, 300000, None, None, pin_finished, None)
            if args.smoke:
                sources.append(GLib.timeout_add(400, type_pin))

        def type_pin():
            try:
                tool = os.environ["XDOTOOL"]
                found = subprocess.run([tool, "search", "--onlyvisible", "--name", "^Unlock Security Token$"],
                                       text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=2)
                if not found.stdout.strip():
                    return GLib.SOURCE_CONTINUE
                window = found.stdout.strip().splitlines()[-1]
                subprocess.run([tool, "windowfocus", "--sync", window], check=True, timeout=2)
                subprocess.run([tool, "type", "--clearmodifiers", "--delay", "60", "1234"], check=True, timeout=3)
                subprocess.run([tool, "key", "Return"], check=True, timeout=2)
            except (OSError, subprocess.SubprocessError) as error:
                answer["error"] = str(error)
                loop.quit()
            return GLib.SOURCE_REMOVE

        def ready(_connection, _name, _owner):
            if started[0]:
                return
            started[0] = True
            if args.pin:
                request_pin()
                return
            method = "ShowPinPad" if args.pin_pad or args.final_try else "ChooseCertificate"
            view = pin_sample(pad=True, final_try=args.final_try) if method == "ShowPinPad" else sample(1, args.expired, args.fallback_subject)
            connection.call(NAME, PATH, IFACE, method,
                            GLib.Variant("(oossa{sv})", (HANDLE, DIALOG, "org.example.ImplDriver", "", view)),
                            None, Gio.DBusCallFlags.NONE, 300000, None, finished, method)
            if args.update_after or (args.smoke and not args.pin):
                sources.append(GLib.timeout_add(args.update_after or 500, update))
            if args.close_after or (args.smoke and not args.pin):
                sources.append(GLib.timeout_add(args.close_after or 1200, close))

        def pin_finished(conn, result, _data):
            try:
                response, fds = conn.call_with_unix_fd_list_finish(result)
                code, results = response.unpack()
                answer["response"] = code
                if code != 0:
                    print(response.print_(True), flush=True)
                    loop.quit()
                    return
                if fds is None or fds.get_length() != 1 or results.get("pin") != 0:
                    raise RuntimeError("RequestPin must return one fd at index 0")
                fd = fds.get(0)
                try:
                    describe_pin(fd, args.print_pin)
                finally:
                    os.close(fd)
                # Drop the reply's owned fd before starting another round.
                del fds
                rounds[0] += 1
                if rounds[0] == 1:
                    request_pin(retry=True)
                else:
                    close()
                    loop.quit()
            except (GLib.Error, RuntimeError, OSError, UnicodeError) as error:
                answer["error"] = str(error)
                loop.quit()

        def finished(conn, result, method):
            try:
                response = conn.call_finish(result)
                print(f"{method}: {response.print_(True)}", flush=True)
                answer["response"] = response.unpack()[0]
                if method == "ShowPinPad" and answer["response"] == 0:
                    if args.final_try:
                        connection.call(NAME, PATH, IFACE, "ConfirmFinalTry",
                                        GLib.Variant("(ooa{sv})", (HANDLE, DIALOG, pin_sample(pad=True, final_try=True))),
                                        None, Gio.DBusCallFlags.NONE, 300000, None, finished, "ConfirmFinalTry")
                    else:
                        print("Press Enter or dismiss the reader window to close.", flush=True)
                        sources.append(GLib.io_add_watch(sys.stdin, GLib.IO_IN | GLib.IO_HUP, terminal))
                    return
            except GLib.Error as error:
                answer["error"] = error.message
            loop.quit()

        def terminal(_source, _condition):
            close()
            loop.quit()
            return GLib.SOURCE_REMOVE

        def dismissed(_connection, _sender, _path, _iface, _signal, parameters):
            if parameters.unpack()[0] == DIALOG:
                print("DialogDismissed", flush=True)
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

        subscription = connection.signal_subscribe(NAME, IFACE, "DialogDismissed", PATH, None,
                                                    Gio.DBusSignalFlags.NONE, dismissed)
        watch = Gio.bus_watch_name_on_connection(connection, NAME, Gio.BusNameWatcherFlags.AUTO_START,
                                                 ready, None)
        timer[0] = GLib.timeout_add_seconds(15 if args.smoke else 310, timeout)
        loop.run()
        if timer[0]:
            GLib.source_remove(timer[0])
        Gio.bus_unwatch_name(watch)
        connection.signal_unsubscribe(subscription)
        for source in sources:
            if GLib.MainContext.default().find_source_by_id(source) is not None:
                GLib.source_remove(source)
        call("CloseDialog", GLib.Variant("(o)", (DIALOG,)))
        if "error" in answer:
            raise RuntimeError(answer["error"])
        if args.smoke:
            expected = 0 if args.pin else 1
            if answer.get("response") != expected or (args.pin and rounds[0] != 2):
                raise RuntimeError(f"Unexpected smoke response: {answer}, rounds={rounds[0]}")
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
