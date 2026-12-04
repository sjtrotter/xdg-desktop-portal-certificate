#!/bin/bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# SPDX-FileCopyrightText: 2026 Stephen J. Trotter <stephen.j.trotter@gmail.com>
# Drive the handler path under Xvfb: the frontend calls this service's handler
# interface and the GTK dialog impl. Needs a frontend built with the handler path.
#   handler-smoke.sh                    choose, type the PIN, sign
#   handler-smoke.sh --wrong-pin        an incorrect PIN first, then the right one
#   handler-smoke.sh --cancel-chooser   cancel in the chooser
#   handler-smoke.sh --cancel-pin       cancel in the PIN window
#   handler-smoke.sh -- --key-algorithm EC   options after -- go to certificate-e2e.py

set -u

here() { cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd; }
REPO="$(here)"

XDP_BUILD="${XDP_BUILD:-$REPO/../xdg-desktop-portal/build}"
XDP_ENV="${XDP_ENV:-$REPO/.xdp-env}"
BUILD="${BUILD:-$REPO/build}"
SOFTHSM_DIR="${SOFTHSM_DIR:-${TMPDIR:-/tmp}/xdp-certificate-softhsm}"
XVFB="${XVFB:-$(command -v Xvfb || true)}"
XDOTOOL="${XDOTOOL:-$(command -v xdotool || true)}"
PIN="${PIN:-123456}"
SCREEN="${SCREEN:-:78}"
CHOOSER_TITLE="Use a Certificate"
PIN_TITLE="Unlock Security Token"

die() {
	echo "${0##*/}: $*" >&2
	exit 40
}

# shellcheck source=tools/lib.sh
. "$REPO/tools/lib.sh"

if [ -n "${LOGDIR:-}" ]; then
	fixture_make "$LOGDIR" handler-smoke
else
	LOGDIR="$(fixture_mktemp xdp-certificate-handler-smoke handler-smoke)"
fi

[ -n "$XVFB" ] || die "Xvfb not found; set \$XVFB"
[ -n "$XDOTOOL" ] || die "xdotool not found; set \$XDOTOOL"
fixture_check "$SOFTHSM_DIR" softhsm
[ -f "$SOFTHSM_DIR/module-path" ] || die "no SoftHSM fixture; run tools/softhsm-fixture.sh"
[ -x "$XDP_BUILD/desktop-portal/xdg-desktop-portal" ] || die "no frontend; set XDP_BUILD"
for binary in xdg-desktop-portal-certificate xdg-desktop-portal-certificate-gtk; do
	[ -x "$BUILD/src/$binary" ] || die "no $BUILD/src/$binary; build this repository first"
done

MODE=sign
while [ $# -gt 0 ]; do
	case "$1" in
	--wrong-pin) MODE=wrong-pin ;;
	--cancel-chooser) MODE=cancel-chooser ;;
	--cancel-pin) MODE=cancel-pin ;;
	--) shift; break ;;
	*) die "unknown option $1" ;;
	esac
	shift
done

# shellcheck disable=SC1090
[ -f "$XDP_ENV" ] && . "$XDP_ENV"

# Only the dialog impl is configured; the frontend finds the handler by its fixed name.
mkdir -p "$LOGDIR/portals"
cat >"$LOGDIR/portals/certificate-gtk.portal" <<'EOF'
[portal]
DBusName=org.freedesktop.impl.portal.desktop.certificate.gtk
Interfaces=org.freedesktop.impl.portal.experimental.Certificate1;
EOF
cat >"$LOGDIR/portals/portals.conf" <<'EOF'
[preferred]
default=none;
org.freedesktop.impl.portal.experimental.Certificate1=certificate-gtk;
EOF

"$XVFB" "$SCREEN" -screen 0 1280x1024x24 -nolisten tcp >"$LOGDIR/xvfb.log" 2>&1 &
XVFB_PID=$!
sleep 2
trap 'kill "$XVFB_PID" 2>/dev/null; wait "$XVFB_PID" 2>/dev/null' EXIT

export DISPLAY="$SCREEN" GDK_BACKEND=x11 GTK_A11Y=none
unset WAYLAND_DISPLAY
export SOFTHSM2_CONF="$SOFTHSM_DIR/softhsm2.conf"
export XDG_DESKTOP_PORTAL_DIR="$LOGDIR/portals" XDG_CURRENT_DESKTOP=dev
MODULE="$(cat "$SOFTHSM_DIR/module-path")"

inner() {
	trap 'kill ${MON:+"$MON"} ${IMPL:+"$IMPL"} ${SVC:+"$SVC"} ${PERM:+"$PERM"} ${FE:+"$FE"} ${E2E:+"$E2E"} 2>/dev/null' EXIT

	dbus-monitor --session >"$LOGDIR/monitor.log" 2>&1 &
	MON=$!
	"$BUILD/src/xdg-desktop-portal-certificate-gtk" --verbose >"$LOGDIR/impl.log" 2>&1 &
	IMPL=$!
	xdp_wait_for_name org.freedesktop.impl.portal.desktop.certificate.gtk "$IMPL" || {
		echo "handler-smoke: the dialog impl never took its bus name"
		tail -20 "$LOGDIR/impl.log"
		return 40
	}
	"$BUILD/src/xdg-desktop-portal-certificate" --verbose --module "$MODULE" \
		--allow-software-tokens >"$LOGDIR/service.log" 2>&1 &
	SVC=$!
	xdp_wait_for_name org.freedesktop.impl.portal.desktop.certificate "$SVC" || {
		echo "handler-smoke: the card service never took its bus name"
		tail -20 "$LOGDIR/service.log"
		return 40
	}
	"$XDP_BUILD/document-portal/xdg-permission-store" >"$LOGDIR/permission-store.log" 2>&1 &
	PERM=$!
	XDG_DESKTOP_PORTAL_ENABLE_EXPERIMENTAL="$(xdp_experimental_portals Certificate1)" \
		"$XDP_BUILD/desktop-portal/xdg-desktop-portal" -v >"$LOGDIR/frontend.log" 2>&1 &
	FE=$!
	xdp_wait_for_name org.freedesktop.portal.Desktop "$FE" || {
		echo "handler-smoke: the frontend never took org.freedesktop.portal.Desktop"
		tail -20 "$LOGDIR/frontend.log"
		return 40
	}

	local expect=()
	case "$MODE" in
	cancel-chooser) expect=(--expect-user-cancelled chooser) ;;
	cancel-pin) expect=(--expect-user-cancelled pin) ;;
	esac
	python3 "$REPO/tools/certificate-e2e.py" --timeout 45000 "${expect[@]}" "$@" \
		>"$LOGDIR/e2e.log" 2>&1 &
	E2E=$!

	drive() {
		local title="$1" wid=""
		shift
		for _ in $(seq 1 40); do
			wid="$("$XDOTOOL" search --onlyvisible --name "$title" 2>/dev/null | tail -1)"
			[ -n "$wid" ] && break
			sleep 0.5
		done
		[ -n "$wid" ] || {
			echo "handler-smoke: no window titled '$title'"
			return 1
		}
		echo "handler-smoke: driving '$title'"
		# Without a window manager, set focus directly before XTEST input.
		"$XDOTOOL" windowfocus "$wid" 2>/dev/null
		sleep 1
		for key in "$@"; do
			case "$key" in
			# Send PIN input through stdin to keep it out of /proc/*/cmdline.
			type:) printf '%s' "$PIN" | "$XDOTOOL" type --delay 60 --file - ;;
			type:*) printf '%s' "${key#type:}" | "$XDOTOOL" type --delay 60 --file - ;;
			*) "$XDOTOOL" key "$key" ;;
			esac
			sleep 0.8
		done
	}

	case "$MODE" in
	cancel-chooser) drive "$CHOOSER_TITLE" Escape ;;
	cancel-pin)
		drive "$CHOOSER_TITLE" Down Return
		drive "$PIN_TITLE" Escape
		;;
	wrong-pin)
		drive "$CHOOSER_TITLE" Down Return
		# The second round must reuse the same window.
		drive "$PIN_TITLE" "type:000000" Return
		sleep 2
		drive "$PIN_TITLE" "type:" Return
		;;
	*)
		drive "$CHOOSER_TITLE" Down Return
		drive "$PIN_TITLE" "type:" Return
		;;
	esac

	wait "$E2E"
	local rc=$?
	sleep 1
	for title in "$CHOOSER_TITLE" "$PIN_TITLE"; do
		if "$XDOTOOL" search --onlyvisible --name "$title" >/dev/null 2>&1; then
			echo "handler-smoke: '$title' is still open after the operation ended"
			rc=1
		fi
	done
	return "$rc"
}

# Pass the PIN through the environment to keep it out of the public command line.
export PIN LOGDIR REPO XDP_BUILD BUILD MODULE XDOTOOL MODE CHOOSER_TITLE PIN_TITLE
dbus-run-session -- bash -c "$(declare -f xdp_experimental_portals); $(declare -f xdp_wait_for_name); $(declare -f inner); inner \"\$@\"" -- "$@"
rc=$?

echo
sed -n '/^GetCapabilities/,$p' "$LOGDIR/e2e.log"
echo
echo "handler-smoke: $MODE: certificate-e2e.py exited $rc; logs in $LOGDIR"
exit "$rc"
