#!/bin/bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# SPDX-FileCopyrightText: 2026 Stephen J. Trotter <stephen.j.trotter@gmail.com>
# Build libdex, the frontend fork and this repository from scratch, then run
# this repository's suite, the frontend's Certificate suites, and both
# private-bus smokes (legacy impl path and handler path). CI runs this in a
# Fedora container; run it the same way locally:
#   podman run --rm -v "$PWD:/src:Z" -w /src fedora:44 tools/ci-integration.sh --install-deps

set -euo pipefail

here() { cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd; }
REPO="$(here)"

WORK="${WORK:-$REPO/_ci}"
PREFIX="$WORK/prefix"
FRONTEND_URL="${FRONTEND_URL:-https://github.com/sjtrotter/xdg-desktop-portal.git}"
FRONTEND_REF="${FRONTEND_REF:-rework/frontend-handler}"
LIBDEX_URL="${LIBDEX_URL:-https://gitlab.gnome.org/GNOME/libdex.git}"
# The frontend needs libdex >= 1.2 with gdbus support; Fedora 44 ships 1.1.
LIBDEX_REF="${LIBDEX_REF:-dbd3b455702f1e72ec9e28fad25c2e11363443cb}"
JOBS="${JOBS:-4}"

step() { printf '\n==== %s\n' "$*"; }

install_deps() {
	dnf install -y -q git meson ninja-build gcc gcc-c++ pkgconf-pkg-config util-linux shadow-utils \
		glib2-devel gtk4-devel libadwaita-devel p11-kit-devel gnutls-devel gcr-devel \
		json-glib-devel fuse3-devel gdk-pixbuf2-devel gstreamer1-plugins-base-devel \
		pipewire-devel wireplumber-devel dbus-devel systemd-devel libgudev-devel umockdev-devel \
		gstreamer1 gstreamer1-plugins-good umockdev \
		python3-gobject python3-cryptography python3-dbus python3-dbusmock python3-pytest \
		python3-pytest-xdist \
		dbus-daemon softhsm gnutls-utils opensc openssl xorg-x11-server-Xvfb xdotool
}

fetch() {
	local url="$1" ref="$2" dir="$3"

	if [ ! -d "$dir/.git" ]; then
		git init -q "$dir"
		git -C "$dir" remote add origin "$url"
	fi
	for attempt in 1 2 3; do
		git -C "$dir" fetch -q --depth 1 origin "$ref" && break
		[ "$attempt" = 3 ] && return 1
		sleep 10
	done
	git -C "$dir" checkout -q --detach FETCH_HEAD
	echo "$dir: $(git -C "$dir" rev-parse HEAD)"
}

if [ "${1:-}" = --install-deps ]; then
	step "install dependencies"
	install_deps
	shift
fi

# test-module-portal's per-user p11-kit configuration case fails as root;
# build and test as an ordinary user.
if [ "$(id -u)" = 0 ]; then
	id ci >/dev/null 2>&1 || useradd -m ci
	chown -R ci: "$REPO"
	exec runuser -u ci -- env FRONTEND_URL="$FRONTEND_URL" FRONTEND_REF="$FRONTEND_REF" \
		LIBDEX_URL="$LIBDEX_URL" LIBDEX_REF="$LIBDEX_REF" JOBS="$JOBS" WORK="$WORK" \
		XDP_TEST_IN_CI="${XDP_TEST_IN_CI:-}" "$REPO/tools/ci-integration.sh" "$@"
fi

mkdir -p "$WORK"
export PKG_CONFIG_PATH="$PREFIX/lib64/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
export LD_LIBRARY_PATH="$PREFIX/lib64${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

step "libdex $LIBDEX_REF"
fetch "$LIBDEX_URL" "$LIBDEX_REF" "$WORK/libdex"
[ -f "$WORK/libdex/build/build.ninja" ] ||
	meson setup --wipe "$WORK/libdex/build" "$WORK/libdex" --prefix="$PREFIX" -Dgdbus=enabled \
		-Dintrospection=disabled -Ddocs=false -Dexamples=false -Dtests=false -Dvapi=false
# Install every run so a changed LIBDEX_REF replaces the previous install.
meson install -C "$WORK/libdex/build"

step "frontend $FRONTEND_REF"
fetch "$FRONTEND_URL" "$FRONTEND_REF" "$WORK/xdg-desktop-portal"
[ -f "$WORK/xdg-desktop-portal/build/build.ninja" ] ||
	meson setup --wipe "$WORK/xdg-desktop-portal/build" "$WORK/xdg-desktop-portal" \
		-Dgeoclue=disabled -Ddocumentation=disabled -Dman-pages=disabled \
		-Dsandboxed-image-validation=disabled -Dsandboxed-sound-validation=disabled \
		-Dtests=enabled
ninja -C "$WORK/xdg-desktop-portal/build" -j"$JOBS"

step "this repository"
[ -f "$REPO/build/build.ninja" ] || meson setup --wipe "$REPO/build" "$REPO"
ninja -C "$REPO/build" -j"$JOBS"

rc=0
run() {
	step "$*"
	"$@" || { echo "FAILED: $*"; rc=1; }
}

run meson test -C "$REPO/build" --print-errorlogs
run meson test -C "$WORK/xdg-desktop-portal/build" --print-errorlogs \
	integration/certificate integration/certificate_handler integration/certificate_handler_pin

export XDP_BUILD="$WORK/xdg-desktop-portal/build" XDP_ENV=/dev/null
run "$REPO/tools/softhsm-fixture.sh"
run "$REPO/tools/ui-smoke.sh"
run "$REPO/tools/ui-smoke.sh" --key-algorithm EC
run "$REPO/tools/handler-smoke.sh"
run "$REPO/tools/handler-smoke.sh" -- --key-algorithm EC
run "$REPO/tools/handler-smoke.sh" --wrong-pin
run "$REPO/tools/handler-smoke.sh" --cancel-chooser
run "$REPO/tools/handler-smoke.sh" --cancel-pin

step "result"
[ "$rc" = 0 ] && echo "all passed" || echo "failures above"
exit "$rc"
