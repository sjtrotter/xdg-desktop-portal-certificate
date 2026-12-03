#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Inspect the installed dialog impl without starting GTK or middleware."""
import argparse
from pathlib import Path
import re
import subprocess
import tempfile

parser = argparse.ArgumentParser()
parser.add_argument('build', type=Path)
args = parser.parse_args()
with tempfile.TemporaryDirectory(prefix='certificate-gtk-install-') as directory:
    subprocess.run(['meson', 'install', '-C', str(args.build), '--no-rebuild',
                    '--destdir', directory], check=True, stdout=subprocess.PIPE)
    binaries = list(Path(directory).rglob('xdg-desktop-portal-certificate-gtk'))
    assert len(binaries) == 1, binaries
    binary = binaries[0]
    dynamic = subprocess.check_output(['readelf', '-d', str(binary)], text=True)
    for library in ('libp11-kit', 'libgnutls', 'libxdp-certificate-core'):
        assert library not in dynamic, dynamic
    symbols = subprocess.check_output(['nm', '--defined-only', str(binary)], text=True)
    for symbol in re.findall(r'\b(xcc_\w+)\s*$', symbols, re.M):
        assert symbol.startswith('xcc_secret_') or symbol in (
            'xcc_chooser_view_candidate', 'xcc_chooser_view_tokens_reading'), symbol
    # Activation and portal files must agree on the dedicated dialog bus name.
    services = list(Path(directory).rglob('org.freedesktop.impl.portal.desktop.certificate.gtk.service'))
    portals = list(Path(directory).rglob('certificate-gtk.portal'))
    assert len(services) == len(portals) == 1
    assert 'Name=org.freedesktop.impl.portal.desktop.certificate.gtk' in services[0].read_text()
    portal = portals[0].read_text()
    assert 'DBusName=org.freedesktop.impl.portal.desktop.certificate.gtk' in portal
    assert 'UseIn=' not in portal
