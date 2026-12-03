#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
import os
import select
import subprocess
import sys

xvfb = os.environ.get('XVFB')
if not xvfb:
    print('XVFB is not set')
    sys.exit(77)
read_fd, write_fd = os.pipe()
server = subprocess.Popen([xvfb, '-displayfd', str(write_fd), '-screen', '0', '1280x1024x24',
                           '-nolisten', 'tcp'], pass_fds=(write_fd,), stdout=subprocess.DEVNULL)
os.close(write_fd)
try:
    if not select.select([read_fd], [], [], 5)[0]:
        raise RuntimeError('Xvfb did not provide a display')
    display = os.read(read_fd, 32).decode().strip()
    if not display:
        raise RuntimeError('Xvfb exited before providing a display')
    env = dict(os.environ, DISPLAY=':' + display, GDK_BACKEND='x11', GTK_A11Y='none')
    env.pop('WAYLAND_DISPLAY', None)
    subprocess.run([sys.executable, sys.argv[1], '--impl', sys.argv[2], '--smoke', '--expired',
                    '--fallback-subject'], env=env, check=True, timeout=25)
    subprocess.run([sys.argv[3], '-p', '/impl-gtk/real-gtk'], env=env, check=True, timeout=15)
    if env.get('XDOTOOL'):
        subprocess.run([sys.executable, sys.argv[1], '--impl', sys.argv[2], '--smoke', '--pin'],
                       env=env, check=True, timeout=25)
    else:
        print('XDOTOOL is not set; typed-PIN smoke skipped')
finally:
    os.close(read_fd)
    server.terminate()
    try:
        server.wait(timeout=5)
    except subprocess.TimeoutExpired:
        server.kill()
        server.wait()
