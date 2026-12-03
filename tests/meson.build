# SPDX-License-Identifier: LGPL-2.1-or-later
# SPDX-FileCopyrightText: 2026 Stephen J. Trotter <stephen.j.trotter@gmail.com>

test_args = ['-DCERTIFICATE_FIXTURE_DIR="' + meson.current_source_dir() / 'fixtures' + '"']

fixture_util = files('fixture-util.c')

# Keep DBUS_SESSION_BUS_ADDRESS: an empty value makes GTK warn, and g_test_init() makes warnings fatal.
test_env = [
  'G_TEST_SRCDIR=' + meson.current_source_dir(),
  'LSAN_OPTIONS=suppressions=' + meson.current_source_dir() / 'lsan.supp' + ':print_suppressions=0',
  'UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1',
]

core_test_cases = {
  'filter': 'test-filter.c',
  'mechanism': 'test-mechanism.c',
  'redact': 'test-redact.c',
  'discovery-limits': 'test-discovery-limits.c',
  # Skip when the SoftHSM fixture is unavailable.
  'broker-device': 'test-broker-device.c',
  'sdk-token-metadata': 'test-sdk-token-metadata.c',
}

foreach name, source : core_test_cases
  exe = executable(
    'test-' + name,
    [source] + fixture_util,
    link_with: certificate_core,
    dependencies: certificate_deps,
    include_directories: [config_inc, include_directories('..' / 'src'), include_directories('.')],
    c_args: test_args + certificate_log_args,
    install: false,
  )

  test(name, exe, protocol: 'tap', env: test_env,
    suite: name == 'sdk-token-metadata' ? ['sdk'] : [])
endforeach

# Drive the discovery poller through scripted snapshots without real delays.
exe = executable(
  'test-token-watch',
  'test-token-watch.c',
  dependencies: [certificate_core_dep],
  link_args: [
    '-Wl,--wrap=g_usleep',
    '-Wl,--wrap=p11_kit_modules_load_and_initialize',
    '-Wl,--wrap=p11_kit_modules_finalize_and_release',
    '-Wl,--wrap=p11_kit_module_get_name',
    '-Wl,--wrap=p11_kit_module_get_filename',
  ],
  c_args: certificate_log_args,
  install: false,
)
test('token-watch', exe, protocol: 'tap', env: test_env)

exe = executable(
  'test-discovery-errors',
  'test-discovery-errors.c',
  dependencies: [certificate_core_dep],
  link_args: [
    '-Wl,--wrap=p11_kit_modules_load_and_initialize',
    '-Wl,--wrap=p11_kit_modules_finalize_and_release',
    '-Wl,--wrap=p11_kit_module_get_name',
    '-Wl,--wrap=p11_kit_module_get_filename',
    '-Wl,--wrap=certificate_tokens_watch',
    '-Wl,--wrap=certificate_tokens_stop_watch',
  ],
  c_args: certificate_log_args,
  install: false,
)
test('discovery-errors', exe, protocol: 'tap', env: test_env)

# Clock and timer seams keep lifecycle coverage independent of D-Bus and token fixtures.
exe = executable(
  'test-session',
  'test-session.c',
  link_with: certificate_core,
  link_args: ['-Wl,--wrap=g_get_monotonic_time', '-Wl,--wrap=g_timeout_add_seconds'],
  dependencies: certificate_deps,
  include_directories: [config_inc, include_directories('..' / 'src')],
  c_args: certificate_log_args,
  install: false,
)

test('session', exe, protocol: 'tap', env: test_env)

exe = executable(
  'test-chooser-policy',
  ['test-chooser-policy.c', 'fake-chooser-provider.c'] + fixture_util,
  dependencies: [certificate_core_dep],
  include_directories: [config_inc, include_directories('..' / 'src'), include_directories('.')],
  c_args: test_args + certificate_log_args,
  install: false,
)

test('chooser-policy', exe, protocol: 'tap', env: test_env)

exe = executable(
  'test-pin-policy',
  ['test-pin-policy.c', 'fake-pin-provider.c'],
  link_with: certificate_core,
  link_args: [
    '-Wl,--wrap=p11_kit_modules_load_and_initialize',
    '-Wl,--wrap=p11_kit_modules_finalize_and_release',
    '-Wl,--wrap=p11_kit_module_get_name',
    '-Wl,--wrap=p11_kit_module_get_filename',
  ],
  dependencies: certificate_deps,
  include_directories: [config_inc, include_directories('..' / 'src')],
  c_args: certificate_log_args,
  install: false,
)

test('pin-policy', exe, protocol: 'tap', env: test_env, timeout: 120)

# Exercise both copies of the legacy PIN reply bridge.
pin_bridge_link_args = ['-Wl,--wrap=xcc_ui_failed', '-Wl,--wrap=xcc_ui_cancel']
exe = executable(
  'test-pin-bridge-core',
  'test-pin-bridge.c',
  dependencies: [certificate_core_dep],
  link_args: pin_bridge_link_args,
  c_args: certificate_log_args,
  install: false,
)
test('pin-bridge-core', exe, protocol: 'tap', env: test_env)

# Link seams inspect storage before free and force mlock failure without production hooks.
exe = executable(
  'test-secret',
  'test-secret.c',
  link_with: certificate_core,
  link_args: ['-Wl,--wrap=mlock', '-Wl,--wrap=free'],
  dependencies: certificate_deps,
  include_directories: [config_inc, include_directories('..' / 'src')],
  c_args: certificate_log_args,
  install: false,
)

test('secret', exe, protocol: 'tap', env: test_env)

if service_enabled
  exe = executable(
    'test-pin-bridge-service',
    'test-pin-bridge.c',
    link_with: [certificate_helpers, certificate_sdk],
    dependencies: certificate_deps,
    include_directories: [config_inc, include_directories('..' / 'src')],
    link_args: pin_bridge_link_args,
    c_args: certificate_log_args,
    install: false,
  )
  test('pin-bridge-service', exe, protocol: 'tap', env: test_env)

  # Headless reference wire adapter for cross-desktop SoftHSM parity tests.
  # It exports the real GDBus adapter on a caller-supplied private bus.
  executable('certificate-reference-adapter', 'certificate-reference-adapter.c',
    dependencies: [certificate_core_dep],
    c_args: certificate_log_args,
    install: false,
  )

  exe = executable(
    'test-handler-dbus', ['test-handler-dbus.c'] + fixture_util,
    dependencies: [certificate_core_dep],
    include_directories: [config_inc, include_directories('..' / 'src'), include_directories('.')],
    c_args: test_args + certificate_log_args,
    link_args: [
      '-Wl,--wrap=p11_kit_modules_load_and_initialize',
      '-Wl,--wrap=p11_kit_modules_finalize_and_release',
      '-Wl,--wrap=p11_kit_module_get_name',
      '-Wl,--wrap=p11_kit_module_get_filename',
      '-Wl,--wrap=certificate_handler_chooser',
      '-Wl,--wrap=xcc_pin_submit',
    ],
    install: false,
  )
  test('handler-dbus', exe, protocol: 'tap', env: test_env, timeout: 120)

  service_test_cases = {
    'impl-dbus': 'test-impl-dbus.c',
    'cancellation': 'test-cancellation.c',
    'chooser': 'test-chooser.c',
    'broker-decrypt': 'test-broker-decrypt.c',
    'broker-regrant': 'test-broker-regrant.c',
  }
  foreach name, source : service_test_cases
    exe = executable(
      'test-' + name,
      [source] + fixture_util + (name == 'impl-dbus' ? files('fake-chooser-provider.c') : []),
      dependencies: [certificate_service_dep],
      link_args: name == 'impl-dbus' ? ['-Wl,--wrap=xcc_sign_async_parsed'] : [],
      include_directories: [config_inc, include_directories('..' / 'src'), include_directories('.')],
      c_args: test_args + certificate_log_args,
      install: false,
    )

    # Worker waits need a longer timeout under sanitizers.
    test(name, exe, protocol: 'tap', env: test_env, timeout: 120)
  endforeach

  exe = executable(
    'test-module',
    ['test-module.c'],
    dependencies: [module_core_dep],
    include_directories: [config_inc, include_directories('..' / 'src'), include_directories('.')],
    c_args: test_args,
    install: false,
  )

  test('module', exe, protocol: 'tap', env: test_env)

  exe = executable(
    'test-module-portal',
    ['test-module-portal.c'],
    link_with: pkcs11_portal_module,
    dependencies: module_deps,
    include_directories: [config_inc, include_directories('..' / 'src'), include_directories('.')],
    c_args: test_args + ['-DPORTAL_MODULE_PATH="' + pkcs11_portal_module.full_path() + '"'],
    install: false,
  )

  test('module-portal', exe, protocol: 'tap', env: test_env, timeout: 120)

  exe = executable(
    'test-module-lifecycle',
    ['test-module-lifecycle.c', '..' / 'src' / 'module' / 'module.c'],
    dependencies: [module_core_dep],
    include_directories: [config_inc, include_directories('..' / 'src')],
    link_args: ['-Wl,--wrap=g_main_loop_new', '-Wl,--wrap=g_bus_unwatch_name'],
    install: false,
  )
  test('module-lifecycle', exe, protocol: 'tap', env: test_env)

  exe = executable(
    'fuzz-der',
    ['fuzz-der.c'],
    dependencies: [module_core_dep],
    include_directories: [config_inc, include_directories('..' / 'src'), include_directories('.')],
    c_args: test_args,
    install: false,
  )

  test('fuzz-der', exe, protocol: 'tap', env: test_env, timeout: 120)

  # libFuzzer requires an explicit runtime limit and is not a Meson test.
  if cc.get_id() == 'clang' and cc.has_link_argument('-fsanitize=fuzzer')
    executable(
      'fuzz-der-libfuzzer',
      ['fuzz-der.c'],
      dependencies: [module_core_dep],
      include_directories: [config_inc, include_directories('..' / 'src'), include_directories('.')],
      c_args: test_args + ['-DPKCS11_PORTAL_FUZZING_ENGINE=1', '-fsanitize=fuzzer-no-link'],
      link_args: ['-fsanitize=fuzzer'],
      install: false,
    )
  endif

  # tools/module-smoke.sh supplies the display and input needed to run this client.
  if glib_dep.version().version_compare('>= 2.68')
    executable(
      'gtls-client',
      ['gtls-client.c'],
      dependencies: [glib_dep, gobject_dep, gio_dep],
      include_directories: [config_inc],
      install: false,
    )
  endif

  test(
    'tools-lib',
    find_program('test-tools-lib.sh'),
    protocol: 'tap',
    env: test_env,
  )

  test(
    'cli',
    find_program('test-cli.sh'),
    args: [certificate_backend, gcr_dep.found() ? 'gcr' : 'no-gcr'],
    protocol: 'tap',
    env: test_env,
  )

  # The scripted prompter runs on a private bus and must never reach the user's real prompter.
  if gcr_dep.found()
    pin_prompter = files('pin-prompter.c')

    exe = executable(
      'test-pin-system',
      ['test-pin-system.c'] + pin_prompter + fixture_util,
      dependencies: [certificate_service_dep, gcr_dep],
      link_args: [
        '-Wl,--wrap=gcr_system_prompt_open_for_prompter_async',
        '-Wl,--wrap=gcr_system_prompt_close_async',
      ],
      include_directories: [config_inc, include_directories('..' / 'src'), include_directories('.')],
      c_args: test_args + certificate_log_args,
      install: false,
    )

    test('pin-system', exe, protocol: 'tap', env: test_env, timeout: 180)

    executable(
      'certificate-test-prompter',
      ['test-prompter-main.c'] + pin_prompter,
      dependencies: [glib_dep, gio_dep, gcr_dep],
      include_directories: [config_inc, include_directories('.')],
      install: false,
    )
  endif

  # NSS is optional for normal builds; tools/nss-smoke.sh phase 4 requires this client.
  nss_dep = dependency('nss', required: false)
  if nss_dep.found()
    executable(
      'nss-refresh-client',
      ['nss-refresh-client.c'],
      dependencies: [nss_dep],
      install: false,
    )
  endif

endif

# Real core transactions with a fake UI and scripted PKCS#11 boundary; no display or bus.
exe = executable(
  'test-core-api',
  ['test-core-api.c'] + fixture_util,
  dependencies: [certificate_core_dep],
  include_directories: [config_inc, include_directories('..' / 'src'), include_directories('.')],
  c_args: test_args + certificate_log_args,
  link_args: [
    '-Wl,--wrap=certificate_tokens_watch',
    '-Wl,--wrap=certificate_tokens_stop_watch',
    '-Wl,--wrap=certificate_tokens_enumerate_async',
    '-Wl,--wrap=certificate_tokens_enumerate_finish',
    '-Wl,--wrap=certificate_tokens_open_session',
    '-Wl,--wrap=certificate_tokens_refresh_flags',
    '-Wl,--wrap=g_get_monotonic_time',
    '-Wl,--wrap=g_task_propagate_boolean',
    '-Wl,--wrap=g_task_propagate_pointer',
  ],
  install: false,
)
test('core-api', exe, protocol: 'tap', env: test_env, timeout: 120)

# Installed SDK tests use a real FIFO dispatcher and an empty module list. No
# display, bus or SoftHSM fixture is required by these consumers.
python = import('python').find_installation('python3')
cxx = find_program('c++', 'g++', 'clang++')
sdk_test_args = [
  '--source', meson.project_source_root(), '--build', meson.project_build_root(),
  '--cxx', cxx.full_path(),
]
foreach arg : cc.cmd_array()
  sdk_test_args += '--cc-arg=' + arg
endforeach
foreach mode : ['install', 'headers', 'symbols', 'core-only']
  test('sdk-' + mode, python,
    args: [files('test-sdk.py'), mode] + sdk_test_args,
    timeout: 180,
    suite: 'sdk',
    env: test_env,
  )
endforeach
test('sdk-link-args', python,
  args: files('test-sdk-link-args.py'),
  suite: 'sdk',
)
exe = executable('test-sdk-stride', 'test-sdk-stride.c',
  include_directories: include_directories('..' / 'src'), install: false)
test('sdk-stride', exe, suite: 'sdk')

test('tools', python, args: files('test-tools.py'), env: test_env)

if service_enabled
  exe = executable('test-impl-service-version', 'test-impl-service-version.c',
    dependencies: certificate_core_dep, c_args: certificate_log_args, install: false,
  )
  test('impl-service-version', exe, protocol: 'tap', env: test_env, timeout: 30)
  pin_fd_wraps = [
    '-Wl,--wrap=syscall', '-Wl,--wrap=memfd_create', '-Wl,--wrap=ftruncate64',
    '-Wl,--wrap=mmap64', '-Wl,--wrap=write', '-Wl,--wrap=fcntl64',
  ]
  exe = executable('test-pin-fd',
    ['test-pin-fd.c', 'pin-fd-faults.c', '../src/impl-gtk/pin-fd.c',
     '../src/pin-fd-reader.c', '../src/core/secret.c'],
    dependencies: [glib_dep, gio_dep, gio_unix_dep],
    include_directories: include_directories('../src'),
    link_args: pin_fd_wraps, c_args: certificate_log_args, install: false,
  )
  test('pin-fd', exe, protocol: 'tap', env: test_env)
  gtk_test_sources = files('test-impl-gtk-dbus.c', 'fake-chooser-provider.c', 'pin-fd-faults.c')
  gtk_test_deps = [gtk_impl_dep]
  if gcr_dep.found()
    gtk_test_sources += pin_prompter
    gtk_test_deps += gcr_dep
  endif
  exe = executable('test-impl-gtk-dbus', gtk_test_sources,
    link_with: gtk_dialogs, dependencies: gtk_test_deps,
    link_args: ['-Wl,--wrap=g_bus_watch_name_on_connection',
                '-Wl,--wrap=g_dbus_connection_call_sync'] + pin_fd_wraps,
    c_args: certificate_log_args, install: false,
  )
  gtk_dbus_test = exe
  test('impl-gtk-dbus', exe, protocol: 'tap', env: test_env, timeout: 120)
  test('impl-gtk-binary', python,
    args: [files('test-impl-gtk-binary.py'), meson.project_build_root()],
    timeout: 60, is_parallel: false,
  )
  test('impl-gtk-smoke', python,
    args: [files('test-impl-gtk-smoke.py'), files('../tools/impl-driver.py'), certificate_gtk, gtk_dbus_test],
    env: test_env, timeout: 60,
  )
endif
