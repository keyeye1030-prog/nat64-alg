project('dpdk-nat64', 'c', version: '0.1.0', default_options: ['c_std=c11', 'warning_level=2'])

dpdk = dependency('libdpdk', version: ['>=23.11.0', '<24.0.0'], static: true, required: true)
threads = dependency('threads')

git_commit_res = run_command('git', '-C', meson.current_source_dir(), 'rev-parse', '--short', 'HEAD', check: false)
git_commit = git_commit_res.returncode() == 0 ? git_commit_res.stdout().strip() : 'unknown'
if git_commit == ''
  git_commit = 'unknown'
endif

git_describe_res = run_command('git', '-C', meson.current_source_dir(), 'describe', '--tags', '--always', '--dirty', check: false)
git_describe = git_describe_res.returncode() == 0 ? git_describe_res.stdout().strip() : 'unknown'
if git_describe == ''
  git_describe = 'unknown'
endif

git_inside_res = run_command('git', '-C', meson.current_source_dir(), 'rev-parse', '--is-inside-work-tree', check: false)
if git_inside_res.returncode() == 0
  git_status_res = run_command('git', '-C', meson.current_source_dir(), 'status', '--porcelain', check: false)
  if git_status_res.returncode() != 0
    git_dirty = 'unknown'
  elif git_status_res.stdout().strip() != ''
    git_dirty = 'dirty'
  else
    git_dirty = 'clean'
  endif
else
  git_dirty = 'unknown'
endif

build_time_res = run_command('date', '-u', '+%Y-%m-%dT%H:%M:%SZ', check: false)
build_time = build_time_res.returncode() == 0 ? build_time_res.stdout().strip() : 'unknown'
if build_time == ''
  build_time = 'unknown'
endif

version_c_args = [
  '-DNAT64_GIT_COMMIT="' + git_commit + '"',
  '-DNAT64_GIT_DESCRIBE="' + git_describe + '"',
  '-DNAT64_BUILD_TIME="' + build_time + '"',
  '-DNAT64_GIT_DIRTY="' + git_dirty + '"',
]

src = files(
  'src/compat.c',
  'src/acl.c',
  'src/capture.c',
  'src/config.c',
  'src/jsmn.c',
  'src/main.c',
  'src/monitor.c',
  'src/nat64.c',
  'src/route.c',
)

executable(
  'dpdk-nat64',
  src,
  dependencies: [dpdk, threads],
  include_directories: include_directories('src'),
  c_args: version_c_args,
  install: true,
)
