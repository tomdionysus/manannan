# Packaging

Manannan is packaged for Debian trixie as `manannan` (the daemon with its
built-in plugins, the configuration, the systemd unit, the system user and
the manual page) and `manannan-dbgsym`. Before 0.6.0 there was also
`manannan-dev`, the headers for outside plugins; the plugins are now built
in, nothing uses it, and `apt remove manannan-dev` takes an old one away. The
packages are
built with debhelper from `debian/`, driving the CMake build; the CMake install
rules decide where every file goes.

## Building

On Debian trixie, natively for the machine's architecture, from a git
checkout:

```sh
sudo apt install dpkg-dev
sudo apt build-dep ./
tools/build-deb.sh
```

The packages are written to `build-deb/`. The tests run inside the build;
`DEB_BUILD_OPTIONS=nocheck` skips them. CI builds the packages on
arm64 and fails on any lintian error or warning.

## The clock

The unit starts the daemon after `time-sync.target`, so that a node whose
clock jumped at boot writes no stamps from the future, which other nodes
would then refuse. The target waits for nothing unless the time daemon's
wait service is enabled; enable the one for the daemon the host runs:

| Time daemon | Enable |
| --- | --- |
| chrony | `systemctl enable chrony-wait.service` |
| systemd-timesyncd | `systemctl enable systemd-time-wait-sync.service` |

The unit wants the target and does not require it: if the clock never
synchronises the node still starts, and Dannan refuses peers whose clocks
are too far from its own.

## Versions

The version comes from `git describe`. The tag `0.4.0` gives `0.4.0`; a build
three commits later gives `0.4.0+git3.gabc1234`, which sorts after `0.4.0` and
before `0.4.1`; where no tag is reachable it is the tree's version and
`+git.g<hash>`; uncommitted changes add `.dirty`. A build of a tag must match
`project(Manannan VERSION ...)` in `CMakeLists.txt`, or the script refuses it.
Only builds of a tag are released. Tags are `x.y.z`, annotated, on `main`;
releases before 0.4.0 also carry the older `vx.y.z` tags.

## Releasing

1. On `develop`, set the new version in `project(Manannan VERSION ...)` and
   commit. Merge `develop` to `main` and tag `x.y.z` (annotated) on `main`.
2. Build from a clean clone of the tag on Debian trixie arm64 with
   `tools/build-deb.sh`, and check it with
   `lintian --fail-on error,warning build-deb/*.changes`.
3. Build the x86-64 package of the same tag with the `deb-amd64` workflow,
   started by hand with the version, and take its artifact: the packages whose
   names end in `_amd64.deb`.
4. Add the packages to the apt repository, which signs them, and upload it.

A version, once published, is never rebuilt: any change, however small, is a
new version.

## What the packages do

- The configuration, `/etc/manannan/config.yaml`, is a conffile, so an upgrade
  keeps local changes and asks before replacing a changed file.
- The postinst creates the `manannan` system user (from
  `/usr/lib/sysusers.d/manannan.conf`) and `/etc/manannan/secrets.yaml`, owned
  by that user and mode 0600, if it does not exist. It holds the keys and is
  never part of the package.
- On an upgrade from 0.3, the preinst keeps a copy of `manannan.yaml` before
  dpkg retires that conffile, and the postinst runs `manannan migrate` to turn
  it and `/etc/manannan/environment` into `config.yaml` and `secrets.yaml`,
  before the service restarts. If the migration is refused, the old files are
  kept and the reason is printed.
- The service is installed disabled and not started, since the packaged
  configuration is an example. An upgrade restarts it if it is enabled or
  running.
- `apt remove` keeps `/etc/manannan`; `apt purge` deletes it.
