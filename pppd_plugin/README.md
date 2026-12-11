# randnet_anykey — a pppd plugin that accepts any CHAP key

`install_randnetpi3.py --accept-any-key` builds and installs this; most people
never touch it directly. See the main [README](../README.md#accepting-any-chap-key).

## Why

Each 64DD disk logs in over PPP/CHAP with the key stored on it. A Randnet disk
and a Mario Artist Communication Kit usually have different keys, and a key can
be changed by the server, so one key in `chap-secrets` does not fit every disk.
pppd has no option to accept any key, and skipping authentication does not work
(both disks hang up on a link that does not challenge them — measured in ares,
2026-12-11). A plugin is the only way: it replaces pppd's CHAP check with one
that still challenges the disk but accepts the answer.

## Build

Build on the machine that runs pppd; pppd refuses a plugin whose version stamp
differs from its own.

```
cc -O2 -fPIC -shared -o randnet_anykey.so randnet_anykey.c
```

Needs `ppp-dev` and a C compiler. Works against pppd 2.4.x (Debian 11/12,
Raspberry Pi OS; `chap-new.h`, `add_options`) and pppd 2.5.x (Debian 13;
`chap.h`, `ppp_add_options`), chosen at compile time.

## Use

In the pppd peers file, after `require-chap`:

```
plugin /opt/randnetpi3/randnet_anykey.so
randnet-accept-any-key
```

The plugin line must come first, so pppd knows the option by the time it reads
it. Without `randnet-accept-any-key` the plugin changes nothing: the hook is
installed only when the option is parsed, so pppd verifies against
`chap-secrets` as usual. randnetpi3 writes both lines when `accept_any_key = yes`.

**Only for a line no one else can call.** With the option on, anyone who dials
the modem gets online; the key is otherwise the only thing keeping a stranger
out.

## Test

`tests/pppd_plugin_test.sh` runs two real Debian pppds back to back over a pty
(no modem): the authenticator loads the plugin, the console answers with a key
the authenticator does not have. With the option the link comes up; without it,
and with no plugin, it fails — proving the key really was wrong.

```
sh tests/pppd_plugin_test.sh                  # debian:13, pppd 2.5
IMAGE=debian:12 sh tests/pppd_plugin_test.sh  # pppd 2.4
```

Needs Docker with PPP in the kernel (Docker Desktop has it); runs on macOS or
Linux. `tests/installer_plugin_check.py` is driven inside a container to check
the installer's own build + health-check path.
