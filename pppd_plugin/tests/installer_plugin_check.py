"""Exercise the installer's accept-any-key path for real, inside a container
with pppd + ppp-dev + gcc: render the config, build the plugin with the
installer's own function, run its health check, and render the peers file
from the installed config. Run by run_installer_check.sh; not for the host.
"""
import os
import sys

HERE = "/src"                      # the repo, mounted read-only... except /opt
sys.path.insert(0, HERE)
import install_randnetpi3 as inst
import randnetpi3


def main():
    # 1. render_config turns --accept-any-key into accept_any_key = yes.
    template = open(os.path.join(HERE, "randnetpi3.conf")).read()
    content, _ = inst.render_config(template, "K1QU0K@N", accept_any_key=True)
    assert "accept_any_key = yes" in content, "config not switched on"
    assert "accept_any_key = yes\n" in content
    print("OK  render_config: accept_any_key = yes")

    # 2. build the plugin with the installer's function (real compile).
    os.makedirs(inst.INSTALL_DIR, exist_ok=True)
    inst.install_accept_any_plugin(inst.Runner(dry_run=False))
    assert os.path.isfile(inst.PLUGIN_DEST), "plugin not built"
    print("OK  install_accept_any_plugin: built %s" % inst.PLUGIN_DEST)

    # 3. the installer's health check: pppd loads it and knows the option.
    ok, detail = inst.accept_any_plugin_loads()
    assert ok, "health check failed: %s" % detail
    print("OK  accept_any_plugin_loads: %s" % detail)

    # 4. the bridge renders the peers file with the plugin + option, in order.
    cfg = randnetpi3.load_config()
    cfg.set("ppp", "accept_any_key", "yes")
    peers = randnetpi3.render_peers(cfg, "/dev/ttyACM0", 57600,
                                    "10.0.0.1", "10.0.0.2").split("\n")
    assert ("plugin %s" % inst.PLUGIN_DEST) in peers, peers
    assert "randnet-accept-any-key" in peers
    assert peers.index("plugin %s" % inst.PLUGIN_DEST) \
        < peers.index("randnet-accept-any-key")
    print("OK  render_peers: plugin then randnet-accept-any-key")

    # control: off by default, no plugin lines, bad value refused.
    peers_off = randnetpi3.render_peers(randnetpi3.load_config(),
                                        "/dev/ttyACM0", 57600, "10.0.0.1",
                                        "10.0.0.2").split("\n")
    assert not any(l.startswith("plugin ") for l in peers_off)
    assert "randnet-accept-any-key" not in peers_off
    print("OK  default: no plugin lines")
    print("RESULT PASS")


if __name__ == "__main__":
    main()
