"""Root-only, reversible setup of the server's owned TUN and nftables table."""

import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from server.config import ETC, MARKER
from server.vpn import MTU, load

STATE = ETC / "vpn-network-state.json"
LABEL = "Myownvpn managed VPN v1"
SYSCTLS = (pathlib.Path("/proc/sys/net/ipv4/ip_forward"),
           pathlib.Path("/proc/sys/net/ipv6/conf/all/forwarding"))


def run(*args, input=None, check=True):
    return subprocess.run(args, input=input, text=True, capture_output=True, check=check)


def rules(config):
    # This table never modifies an existing firewall. A foreign forward DROP
    # remains authoritative; administrators must explicitly allow the TUN there.
    return f'''table inet myownvpn_vpn {{
 comment "{LABEL}"
 chain input {{
  type filter hook input priority -10; policy accept;
  iifname "myownvpn0" drop
 }}
 chain forward {{
  type filter hook forward priority -10; policy accept;
  iifname "myownvpn0" oifname "myownvpn0" drop
  iifname "myownvpn0" ip saddr != {config['subnet4']} drop
  iifname "myownvpn0" ip6 saddr != {config['subnet6']} drop
  iifname "myownvpn0" accept
  oifname "myownvpn0" ct state established,related accept
  oifname "myownvpn0" drop
 }}
 chain nat {{
  type nat hook postrouting priority srcnat; policy accept;
  iifname "myownvpn0" ip saddr {config['subnet4']} oifname != "myownvpn0" masquerade
  iifname "myownvpn0" ip6 saddr {config['subnet6']} oifname != "myownvpn0" masquerade
 }}
}}
'''


def state_write(value):
    from server.admin import atomic_write
    atomic_write(STATE, json.dumps(value) + "\n")


def owned_table():
    result = run("nft", "-j", "list", "table", "inet", "myownvpn_vpn", check=False)
    if result.returncode:
        # A nonexistent table is expected. Other failures must not be hidden.
        tables = json.loads(run("nft", "-j", "list", "tables").stdout)
        if any(item.get("table", {}).get("name") == "myownvpn_vpn" for item in tables["nftables"]):
            raise RuntimeError("Cannot inspect owned nftables table")
        return False
    tables = [item["table"] for item in json.loads(result.stdout)["nftables"] if "table" in item]
    if not tables or tables[0].get("comment") != LABEL:
        raise RuntimeError("Refusing to modify a foreign nftables table")
    return True


def owned_interface():
    result = run("ip", "-j", "link", "show", "dev", "myownvpn0", check=False)
    if result.returncode:
        return False
    if json.loads(result.stdout)[0].get("ifalias") != LABEL:
        raise RuntimeError("Refusing to modify a foreign myownvpn0 interface")
    return True


def down():
    if not STATE.exists():
        return
    if STATE.is_symlink() or STATE.stat().st_uid != 0 or STATE.stat().st_mode & 0o077:
        raise ValueError("Unsafe network recovery journal")
    data = json.loads(STATE.read_text())
    if set(data) != {"version", "forwarding"} or data["version"] != 1 or len(data["forwarding"]) != 2 or any(v not in ("0", "1") for v in data["forwarding"]):
        raise ValueError("Invalid network recovery journal")
    if owned_table():
        run("nft", "delete", "table", "inet", "myownvpn_vpn")
    if owned_interface():
        run("ip", "link", "delete", "dev", "myownvpn0")
    for path, value in zip(SYSCTLS, data["forwarding"]):
        if path.exists() and path.read_text().strip() == "1":
            path.write_text(value + "\n")
    STATE.unlink()


def up():
    import ipaddress
    import pwd
    config = load(ETC / "vpn.json")
    if not config["enabled"]:
        raise ValueError("Server VPN is disabled")
    if STATE.exists():
        down()  # Recover an interrupted previous setup before reusing its names.
    if owned_interface() or owned_table():
        raise RuntimeError("Owned network objects exist without a recovery journal")
    for family, subnet in (("-4", config["subnet4"]), ("-6", config["subnet6"])):
        network = ipaddress.ip_network(subnet)
        for route in json.loads(run("ip", family, "-j", "route", "show", "table", "all").stdout):
            destination = route.get("dst", "default")
            if destination != "default" and network.overlaps(ipaddress.ip_network(destination, strict=False)):
                raise ValueError("VPN subnet conflicts with an existing server route")
    original = [path.read_text().strip() if path.exists() else "0" for path in SYSCTLS]
    state_write(dict(version=1, forwarding=original))
    try:
        uid = pwd.getpwnam("myownvpn").pw_uid
        run("ip", "tuntap", "add", "dev", "myownvpn0", "mode", "tun", "user", str(uid))
        # Name was absent above; the alias is the ownership marker for recovery.
        run("ip", "link", "set", "dev", "myownvpn0", "alias", LABEL)
        for family, subnet in (("-4", config["subnet4"]), ("-6", config["subnet6"])):
            network = ipaddress.ip_network(subnet)
            run("ip", family, "address", "add", str(network.network_address + 1) + "/" + str(network.prefixlen), "dev", "myownvpn0")
        run("ip", "link", "set", "dev", "myownvpn0", "mtu", str(MTU), "up")
        run("nft", "--check", "-f", "-", input=rules(config))
        run("nft", "-f", "-", input=rules(config))
        for path in SYSCTLS:
            if path.exists():
                path.write_text("1\n")
    except BaseException:
        down()
        raise


def unit_text():
    return f'''{MARKER}
[Unit]
Description=Myownvpn owned TUN and forwarding
Wants=network-online.target
After=network-online.target
Before=myownvpn.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/python3 -I /opt/myownvpn/current/server/network.py up
ExecStop=/usr/bin/python3 -I /opt/myownvpn/current/server/network.py down
UMask=0077
[Install]
WantedBy=multi-user.target
'''


if __name__ == "__main__":
    if os.geteuid() != 0 or sys.argv[1:] not in (["up"], ["down"]):
        raise SystemExit("Root and up/down required")
    try:
        (up if sys.argv[1] == "up" else down)()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        # These commands contain public network configuration, never credentials.
        print("VPN network setup failed:", error, file=sys.stderr)
        if isinstance(error, subprocess.CalledProcessError):
            print(error.stderr, file=sys.stderr)
        raise SystemExit(1)
