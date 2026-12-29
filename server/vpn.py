"""Unprivileged owner of one persistent Linux TUN; leases are session-owned."""

import asyncio
import ipaddress
import os
import struct
import sqlite3

from vpn import MTU, PacketEndpoint, PacketError, VPN_VERSION, packet_addresses
from diagnostics import event

DEFAULT = dict(enabled=True, interface="myownvpn0", subnet4="10.203.0.0/16",
               subnet6="fd42:6d79:6f77::/64", dns=["1.1.1.1", "9.9.9.9"])


def validate(value):
    if (not isinstance(value, dict) or set(value) != set(DEFAULT)
            or type(value["enabled"]) is not bool or value["interface"] != "myownvpn0"
            or not isinstance(value["dns"], list) or not 1 <= len(value["dns"]) <= 3):
        raise ValueError("Invalid VPN configuration")
    try:
        net4, net6 = ipaddress.IPv4Network(value["subnet4"]), ipaddress.IPv6Network(value["subnet6"])
        if (not 16 <= net4.prefixlen <= 24 or not any(net4.subnet_of(ipaddress.IPv4Network(prefix))
                for prefix in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
                or net6.prefixlen != 64 or not net6.subnet_of(ipaddress.IPv6Network("fc00::/7"))):
            raise ValueError
        if any(not isinstance(item, str) or not ipaddress.ip_address(item).is_global
               or ipaddress.ip_address(item).is_multicast for item in value["dns"]):
            raise ValueError
    except (ValueError, TypeError):
        raise ValueError("Invalid VPN addresses") from None
    return dict(value, subnet4=str(net4), subnet6=str(net6))


def load(path):
    import json
    import pathlib
    path = pathlib.Path(path)
    if path.is_symlink():
        raise ValueError("VPN configuration cannot be a symbolic link")
    with path.open(encoding="utf-8") as source:
        data = source.read(4097)
    if len(data) > 4096:
        raise ValueError("VPN configuration too large")
    try:
        return validate(json.loads(data))
    except RecursionError:
        raise ValueError("Invalid VPN configuration") from None


class Router:
    def __init__(self, config, *, fd=None, lease_db="/var/lib/myownvpn/vpn-leases.sqlite"):
        self.config = config
        self.network4 = ipaddress.IPv4Network(config["subnet4"])
        self.network6 = ipaddress.IPv6Network(config["subnet6"])
        self.peers = {}
        self.fd = fd
        self.loop = asyncio.get_running_loop()
        self.dropped = 0
        self.db = None
        if fd is None:
            import fcntl
            self.fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW)
            try:
                request = struct.pack("16sH", config["interface"].encode("ascii"), 0x0001 | 0x1000)
                fcntl.ioctl(self.fd, 0x400454CA, request)  # TUNSETIFF: existing device must be service-owned.
            except BaseException:
                os.close(self.fd)
                self.fd = None
                raise
        try:
            os.set_blocking(self.fd, False)
            self.db = sqlite3.connect(lease_db, timeout=2)
            self.db.execute("CREATE TABLE IF NOT EXISTS leases (number INTEGER PRIMARY KEY, client TEXT NOT NULL)")
            self.db.commit()
            self.loop.add_reader(self.fd, self.receive)
        except BaseException:
            os.close(self.fd)
            self.fd = None
            if self.db:
                self.db.close()
                self.db = None
            raise

    def allocate(self, client):
        if self.fd is None:
            raise PacketError("VPN interface unavailable")
        if not isinstance(client, str) or not client or len(client) > 128:
            raise PacketError("invalid lease owner")
        # A revoked client's address is never assigned to a different key.
        # Otherwise old conntrack/NAT replies could cross the client boundary.
        for (number,) in self.db.execute("SELECT number FROM leases WHERE client=? ORDER BY number", (client,)):
            if str(self.network4.network_address + number) not in self.peers:
                break
        else:
            number = self.db.execute("SELECT COALESCE(MAX(number),1)+1 FROM leases").fetchone()[0]
            if number >= self.network4.num_addresses - 1:
                raise PacketError("VPN address pool exhausted; expand the subnet")
            with self.db:
                self.db.execute("INSERT INTO leases VALUES (?,?)", (number, client))
        if not 2 <= number < self.network4.num_addresses - 1:
            raise PacketError("lease outside configured subnet")
        ipv4, ipv6 = str(self.network4.network_address + number), str(self.network6.network_address + number)
        peer = PacketEndpoint(self.send, addresses=(ipv4, ipv6), release=self.release)
        peer.offer = dict(version=VPN_VERSION, ipv4=ipv4, ipv6=ipv6,
                          dns=list(self.config["dns"]), mtu=MTU)
        self.peers[ipv4] = self.peers[ipv6] = peer
        return peer

    def release(self, peer):
        for address, owner in list(self.peers.items()):
            if owner is peer:
                del self.peers[address]

    async def send(self, packet):
        if self.fd is None:
            raise PacketError("VPN interface closed")
        try:
            if os.write(self.fd, packet) != len(packet):
                raise PacketError("partial TUN write")
        except BlockingIOError:
            self.dropped += 1  # Bounded loss; never stall all peers on one device queue.

    def receive(self):
        for _ in range(32):
            try:
                packet = os.read(self.fd, 65536)
            except BlockingIOError:
                return
            except OSError:
                event("vpn_interface_failed", reason="device_read_error")
                self.close()
                return
            if not packet:
                self.close()
                return
            try:
                _, destination = packet_addresses(packet)
            except PacketError:
                self.dropped += 1
                continue
            peer = self.peers.get(str(destination))
            if peer:
                peer.feed(packet)
            else:
                self.dropped += 1

    def close(self):
        if self.fd is None:
            return
        self.loop.remove_reader(self.fd)
        os.close(self.fd)
        self.fd = None
        for peer in set(self.peers.values()):
            peer.close()
        self.peers.clear()
        if self.db:
            self.db.close()
            self.db = None
