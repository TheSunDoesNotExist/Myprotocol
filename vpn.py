"""Bounded IP packet streams carried inside the authenticated v5 DATA channel."""

import asyncio
import ipaddress
import struct

MTU = 1280
PACKET_QUEUE = 128
VPN_VERSION = 1


class PacketError(ConnectionError):
    pass


def packet_addresses(packet):
    """Validate complete IP datagrams; never accept truncation or extra bytes."""
    if not isinstance(packet, bytes) or not 20 <= len(packet) <= MTU:
        raise PacketError("invalid IP packet length")
    version = packet[0] >> 4
    if version == 4:
        header = (packet[0] & 15) * 4
        # Source routing options must not bypass the server's destination policy.
        if header != 20 or int.from_bytes(packet[2:4], "big") != len(packet):
            raise PacketError("invalid IPv4 packet")
        source, destination = ipaddress.ip_address(packet[12:16]), ipaddress.ip_address(packet[16:20])
    elif version == 6:
        if len(packet) < 40 or int.from_bytes(packet[4:6], "big") + 40 != len(packet):
            raise PacketError("invalid IPv6 packet")
        source, destination = ipaddress.ip_address(packet[8:24]), ipaddress.ip_address(packet[24:40])
        following, offset = packet[6], 40
        for _ in range(8):
            if following == 43:
                raise PacketError("IPv6 routing header prohibited")
            if following not in (0, 60, 44):
                break
            if offset + 8 > len(packet):
                raise PacketError("truncated IPv6 extension")
            length = 8 if following == 44 else (packet[offset + 1] + 1) * 8
            next_header = packet[offset]
            if length > len(packet) - offset:
                raise PacketError("truncated IPv6 extension")
            if following == 44 and int.from_bytes(packet[offset + 2:offset + 4], "big") & 0xfff8:
                if next_header in (0, 43, 44, 60):
                    raise PacketError("fragmented IPv6 extension prohibited")
                break
            following, offset = next_header, offset + length
        else:
            raise PacketError("too many IPv6 extensions")
    else:
        raise PacketError("unsupported IP version")
    if source.is_unspecified or source.is_multicast or destination.is_unspecified or destination.is_multicast:
        raise PacketError("invalid IP address")
    return source, destination


def validate_offer(value):
    if (not isinstance(value, dict) or set(value) != {"version", "ipv4", "ipv6", "dns", "mtu"}
            or type(value["version"]) is not int or value["version"] != VPN_VERSION
            or type(value["mtu"]) is not int or value["mtu"] != MTU
            or not isinstance(value["ipv4"], str) or not isinstance(value["ipv6"], str)
            or not isinstance(value["dns"], list) or not 1 <= len(value["dns"]) <= 3):
        raise PacketError("invalid VPN configuration")
    try:
        v4, v6 = ipaddress.IPv4Address(value["ipv4"]), ipaddress.IPv6Address(value["ipv6"])
        if not any(v4 in ipaddress.IPv4Network(prefix) for prefix in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
            raise ValueError
        if v6 not in ipaddress.IPv6Network("fc00::/7"):
            raise ValueError
        dns = [ipaddress.ip_address(item) for item in value["dns"] if isinstance(item, str)]
        if len(dns) != len(value["dns"]) or any(not item.is_global or item.is_multicast for item in dns):
            raise ValueError
    except ValueError:
        raise PacketError("invalid VPN addresses") from None
    return dict(version=VPN_VERSION, ipv4=str(v4), ipv6=str(v6), dns=[str(item) for item in dns], mtu=MTU)


class PacketEndpoint:
    """StreamReader/Writer adapter. Every packet has a two-byte length prefix."""
    def __init__(self, send, *, addresses=(), outbound=False, release=None):
        self.send_packet, self.release = send, release
        self.addresses = {ipaddress.ip_address(item) for item in addresses}
        self.outbound = outbound
        self.queue = asyncio.Queue(PACKET_QUEUE)
        self.read_buffer = bytearray()
        self.write_buffer = bytearray()
        self.closed = False
        self.transport = self
        self.dropped = 0

    def configure(self, offer):
        offer = validate_offer(offer)
        self.addresses = {ipaddress.ip_address(offer["ipv4"]), ipaddress.ip_address(offer["ipv6"])}

    def feed(self, packet):
        if self.closed:
            return
        try:
            source, destination = packet_addresses(packet)
        except PacketError:
            self.dropped += 1
            return
        # Device input is local OS traffic on the client and routed return
        # traffic on the server. Neighbor discovery is never tunnelled.
        if (source if self.outbound else destination) not in self.addresses:
            self.dropped += 1
            return
        if self.outbound and (not destination.is_global or destination.is_multicast):
            self.dropped += 1
            return
        if self.queue.full():
            self.dropped += 1
            return
        self.queue.put_nowait(struct.pack("!H", len(packet)) + packet)

    async def read(self, size):
        if self.closed:
            return b""
        if not self.read_buffer:
            data = await self.queue.get()
            if data is None:
                return b""
            self.read_buffer.extend(data)
        # Coalesce only packets already available. Never wait for a batch.
        while len(self.read_buffer) < size and not self.queue.empty():
            self.read_buffer.extend(self.queue.get_nowait())
        data = bytes(self.read_buffer[:size])
        del self.read_buffer[:len(data)]
        return data

    def write(self, data):
        if self.closed:
            raise PacketError("packet endpoint closed")
        if len(self.write_buffer) + len(data) > 64 * 1024:
            raise PacketError("packet output budget exceeded")
        self.write_buffer.extend(data)

    async def drain(self):
        while len(self.write_buffer) >= 2:
            length = int.from_bytes(self.write_buffer[:2], "big")
            if not 20 <= length <= MTU:
                raise PacketError("invalid packet framing")
            if len(self.write_buffer) < length + 2:
                return
            packet = bytes(self.write_buffer[2:length + 2])
            del self.write_buffer[:length + 2]
            source, destination = packet_addresses(packet)
            if (destination if self.outbound else source) not in self.addresses:
                raise PacketError("packet address does not belong to this session")
            if not self.outbound and (not destination.is_global or destination.is_multicast):
                self.dropped += 1
                continue  # OS background traffic must not tear down the whole VPN.
            await self.send_packet(packet)

    def get_extra_info(self, name, default=None):
        return default

    def write_eof(self):
        self.close()

    def close(self):
        if self.closed:
            return
        self.closed = True
        self.read_buffer.clear()
        self.write_buffer.clear()
        while not self.queue.empty():
            self.queue.get_nowait()
        self.queue.put_nowait(None)
        if self.release:
            self.release(self)

    abort = close

    async def wait_closed(self):
        pass
