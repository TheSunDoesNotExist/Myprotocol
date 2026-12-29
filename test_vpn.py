"""Packet isolation, bounded framing, and real TLS v5 VPN capability tests."""

import asyncio
import ipaddress
import pathlib
import struct
import tempfile
import unittest

from ip_cert import generate
from transports import serve_tcp, shutdown_channels, tls_client, tls_server
from tunnel import ProtocolError, Server, Session, VPNUnavailable, connect
from vpn import MTU, PACKET_QUEUE, PacketEndpoint, PacketError, packet_addresses, validate_offer


OFFER = dict(version=1, ipv4="10.203.0.2", ipv6="fd42:6d79:6f77::2", dns=["1.1.1.1"], mtu=1280)


def ip_packet(source="10.203.0.2", destination="8.8.8.8", data=b"test"):
    source, destination = ipaddress.ip_address(source), ipaddress.ip_address(destination)
    if source.version == 4:
        return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(data), 0, 0, 64, 17, 0, source.packed, destination.packed) + data
    return struct.pack("!IHBB16s16s", 6 << 28, len(data), 17, 64, source.packed, destination.packed) + data


class PacketTests(unittest.IsolatedAsyncioTestCase):
    async def test_ready_packets_coalesce_without_waiting(self):
        peer = PacketEndpoint(None, addresses=(OFFER["ipv4"],), outbound=True)
        packet = ip_packet()
        framed = struct.pack("!H", len(packet)) + packet
        for _ in range(10):
            peer.feed(packet)
        data = await peer.read(4 * len(framed) + 1)
        self.assertEqual(len(data), 4 * len(framed) + 1)
        self.assertEqual(data + await asyncio.wait_for(peer.read(16384), 1), framed * 10)
        peer.close()

    async def test_tun_credit_growth_needs_valid_ack_and_is_bounded(self):
        session = Session(packet_endpoint=PacketEndpoint(None))
        try:
            self.assertEqual(session.streams[1].tx_limit, 512 * 1024)
            for _ in range(15):
                for i in range(session.frame_window):
                    session.tx_seq += 1
                    session.inflight[session.tx_seq] = dict(type="fin", stream=1, offset=0)
                    session.ever_sent.add(session.tx_seq)
                ack = dict(seq=session.tx_seq, stream=1, offset=0)
                previous = session.frame_window
                with self.assertRaises(ProtocolError):
                    session.acknowledge(dict(ack, offset=1))
                self.assertEqual(session.frame_window, previous)
                session.acknowledge(ack)
            self.assertEqual(session.frame_window, 64)
        finally:
            session.close("test")
            await session.wait_closed()

    def test_first_success_after_timeout_uses_actual_rtt(self):
        from selection import PathStats
        stat = PathStats()
        stat.update()
        stat.update([75, 85])
        self.assertEqual((stat.rtt_ms, stat.jitter_ms), (80, 10))

    async def test_fragmented_stream_and_multiple_datagrams_preserve_boundaries(self):
        result = []
        async def send(packet): result.append(packet)
        peer = PacketEndpoint(send, addresses=(OFFER["ipv4"], OFFER["ipv6"]))
        packets = [ip_packet(data=bytes([i]) * 123) for i in range(5)]
        framed = b"".join(struct.pack("!H", len(p)) + p for p in packets)
        for i in range(0, len(framed), 7):
            peer.write(framed[i:i + 7])
            await peer.drain()
        self.assertEqual(result, packets)
        self.assertEqual(peer.write_buffer, b"")
        peer.close()

    async def test_spoofed_source_is_rejected_and_private_destination_is_dropped(self):
        async def send(packet): self.fail("unsafe packet reached kernel")
        peer = PacketEndpoint(send, addresses=(OFFER["ipv4"],))
        packet = ip_packet(source="10.203.0.3")
        peer.write(struct.pack("!H", len(packet)) + packet)
        with self.assertRaises(PacketError): await peer.drain()
        packet = ip_packet(destination="169.254.169.254")
        peer.write(struct.pack("!H", len(packet)) + packet)
        await peer.drain()
        self.assertEqual(peer.dropped, 1)
        peer.close()

    async def test_bounded_input_and_eof_never_waits_again(self):
        async def send(packet): pass
        peer = PacketEndpoint(send, addresses=(OFFER["ipv4"],), outbound=True)
        for _ in range(PACKET_QUEUE + 19): peer.feed(ip_packet())
        self.assertEqual(peer.queue.qsize(), PACKET_QUEUE)
        self.assertEqual(peer.dropped, 19)
        peer.close()
        self.assertEqual(await asyncio.wait_for(peer.read(100), 1), b"")
        self.assertEqual(await asyncio.wait_for(peer.read(100), 1), b"")

    async def test_malformed_lengths_addresses_and_routing_headers(self):
        packet = ip_packet()
        for malformed in (b"", packet[:-1], packet + b"x", bytes([0x46]) + packet[1:], b"x" * (MTU + 1)):
            with self.subTest(length=len(malformed)), self.assertRaises(PacketError): packet_addresses(malformed)
        routed = bytearray(ip_packet(OFFER["ipv6"], "2606:4700:4700::1111", b"\x11\x00" + bytes(6)))
        routed[6] = 43
        with self.assertRaises(PacketError): packet_addresses(bytes(routed))
        # A destination-options header may not hide the routing header.
        routed[6] = 60
        routed[40] = 43
        with self.assertRaises(PacketError): packet_addresses(bytes(routed))
        for value in (dict(OFFER, ipv4="127.0.0.1"), dict(OFFER, ipv6="::ffff:10.1.1.1"),
                      dict(OFFER, version=True), dict(OFFER, dns=["169.254.169.254"]), dict(OFFER, mtu=9000)):
            with self.assertRaises(PacketError): validate_offer(value)


class MemoryRouter:
    def __init__(self):
        self.peers = []
        self.packets = asyncio.Queue()

    async def send(self, packet):
        await self.packets.put(packet)

    def allocate(self, client):
        peer = PacketEndpoint(self.send, addresses=(OFFER["ipv4"], OFFER["ipv6"]))
        peer.offer = dict(OFFER)
        self.peers.append(peer)
        return peer


class VPNTunnelTests(unittest.IsolatedAsyncioTestCase):
    async def test_parallel_tun_start_creates_one_lease(self):
        from unittest.mock import patch
        from tunnel import AdaptiveClient
        from transports import open_channel, serve_udp, quic_config
        udp, tasks = await serve_udp(self.server, ("127.0.0.1", 0),
            quic_config(cert=self.files["server-cert.pem"], key=self.files["server-key.pem"]))
        endpoints = {"tcp": self.address, "udp": udp._transport.get_extra_info("sockname")[:2]}
        client = AdaptiveClient(self.session, endpoints, "a" * 64, self.context, "127.0.0.1",
            quic_config(ca=self.files["ca-cert.pem"], hostname="127.0.0.1"))
        barrier = asyncio.Barrier(2)
        async def simultaneous(*args, **kwargs):
            channel = await open_channel(*args, **kwargs)
            await barrier.wait()
            return channel
        try:
            with patch("tunnel.open_channel", side_effect=simultaneous):
                self.assertTrue(await asyncio.wait_for(client.establish(), 5))
            self.runner = client.runner
            self.assertEqual(len(self.router.peers), 1)
            self.assertEqual(self.session.next_generation, 1)
            self.peer.feed(ip_packet())
            self.assertEqual(await asyncio.wait_for(self.router.packets.get(), 3), ip_packet())
        finally:
            await udp.aclose()
            for task in list(tasks):
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def asyncSetUp(self):
        root = pathlib.Path(__file__).resolve().parent / ".local"
        root.mkdir(exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(dir=root)
        self.files = generate(self.temp.name, ["127.0.0.1"])
        self.router = MemoryRouter()
        self.server = Server("a" * 64, ("127.0.0.1", 9), vpn_router=self.router)
        self.listener = await serve_tcp(self.server, ("127.0.0.1", 0), tls_server(self.files["server-cert.pem"], self.files["server-key.pem"]))
        self.address = self.listener.sockets[0].getsockname()[:2]
        self.context = tls_client(self.files["ca-cert.pem"])
        self.incoming = asyncio.Queue()
        async def send(packet): await self.incoming.put(packet)
        self.peer = PacketEndpoint(send, outbound=True)
        self.session = Session(packet_endpoint=self.peer, srtl=True)
        self.runner = None

    async def asyncTearDown(self):
        self.session.close()
        self.server.close()
        self.listener.close()
        await self.listener.wait_closed()
        if self.runner: self.runner.cancel()
        await asyncio.gather(*([self.runner] if self.runner else []), return_exceptions=True)
        await self.session.wait_closed()
        await self.server.wait_closed()
        await shutdown_channels()
        self.temp.cleanup()

    async def attach(self):
        reader, writer = await connect(self.session, self.address, "a" * 64, self.context, "127.0.0.1")
        self.runner = asyncio.create_task(self.session.run_transport(reader, writer))

    async def test_ipv4_ipv6_and_srtl_survive_reconnection_on_same_session(self):
        await self.attach()
        identity = self.session.sid
        for phase in range(2):
            for source, destination in ((OFFER["ipv4"], "8.8.8.8"), (OFFER["ipv6"], "2606:4700:4700::1111")):
                packet = ip_packet(source, destination, bytes([phase]) * 1200)
                self.peer.feed(packet)
                self.assertEqual(await asyncio.wait_for(self.router.packets.get(), 4), packet)
                reply = ip_packet(destination, source)
                self.router.peers[0].feed(reply)
                self.assertEqual(await asyncio.wait_for(self.incoming.get(), 4), reply)
            if phase == 0:
                self.session.detach(self.session.writer, "test_reconnect")
                self.runner.cancel()
                await asyncio.gather(self.runner, return_exceptions=True)
                await self.attach()
        self.assertEqual(self.session.sid, identity)
        self.assertEqual(self.session.vpn, OFFER)
        self.assertEqual(len(self.router.peers), 1)
        self.assertFalse(self.session.closed)

    async def test_missing_server_capability_is_not_a_connected_vpn(self):
        self.server.vpn_router = None
        with self.assertRaises(VPNUnavailable): await self.attach()
        self.assertIsNone(self.session.writer)
        self.assertFalse(self.session.established if hasattr(self.session, "established") else False)

    async def test_burst_exceeding_credit_preserves_packet_order(self):
        await self.attach()
        for batch in range(6):
            packets = [ip_packet(data=struct.pack("!II", batch, i) + bytes(1200)) for i in range(96)]
            for packet in packets:
                self.peer.feed(packet)
            async with asyncio.timeout(5):
                for packet in packets:
                    self.assertEqual(await self.router.packets.get(), packet)
        self.assertEqual(self.peer.dropped, 0)

    async def test_closed_packet_device_closes_whole_session(self):
        await self.attach()
        self.peer.close()
        async with asyncio.timeout(2):
            while not self.session.closed: await asyncio.sleep(.01)
        self.assertEqual(self.session.reason, "vpn_device_closed")

    async def test_resume_cannot_change_assigned_addresses(self):
        await self.attach()
        self.session.detach(self.session.writer, "test_reconnect")
        self.runner.cancel()
        await asyncio.gather(self.runner, return_exceptions=True)
        self.router.peers[0].offer["ipv4"] = "10.203.0.3"
        with self.assertRaises(ProtocolError): await self.attach()
        self.assertEqual(self.session.vpn, OFFER)
