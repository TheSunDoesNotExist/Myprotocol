import asyncio
import time
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from desktop.engine import Engine
from desktop.health import check, verify
from transports import SecurityError


class HealthTests(unittest.IsolatedAsyncioTestCase):
    async def test_only_public_address_bound_to_tunnel_and_204_is_accepted(self):
        source = "10.203.0.2"
        context = object()
        reader = AsyncMock()
        writer = Mock(drain=AsyncMock())
        loop = asyncio.get_running_loop()
        with patch.object(loop, "getaddrinfo", new_callable=AsyncMock) as resolve, \
                patch("asyncio.open_connection", return_value=(reader, writer)) as connect:
            resolve.return_value = [(None,) * 4 + (("127.0.0.1", 443),)]
            self.assertEqual(await check("example.com", "/", source, context), "dns")
            connect.assert_not_called()
            resolve.return_value = [(None,) * 4 + (("1.1.1.1", 443),)]
            reader.readline.side_effect = [b"HTTP/1.1 302 Found\r\n", b"HTTP/1.1 204 No Content\r\n"]
            self.assertEqual(await check("example.com", "/", source, context), "http_status")
            self.assertEqual(await check("example.com", "/", source, context), "online")
            self.assertEqual(connect.call_args.kwargs["local_addr"], (source, 0))
            self.assertEqual(connect.call_args.kwargs["server_hostname"], "example.com")
            self.assertIs(connect.call_args.kwargs["ssl"], context)
            self.assertEqual(writer.close.call_count, 2)

    async def test_secondary_check_and_two_way_traffic_required(self):
        session = SimpleNamespace(vpn={"ipv4": "10.203.0.2"}, rx_bytes=0, tx_bytes=0)
        async def answer(host, *_):
            if host.startswith("connectivitycheck"):
                return "dns"
            session.tx_bytes += 10
            session.rx_bytes += 12
            return "online"
        with patch("desktop.health.ssl.SSLContext"), patch("desktop.health.check", side_effect=answer):
            self.assertEqual((await verify(session))[0], "online")
        with patch("desktop.health.ssl.SSLContext"), patch("desktop.health.check", return_value="online"):
            self.assertEqual((await verify(session))[0], "no_vpn_data")

    async def test_failover_once_and_prefer_recent_success(self):
        engine = Engine()
        first = (SimpleNamespace(id="1", display_address="a"), "key1", "ca1")
        other = (SimpleNamespace(id="2", display_address="b"), "key2", "ca2")
        engine.serve = AsyncMock(side_effect=["connection_timeout", None])
        await engine.run_profiles(first, other)
        self.assertEqual([c.args for c in engine.serve.await_args_list], [first, other])
        self.assertFalse(engine.serve.await_args.kwargs["fallback"])
        engine.results["2"] = (time.monotonic(), 70)
        engine.serve = AsyncMock(return_value=None)
        await engine.run_profiles(first, other)
        engine.serve.assert_awaited_once_with(*other, fallback=True)

    async def test_security_failure_never_tries_other_credentials(self):
        engine = Engine()
        first = (SimpleNamespace(id="1", display_address="a"), "key1", "ca1")
        other = (SimpleNamespace(id="2", display_address="b"), "key2", "ca2")
        engine.serve = AsyncMock(side_effect=SecurityError("CA fingerprint mismatch"))
        with self.assertRaises(SecurityError):
            await engine.run_profiles(first, other)
        engine.serve.assert_awaited_once_with(*first, fallback=True)
