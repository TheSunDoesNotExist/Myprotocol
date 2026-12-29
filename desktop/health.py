"""Verify Internet access only after the authenticated tunnel is active."""

import asyncio
import ipaddress
import socket
import ssl
import time


async def check(host, path, source, context):
    stage = "dns"
    writer = None
    try:
        async with asyncio.timeout(6):
            records = await asyncio.get_running_loop().getaddrinfo(
                host, 443, family=socket.AF_INET, type=socket.SOCK_STREAM)
            ips = [r[4][0] for r in records if ipaddress.ip_address(r[4][0]).is_global
                   and not ipaddress.ip_address(r[4][0]).is_multicast]
            if not ips:
                return stage
            stage = "https"
            reader, writer = await asyncio.open_connection(
                ips[0], 443, local_addr=(source, 0), ssl=context, server_hostname=host, limit=4096)
            writer.write(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii"))
            await writer.drain()
            status = (await reader.readline()).split()
            if status[:2] == [b"HTTP/1.1", b"204"]:
                return "online"
            return "http_status"
    except (OSError, ValueError, asyncio.IncompleteReadError):
        return stage
    finally:
        if writer:
            writer.close()


async def verify(session):
    started = time.monotonic()
    before_rx, before_tx = session.rx_bytes, session.tx_bytes
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        await asyncio.to_thread(context.load_default_certs)
    except OSError:
        return "trust_store", round((time.monotonic() - started) * 1000)
    results = []
    for host in ("connectivitycheck.gstatic.com", "cp.cloudflare.com"):
        result = await check(host, "/generate_204", session.vpn["ipv4"], context)
        if result == "online":
            result = ("online" if session.rx_bytes > before_rx and session.tx_bytes > before_tx
                      else "no_vpn_data")
            break
        results.append(result)
    else:
        result = next((r for r in results if r != "dns"), "dns")
    return result, round((time.monotonic() - started) * 1000)
