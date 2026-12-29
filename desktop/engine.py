"""Threaded asyncio adapter. Qt sees bounded metadata, never keys or payloads."""

import asyncio
import datetime
import logging
import logging.handlers
import queue
import threading
import time

from diagnostics import FIELDS, JsonFormatter, LOG, configure, event
from desktop.profiles import valid_key
from desktop.health import verify
from transports import (SecurityError, connection_stage, error_metadata, quic_config,
                        shutdown_channels, tls_client)
from tunnel import AdaptiveClient, CHUNK, Session


class Events(logging.Handler):
    def __init__(self, publish):
        super().__init__()
        self.publish = publish

    def emit(self, record):
        metadata = getattr(record, "metadata", None)
        if not isinstance(metadata, dict) or not isinstance(metadata.get("event"), str):
            return
        safe = {k: v for k, v in metadata.items() if k == "event" or k in FIELDS}
        safe.update(time=datetime.datetime.now(datetime.timezone.utc).isoformat(), level=record.levelname)
        self.publish("log", safe)


def setup_logging(directory, publish):
    configure(filename=str(directory / "client.jsonl"), role="client")
    # Frozen Windows GUI apps do not have stderr. The rotating file remains.
    for handler in LOG.handlers[:]:
        if type(handler) is logging.StreamHandler:
            LOG.removeHandler(handler)
            handler.close()
    LOG.addHandler(Events(publish))


class Engine:
    def __init__(self):
        self.results = {}
        self.events = queue.Queue(512)
        self.thread = None
        self.loop = None
        self.stop_event = None
        self.session = None
        self.srtl = False
        self.stopping = False
        self.recovering = False

    @property
    def running(self):
        return self.thread is not None and self.thread.is_alive()

    def publish(self, kind, data):
        item = (kind, data)
        try:
            self.events.put_nowait(item)
        except queue.Full:
            try:
                self.events.get_nowait()
            except queue.Empty:
                pass
            try:
                self.events.put_nowait(item)
            except queue.Full:
                pass  # Another producer won the slot; the queue stays bounded.

    def start(self, profile, key, ca, backup=None):
        if self.running:
            raise RuntimeError("Сначала отключите текущий канал")
        valid_key(key)
        if backup:
            valid_key(backup[1])
            if profile.routing != "tun" or backup[0].routing != "tun" or profile.server == backup[0].server:
                raise ValueError("Для резерва выберите другой VPN-сервер")
        self.stopping, self.srtl = False, profile.srtl
        self.publish("state", {"status": "connecting"})
        self.thread = threading.Thread(target=self._run, args=(profile, key, ca, backup), name="myownvpn-network", daemon=False)
        self.thread.start()

    def stop(self):
        self.stopping = True
        if self.loop and self.stop_event:
            try:
                self.loop.call_soon_threadsafe(self.stop_event.set)
            except RuntimeError:
                pass

    def set_srtl(self, enabled):
        self.srtl = bool(enabled)
        if self.loop:
            try:
                self.loop.call_soon_threadsafe(self._apply_srtl)
            except RuntimeError:
                pass

    def _apply_srtl(self):
        if self.session and not self.session.closed:
            self.session.set_srtl(self.srtl)

    def _run(self, profile, key, ca, backup=None):
        try:
            asyncio.run(self.run_profiles((profile, key, ca), backup))
        except SecurityError as error:
            details = dict(reason="security_verification_failed", **error_metadata(error))
            event("client_error", logging.ERROR, **details)
            self.publish("error", details)
        except (OSError, ValueError, RuntimeError) as error:
            stage = getattr(error, "stage", None)
            reason = ("certificate_configuration_failed" if stage == "ca_load" else
                      "port_unavailable" if stage == "local_bind" and isinstance(error, OSError)
                      and error.errno in (13, 48, 98, 10013, 10048) else "connection_setup_failed")
            if getattr(error, "reason", None):
                reason = error.reason
            details = dict(reason=reason, **error_metadata(error))
            event("client_error", logging.ERROR, **details)
            self.publish("error", details)
        except Exception as error:
            details = dict(reason="internal_error", **error_metadata(error))
            event("client_error", logging.ERROR, **details)
            self.publish("error", details)
        finally:
            self.loop = self.stop_event = self.session = None
            self.publish("stopped", {})

    def recover_network(self, directory):
        if self.running:
            return
        self.recovering = True
        self.thread = threading.Thread(target=self._recover, args=(directory,), name="myownvpn-recovery", daemon=False)
        self.thread.start()

    def _recover(self, directory):
        async def work():
            from desktop.windows_tun import WindowsTun
            bridge = WindowsTun(directory, self.publish)
            try:
                await bridge.restore()
            finally:
                await bridge.close()
        try:
            asyncio.run(work())
        except Exception as error:
            self.publish("error", dict(reason=getattr(error, "reason", "network_restore_failed"), **error_metadata(error)))
        finally:
            self.recovering = False
            self.publish("stopped", {})

    async def run_profiles(self, primary, backup):
        choices = [primary]
        if backup:
            choices.append(backup)
            # Only compare measurements from authenticated working tunnels.
            now = time.monotonic()
            def score(choice):
                when, latency = self.results.get(choice[0].id, (0, None))
                if latency is None or now - when > 900:
                    return 1000
                return latency
            choices.sort(key=score)
        for index, choice in enumerate(choices):
            if self.stopping:
                return
            self.publish("state", dict(status="connecting", endpoint=choice[0].address, profile_id=choice[0].id))
            reason = await self.serve(*choice, fallback=index + 1 < len(choices))
            if not reason or self.stopping:
                return
            self.results[choice[0].id] = (time.monotonic(), float("inf"))
            event("vpn_failover", reason=reason, previous=choice[0].address, endpoint=choices[index+1][0].address)

    async def serve(self, profile, key, ca, fallback=False):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        import hmac
        import pathlib
        with connection_stage(None, "ca_load"):
            pem = pathlib.Path(ca).read_bytes()
            trusted = x509.load_pem_x509_certificate(pem)
            if not hmac.compare_digest(trusted.fingerprint(hashes.SHA256()).hex(), profile.ca_sha256):
                raise SecurityError("CA fingerprint mismatch")
            # Only the certificate whose fingerprint was checked is trusted.
            # Appending another root to the PEM must not expand the trust set.
            pem = trusted.public_bytes(serialization.Encoding.PEM)
            context = tls_client(cadata=pem)
            quic = quic_config(cadata=pem, hostname=profile.server)
        self.loop = asyncio.get_running_loop()
        self.stop_event = asyncio.Event()
        if self.stopping:
            self.stop_event.set()
        endpoints = {kind: (profile.server, profile.port) for kind in ("tcp", "udp") if profile.transport in ("auto", kind)}
        bridge = None
        if profile.routing == "tun":
            from desktop.windows_tun import WindowsTun
            bridge = WindowsTun(pathlib.Path(ca).parent, self.publish)
        session = controller = None
        local = None
        runner = waiter = probe = None
        health, checked_transport, due, failures = "checking", None, 0, 0
        started = time.monotonic()
        previous_time, previous_rx, previous_tx = started, 0, 0

        def path_states(now):
            paths = {}
            for kind, stat in controller.selector.stats.items():
                fresh = now - stat.measured <= 15
                paths[kind] = dict(available=stat.available and fresh, measured=stat.attempts > 0,
                    quarantined=kind in controller.quarantined,
                    rtt_ms=round(stat.rtt_ms, 1) if stat.available and fresh else None,
                    jitter_ms=round(stat.jitter_ms, 1), failure_rate=round(stat.failure_rate, 3),
                    **controller.failures.get(kind, {}))
            return paths

        try:
            if bridge:
                await bridge.prepare(profile)
            session = self.session = Session(srtl=self.srtl, packet_endpoint=bridge.endpoint if bridge else None)
            controller = AdaptiveClient(session, endpoints, key, context, profile.server, quic, interval=5)
            if not bridge:
                with connection_stage(None, "local_bind"):
                    local = await asyncio.start_server(session.accept_local, "127.0.0.1", profile.local_port, limit=CHUNK)
            runner = asyncio.create_task(controller.run())
            waiter = asyncio.create_task(self.stop_event.wait())
            event("client_started", endpoint=profile.address, local_endpoint=f"127.0.0.1:{profile.local_port}" if not bridge else None, mode=profile.routing)
            while not self.stop_event.is_set() and not session.closed and not runner.done():
                now = time.monotonic()
                alive = session.writer is not None and controller.runner is not None and not controller.runner.done()
                if alive and bridge and not bridge.active:
                    await bridge.activate(session.vpn)
                    if session.closed or session.writer is None:
                        alive = False
                if bridge:
                    current = session.transport_id if alive else None
                    if current != checked_transport:
                        if probe:
                            probe.cancel()
                            await asyncio.gather(probe, return_exceptions=True)
                        probe, health, checked_transport, due, failures = None, "checking", current, 0, 0
                    if alive and probe and probe.done():
                        health, duration = probe.result()
                        probe = None
                        failures = 0 if health == "online" else failures + 1
                        due = now + (60 if not failures else 10)
                        event("vpn_internet", endpoint=profile.address, path=controller.active,
                              reason=health, duration_ms=duration, failures=failures)
                        if not failures:
                            stat = controller.selector.stats.get(controller.active)
                            self.results[profile.id] = (now, stat.rtt_ms if stat and stat.available else duration)
                        elif failures >= 3 and fallback and not controller.quarantined:
                            return "internet_unconfirmed"
                    if alive and not probe and now >= due:
                        probe = asyncio.create_task(verify(session))
                elapsed = max(.001, now - previous_time)
                self.publish("state", dict(endpoint=profile.address, profile_id=profile.id, health=health,
                    status="connected" if alive and (not bridge or health == "online") else "checking" if alive else "reconnecting" if session.connected_once else "connecting",
                    path=controller.active if alive else None, tx_bytes=session.tx_bytes, rx_bytes=session.rx_bytes,
                    tx_rate=max(0, session.tx_bytes - previous_tx) / elapsed,
                    rx_rate=max(0, session.rx_bytes - previous_rx) / elapsed,
                    uptime=int(now - started), paths=path_states(now), srtl=session.srtl.enabled,
                    routing=profile.routing, vpn=session.vpn if bridge and bridge.active else None,
                    streams=sum(not stream.reset and not (stream.local_fin and stream.remote_fin) for stream in session.streams.values())))
                previous_time, previous_rx, previous_tx = now, session.rx_bytes, session.tx_bytes
                done, _ = await asyncio.wait((runner, waiter), timeout=1, return_when=asyncio.FIRST_COMPLETED)
                if done:
                    break
            if runner.done():
                await runner
            if not self.stop_event.is_set():
                reason = (session.reason if session.reason in ("server_vpn_unavailable", "vpn_packet_error", "vpn_device_closed", "vpn_peer_closed") else
                          "security_verification_failed" if session.reason in ("no_authenticated_path", "security_verification_failed") else
                          "connection_timeout" if session.reason == "connection deadline expired" else
                          "session_expired" if session.reason in ("resume deadline expired", "server no longer holds this session") else
                          "protocol_error")
                if fallback and not controller.quarantined and reason in ("connection_timeout", "session_expired"):
                    return reason
                self.publish("error", dict(reason=reason, paths=path_states(time.monotonic())))
        finally:
            if local:
                local.close()
                await local.wait_closed()
            for task in (runner, waiter, probe):
                if task:
                    task.cancel()
            if session:
                session.close("client_stopped")
            await asyncio.gather(*[task for task in (runner, waiter, probe) if task], return_exceptions=True)
            if session:
                await session.wait_closed()
            await shutdown_channels()
            if bridge:
                try:
                    if self.stop_event.is_set() and bridge.reader is not None:
                        await bridge.restore()
                    else:
                        bridge.notice("locked" if bridge.prepared else "unknown")
                finally:
                    await bridge.close()
