#!/usr/bin/env python3
"""
PhoneCam - Turn your Android phone into a real-time desktop camera over Wi-Fi.

Runs a single-port HTTPS + WebSocket server (default port 8443) so mobile browsers
grant camera permissions over LAN. Supports ultra-low-latency WebRTC streaming
with an automatic WebSocket JPEG fallback for strict Wi-Fi networks.
"""

from __future__ import annotations

import argparse
import asyncio
import datetime
import ipaddress
import json
import os
import secrets
import signal
import socket
import ssl
import sys
import uuid
from pathlib import Path
from typing import Any

from aiohttp import WSMsgType, web
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import segno

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
CERTS_DIR = BASE_DIR / "certs"
CERT_FILE = CERTS_DIR / "cert.pem"
KEY_FILE = CERTS_DIR / "key.pem"
CERT_META_FILE = CERTS_DIR / "ips.json"

ALLOWED_COMMANDS = {
    "switch_camera",
    "set_resolution",
    "set_fps",
    "toggle_torch",
    "toggle_mic",
    "set_mode",
    "request_offer",
}


def detect_lan_ips() -> list[str]:
    """Return likely local LAN IPv4 addresses, prioritizing the default-route IP."""
    ips: list[str] = []

    def add_ip(candidate: str) -> None:
        try:
            addr = ipaddress.ip_address(candidate)
        except ValueError:
            return
        if addr.version != 4 or addr.is_loopback or addr.is_link_local or addr.is_unspecified:
            return
        if candidate not in ips:
            ips.append(candidate)

    # Best guess: OS-chosen outbound LAN interface (no packet is actually sent).
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            add_ip(s.getsockname()[0])
    except OSError:
        pass

    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            add_ip(str(info[4][0]))
    except OSError:
        pass

    try:
        for _, _, _, _, sockaddr in socket.getaddrinfo(None, 0, socket.AF_INET, socket.SOCK_DGRAM):
            add_ip(str(sockaddr[0]))
    except OSError:
        pass

    # Prefer RFC1918 private LAN addresses (192.168.x.x, 10.x.x.x, 172.16-31.x.x).
    def sort_key(ip: str) -> tuple[int, str]:
        if ip.startswith("192.168."):
            return (0, ip)
        if ip.startswith("10."):
            return (1, ip)
        if ip.startswith("172."):
            try:
                second = int(ip.split(".")[1])
                if 16 <= second <= 31:
                    return (2, ip)
            except ValueError:
                pass
        return (3, ip)

    # Keep default-route IP first if it's private; otherwise sort by LAN preference.
    if not ips:
        return []
    first = ips[0]
    rest = sorted(ips[1:], key=sort_key)
    if ipaddress.ip_address(first).is_private:
        return [first] + rest
    return sorted(ips, key=sort_key)


def ensure_tls_cert(lan_ips: list[str]) -> ssl.SSLContext:
    """Create or reuse a self-signed TLS cert covering localhost and current LAN IPs."""
    CERTS_DIR.mkdir(parents=True, exist_ok=True)
    target_ips = sorted(set(lan_ips + ["127.0.0.1"]))

    need_regen = True
    if CERT_FILE.exists() and KEY_FILE.exists() and CERT_META_FILE.exists():
        try:
            saved = json.loads(CERT_META_FILE.read_text(encoding="utf-8"))
            cert = x509.load_pem_x509_certificate(CERT_FILE.read_bytes())
            expires = getattr(cert, "not_valid_after_utc", None)
            if expires is None:
                expires = cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
            now = datetime.datetime.now(datetime.timezone.utc)
            if saved.get("ips") == target_ips and expires > now + datetime.timedelta(days=7):
                need_regen = False
        except Exception:
            need_regen = True

    if need_regen:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.COMMON_NAME, "PhoneCam Local"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PhoneCam"),
            ]
        )
        san_entries: list[x509.GeneralName] = [
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.IPv6Address("::1")),
        ]
        for ip_str in target_ips:
            san_entries.append(x509.IPAddress(ipaddress.IPv4Address(ip_str)))

        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(hours=1))
            .not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(private_key, hashes.SHA256())
        )

        KEY_FILE.write_bytes(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        CERT_FILE.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        CERT_META_FILE.write_text(json.dumps({"ips": target_ips}, indent=2), encoding="utf-8")
        try:
            os.chmod(KEY_FILE, 0o600)
        except OSError:
            pass

    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_ctx.load_cert_chain(certfile=str(CERT_FILE), keyfile=str(KEY_FILE))
    return ssl_ctx


class PhoneCamHub:
    """Tracks connected phone broadcaster and desktop viewer WebSockets."""

    def __init__(self, port: int, lan_ips: list[str], token: str | None) -> None:
        self.port = port
        self.lan_ips = lan_ips
        self.token = token
        self.phone_ws: web.WebSocketResponse | None = None
        self.phone_id: str | None = None
        self.phone_status: dict[str, Any] = {}
        self.viewers: dict[str, web.WebSocketResponse] = {}

    def build_phone_url(self, ip: str | None = None) -> str:
        chosen = ip or (self.lan_ips[0] if self.lan_ips else "127.0.0.1")
        base = f"https://{chosen}:{self.port}/phone"
        if self.token:
            return f"{base}?token={self.token}"
        return base

    def is_authorized(self, query_token: str | None) -> bool:
        if not self.token:
            return True
        if not query_token:
            return False
        return secrets.compare_digest(query_token, self.token)

    async def send_json(self, ws: web.WebSocketResponse | None, payload: dict[str, Any]) -> None:
        if ws is None or ws.closed:
            return
        try:
            await ws.send_json(payload)
        except Exception:
            pass

    async def broadcast_viewers(self, payload: dict[str, Any]) -> None:
        dead: list[str] = []
        for vid, vws in list(self.viewers.items()):
            if vws.closed:
                dead.append(vid)
                continue
            try:
                await vws.send_json(payload)
            except Exception:
                dead.append(vid)
        for vid in dead:
            self.viewers.pop(vid, None)

    async def broadcast_viewers_binary(self, data: bytes) -> None:
        dead: list[str] = []
        for vid, vws in list(self.viewers.items()):
            if vws.closed:
                dead.append(vid)
                continue
            try:
                await vws.send_bytes(data)
            except Exception:
                dead.append(vid)
        for vid in dead:
            self.viewers.pop(vid, None)


def create_app(hub: PhoneCamHub) -> web.Application:
    app = web.Application(client_max_size=1024 * 1024 * 8)
    app["hub"] = hub

    async def index_handler(_: web.Request) -> web.Response:
        return web.FileResponse(STATIC_DIR / "index.html")

    async def phone_handler(_: web.Request) -> web.Response:
        return web.FileResponse(STATIC_DIR / "phone.html")

    async def info_handler(_: web.Request) -> web.Response:
        primary_ip = hub.lan_ips[0] if hub.lan_ips else "127.0.0.1"
        return web.json_response(
            {
                "port": hub.port,
                "lan_ips": hub.lan_ips,
                "primary_ip": primary_ip,
                "phone_url": hub.build_phone_url(primary_ip),
                "viewer_url": f"https://localhost:{hub.port}/",
                "clean_url": f"https://localhost:{hub.port}/?clean=1",
                "has_phone": hub.phone_ws is not None and not hub.phone_ws.closed,
                "viewer_count": len(hub.viewers),
                "token_required": bool(hub.token),
                "phone_status": hub.phone_status,
            }
        )

    async def qr_handler(request: web.Request) -> web.Response:
        requested_ip = request.query.get("ip")
        allowed = set(hub.lan_ips) | {"127.0.0.1", "localhost"}
        chosen_ip = requested_ip if requested_ip in allowed else None
        url = hub.build_phone_url(chosen_ip)
        qr = segno.make(url, error="m")
        svg = qr.svg_inline(scale=6, border=2, dark="#0f172a", light="#ffffff")
        return web.Response(
            text=svg,
            content_type="image/svg+xml",
            headers={"Cache-Control": "no-store"},
        )

    async def ws_handler(request: web.Request) -> web.WebSocketResponse:
        role = request.query.get("role", "").lower()
        token = request.query.get("token")
        if role not in {"phone", "viewer"}:
            raise web.HTTPBadRequest(text="Invalid role")

        # Require token for phone connections (and viewer if desired on remote IP).
        client_ip = request.remote or ""
        is_local = client_ip in {"127.0.0.1", "::1"}
        if hub.token and not is_local and not hub.is_authorized(token):
            raise web.HTTPForbidden(text="Invalid or missing token")

        ws = web.WebSocketResponse(max_msg_size=4 * 1024 * 1024, heartbeat=20)
        await ws.prepare(request)
        client_id = uuid.uuid4().hex[:10]

        if role == "phone":
            # Replace any stale phone session cleanly.
            if hub.phone_ws is not None and not hub.phone_ws.closed:
                await hub.send_json(
                    hub.phone_ws,
                    {"type": "replaced", "message": "Another phone took over the camera feed."},
                )
                await hub.phone_ws.close()

            hub.phone_ws = ws
            hub.phone_id = client_id
            hub.phone_status = {}

            await hub.send_json(
                ws,
                {
                    "type": "welcome",
                    "role": "phone",
                    "id": client_id,
                    "viewer_ids": list(hub.viewers.keys()),
                },
            )
            await hub.broadcast_viewers(
                {
                    "type": "phone_connected",
                    "phone_id": client_id,
                }
            )
            print(f"[+] Phone connected ({client_ip}) -> active viewers: {len(hub.viewers)}")

            try:
                async for msg in ws:
                    if msg.type == WSMsgType.BINARY:
                        # Fallback TCP JPEG frame relay.
                        await hub.broadcast_viewers_binary(msg.data)
                    elif msg.type == WSMsgType.TEXT:
                        try:
                            data = json.loads(msg.data)
                        except json.JSONDecodeError:
                            continue
                        msg_type = data.get("type")
                        if msg_type in {"offer", "ice", "bye"}:
                            target_id = data.get("target")
                            target_ws = hub.viewers.get(target_id) if target_id else None
                            if target_ws:
                                data["from"] = client_id
                                await hub.send_json(target_ws, data)
                        elif msg_type == "status":
                            status = data.get("status")
                            if isinstance(status, dict):
                                hub.phone_status = status
                                await hub.broadcast_viewers(
                                    {"type": "phone_status", "status": status}
                                )
                        elif msg_type == "mode":
                            await hub.broadcast_viewers(
                                {"type": "mode", "mode": data.get("mode", "webrtc")}
                            )
            finally:
                if hub.phone_ws is ws:
                    hub.phone_ws = None
                    hub.phone_id = None
                    hub.phone_status = {}
                    await hub.broadcast_viewers({"type": "phone_disconnected"})
                    print("[-] Phone disconnected")

        else:  # viewer
            hub.viewers[client_id] = ws
            has_phone = hub.phone_ws is not None and not hub.phone_ws.closed
            await hub.send_json(
                ws,
                {
                    "type": "welcome",
                    "role": "viewer",
                    "id": client_id,
                    "has_phone": has_phone,
                    "phone_id": hub.phone_id,
                    "phone_status": hub.phone_status,
                },
            )
            if has_phone:
                await hub.send_json(
                    hub.phone_ws,
                    {"type": "viewer_joined", "viewer_id": client_id},
                )
            print(f"[+] Desktop viewer joined ({client_ip}) -> total: {len(hub.viewers)}")

            try:
                async for msg in ws:
                    if msg.type != WSMsgType.TEXT:
                        continue
                    try:
                        data = json.loads(msg.data)
                    except json.JSONDecodeError:
                        continue
                    msg_type = data.get("type")
                    if msg_type in {"answer", "ice", "bye"} and hub.phone_ws:
                        data["from"] = client_id
                        await hub.send_json(hub.phone_ws, data)
                    elif msg_type == "cmd" and hub.phone_ws:
                        cmd = data.get("cmd")
                        if cmd in ALLOWED_COMMANDS:
                            await hub.send_json(
                                hub.phone_ws,
                                {
                                    "type": "cmd",
                                    "cmd": cmd,
                                    "value": data.get("value"),
                                    "from": client_id,
                                },
                            )
            finally:
                hub.viewers.pop(client_id, None)
                if hub.phone_ws and not hub.phone_ws.closed:
                    await hub.send_json(
                        hub.phone_ws, {"type": "viewer_left", "viewer_id": client_id}
                    )
                print(f"[-] Desktop viewer left -> total: {len(hub.viewers)}")

        return ws

    app.router.add_get("/", index_handler)
    app.router.add_get("/phone", phone_handler)
    app.router.add_get("/api/info", info_handler)
    app.router.add_get("/qr.svg", qr_handler)
    app.router.add_get("/ws", ws_handler)
    app.router.add_static("/static", STATIC_DIR, show_index=False)

    return app


def print_banner(hub: PhoneCamHub) -> None:
    primary_ip = hub.lan_ips[0] if hub.lan_ips else "127.0.0.1"
    phone_url = hub.build_phone_url(primary_ip)
    viewer_url = f"https://localhost:{hub.port}/"
    clean_url = f"https://localhost:{hub.port}/?clean=1"

    print("\n" + "=" * 62)
    print("  PhoneCam is running on your local Wi-Fi")
    print("=" * 62)
    print(f"  Desktop Viewer  : {viewer_url}")
    print(f"  OBS Clean Mode  : {clean_url}")
    print(f"  Phone Camera    : {phone_url}")
    if len(hub.lan_ips) > 1:
        print(f"  Other LAN IPs   : {', '.join(hub.lan_ips[1:])}")
    if hub.token:
        print(f"  Pairing Token   : {hub.token}")
    print("-" * 62)
    print("  Scan this QR code with your Samsung Galaxy A14 5G:\n")
    try:
        qr = segno.make(phone_url, error="m")
        qr.terminal(compact=True)
    except Exception:
        pass
    print("\n  First time opening on phone/desktop? Your browser will warn")
    print("  about the local self-signed HTTPS certificate. Tap:")
    print('  "Advanced" -> "Proceed to ... (unsafe)" (one-time per device).')
    print("\n  Press Ctrl+C to stop.")
    print("=" * 62 + "\n")


async def run_server(port: int, token: str | None) -> None:
    lan_ips = detect_lan_ips()
    ssl_ctx = ensure_tls_cert(lan_ips)
    hub = PhoneCamHub(port=port, lan_ips=lan_ips, token=token)
    app = create_app(hub)

    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, host="0.0.0.0", port=port, ssl_context=ssl_ctx)
    await site.start()

    print_banner(hub)

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    try:
        await stop_event.wait()
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        print("\nShutting down PhoneCam...")
        await runner.cleanup()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run PhoneCam HTTPS + WebSocket camera server on your local Wi-Fi."
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8443,
        help="HTTPS port to listen on (default: 8443)",
    )
    parser.add_argument(
        "--token",
        type=str,
        default=None,
        help="Optional pairing token required for phone connections on shared Wi-Fi.",
    )
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    try:
        asyncio.run(run_server(port=args.port, token=args.token))
    except OSError as exc:
        print(f"Error starting server on port {args.port}: {exc}", file=sys.stderr)
        print("Try passing a different port, e.g.: python server.py --port 8444", file=sys.stderr)
        sys.exit(1)
