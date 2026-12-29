"""Small, shared server configuration. No shell values or secrets in JSON."""

import ipaddress
import json
import pathlib
import platform

BASE = pathlib.Path("/opt/myownvpn")
ETC = pathlib.Path("/etc/myownvpn")
UNIT = pathlib.Path("/etc/systemd/system/myownvpn.service")
COMMAND = pathlib.Path("/usr/local/sbin/myownvpn")
MARKER = "# Managed by Myownvpn Debian installer"
PROTOCOL = 5
SERVER_VERSION = "0.4.1"
APP_FILES = ("tunnel.py", "transports.py", "http_carrier.py", "selection.py", "diagnostics.py",
             "srtl.py", "ech_gateway.py", "ip_cert.py", "client_config.py", "vpn.py")
SERVER_FILES = ("server/admin.py", "server/config.py", "server/runtime.py", "server/identity.py",
                "server/requirements.lock", "server/README.md", "server/clients.py", "server/updater.py", "server/progress.py",
                "server/vpn.py", "server/network.py")


def debian_python():
    release = platform.freedesktop_os_release()
    major = release.get("VERSION_ID", "").split(".")[0]
    supported = {"12": [3, 11], "13": [3, 13]}
    if release.get("ID") != "debian" or major not in supported:
        raise ValueError("Поддерживаются Debian 12 и 13. Система не изменена")
    return supported[major]


def validate(data):
    expected = {"schema", "protocol", "public_ips", "listen", "port", "target", "transport", "grace", "srtl"}
    if (not isinstance(data, dict) or set(data) not in (expected, expected | {"udp_port"}) or type(data["schema"]) is not int or
            data["schema"] != 1 or type(data["protocol"]) is not int or data["protocol"] != PROTOCOL):
        raise ValueError("Неподдерживаемый формат server.json. Используйте установщик этой версии.")
    if not isinstance(data["public_ips"], list) or not 1 <= len(data["public_ips"]) <= 16:
        raise ValueError("Укажите от 1 до 16 IP-адресов сервера.")
    if any(not isinstance(ip, str) for ip in data["public_ips"]) or not isinstance(data["listen"], str):
        raise ValueError("IP-адрес должен быть строкой.")
    ips = [ipaddress.ip_address(ip) for ip in data["public_ips"]]
    if any(ip.is_unspecified or ip.is_multicast for ip in ips):
        raise ValueError("Укажите адрес сервера, а не wildcard или multicast.")
    bind = ipaddress.ip_address(data["listen"])
    if bind.is_multicast or bind.version != ips[0].version:
        raise ValueError("Адрес прослушивания должен соответствовать семейству первого IP.")
    if type(data["port"]) is not int or not 1 <= data["port"] <= 65535:
        raise ValueError("Порт должен быть от 1 до 65535.")
    if "udp_port" in data and (type(data["udp_port"]) is not int or not 1 <= data["udp_port"] <= 65535):
        raise ValueError("Порт UDP должен быть от 1 до 65535.")
    if not isinstance(data["target"], list) or len(data["target"]) != 2:
        raise ValueError("Назначение должно содержать IP и порт.")
    if not isinstance(data["target"][0], str):
        raise ValueError("IP назначения должен быть строкой.")
    ipaddress.ip_address(data["target"][0])
    if type(data["target"][1]) is not int or not 1 <= data["target"][1] <= 65535:
        raise ValueError("Порт назначения должен быть от 1 до 65535.")
    if data["transport"] not in ("auto", "tcp") or type(data["srtl"]) is not bool:
        raise ValueError("Проверьте транспорт и флаг SRTL.")
    if type(data["grace"]) not in (int, float) or not 1 <= data["grace"] <= 300:
        raise ValueError("Grace должен быть от 1 до 300 секунд.")
    return dict(data, public_ips=[str(ip) for ip in ips], listen=str(bind),
                target=[str(ipaddress.ip_address(data["target"][0])), data["target"][1]])


def load(path=ETC / "server.json"):
    with pathlib.Path(path).open(encoding="utf-8") as source:
        return validate(json.loads(source.read(16385)))


def address(host, port):
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def transport_port(config, kind):
    return config.get("udp_port", config["port"]) if kind == "udp" else config["port"]


def unit_text(config, vpn=False):
    capability = "CAP_NET_BIND_SERVICE" if config["port"] < 1024 or (config["transport"] == "auto" and transport_port(config, "udp") < 1024) else ""
    return f"""{MARKER}
[Unit]
Description=Myownvpn secure server (protocol v{PROTOCOL})
Wants=network-online.target
After=network-online.target
{('Requires=myownvpn-network.service' + chr(10) + 'After=myownvpn-network.service') if vpn else ''}
StartLimitIntervalSec=60
StartLimitBurst=5

[Service]
Type=simple
User=myownvpn
Group=myownvpn
WorkingDirectory=/var/lib/myownvpn
ExecStart=/opt/myownvpn/current/venv/bin/python -I /opt/myownvpn/current/server/runtime.py
ExecReload=/usr/bin/python3 -I -c "import os,signal,sys;os.kill(int(sys.argv[1]),signal.SIGHUP)" $MAINPID
Restart=on-failure
RestartSec=3
TimeoutStopSec=15
KillSignal=SIGTERM
LoadCredential=access-key:/etc/myownvpn/credentials/health-key
LoadCredential=server-cert.pem:/etc/myownvpn/credentials/server-cert.pem
LoadCredential=server-key.pem:/etc/myownvpn/credentials/server-key.pem
StateDirectory=myownvpn
StateDirectoryMode=0700
LogsDirectory=myownvpn
LogsDirectoryMode=0700
UMask=0077
LimitCORE=0
LimitNOFILE=4096
TasksMax=256
MemoryMax=512M
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices={'no' if vpn else 'yes'}
{('DevicePolicy=closed' + chr(10) + 'DeviceAllow=/dev/net/tun rw') if vpn else ''}
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
CapabilityBoundingSet={capability}
AmbientCapabilities={capability}
StandardOutput=journal
StandardError=journal
SyslogIdentifier=myownvpn

[Install]
WantedBy=multi-user.target
"""
