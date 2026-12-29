"""Reproducible Windows helper build plus the unmodified signed Wintun DLL."""

import hashlib
import io
import json
import os
import pathlib
import platform
import shutil
import subprocess
import urllib.request
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
SOURCE = pathlib.Path(__file__).resolve().parent
DRIVER_URL = "https://www.wintun.net/builds/wintun-0.14.1.zip"
DRIVER_ZIP_SHA = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
DRIVER_DLL_SHA = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"


def build():
    if os.name != "nt" or platform.machine().lower() not in ("amd64", "x86_64"):
        raise SystemExit("The helper currently targets Windows amd64")
    local_go = ROOT / ".local/toolchains/go/bin/go.exe"
    go = str(local_go) if local_go.is_file() else shutil.which("go")
    if not go or subprocess.check_output([go, "version"], text=True).split()[2] != "go1.27.3":
        raise SystemExit("Go 1.27.3 is required to build the Windows network helper")
    out = ROOT / ".local/tun-helper"
    out.mkdir(parents=True, exist_ok=True)
    cache = ROOT / ".local/wintun-0.14.1.zip"
    if not cache.is_file() or hashlib.sha256(cache.read_bytes()).hexdigest() != DRIVER_ZIP_SHA:
        with urllib.request.urlopen(DRIVER_URL, timeout=30) as response:
            data = response.read(8 * 1024 * 1024 + 1)
        if hashlib.sha256(data).hexdigest() != DRIVER_ZIP_SHA:
            raise ValueError("Wintun archive hash mismatch")
        cache.write_bytes(data)
    with zipfile.ZipFile(io.BytesIO(cache.read_bytes())) as archive:
        dll = archive.read("wintun/bin/amd64/wintun.dll")
        if hashlib.sha256(dll).hexdigest() != DRIVER_DLL_SHA:
            raise ValueError("Wintun DLL hash mismatch")
        (out / "wintun.dll").write_bytes(dll)
        licenses = out / "licenses"
        licenses.mkdir(exist_ok=True)
        (licenses / "Wintun.txt").write_bytes(archive.read("wintun/LICENSE.txt"))
    subprocess.run([go, "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags=-s -w -H=windowsgui", "-o", str(out / "MyownvpnTun.exe"), "."], cwd=SOURCE, check=True)
    # Binary dependencies only: tooling from a dependency's tools.go is not shipped.
    for module in ("github.com/Microsoft/go-winio", "github.com/tailscale/wf", "go4.org/netipx", "golang.org/x/sys"):
        info = json.loads(subprocess.check_output([go, "list", "-m", "-json", module], cwd=SOURCE, text=True))
        shutil.copyfile(pathlib.Path(info["Dir"]) / "LICENSE", licenses / (module.replace("/", "-") + ".txt"))
    goroot = subprocess.check_output([go, "env", "GOROOT"], text=True).strip()
    shutil.copyfile(pathlib.Path(goroot) / "LICENSE", licenses / "Go.txt")
    return out


if __name__ == "__main__":
    print(build())
