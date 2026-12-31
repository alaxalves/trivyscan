import hashlib
import io
import json
import os
import subprocess
import tarfile
import zipfile

import pytest

from trivyscan import get_bin, scan
from trivyscan.src import trivyscan as mod


def make_archive(suffix):
    buf = io.BytesIO()
    if suffix.endswith(".zip"):
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("trivy.exe", b"fake trivy")
    else:
        with tarfile.open(fileobj=buf, mode="w:gz") as t:
            info = tarfile.TarInfo("trivy")
            info.size = len(b"fake trivy")
            t.addfile(info, io.BytesIO(b"fake trivy"))
    return buf.getvalue()


@pytest.fixture
def fake_release(monkeypatch, tmp_path):
    """Serve a fake release for a chosen platform and record requested URLs."""
    monkeypatch.delenv("TRIVYSCAN_BINARY", raising=False)
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    urls = []

    def setup(system, machine, key, checksum=None):
        suffix = mod.ASSETS[key][0]
        data = make_archive(suffix)
        monkeypatch.setattr(mod.platform, "system", lambda: system)
        monkeypatch.setattr(mod.platform, "machine", lambda: machine)
        monkeypatch.setitem(
            mod.ASSETS, key, (suffix, checksum or hashlib.sha256(data).hexdigest())
        )

        def urlopen(url, timeout):
            urls.append(url)
            return io.BytesIO(data)

        monkeypatch.setattr(mod.urllib.request, "urlopen", urlopen)
        return urls

    return setup


@pytest.mark.parametrize("system, machine, key", [
    ("Linux", "x86_64", ("Linux", "x86_64")),
    ("Linux", "aarch64", ("Linux", "arm64")),
    ("Darwin", "arm64", ("Darwin", "arm64")),
    ("Windows", "AMD64", ("Windows", "x86_64")),
])
def test_get_bin_downloads_once(fake_release, system, machine, key):
    urls = fake_release(system, machine, key)
    path = get_bin()
    with open(path, "rb") as f:
        assert f.read() == b"fake trivy"
    assert os.access(path, os.X_OK)
    assert get_bin() == path
    assert len(urls) == 1
    assert urls[0].endswith(mod.ASSETS[key][0])


def test_get_bin_rejects_bad_checksum(fake_release, tmp_path):
    fake_release("Linux", "x86_64", ("Linux", "x86_64"), checksum="0" * 64)
    with pytest.raises(RuntimeError, match="Checksum mismatch"):
        get_bin()
    assert not [p for p in tmp_path.rglob("*") if p.is_file()]


def test_get_bin_unsupported_platform(fake_release, monkeypatch):
    fake_release("Linux", "riscv64", ("Linux", "x86_64"))
    with pytest.raises(RuntimeError, match="TRIVYSCAN_BINARY"):
        get_bin()


def test_get_bin_override(monkeypatch, tmp_path):
    binary = tmp_path / "trivy"
    monkeypatch.setenv("TRIVYSCAN_BINARY", str(binary))
    with pytest.raises(FileNotFoundError):
        get_bin()
    binary.touch()
    assert get_bin() == str(binary)


def test_scan_returns_report(monkeypatch, tmp_path):
    output = tmp_path / "out.json"
    calls = []

    def run(cmd, check):
        calls.append(cmd)
        output.write_text(json.dumps({"Results": []}))

    monkeypatch.setattr(mod, "get_bin", lambda: "trivy")
    monkeypatch.setattr(mod.subprocess, "run", run)
    assert scan("alpine:3.20", output_file=output, severity="LOW") == {"Results": []}
    assert calls[0][:2] == ["trivy", "image"]
    assert calls[0][calls[0].index("--severity") + 1] == "LOW"
    assert calls[0][-2:] == ["--", "alpine:3.20"]


def test_scan_propagates_failure(monkeypatch):
    def run(cmd, check):
        raise subprocess.CalledProcessError(1, cmd)

    monkeypatch.setattr(mod, "get_bin", lambda: "trivy")
    monkeypatch.setattr(mod.subprocess, "run", run)
    with pytest.raises(subprocess.CalledProcessError):
        scan("nope")
