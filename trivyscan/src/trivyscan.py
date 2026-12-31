import hashlib
import json
import logging
import os
import platform
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path

logger = logging.getLogger(__name__)

TRIVY_VERSION = "0.77.0"
DOWNLOAD_URL = "https://github.com/aquasecurity/trivy/releases/download"

# (system, machine) -> (release asset suffix, SHA-256 of the archive).
# Update the hashes together with TRIVY_VERSION, from trivy_<version>_checksums.txt.
ASSETS = {
    ("Linux", "x86_64"): (
        "Linux-64bit.tar.gz",
        "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6",
    ),
    ("Linux", "arm64"): (
        "Linux-ARM64.tar.gz",
        "fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595",
    ),
    ("Darwin", "x86_64"): (
        "macOS-64bit.tar.gz",
        "80418b41b3371b2013a28d438f6051e0d430ba6619a71efb4bcb423b367fdfd7",
    ),
    ("Darwin", "arm64"): (
        "macOS-ARM64.tar.gz",
        "83a0ed9b360e31c07b9bdfed3dadea01136f83fbe3b7f6f57112b2aa033783c5",
    ),
    ("Windows", "x86_64"): (
        "windows-64bit.zip",
        "a9edb7f1fa8cc1617368dc9012a949448f37e0649f3995028bf15d0915115ceb",
    ),
}
MACHINE_ALIASES = {"amd64": "x86_64", "aarch64": "arm64"}


def _install_dir():
    if platform.system() == "Windows":
        base = os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local"
    else:
        base = os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache"
    return Path(base) / "trivyscan" / TRIVY_VERSION


def _download(target):
    """Download Trivy, verify its checksum, and install it at ``target``."""
    system = platform.system()
    machine = platform.machine().lower()
    machine = MACHINE_ALIASES.get(machine, machine)
    if (system, machine) not in ASSETS:
        raise RuntimeError(
            f"No Trivy download for {system}/{machine}. "
            "Set TRIVYSCAN_BINARY to the path of an installed trivy."
        )
    suffix, expected = ASSETS[system, machine]
    url = f"{DOWNLOAD_URL}/v{TRIVY_VERSION}/trivy_{TRIVY_VERSION}_{suffix}"

    target.parent.mkdir(parents=True, exist_ok=True)
    # Work beside the target so the final rename is atomic.
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        archive = Path(tmp) / "archive"
        extracted = Path(tmp) / target.name

        logger.info("Downloading Trivy %s from %s", TRIVY_VERSION, url)
        digest = hashlib.sha256()
        with urllib.request.urlopen(url, timeout=60) as response, open(archive, "wb") as out:
            for chunk in iter(lambda: response.read(1024 * 1024), b""):
                digest.update(chunk)
                out.write(chunk)
        if digest.hexdigest() != expected:
            raise RuntimeError(
                f"Checksum mismatch for {url}: expected {expected}, got {digest.hexdigest()}"
            )

        if suffix.endswith(".zip"):
            with zipfile.ZipFile(archive) as z, z.open(target.name) as src, open(extracted, "wb") as out:
                shutil.copyfileobj(src, out)
        else:
            with tarfile.open(archive) as t, t.extractfile(target.name) as src, open(extracted, "wb") as out:
                shutil.copyfileobj(src, out)
        extracted.chmod(0o755)
        os.replace(extracted, target)


def get_bin():
    """
    Returns the path to the Trivy binary, downloading it on first use.

    Set the TRIVYSCAN_BINARY environment variable to use an existing binary instead.
    """
    override = os.environ.get("TRIVYSCAN_BINARY")
    if override:
        if not os.path.isfile(override):
            raise FileNotFoundError(f"TRIVYSCAN_BINARY does not exist: {override}")
        return override

    target = _install_dir() / ("trivy.exe" if platform.system() == "Windows" else "trivy")
    if not target.exists():
        _download(target)
    return str(target)


def scan(
    docker_image,
    cache_dir="cache/",
    output_file="scan-results.json",
    severity="HIGH,CRITICAL",
    timeout="12m0s",
):
    """
    Runs a Trivy security scan on a Docker image.

    :param docker_image: Docker image full name with tag
    :param cache_dir: Directory to store Trivy cache
    :param output_file: Path to save the scan results
    :param severity: Comma-separated severities to report
    :param timeout: Trivy timeout, as a Go duration such as "12m0s"
    :return: The JSON report as a dict
    :raises subprocess.CalledProcessError: If Trivy fails
    """
    trivy_cmd = [
        get_bin(), "image",
        "--exit-code", "0",
        "--format", "json",
        "-o", str(output_file),
        "--timeout", timeout,
        "--cache-dir", str(cache_dir),
        "--severity", severity,
        "--", docker_image,
    ]

    logger.info("Scanning %s", docker_image)
    subprocess.run(trivy_cmd, check=True)
    with open(output_file, encoding="utf-8") as f:
        return json.load(f)
