# trivyscan

**trivyscan** is a Python package that simplifies security scanning of Docker images using [Trivy](https://trivy.dev/latest/). It downloads the right Trivy binary on first use, so you don’t need to install Trivy separately.

## 🔍 Overview

[Trivy](https://trivy.dev/latest/) is a comprehensive open-source vulnerability scanner for containers and other artifacts, capable of detecting CVEs and misconfigurations across code repositories, container images, file systems, and more.

**trivyscan** provides a Python wrapper to interact with Trivy programmatically, enabling integration with your own tools or CI/CD pipelines.

## ⚙️ Installation

Install via pip:

```bash
pip install trivyscan
```

## 🚀 Usage

Basic usage example:

```python
from trivyscan import scan

report = scan('your-image-name:tag')

for result in report.get('Results', []):
    for vuln in result.get('Vulnerabilities', []):
        print(vuln['VulnerabilityID'], vuln['Severity'], vuln['PkgName'])
```

`scan` returns the Trivy JSON report as a dict and also saves it to a file. Options:

| Argument | Default | Description |
| --- | --- | --- |
| `cache_dir` | `cache/` | Where Trivy stores its vulnerability database |
| `output_file` | `scan-results.json` | Where the JSON report is saved |
| `severity` | `HIGH,CRITICAL` | Comma-separated severities to report |
| `timeout` | `12m0s` | Trivy timeout |

### The Trivy binary

The first scan downloads a pinned Trivy release from GitHub, verifies its SHA-256 checksum, and keeps it in `~/.cache/trivyscan` (`%LOCALAPPDATA%\trivyscan` on Windows). Linux and macOS (x86-64 and ARM64) and Windows (x86-64) are supported.

To use a Trivy you already have, for example offline, set `TRIVYSCAN_BINARY` to its path.

## 📁 Project Structure

- `trivyscan/`: Core module containing the logic to run Trivy
- `test/`: Unit tests for the package
- `pyproject.toml`: Package configuration and dependencies

## 🧪 Running Tests

Run the tests using:

```bash
pip install -e '.[test]'
pytest
```

## 🤝 Contributing

Contributions are welcome! Feel free to open issues or submit pull requests.

## 📄 License

This project is licensed under the [MIT License](LICENSE).

---

For more information, visit the official repository: [https://github.com/alaxalves/trivyscan](https://github.com/alaxalves/trivyscan)
