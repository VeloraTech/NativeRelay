"""Tiny offline PEP 517 wheel builder; runtime remains standard-library only."""
from pathlib import Path
import base64
import csv
import hashlib
import io
import tomllib
from zipfile import ZIP_DEFLATED, ZipFile

NAME = "nativerelay"
VERSION = "0.5.2"


def get_requires_for_build_wheel(config_settings=None):
    return []


def _project_metadata():
    project = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))["project"]
    lines = [
        "Metadata-Version: 2.1",
        f"Name: {project['name']}",
        f"Version: {project['version']}",
        f"Summary: {project['description']}",
        f"Home-page: {project.get('urls', {}).get('Homepage', '')}",
        f"Requires-Python: {project['requires-python']}",
    ]

    for author in project.get("authors", []):
        if author.get("name"):
            lines.append(f"Author: {author['name']}")
        if author.get("email"):
            lines.append(f"Author-email: {author['email']}")

    for maintainer in project.get("maintainers", []):
        if maintainer.get("name"):
            lines.append(f"Maintainer: {maintainer['name']}")
        if maintainer.get("email"):
            lines.append(f"Maintainer-email: {maintainer['email']}")

    if project.get("license"):
        lines.append(f"License: {project['license']}")

    for classifier in project.get("classifiers", []):
        lines.append(f"Classifier: {classifier}")

    for label, url in project.get("urls", {}).items():
        lines.append(f"Project-URL: {label}, {url}")

    readme_path = Path(project.get("readme", "README.md"))
    readme = readme_path.read_text(encoding="utf-8")
    lines.append("Description-Content-Type: text/markdown; charset=UTF-8")
    return ("\n".join(lines) + "\n\n" + readme).encode("utf-8")


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    output = Path(wheel_directory)
    output.mkdir(parents=True, exist_ok=True)
    filename = f"{NAME}-{VERSION}-py3-none-any.whl"
    dist = f"{NAME}-{VERSION}.dist-info"
    files = []
    for package in (Path("nativerelay"), Path("collectors")):
        for path in package.rglob("*.py"):
            if "__pycache__" not in path.parts:
                files.append(path)

    record = []
    with ZipFile(output / filename, "w", ZIP_DEFLATED) as wheel:
        for path in files:
            content = path.read_bytes()
            wheel.writestr(path.as_posix(), content)
            record.append(_record_row(path.as_posix(), content))

        metadata = f"{dist}/METADATA"
        content = _project_metadata()
        wheel.writestr(metadata, content)
        record.append(_record_row(metadata, content))

        wheel_file = f"{dist}/WHEEL"
        content = b"Wheel-Version: 1.0\nGenerator: nativerelay.build\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
        wheel.writestr(wheel_file, content)
        record.append(_record_row(wheel_file, content))

        entrypoints = f"{dist}/entry_points.txt"
        content = (
            b"[console_scripts]\n"
            b"nativerelay = nativerelay.cli:main\n"
            b"nativerelay-broker = nativerelay.privacy.broker_host:main\n"
            b"nativerelay-privacy = nativerelay.privacy.runtime_cli:main\n"
        )
        wheel.writestr(entrypoints, content)
        record.append(_record_row(entrypoints, content))

        record_path = f"{dist}/RECORD"
        record.append((record_path, "", ""))
        stream = io.StringIO(newline="")
        csv.writer(stream, lineterminator="\n").writerows(record)
        wheel.writestr(record_path, stream.getvalue())

    return filename


def _record_row(path, content):
    digest = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).rstrip(b"=").decode("ascii")
    return (path, f"sha256={digest}", str(len(content)))
