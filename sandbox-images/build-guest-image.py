#!/usr/bin/env python3
"""Build the Luigi guest image from pinned, SHA-256-verified inputs (ADR-0054 (j), ADR-0026).

Run it with `python3 -I sandbox-images/build-guest-image.py <command> ...`. It uses only the
Python standard library, never a shell, and never runs a downloaded file.

Commands:
    fetch-firecracker --arch ARCH --dest DIR
    fetch-gvisor --arch ARCH --dest DIR
    fetch-model [--cache DIR]
    build-llama-server --arch ARCH --out DIR [--engine docker|podman] [--cache DIR]
    build --arch ARCH --out DIR [--recipe guest-agent|ai-guest|model-server] [--agent-binary PATH] [--cache DIR]
          [--llama-server PATH] [--model-cache DIR] [--check-reproducible]
    verify --dir DIR

Exit codes: 0 success, 1 failure, 2 usage error.
"""

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path, PurePosixPath

ARCHES = ("x86_64", "aarch64")
MAX_DOWNLOAD_BYTES = 200 * 1024 * 1024
DOWNLOAD_TIMEOUT_SECONDS = 60
CHUNK_BYTES = 1024 * 1024
ZERO_SHA256 = "0" * 64
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
UUID_PATTERN = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
FORMAT_VERSION = 1
KERNEL_FILE = "vmlinux"
ROOTFS_FILE = "rootfs.ext4"
MANIFEST_FILE = "guest-image.json"
AGENT_NAME = "luigi-guest-agent"
AGENT_GUEST_PATH = "/sbin/luigi-guest-agent"
PT_INTERP = 3
REPO_ROOT = Path(__file__).resolve().parent.parent
PINS_PATH = REPO_ROOT / "sandbox-images" / "pins.toml"
ROOTFS_SPEC_PATH = REPO_ROOT / "sandbox-images" / "guest-agent-rootfs.toml"
MODEL_PINS_PATH = REPO_ROOT / "sandbox-images" / "model-pins.toml"
GVISOR_PINS_PATH = REPO_ROOT / "sandbox-images" / "gvisor-pins.toml"
GVISOR_RUNSC_FILE = "runsc"
GVISOR_FILE_PATTERN = re.compile(r"^(runsc|gvisor-bin/[A-Za-z0-9][A-Za-z0-9._-]*)$")
MODEL_ROOTFS_SPEC_PATH = REPO_ROOT / "sandbox-images" / "model-rootfs.toml"
AGENT_MANIFEST_PATH = REPO_ROOT / "sandbox-images" / "guest-agent" / "Cargo.toml"

# AI guest image (ADR-0068 (c)): the AI guest binary as PID 1, installed at the agent's path.
AI_GUEST_ROOTFS_SPEC_PATH = REPO_ROOT / "sandbox-images" / "ai-guest-rootfs.toml"
AI_GUEST_MANIFEST_PATH = REPO_ROOT / "sandbox-images" / "ai-guest" / "Cargo.toml"
AI_GUEST_BINARY_NAME = "luigi-ai-guest"
AI_GUEST_IMAGE_NAME = "luigi-ai-guest"
# Model guest (ADR-0068 (d)): PID 1 of the model image, which starts llama-server and serves
# serve_model_completion.
MODEL_GUEST_MANIFEST_PATH = REPO_ROOT / "sandbox-images" / "model-guest" / "Cargo.toml"
MODEL_GUEST_BINARY_NAME = "luigi-model-guest"
# The Cargo manifest and binary name of the agent each guest image recipe builds.
AGENT_BUILDS = {
    "guest-agent": (AGENT_MANIFEST_PATH, AGENT_NAME),
    "ai-guest": (AI_GUEST_MANIFEST_PATH, AI_GUEST_BINARY_NAME),
    "model-server": (MODEL_GUEST_MANIFEST_PATH, MODEL_GUEST_BINARY_NAME),
}
MESSAGES_PATH = REPO_ROOT / "crates" / "luigi-guest-agent" / "src" / "protocol" / "messages.rs"

# Model image (ADR-0069).
RECIPE_FILES = {
    "guest-agent": ROOTFS_SPEC_PATH,
    "ai-guest": AI_GUEST_ROOTFS_SPEC_PATH,
    "model-server": MODEL_ROOTFS_SPEC_PATH,
}
RECIPE_SOURCES = {
    "guest-agent": ("agent",),
    "ai-guest": ("agent",),
    "model-server": ("agent", "llama-server", "llama-server-arguments"),
}
MODEL_MANIFEST_FILE = "model-image.json"
WEIGHTS_FILE = "weights.ext4"
LLAMA_SERVER_FILE = "llama-server"
LLAMA_SERVER_RECORD_FILE = "llama-server.json"
WEIGHTS_FILE_IN_DRIVE = "model.gguf"
WEIGHTS_MOUNT_POINT = "/models"
LLAMA_SERVER_GUEST_PATH = "/usr/bin/llama-server"
LLAMA_SERVER_UID = 65534
# Permissive licences a pinned artifact may carry (ADR-0046, ADR-0069 (a)).
ALLOWED_LICENSES = ("Apache-2.0", "MIT")
# No per-artifact max_bytes may exceed this, whatever pins say.
HARD_MAX_ARTIFACT_BYTES = 1024 * 1024 * 1024
COMMIT_PATTERN = re.compile(r"^[0-9a-f]{40}$")
IMAGE_DIGEST_PATTERN = re.compile(r"^[a-z0-9][a-z0-9./:_-]*@sha256:[0-9a-f]{64}$")
PACKAGE_PATTERN = re.compile(r"^[a-z0-9][a-z0-9+._-]*=[0-9][0-9A-Za-z._+-]*$")
REPOSITORY_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$")
FILE_NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
# Allowed ranges of the [llama_server] recipe table.
LLAMA_SERVER_LIMITS = {
    "parallel": (1, 64),
    "threads": (1, 64),
    "ctx_per_slot": (256, 32768),
    "max_predict": (1, 8192),
    "port": (1024, 65535),
}
CONTAINER_ENGINES = ("docker", "podman")
CONTAINER_PLATFORMS = {"x86_64": "linux/amd64", "aarch64": "linux/arm64"}
BUILD_TIMEOUT_SECONDS = 3600

# A pinned mke2fs configuration so the file system features do not depend on the build host.
MKE2FS_CONFIG_TEXT = """[defaults]
\tbase_features = sparse_super,large_file,filetype,resize_inode,dir_index,ext_attr
\tblocksize = 4096
\tinode_size = 256
\tinode_ratio = 16384
\tlazy_itable_init = false

[fs_types]
\text4 = {
\t\tfeatures = has_journal,extent,huge_file,flex_bg,metadata_csum,64bit,dir_nlink,extra_isize
\t}
"""


class BuildError(Exception):
    """A failure that is reported to the user as one line and exit code 1."""


# ----------------------------------------------------------------------------------------------
# Pins
# ----------------------------------------------------------------------------------------------


def validate_sha256(value, field):
    """Return a lowercase SHA-256 string, or raise BuildError when it is not usable."""
    if not isinstance(value, str) or not SHA256_PATTERN.match(value):
        raise BuildError(f"pins.toml: {field} must be 64 lowercase hexadecimal characters")
    if value == ZERO_SHA256:
        raise BuildError(f"pins.toml is not filled in: {field} is a placeholder of zeros")
    return value


def validate_download(entry, field):
    """Check one {url, sha256} table and return it as a plain dict."""
    if not isinstance(entry, dict):
        raise BuildError(f"pins.toml: {field} must be a table")
    url = entry.get("url")
    if not isinstance(url, str) or urllib.parse.urlparse(url).scheme != "https":
        raise BuildError(f"pins.toml: {field}.url must be an https URL")
    return {"url": url, "sha256": validate_sha256(entry.get("sha256"), f"{field}.sha256")}


def validate_pins(pins):
    """Validate the parsed pins.toml structure and return it unchanged."""
    if pins.get("schema_version") != 1:
        raise BuildError("pins.toml: only schema_version 1 is supported")
    if not isinstance(pins.get("source_date_epoch"), int) or pins["source_date_epoch"] < 0:
        raise BuildError("pins.toml: source_date_epoch must be a non-negative integer")
    for section in ("firecracker", "kernel"):
        table = pins.get(section)
        if not isinstance(table, dict):
            raise BuildError(f"pins.toml: [{section}] is missing")
        version = table.get("version")
        if not isinstance(version, str) or not version or version.startswith("v"):
            raise BuildError(f"pins.toml: {section}.version must be set without a leading v")
        for arch in ARCHES:
            validate_download(table.get(arch), f"{section}.{arch}")
    image = pins.get("guest_image")
    if not isinstance(image, dict):
        raise BuildError("pins.toml: [guest_image] is missing")
    if not isinstance(image.get("name"), str) or not image["name"]:
        raise BuildError("pins.toml: guest_image.name must be set")
    size = image.get("rootfs_size_mib")
    if not isinstance(size, int) or size < 1:
        raise BuildError("pins.toml: guest_image.rootfs_size_mib must be a positive integer")
    for key in ("filesystem_uuid", "hash_seed"):
        if not isinstance(image.get(key), str) or not UUID_PATTERN.match(image[key]):
            raise BuildError(f"pins.toml: guest_image.{key} must be a lowercase UUID")
    return pins


def load_pins(path):
    """Read pins.toml and return (validated pins, SHA-256 of the raw file bytes)."""
    try:
        raw = Path(path).read_bytes()
    except OSError as error:
        raise BuildError(f"cannot read {path}: {error}") from error
    try:
        pins = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise BuildError(f"pins.toml is malformed: {error}") from error
    return validate_pins(pins), hashlib.sha256(raw).hexdigest()


def model_pins_error(message):
    """Return a BuildError about model-pins.toml."""
    return BuildError(f"model-pins.toml: {message}")


def validate_max_bytes(table, field):
    """Check a per-artifact max_bytes (a positive integer no larger than the hard ceiling)."""
    max_bytes = table.get("max_bytes")
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes < 1:
        raise model_pins_error(f"{field}.max_bytes must be a positive integer")
    if max_bytes > HARD_MAX_ARTIFACT_BYTES:
        raise model_pins_error(f"{field}.max_bytes is above the {HARD_MAX_ARTIFACT_BYTES}-byte ceiling")
    return max_bytes


def validate_license(table, field):
    """Check that the SPDX licence of an artifact is one of the permissive licences Luigi accepts."""
    license_id = table.get("spdx_license")
    if license_id not in ALLOWED_LICENSES:
        allowed = ", ".join(ALLOWED_LICENSES)
        raise model_pins_error(f"{field}.spdx_license must be one of {allowed} (ADR-0069 (a))")
    return license_id


def validate_pinned_string(table, key, pattern, field):
    """Return table[key] when it is a string that matches pattern, or raise BuildError."""
    value = table.get(key)
    if not isinstance(value, str) or not pattern.match(value):
        raise model_pins_error(f"{field}.{key} is missing or malformed")
    return value


def validate_llama_cpp_pins(table):
    """Check the [llama_cpp] table: version, commit, archive URL of that commit, hash, licence, cap."""
    if not isinstance(table, dict):
        raise model_pins_error("[llama_cpp] is missing")
    version = table.get("version")
    if not isinstance(version, str) or not version or version.startswith("v"):
        raise model_pins_error("llama_cpp.version must be set without a leading v")
    commit = validate_pinned_string(table, "commit", COMMIT_PATTERN, "llama_cpp")
    expected_url = f"https://github.com/ggml-org/llama.cpp/archive/{commit}.tar.gz"
    if table.get("url") != expected_url:
        raise model_pins_error(f"llama_cpp.url must be the source archive of the pinned commit: {expected_url}")
    try:
        validate_sha256(table.get("sha256"), "llama_cpp.sha256")
    except BuildError as error:
        raise model_pins_error(str(error).removeprefix("pins.toml: ")) from error
    validate_license(table, "llama_cpp")
    validate_max_bytes(table, "llama_cpp")
    builder = table.get("builder")
    if not isinstance(builder, dict):
        raise model_pins_error("[llama_cpp.builder] is missing")
    validate_pinned_string(builder, "image", IMAGE_DIGEST_PATTERN, "llama_cpp.builder")
    packages = builder.get("packages")
    if not isinstance(packages, list) or not packages:
        raise model_pins_error("llama_cpp.builder.packages must list name=version entries")
    for package in packages:
        if not isinstance(package, str) or not PACKAGE_PATTERN.match(package):
            raise model_pins_error(f"llama_cpp.builder.packages has an unpinned entry: {package!r}")
    return table


def validate_model_table(table):
    """Check the [model] table: URL at the pinned revision, hash, size, licence and size cap."""
    if not isinstance(table, dict):
        raise model_pins_error("[model] is missing")
    validate_pinned_string(table, "id", FILE_NAME_PATTERN, "model")
    repository = validate_pinned_string(table, "repository", REPOSITORY_PATTERN, "model")
    revision = validate_pinned_string(table, "revision", COMMIT_PATTERN, "model")
    file_name = validate_pinned_string(table, "file", FILE_NAME_PATTERN, "model")
    if not file_name.endswith(".gguf"):
        raise model_pins_error("model.file must be a .gguf file")
    base = f"https://huggingface.co/{repository}/resolve/{revision}"
    if table.get("url") != f"{base}/{file_name}":
        raise model_pins_error(f"model.url must be the file at the pinned revision: {base}/{file_name}")
    if table.get("license_url") != f"{base}/LICENSE":
        raise model_pins_error(f"model.license_url must be the LICENSE at the pinned revision: {base}/LICENSE")
    for key in ("sha256", "license_sha256"):
        try:
            validate_sha256(table.get(key), f"model.{key}")
        except BuildError as error:
            raise model_pins_error(str(error).removeprefix("pins.toml: ")) from error
    validate_license(table, "model")
    max_bytes = validate_max_bytes(table, "model")
    size = table.get("size_bytes")
    if not isinstance(size, int) or isinstance(size, bool) or size < 1:
        raise model_pins_error("model.size_bytes must be a positive integer")
    if size > max_bytes:
        raise model_pins_error("model.size_bytes is larger than model.max_bytes")
    return table


def validate_model_image_table(table, model_size):
    """Check the [model_image] table and that the weights fit their data drive."""
    if not isinstance(table, dict):
        raise model_pins_error("[model_image] is missing")
    validate_pinned_string(table, "name", FILE_NAME_PATTERN, "model_image")
    for key in ("rootfs_size_mib", "weights_size_mib"):
        value = table.get(key)
        if not isinstance(value, int) or isinstance(value, bool) or value < 1:
            raise model_pins_error(f"model_image.{key} must be a positive integer")
    for key in ("filesystem_uuid", "hash_seed", "weights_filesystem_uuid"):
        validate_pinned_string(table, key, UUID_PATTERN, "model_image")
    # Leave room for the file system's own metadata (inode tables, bitmaps, directory).
    if model_size + 16 * 1024 * 1024 > table["weights_size_mib"] * 1024 * 1024:
        raise model_pins_error("model_image.weights_size_mib is too small for model.size_bytes")
    return table


def validate_model_pins(pins):
    """Validate the parsed model-pins.toml structure and return it unchanged."""
    if pins.get("schema_version") != 1:
        raise model_pins_error("only schema_version 1 is supported")
    epoch = pins.get("source_date_epoch")
    if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < 0:
        raise model_pins_error("source_date_epoch must be a non-negative integer")
    validate_llama_cpp_pins(pins.get("llama_cpp"))
    model = validate_model_table(pins.get("model"))
    validate_model_image_table(pins.get("model_image"), model["size_bytes"])
    return pins


def load_model_pins(path):
    """Read model-pins.toml and return (validated pins, SHA-256 of the raw file bytes)."""
    try:
        raw = Path(path).read_bytes()
    except OSError as error:
        raise BuildError(f"cannot read {path}: {error}") from error
    try:
        pins = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise model_pins_error(f"malformed: {error}") from error
    return validate_model_pins(pins), hashlib.sha256(raw).hexdigest()


# ----------------------------------------------------------------------------------------------
# Downloads
# ----------------------------------------------------------------------------------------------


class HttpsOnlyRedirects(urllib.request.HTTPRedirectHandler):
    """Refuses redirects that leave https."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlparse(newurl).scheme != "https":
            raise urllib.error.URLError(f"refusing a redirect to a non-https URL: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def sha256_file(path):
    """Return the SHA-256 of a file as lowercase hex."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(CHUNK_BYTES):
            digest.update(chunk)
    return digest.hexdigest()


def announced_length(response):
    """Return the Content-Length a response announces, or None when it has none or it is not a number."""
    headers = getattr(response, "headers", None)
    value = headers.get("Content-Length") if headers is not None else None
    try:
        return int(value) if value is not None else None
    except ValueError:
        return None


def download_verified(url, expected_sha256, dest_file, opener=None, max_bytes=None, expected_size=None):
    """Download an https URL to dest_file and verify its SHA-256 before anything uses it.

    max_bytes defaults to the 200 MiB cap; only an artifact with its own max_bytes in the pins passes
    a larger one. expected_size, when given, must match the byte count exactly. The file is deleted
    and BuildError raised on a size or hash problem. The parent directory must be a fresh directory
    that this build owns (or the model cache).
    """
    if urllib.parse.urlparse(url).scheme != "https":
        raise BuildError(f"refusing a non-https URL: {url}")
    cap = MAX_DOWNLOAD_BYTES if max_bytes is None else max_bytes
    opener = opener or urllib.request.build_opener(HttpsOnlyRedirects)
    digest = hashlib.sha256()
    written = 0
    try:
        with opener.open(url, timeout=DOWNLOAD_TIMEOUT_SECONDS) as response:
            length = announced_length(response)
            if length is not None and length > cap:
                raise BuildError(f"{url} announces {length} bytes, more than its cap of {cap} bytes")
            with open(dest_file, "wb") as out:
                while chunk := response.read(CHUNK_BYTES):
                    written += len(chunk)
                    if written > cap:
                        raise BuildError(f"{url} is larger than {cap} bytes")
                    digest.update(chunk)
                    out.write(chunk)
    except (OSError, urllib.error.URLError) as error:
        Path(dest_file).unlink(missing_ok=True)
        raise BuildError(f"download of {url} failed: {error}") from error
    except BuildError:
        Path(dest_file).unlink(missing_ok=True)
        raise
    if expected_size is not None and written != expected_size:
        Path(dest_file).unlink(missing_ok=True)
        raise BuildError(f"size mismatch for {url}: expected {expected_size} bytes, got {written}")
    if digest.hexdigest() != expected_sha256:
        Path(dest_file).unlink(missing_ok=True)
        raise BuildError(
            f"SHA-256 mismatch for {url}: expected {expected_sha256}, got {digest.hexdigest()}"
        )
    return Path(dest_file)


# ----------------------------------------------------------------------------------------------
# Firecracker archive
# ----------------------------------------------------------------------------------------------


def expected_archive_members(version, arch):
    """Return the exact tar member names of firecracker and jailer in the release archive."""
    folder = f"release-v{version}-{arch}"
    return {
        "firecracker": f"{folder}/firecracker-v{version}-{arch}",
        "jailer": f"{folder}/jailer-v{version}-{arch}",
    }


def select_safe_members(names, wanted):
    """Return {tool: member name} for the wanted exact names, or raise BuildError.

    Names with an absolute path, a parent reference or a backslash are refused outright.
    """
    available = set(names)
    selected = {}
    for tool, member in wanted.items():
        pure = PurePosixPath(member)
        if pure.is_absolute() or ".." in pure.parts or "\\" in member:
            raise BuildError(f"unsafe archive member name: {member}")
        if member not in available:
            raise BuildError(f"the archive does not contain {member}")
        selected[tool] = member
    return selected


def extract_firecracker(archive, version, arch, dest):
    """Extract exactly firecracker and jailer from a verified tgz into dest (mode 0755)."""
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    wanted = expected_archive_members(version, arch)
    try:
        with tarfile.open(archive, "r:gz") as tar:
            selected = select_safe_members(tar.getnames(), wanted)
            for tool, member in selected.items():
                info = tar.getmember(member)
                if not info.isreg() or info.size > MAX_DOWNLOAD_BYTES:
                    raise BuildError(f"archive member {member} is not a regular file of normal size")
                # The "data" filter (Python 3.11.4+) refuses anything unsafe; the exact member
                # names and the regular-file check above already hold on older Python 3.11.
                data_filter = getattr(tarfile, "data_filter", None)
                if data_filter is not None:
                    data_filter(info, str(dest))
                source = tar.extractfile(info)
                target = dest / tool
                with open(target, "wb") as out:
                    shutil.copyfileobj(source, out)
                target.chmod(0o755)
    except (tarfile.TarError, OSError) as error:
        raise BuildError(f"cannot extract the Firecracker archive: {error}") from error
    return {tool: dest / tool for tool in wanted}


def fetch_firecracker(pins, arch, dest):
    """Download, verify and extract the pinned Firecracker release for one architecture."""
    entry = pins["firecracker"][arch]
    with tempfile.TemporaryDirectory(prefix="luigi-fc-") as work:
        archive = download_verified(entry["url"], entry["sha256"], Path(work) / "firecracker.tgz")
        return extract_firecracker(archive, pins["firecracker"]["version"], arch, dest)


# ----------------------------------------------------------------------------------------------
# gVisor (runsc) release archive (ADR-0079)
# ----------------------------------------------------------------------------------------------


def gvisor_pins_error(message):
    """A BuildError about gvisor-pins.toml."""
    return BuildError(f"gvisor-pins.toml: {message}")


def validate_gvisor_pins(pins):
    """Check the shape of gvisor-pins.toml; raise BuildError naming the first problem."""
    if pins.get("schema_version") != 1:
        raise gvisor_pins_error("schema_version must be 1")
    table = pins.get("gvisor")
    if not isinstance(table, dict):
        raise gvisor_pins_error("the [gvisor] table is missing")
    release = table.get("release")
    if not isinstance(release, str) or not re.fullmatch(r"[0-9]{8}\.[0-9]+", release):
        raise gvisor_pins_error("gvisor.release must look like 20261214.0")
    if table.get("version_line") != f"runsc version release-{release}":
        raise gvisor_pins_error("gvisor.version_line must be 'runsc version release-<release>'")
    for arch in ARCHES:
        entry = table.get(arch)
        if not isinstance(entry, dict):
            raise gvisor_pins_error(f"the [gvisor.{arch}] table is missing")
        url = entry.get("url")
        if not isinstance(url, str) or urllib.parse.urlparse(url).scheme != "https":
            raise gvisor_pins_error(f"gvisor.{arch}.url must be an https URL")
        validate_sha256(entry.get("archive_sha256"), f"gvisor.{arch}.archive_sha256")
        files = entry.get("files")
        if not isinstance(files, list) or not all(
            isinstance(item, dict) and set(item) == {"sha256", "path"} for item in files
        ):
            raise gvisor_pins_error(
                f"gvisor.{arch}.files must be [[gvisor.{arch}.files]] tables with sha256 and path"
            )
        names = [item["path"] for item in files]
        if GVISOR_RUNSC_FILE not in names:
            raise gvisor_pins_error(f"gvisor.{arch}.files must pin runsc")
        if len(set(names)) != len(names):
            raise gvisor_pins_error(f"gvisor.{arch}.files pins a file twice")
        for item in files:
            name = item["path"]
            if not isinstance(name, str) or not GVISOR_FILE_PATTERN.match(name):
                raise gvisor_pins_error(f"gvisor.{arch}.files names an unexpected file: {name}")
            validate_sha256(item["sha256"], f"gvisor.{arch}.files {name}")


def load_gvisor_pins(path):
    """Load and validate gvisor-pins.toml; each arch's files become {path: sha256}."""
    try:
        pins = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise gvisor_pins_error(f"cannot read {path}: {error}") from error
    validate_gvisor_pins(pins)
    for arch in ARCHES:
        entry = pins["gvisor"][arch]
        entry["files"] = {item["path"]: item["sha256"] for item in entry["files"]}
    return pins


def extract_gvisor(archive, files, dest):
    """Extract exactly the pinned files from a verified gVisor archive into dest (mode 0755).

    files maps each archive member name (runsc, gvisor-bin/...) to its pinned SHA-256. Every
    extracted file is hashed; a file that does not match is deleted and BuildError raised.
    """
    dest = Path(dest)
    (dest / "gvisor-bin").mkdir(parents=True, exist_ok=True)
    try:
        with tarfile.open(archive, "r:bz2") as tar:
            selected = select_safe_members(tar.getnames(), {name: name for name in files})
            for name, member in selected.items():
                info = tar.getmember(member)
                if not info.isreg() or info.size > MAX_DOWNLOAD_BYTES:
                    raise BuildError(f"archive member {member} is not a regular file of normal size")
                data_filter = getattr(tarfile, "data_filter", None)
                if data_filter is not None:
                    data_filter(info, str(dest))
                source = tar.extractfile(info)
                target = dest / name
                with open(target, "wb") as out:
                    shutil.copyfileobj(source, out)
                target.chmod(0o755)
                if sha256_file(target) != files[name]:
                    target.unlink()
                    raise BuildError(f"{name} does not match its pinned SHA-256")
    except (tarfile.TarError, OSError) as error:
        raise BuildError(f"cannot extract the gVisor archive: {error}") from error
    return {name: dest / name for name in files}


def fetch_gvisor(pins, arch, dest, opener=None):
    """Download, verify and extract the pinned runsc and its gvisor-bin/ helpers."""
    entry = pins["gvisor"][arch]
    with tempfile.TemporaryDirectory(prefix="luigi-gvisor-") as work:
        archive = download_verified(
            entry["url"], entry["archive_sha256"], Path(work) / "gvisor.tar.bz2", opener
        )
        return extract_gvisor(archive, entry["files"], dest)


# ----------------------------------------------------------------------------------------------
# Static ELF check
# ----------------------------------------------------------------------------------------------


def is_static_elf(data):
    """Return True when data is a little-endian ELF without a PT_INTERP program header.

    Raises BuildError when data is not an ELF file or its headers are cut short.
    """
    if data[:4] != b"\x7fELF":
        raise BuildError("the agent binary is not an ELF file")
    if data[5] != 1:
        raise BuildError("the agent binary is not little-endian")
    if data[4] == 2:
        header = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
        phoff, phentsize, phnum = header[4], header[8], header[9]
    elif data[4] == 1:
        header = struct.unpack_from("<HHIIIIIHHHHHH", data, 16)
        phoff, phentsize, phnum = header[4], header[8], header[9]
    else:
        raise BuildError("the agent binary has an unknown ELF class")
    if phnum == 0 or phentsize < 4:
        raise BuildError("the agent binary has no program headers")
    for index in range(phnum):
        offset = phoff + index * phentsize
        if offset + 4 > len(data):
            raise BuildError("the agent binary has cut-off program headers")
        if struct.unpack_from("<I", data, offset)[0] == PT_INTERP:
            return False
    return True


# ----------------------------------------------------------------------------------------------
# Root file system recipe
# ----------------------------------------------------------------------------------------------


def validate_llama_server_settings(table, label):
    """Check the [llama_server] table of a model-server recipe and return it as a plain dict."""
    if not isinstance(table, dict):
        raise BuildError(f"{label}: a model-server recipe needs a [llama_server] table")
    unknown = sorted(set(table) - set(LLAMA_SERVER_LIMITS))
    if unknown:
        raise BuildError(f"{label}: [llama_server] has unknown keys: {', '.join(unknown)}")
    settings = {}
    for key, (low, high) in LLAMA_SERVER_LIMITS.items():
        value = table.get(key)
        if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
            raise BuildError(f"{label}: llama_server.{key} must be an integer from {low} to {high}")
        settings[key] = value
    return settings


def validate_ai_guest_image(table, label):
    """Check the [image] table of an ai-guest recipe and return it as a plain dict.

    It holds what pins.toml [guest_image] holds for the probe image: the name the host expects,
    the root file system size, and the file system UUID and hash seed of a reproducible build.
    """
    if not isinstance(table, dict):
        raise BuildError(f"{label}: an ai-guest recipe needs an [image] table")
    unknown = sorted(set(table) - {"name", "rootfs_size_mib", "filesystem_uuid", "hash_seed"})
    if unknown:
        raise BuildError(f"{label}: [image] has unknown keys: {', '.join(unknown)}")
    if table.get("name") != AI_GUEST_IMAGE_NAME:
        raise BuildError(f"{label}: image.name must be {AI_GUEST_IMAGE_NAME!r}, the name the host expects")
    size = table.get("rootfs_size_mib")
    if not isinstance(size, int) or isinstance(size, bool) or size < 1:
        raise BuildError(f"{label}: image.rootfs_size_mib must be a positive integer")
    for key in ("filesystem_uuid", "hash_seed"):
        if not isinstance(table.get(key), str) or not UUID_PATTERN.match(table[key]):
            raise BuildError(f"{label}: image.{key} must be a lowercase UUID")
    return dict(table)


def parse_rootfs_spec(text, label="guest-agent-rootfs.toml"):
    """Parse and validate a root file system recipe.

    Returns {'kind', 'directories', 'files', 'llama_server', 'image'}. The kind (default
    "guest-agent") fixes which file sources the recipe may use; each of those sources must appear
    exactly once. An ai-guest recipe also carries its [image] settings and installs the agent at
    the path the kernel command line starts.
    """
    try:
        spec = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise BuildError(f"{label} is malformed: {error}") from error
    if spec.get("schema_version") != 1:
        raise BuildError(f"{label}: only schema_version 1 is supported")
    kind = spec.get("kind", "guest-agent")
    if kind not in RECIPE_SOURCES:
        raise BuildError(f"{label}: unknown kind {kind!r}")
    allowed_sources = RECIPE_SOURCES[kind]
    directories = spec.get("directory", [])
    files = spec.get("file", [])
    seen = set()
    for entry_kind, entries in (("directory", directories), ("file", files)):
        for entry in entries:
            path = entry.get("path")
            mode = entry.get("mode")
            if not isinstance(path, str) or not path.startswith("/") or path == "/":
                raise BuildError(f"{label}: a {entry_kind} needs an absolute path")
            pure = PurePosixPath(path)
            if ".." in pure.parts or "." in pure.parts or "//" in path or path.endswith("/"):
                raise BuildError(f"{label}: unsafe path {path}")
            if not isinstance(mode, int) or not 0 <= mode <= 0o7777:
                raise BuildError(f"{label}: {path} needs an octal mode")
            if path in seen:
                raise BuildError(f"{label}: {path} is listed twice")
            seen.add(path)
    directory_paths = {entry["path"] for entry in directories}
    for entry in files:
        has_content = "content" in entry
        has_source = "source" in entry
        if has_content == has_source:
            raise BuildError(f"{label}: {entry['path']} needs either content or a source")
        if has_source and entry["source"] not in allowed_sources:
            raise BuildError(f"{label}: {entry['path']} has a source a {kind} recipe cannot use")
        if has_content and not isinstance(entry["content"], str):
            raise BuildError(f"{label}: {entry['path']} content must be text")
        parent = str(PurePosixPath(entry["path"]).parent)
        if parent != "/" and parent not in directory_paths:
            raise BuildError(f"{label}: the folder of {entry['path']} is not listed")
    for entry in directories:
        parent = str(PurePosixPath(entry["path"]).parent)
        if parent != "/" and parent not in directory_paths:
            raise BuildError(f"{label}: the folder of {entry['path']} is not listed")
    for source in allowed_sources:
        if sum(1 for entry in files if entry.get("source") == source) != 1:
            raise BuildError(f"{label}: exactly one file must have source = \"{source}\"")
    llama_server = None
    if kind == "model-server":
        llama_server = validate_llama_server_settings(spec.get("llama_server"), label)
        llama_paths = {entry["path"] for entry in files if entry.get("source") == "llama-server"}
        if llama_paths != {LLAMA_SERVER_GUEST_PATH}:
            raise BuildError(f"{label}: llama-server must be installed at {LLAMA_SERVER_GUEST_PATH}")
        if WEIGHTS_MOUNT_POINT not in directory_paths:
            raise BuildError(f"{label}: the weights mount point {WEIGHTS_MOUNT_POINT} is not listed")
    elif "llama_server" in spec:
        raise BuildError(f"{label}: only a model-server recipe may have a [llama_server] table")
    image = None
    if kind == "ai-guest":
        image = validate_ai_guest_image(spec.get("image"), label)
        agent_paths = {entry["path"] for entry in files if entry.get("source") == "agent"}
        if agent_paths != {AGENT_GUEST_PATH}:
            raise BuildError(f"{label}: the AI guest binary must be installed at {AGENT_GUEST_PATH}")
    elif "image" in spec:
        raise BuildError(f"{label}: only an ai-guest recipe may have an [image] table")
    return {
        "kind": kind,
        "directories": list(directories),
        "files": list(files),
        "llama_server": llama_server,
        "image": image,
    }


def load_recipe(recipe):
    """Read and parse the recipe file of a recipe name (guest-agent, ai-guest or model-server)."""
    if recipe not in RECIPE_FILES:
        raise BuildError(f"unknown recipe {recipe!r}; use one of {', '.join(RECIPE_FILES)}")
    path = RECIPE_FILES[recipe]
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise BuildError(f"cannot read {path}: {error}") from error
    spec = parse_rootfs_spec(text, path.name)
    if spec["kind"] != recipe:
        raise BuildError(f"{path.name}: kind is {spec['kind']!r}, expected {recipe!r}")
    return spec


def fix_times(staging, epoch):
    """Set the access and modification time of every entry under staging to the fixed epoch.

    Reading the tree (as mkfs does) moves the access times, so this runs before every build.
    Deepest entries go first so that changing a child never moves a parent's time.
    """
    staging = Path(staging)
    everything = [staging, *staging.rglob("*")]
    for target in sorted(everything, key=lambda item: len(item.parts), reverse=True):
        os.utime(target, (epoch, epoch), follow_symlinks=False)


def stage_rootfs(spec, agent_path, staging, epoch, sources=None):
    """Create the files and folders of the spec under staging with fixed modes and mtimes.

    sources maps a recipe source name to a file path or to bytes; "agent" defaults to agent_path.
    """
    staging = Path(staging)
    staging.mkdir(parents=True, exist_ok=True)
    sources = {"agent": agent_path, **(sources or {})}
    created = []
    for entry in sorted(spec["directories"], key=lambda item: item["path"]):
        target = staging / entry["path"].lstrip("/")
        target.mkdir(parents=True, exist_ok=True)
        created.append((target, entry["mode"]))
    for entry in sorted(spec["files"], key=lambda item: item["path"]):
        target = staging / entry["path"].lstrip("/")
        if "source" in entry:
            source = sources.get(entry["source"])
            if source is None:
                raise BuildError(f"no input was given for source {entry['source']!r}")
            if isinstance(source, bytes):
                target.write_bytes(source)
            else:
                shutil.copyfile(source, target)
        else:
            target.write_bytes(entry["content"].encode("utf-8"))
        created.append((target, entry["mode"]))
    for target, mode in created:
        target.chmod(mode)
    # The staging folder becomes "/" of the guest. Its mode must not depend on the umask: the agent
    # runs as nobody and needs to search "/" to reach /sbin.
    staging.chmod(0o755)
    fix_times(staging, epoch)
    return staging


# ----------------------------------------------------------------------------------------------
# ext4 and manifest
# ----------------------------------------------------------------------------------------------


def mkfs_command(staging, image_file, image_pins, label="luigi-root", size_key="rootfs_size_mib",
                 uuid_key="filesystem_uuid", extra_options=()):
    """Return the argument list that builds the ext4 file system without root.

    The defaults build a root file system. The weights drive passes its own label, size and UUID
    keys and extra options (few inodes, no reserved blocks).
    """
    return [
        "mkfs.ext4",
        "-q",
        "-F",
        "-d",
        str(staging),
        "-L",
        label,
        "-U",
        image_pins[uuid_key],
        "-E",
        f"root_owner=0:0,hash_seed={image_pins['hash_seed']}",
        "-b",
        "4096",
        "-O",
        "^has_journal",
        *extra_options,
        str(image_file),
        f"{image_pins[size_key]}M",
    ]


def ctime_commands(staging, epoch):
    """Return the debugfs script that sets the change time of every staged entry to epoch.

    mkfs.ext4 -d copies each file's change time, which utime cannot set: it is the moment
    fix_times ran. Without this, two builds a second apart differ.
    """
    staging = Path(staging)
    lines = [f'set_inode_field "/" ctime @{int(epoch)}']
    for entry in sorted(staging.rglob("*")):
        inside = "/" + entry.relative_to(staging).as_posix()
        if '"' in inside or "\n" in inside or "\\" in inside:
            raise BuildError(f"cannot fix the change time of {inside}: unsupported character in the name")
        lines.append(f'set_inode_field "{inside}" ctime @{int(epoch)}')
    return "\n".join(lines) + "\n"


def run_tool(command, environment, what):
    """Run a file system tool and raise BuildError when it cannot run or fails."""
    try:
        result = subprocess.run(
            command, env=environment, capture_output=True, text=True, check=False, timeout=300
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise BuildError(f"cannot run {what} (install e2fsprogs 1.47 or newer): {error}") from error
    if result.returncode != 0:
        raise BuildError(f"{what} failed: {result.stderr.strip() or result.stdout.strip()}")
    return result


def build_ext4(staging, image_file, pins, work_dir, image_pins=None, **mkfs_options):
    """Build an ext4 image from the staging folder.

    pins gives source_date_epoch; image_pins (default pins["guest_image"]) gives the UUID, hash
    seed and size. mkfs_options pass through to mkfs_command.
    """
    image_pins = pins["guest_image"] if image_pins is None else image_pins
    image_file = Path(image_file)
    image_file.unlink(missing_ok=True)
    fix_times(staging, pins["source_date_epoch"])
    config = Path(work_dir) / "mke2fs.conf"
    config.write_text(MKE2FS_CONFIG_TEXT, encoding="utf-8")
    epoch = str(pins["source_date_epoch"])
    environment = {
        "PATH": os.environ.get("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"),
        "E2FSPROGS_FAKE_TIME": epoch,
        "SOURCE_DATE_EPOCH": epoch,
        "MKE2FS_CONFIG": str(config),
        "LC_ALL": "C",
        "TZ": "UTC",
    }
    run_tool(mkfs_command(staging, image_file, image_pins, **mkfs_options), environment, "mkfs.ext4")
    script = Path(work_dir) / "ctime.debugfs"
    script.write_text(ctime_commands(staging, pins["source_date_epoch"]), encoding="utf-8")
    result = run_tool(["debugfs", "-w", "-f", str(script), str(image_file)], environment, "debugfs")
    failures = [line for line in result.stderr.splitlines() if not line.startswith("debugfs ")]
    if failures:
        raise BuildError(f"debugfs could not fix the change times: {failures[0]}")
    return image_file


def assemble_manifest(pins, pins_sha256, arch, kernel_sha256, rootfs_sha256, agent_sha256, protocol,
                      image_name=None):
    """Return the guest-image.json content as a dict (matches images/manifest.rs exactly).

    image_name defaults to the probe image's name in pins.toml; the AI guest passes its own.
    """
    return {
        "format_version": FORMAT_VERSION,
        "image_name": pins["guest_image"]["name"] if image_name is None else image_name,
        "arch": arch,
        "firecracker_version": pins["firecracker"]["version"],
        "pins_sha256": pins_sha256,
        "kernel": {"file": KERNEL_FILE, "sha256": kernel_sha256},
        "rootfs": {"file": ROOTFS_FILE, "sha256": rootfs_sha256},
        "agent": {"sha256": agent_sha256, "protocol_version": protocol},
    }


def parse_protocol_version(source_text):
    """Read PROTOCOL_VERSION from the protocol messages source text."""
    match = re.search(r"pub const PROTOCOL_VERSION: u16 = (\d+);", source_text)
    if not match:
        raise BuildError("cannot find PROTOCOL_VERSION in the protocol messages source")
    return int(match.group(1))


def host_arch():
    """Return the host CPU architecture as x86_64 or aarch64 (anything else is returned as is)."""
    machine = platform.machine().lower()
    return {"arm64": "aarch64", "amd64": "x86_64"}.get(machine, machine)


def read_protocol_version(agent_path, arch, messages_path=MESSAGES_PATH):
    """Return the protocol version of the agent.

    When the agent matches this Linux host it is asked with `--version`. Otherwise (a foreign
    architecture, or not Linux) the constant is parsed from the protocol source, which is the
    same value the agent is compiled with.
    """
    if sys.platform.startswith("linux") and arch == host_arch():
        try:
            result = subprocess.run(
                [str(agent_path), "--version"],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
                env={},
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise BuildError(f"cannot run the agent with --version: {error}") from error
        match = re.search(r"protocol (\d+)", result.stdout)
        if result.returncode != 0 or not match:
            raise BuildError("the agent did not report a protocol version")
        return int(match.group(1))
    try:
        return parse_protocol_version(Path(messages_path).read_text(encoding="utf-8"))
    except OSError as error:
        raise BuildError(f"cannot read {messages_path}: {error}") from error


# ----------------------------------------------------------------------------------------------
# Model weights (ADR-0069 (b), (d))
# ----------------------------------------------------------------------------------------------


def is_inside(path, folder):
    """Return True when path is folder or lies under it (both resolved)."""
    path = Path(path).resolve()
    folder = Path(folder).resolve()
    return path == folder or folder in path.parents


def resolve_model_cache(cache_argument, environment=None, repo_root=REPO_ROOT):
    """Return the model cache folder: --cache, else ${LUIGI_SANDBOX_ROOT}/cache/models.

    A folder inside the repository is refused, so weights never land in the git work tree.
    """
    environment = os.environ if environment is None else environment
    if cache_argument:
        cache = Path(cache_argument)
    elif environment.get("LUIGI_SANDBOX_ROOT"):
        cache = Path(environment["LUIGI_SANDBOX_ROOT"]) / "cache" / "models"
    else:
        raise BuildError("no model cache: pass --cache DIR or set LUIGI_SANDBOX_ROOT")
    if not cache.is_absolute():
        raise BuildError(f"the model cache must be an absolute path: {cache}")
    if is_inside(cache, repo_root):
        raise BuildError(f"refusing a model cache inside the repository: {cache}")
    return cache


def cached_model_path(cache, model):
    """Return the file name of the pinned weights in the cache (the hash keeps old pins apart)."""
    return Path(cache) / f"{model['id']}-{model['sha256'][:16]}.gguf"


def cached_file_is_valid(path, expected_sha256, expected_size):
    """Return True when a cached file has the expected size and SHA-256."""
    path = Path(path)
    if not path.is_file() or path.stat().st_size != expected_size:
        return False
    return sha256_file(path) == expected_sha256


def fetch_model(model_pins, cache, opener=None):
    """Return the verified pinned weights in the cache folder, downloading them when needed.

    The download goes to a partial file next to the final name, is checked for size (against
    the pin and the artifact's own max_bytes) and SHA-256, and only then renamed into place.
    """
    model = model_pins["model"]
    cache = Path(cache)
    cache.mkdir(parents=True, exist_ok=True)
    final = cached_model_path(cache, model)
    if cached_file_is_valid(final, model["sha256"], model["size_bytes"]):
        return final
    final.unlink(missing_ok=True)
    partial = final.with_name(final.name + ".partial")
    partial.unlink(missing_ok=True)
    download_verified(
        model["url"],
        model["sha256"],
        partial,
        opener,
        max_bytes=model["max_bytes"],
        expected_size=model["size_bytes"],
    )
    partial.chmod(0o444)
    partial.replace(final)
    return final


# ----------------------------------------------------------------------------------------------
# llama-server (ADR-0069 (c))
# ----------------------------------------------------------------------------------------------


def llama_server_command(settings):
    """Return the fixed llama-server argument list for a validated [llama_server] table.

    The model guest's PID 1 runs exactly this list, as uid and gid 65534, with an empty
    environment. It listens on the guest's 127.0.0.1 only, has N slots, no web UI, no prompt
    cache, no slot endpoint and no slot save path, and never touches the network.
    """
    threads = str(settings["threads"])
    return [
        LLAMA_SERVER_GUEST_PATH,
        "--model",
        f"{WEIGHTS_MOUNT_POINT}/{WEIGHTS_FILE_IN_DRIVE}",
        "--host",
        "127.0.0.1",
        "--port",
        str(settings["port"]),
        "--parallel",
        str(settings["parallel"]),
        "--ctx-size",
        str(settings["parallel"] * settings["ctx_per_slot"]),
        "--threads",
        threads,
        "--threads-batch",
        threads,
        "--n-predict",
        str(settings["max_predict"]),
        # Read the weights into memory instead of mapping them, so the kernel cannot evict them
        # (ADR-0074). The pinned release has no --no-mmap; "none" is its "no special loading mode".
        "--load-mode",
        "none",
        # No prompt cache in RAM; the pinned release keeps up to 8 GiB otherwise, even with
        # --no-cache-prompt (ADR-0069, ADR-0074).
        "--cache-ram",
        "0",
        "--jinja",
        "--no-webui",
        "--no-cache-prompt",
        "--cache-reuse",
        "0",
        "--no-slots",
        "--offline",
    ]


def llama_server_launch_document(settings):
    """Return the bytes of /etc/luigi/llama-server.json: the argument list, user and environment."""
    document = {
        "argv": llama_server_command(settings),
        "uid": LLAMA_SERVER_UID,
        "gid": LLAMA_SERVER_UID,
        "environment": {},
        "parallel": settings["parallel"],
    }
    return (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")


def llama_cmake_arguments(arch, commit):
    """Return the fixed CMake configure options of the static llama-server build.

    No network features (no OpenSSL, no prebuilt UI download, no llama-connect, no subprocess
    tools), no OpenMP, no native CPU detection, and fixed CPU features per architecture: AVX2
    (with AVX, FMA and F16C) on x86_64, the armv8-a baseline (which includes NEON) on aarch64.
    """
    if arch == "x86_64":
        cpu = [
            "-DGGML_AVX=ON",
            "-DGGML_AVX2=ON",
            "-DGGML_FMA=ON",
            "-DGGML_F16C=ON",
            "-DGGML_AVX512=OFF",
            "-DGGML_AVX_VNNI=OFF",
        ]
    elif arch == "aarch64":
        cpu = ["-DGGML_CPU_ARM_ARCH=armv8-a"]
    else:
        raise BuildError(f"unsupported architecture: {arch}")
    prefix_map = "-ffile-prefix-map=/src=/llama.cpp -ffile-prefix-map=/build=/build"
    return [
        "-G",
        "Ninja",
        "-DCMAKE_BUILD_TYPE=Release",
        "-DBUILD_SHARED_LIBS=OFF",
        "-DGGML_STATIC=ON",
        "-DGGML_NATIVE=OFF",
        "-DGGML_OPENMP=OFF",
        "-DGGML_BACKEND_DL=OFF",
        "-DGGML_CPU_ALL_VARIANTS=OFF",
        "-DGGML_RPC=OFF",
        "-DGGML_CCACHE=OFF",
        "-DLLAMA_OPENSSL=OFF",
        "-DLLAMA_BUILD_UI=OFF",
        "-DLLAMA_USE_PREBUILT_UI=OFF",
        "-DLLAMA_CONNECT=OFF",
        "-DLLAMA_SUBPROCESS=OFF",
        "-DLLAMA_LLGUIDANCE=OFF",
        "-DLLAMA_BUILD_TESTS=OFF",
        "-DLLAMA_BUILD_EXAMPLES=OFF",
        "-DLLAMA_BUILD_TOOLS=ON",
        "-DLLAMA_BUILD_SERVER=ON",
        "-DLLAMA_BUILD_APP=OFF",
        "-DLLAMA_BUILD_NUMBER=0",
        f"-DLLAMA_BUILD_COMMIT={commit[:12]}",
        f"-DCMAKE_C_FLAGS={prefix_map}",
        f"-DCMAKE_CXX_FLAGS={prefix_map}",
        "-DCMAKE_EXE_LINKER_FLAGS=-static -s",
        *cpu,
    ]


def builder_containerfile(builder):
    """Return the Containerfile of the builder: the pinned image plus the pinned packages only."""
    packages = " ".join(builder["packages"])
    return f"FROM {builder['image']}\nRUN apk add --no-cache {packages}\n"


def builder_image_tag(builder, arch):
    """Return a local tag for the builder image, derived from its pinned inputs."""
    digest = hashlib.sha256(
        json.dumps({"builder": builder, "arch": arch}, sort_keys=True).encode("utf-8")
    ).hexdigest()
    return f"luigi-llama-builder:{digest[:16]}"


def container_build_script(arch, commit):
    """Return the fixed script the builder container runs (inside the container, never on the host)."""
    configure = " ".join(shlex_quote(argument) for argument in llama_cmake_arguments(arch, commit))
    return (
        "set -eu\n"
        f"cmake -S /src -B /build {configure}\n"
        "cmake --build /build --target llama-server\n"
        f"cp /build/bin/llama-server /out/{LLAMA_SERVER_FILE}\n"
    )


def shlex_quote(text):
    """Quote one word for the container's POSIX shell."""
    if re.fullmatch(r"[A-Za-z0-9_./=:+-]+", text):
        return text
    return "'" + text.replace("'", "'\"'\"'") + "'"


def container_run_command(engine, tag, arch, source_dir, build_dir, out_dir, commit, epoch):
    """Return the argument list that compiles llama-server in the builder, with no network."""
    command = [
        engine,
        "run",
        "--rm",
        "--network=none",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        f"--platform={CONTAINER_PLATFORMS[arch]}",
        "--env",
        f"SOURCE_DATE_EPOCH={epoch}",
        "--env",
        "TZ=UTC",
        "--env",
        "LC_ALL=C",
        "--volume",
        f"{source_dir}:/src:ro",
        "--volume",
        f"{build_dir}:/build",
        "--volume",
        f"{out_dir}:/out",
    ]
    if hasattr(os, "getuid"):
        command += ["--user", f"{os.getuid()}:{os.getgid()}"]
    return [*command, tag, "sh", "-c", container_build_script(arch, commit)]


def extract_source_archive(archive, dest, commit):
    """Extract the verified llama.cpp source archive into dest and return its top folder.

    Every member must sit under llama.cpp-<commit>/ and be a regular file or folder; links,
    devices and unsafe names are refused.
    """
    top = f"llama.cpp-{commit}"
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    try:
        with tarfile.open(archive, "r:gz") as tar:
            members = tar.getmembers()
            for info in members:
                pure = PurePosixPath(info.name)
                if pure.is_absolute() or ".." in pure.parts or "\\" in info.name:
                    raise BuildError(f"unsafe archive member name: {info.name}")
                if pure.parts[:1] != (top,):
                    raise BuildError(f"archive member outside {top}/: {info.name}")
                if not (info.isreg() or info.isdir()):
                    raise BuildError(f"archive member is not a regular file or folder: {info.name}")
            tar.extractall(dest, members=members, filter="data")
    except (tarfile.TarError, OSError) as error:
        raise BuildError(f"cannot extract the llama.cpp archive: {error}") from error
    return dest / top


def fetch_llama_source(model_pins, cache, work):
    """Return a verified llama.cpp source archive, from the cache folder when it holds it."""
    entry = model_pins["llama_cpp"]
    name = f"llama.cpp-{entry['commit']}.tar.gz"
    if cache:
        cache = Path(cache)
        cache.mkdir(parents=True, exist_ok=True)
        cached = cache / name
        if cached.is_file() and sha256_file(cached) == entry["sha256"]:
            return cached
        cached.unlink(missing_ok=True)
        return download_verified(entry["url"], entry["sha256"], cached, max_bytes=entry["max_bytes"])
    return download_verified(entry["url"], entry["sha256"], Path(work) / name, max_bytes=entry["max_bytes"])


def run_container(command, what):
    """Run a container engine command, streaming its output, and raise BuildError on failure."""
    try:
        result = subprocess.run(command, check=False, timeout=BUILD_TIMEOUT_SECONDS)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise BuildError(f"cannot run {what} (install docker or podman): {error}") from error
    if result.returncode != 0:
        raise BuildError(f"{what} failed with exit code {result.returncode}")


def build_llama_server(model_pins, arch, out_dir, engine, cache):
    """Build a static llama-server in the pinned builder and return its build record."""
    entry = model_pins["llama_cpp"]
    builder = entry["builder"]
    out_dir = Path(out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    tag = builder_image_tag(builder, arch)
    with tempfile.TemporaryDirectory(prefix="luigi-llama-") as work:
        work = Path(work).resolve()
        archive = fetch_llama_source(model_pins, cache, work)
        source = extract_source_archive(archive, work / "source", entry["commit"])
        build_dir = work / "build"
        build_dir.mkdir()
        containerfile = work / "Containerfile"
        containerfile.write_text(builder_containerfile(builder), encoding="utf-8")
        run_container(
            [engine, "build", f"--platform={CONTAINER_PLATFORMS[arch]}", "--tag", tag,
             "--file", str(containerfile), str(work / "build")],
            "the builder image build",
        )
        run_container(
            container_run_command(
                engine, tag, arch, source, build_dir, out_dir, entry["commit"],
                model_pins["source_date_epoch"],
            ),
            "the llama-server build",
        )
    binary = out_dir / LLAMA_SERVER_FILE
    try:
        data = binary.read_bytes()
    except OSError as error:
        raise BuildError(f"the build did not produce {binary}: {error}") from error
    if not is_static_elf(data):
        raise BuildError("llama-server is dynamically linked; the build flags did not apply")
    binary.chmod(0o555)
    record = {
        "llama_cpp_version": entry["version"],
        "commit": entry["commit"],
        "source_sha256": entry["sha256"],
        "spdx_license": entry["spdx_license"],
        "arch": arch,
        "builder_image": builder["image"],
        "builder_packages": list(builder["packages"]),
        "cmake_arguments": llama_cmake_arguments(arch, entry["commit"]),
        "sha256": hashlib.sha256(data).hexdigest(),
    }
    (out_dir / LLAMA_SERVER_RECORD_FILE).write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return record


# ----------------------------------------------------------------------------------------------
# Model image
# ----------------------------------------------------------------------------------------------


def assemble_model_manifest(pins, pins_sha256, model_pins, model_pins_sha256, arch, hashes, protocol,
                            settings):
    """Return the model-image.json content as a dict.

    hashes holds the SHA-256 of kernel, rootfs, weights, agent and llama_server.
    """
    model = model_pins["model"]
    llama = model_pins["llama_cpp"]
    return {
        "format_version": FORMAT_VERSION,
        "kind": "model-server",
        "image_name": model_pins["model_image"]["name"],
        "arch": arch,
        "firecracker_version": pins["firecracker"]["version"],
        "pins_sha256": pins_sha256,
        "model_pins_sha256": model_pins_sha256,
        "kernel": {"file": KERNEL_FILE, "sha256": hashes["kernel"]},
        "rootfs": {"file": ROOTFS_FILE, "sha256": hashes["rootfs"]},
        "weights": {
            "file": WEIGHTS_FILE,
            "sha256": hashes["weights"],
            "read_only": True,
            "mount_point": WEIGHTS_MOUNT_POINT,
        },
        "agent": {"sha256": hashes["agent"], "protocol_version": protocol},
        "model": {
            "id": model["id"],
            "repository": model["repository"],
            "revision": model["revision"],
            "sha256": model["sha256"],
            "size_bytes": model["size_bytes"],
            "spdx_license": model["spdx_license"],
        },
        "llama_cpp": {
            "version": llama["version"],
            "commit": llama["commit"],
            "spdx_license": llama["spdx_license"],
            "server_sha256": hashes["llama_server"],
        },
        "llama_server": {
            "argv": llama_server_command(settings),
            "uid": LLAMA_SERVER_UID,
            "gid": LLAMA_SERVER_UID,
            "parallel": settings["parallel"],
        },
    }


def read_static_binary(path, what):
    """Return the bytes of a static ELF binary, or raise BuildError."""
    try:
        data = Path(path).read_bytes()
    except OSError as error:
        raise BuildError(f"cannot read the {what} binary {path}: {error}") from error
    if not is_static_elf(data):
        raise BuildError(f"the {what} binary is dynamically linked; build it static")
    return data


def build_weights_image(model_file, out_file, model_pins, work):
    """Build the read-only weights drive: an ext4 holding only model.gguf (mode 0444)."""
    staging = Path(work) / "weights-staging"
    staging.mkdir()
    target = staging / WEIGHTS_FILE_IN_DRIVE
    shutil.copyfile(model_file, target)
    target.chmod(0o444)
    staging.chmod(0o755)
    fix_times(staging, model_pins["source_date_epoch"])
    return build_ext4(
        staging,
        out_file,
        model_pins,
        work,
        image_pins=model_pins["model_image"],
        label="luigi-weights",
        size_key="weights_size_mib",
        uuid_key="weights_filesystem_uuid",
        extra_options=("-m", "0", "-N", "16"),
    )


def check_reproducible_build(staging, first, pins, work, name, **options):
    """Build the same ext4 a second time and fail when the hashes differ."""
    second = build_ext4(staging, Path(work) / f"second-{name}", pins, work, **options)
    if sha256_file(second) != sha256_file(first):
        raise BuildError(f"{name} is not reproducible: two builds differ")
    second.unlink()


def build_model_image(pins, pins_sha256, model_pins, model_pins_sha256, arch, out_dir, inputs,
                      check_reproducible):
    """Build the model image into out_dir and return the manifest dict.

    inputs holds agent_binary, llama_server, model_cache and kernel_cache. Without agent_binary
    the model guest (sandbox-images/model-guest/) is built with cargo once the other inputs are
    there.
    """
    if not inputs.get("llama_server"):
        raise BuildError("the model-server recipe needs --llama-server (from build-llama-server)")
    spec = load_recipe("model-server")
    settings = spec["llama_server"]
    model = model_pins["model"]
    model_file = cached_model_path(resolve_model_cache(inputs.get("model_cache")), model)
    if not cached_file_is_valid(model_file, model["sha256"], model["size_bytes"]):
        raise BuildError(f"{model_file} is missing or does not match the pin; run fetch-model first")
    if not inputs.get("agent_binary"):
        inputs = {**inputs, "agent_binary": build_agent(arch, "model-server")}
    agent_bytes = read_static_binary(inputs["agent_binary"], "agent")
    server_bytes = read_static_binary(inputs["llama_server"], "llama-server")
    image_pins = model_pins["model_image"]
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="luigi-model-image-") as work:
        work = Path(work)
        kernel = fetch_kernel(pins, arch, inputs.get("kernel_cache"), work)
        staging = stage_rootfs(
            spec,
            inputs["agent_binary"],
            work / "staging",
            model_pins["source_date_epoch"],
            sources={
                "llama-server": inputs["llama_server"],
                "llama-server-arguments": llama_server_launch_document(settings),
            },
        )
        rootfs = build_ext4(staging, out_dir / ROOTFS_FILE, model_pins, work, image_pins=image_pins)
        if check_reproducible:
            check_reproducible_build(staging, rootfs, model_pins, work, ROOTFS_FILE, image_pins=image_pins)
        weights = build_weights_image(model_file, out_dir / WEIGHTS_FILE, model_pins, work)
        if check_reproducible:
            check_reproducible_build(
                work / "weights-staging", weights, model_pins, work, WEIGHTS_FILE,
                image_pins=image_pins, label="luigi-weights", size_key="weights_size_mib",
                uuid_key="weights_filesystem_uuid", extra_options=("-m", "0", "-N", "16"),
            )
        shutil.copyfile(kernel, out_dir / KERNEL_FILE)
        hashes = {
            "kernel": sha256_file(out_dir / KERNEL_FILE),
            "rootfs": sha256_file(rootfs),
            "weights": sha256_file(weights),
            "agent": hashlib.sha256(agent_bytes).hexdigest(),
            "llama_server": hashlib.sha256(server_bytes).hexdigest(),
        }
        manifest = assemble_model_manifest(
            pins, pins_sha256, model_pins, model_pins_sha256, arch, hashes,
            read_protocol_version(Path(inputs["agent_binary"]), arch), settings,
        )
    (out_dir / MODEL_MANIFEST_FILE).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def verify_model_image(pins, pins_sha256, model_pins, model_pins_sha256, image_dir, settings):
    """Recompute the hashes of a model image folder against its manifest and both pin files."""
    image_dir = Path(image_dir)
    try:
        manifest = json.loads((image_dir / MODEL_MANIFEST_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise BuildError(f"cannot read {image_dir / MODEL_MANIFEST_FILE}: {error}") from error
    if not isinstance(manifest, dict) or manifest.get("format_version") != FORMAT_VERSION:
        raise BuildError("the model manifest has an unsupported format_version")
    if manifest.get("kind") != "model-server":
        raise BuildError("the manifest is not a model-server manifest")
    if manifest.get("pins_sha256") != pins_sha256 or manifest.get("model_pins_sha256") != model_pins_sha256:
        raise BuildError("the model image was built from other pins; rebuild it")
    arch = manifest.get("arch")
    if arch not in ARCHES:
        raise BuildError("the manifest has an unknown arch")
    if manifest.get("model", {}).get("sha256") != model_pins["model"]["sha256"]:
        raise BuildError("the model image holds other weights than the pin")
    if manifest.get("llama_server", {}).get("argv") != llama_server_command(settings):
        raise BuildError("the llama-server arguments differ from the fixed arguments of the recipe")
    expected = {"kernel": (KERNEL_FILE, pins["kernel"][arch]["sha256"]), "rootfs": (ROOTFS_FILE, None),
                "weights": (WEIGHTS_FILE, None)}
    for key, (file_name, pinned) in expected.items():
        entry = manifest.get(key)
        if not isinstance(entry, dict) or entry.get("file") != file_name:
            raise BuildError(f"the manifest names the wrong {key} file")
        try:
            actual = sha256_file(image_dir / file_name)
        except OSError as error:
            raise BuildError(f"cannot read {file_name}: {error}") from error
        if actual != entry.get("sha256"):
            raise BuildError(f"{file_name} does not match its recorded SHA-256")
        if pinned is not None and actual != pinned:
            raise BuildError(f"{file_name} does not match the pinned SHA-256")
    return manifest


# ----------------------------------------------------------------------------------------------
# Commands
# ----------------------------------------------------------------------------------------------


def build_agent(arch, recipe="guest-agent"):
    """Build the static agent of a guest image recipe with cargo and return the binary path."""
    manifest_path, binary_name = AGENT_BUILDS[recipe]
    triple = f"{arch}-unknown-linux-musl"
    command = [
        "cargo",
        "build",
        "--manifest-path",
        str(manifest_path),
        "--locked",
        "--release",
        "--target",
        triple,
    ]
    try:
        result = subprocess.run(command, cwd=REPO_ROOT, check=False)
    except OSError as error:
        raise BuildError(f"cannot run cargo (install rustup and the {triple} target): {error}") from error
    if result.returncode != 0:
        raise BuildError(f"cargo build failed (is the {triple} target installed?)")
    target_dir = os.environ.get("CARGO_TARGET_DIR") or str(manifest_path.parent / "target")
    return Path(target_dir) / triple / "release" / binary_name


def fetch_kernel(pins, arch, cache, work):
    """Return a verified kernel file, using the cache folder when it already holds it."""
    entry = pins["kernel"][arch]
    if cache:
        cache = Path(cache)
        cache.mkdir(parents=True, exist_ok=True)
        cached = cache / f"vmlinux-{pins['kernel']['version']}-{arch}-{entry['sha256'][:12]}"
        if cached.is_file() and sha256_file(cached) == entry["sha256"]:
            return cached
        cached.unlink(missing_ok=True)
        return download_verified(entry["url"], entry["sha256"], cached)
    return download_verified(entry["url"], entry["sha256"], Path(work) / "vmlinux")


def image_settings(pins, spec):
    """Return the image settings of a guest image recipe: its own [image], else pins [guest_image]."""
    return pins["guest_image"] if spec["image"] is None else spec["image"]


def build_image(pins, pins_sha256, arch, out_dir, agent_binary, cache, check_reproducible,
                recipe="guest-agent"):
    """Build the whole image of a guest-agent or ai-guest recipe into out_dir; return the manifest."""
    spec = load_recipe(recipe)
    image_pins = image_settings(pins, spec)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="luigi-image-") as work:
        work = Path(work)
        kernel = fetch_kernel(pins, arch, cache, work)
        agent = Path(agent_binary) if agent_binary else build_agent(arch, recipe)
        try:
            agent_bytes = agent.read_bytes()
        except OSError as error:
            raise BuildError(f"cannot read the agent binary {agent}: {error}") from error
        if not is_static_elf(agent_bytes):
            raise BuildError("the agent binary is dynamically linked; build the musl target")
        staging = stage_rootfs(spec, agent, work / "staging", pins["source_date_epoch"])
        rootfs = build_ext4(staging, out_dir / ROOTFS_FILE, pins, work, image_pins=image_pins)
        rootfs_sha256 = sha256_file(rootfs)
        if check_reproducible:
            second = build_ext4(staging, work / "second.ext4", pins, work, image_pins=image_pins)
            if sha256_file(second) != rootfs_sha256:
                raise BuildError("the root file system is not reproducible: two builds differ")
        shutil.copyfile(kernel, out_dir / KERNEL_FILE)
        # The gVisor backend builds its root file system from this copy (ADR-0079 d).
        (out_dir / AGENT_NAME).unlink(missing_ok=True)
        (out_dir / AGENT_NAME).write_bytes(agent_bytes)
        (out_dir / AGENT_NAME).chmod(0o555)
        manifest = assemble_manifest(
            pins,
            pins_sha256,
            arch,
            sha256_file(out_dir / KERNEL_FILE),
            rootfs_sha256,
            hashlib.sha256(agent_bytes).hexdigest(),
            read_protocol_version(agent, arch),
            image_name=image_pins["name"],
        )
    (out_dir / MANIFEST_FILE).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def verify_image(pins, pins_sha256, image_dir):
    """Recompute the hashes of an image folder against its manifest and the pins."""
    image_dir = Path(image_dir)
    try:
        manifest = json.loads((image_dir / MANIFEST_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise BuildError(f"cannot read {image_dir / MANIFEST_FILE}: {error}") from error
    if not isinstance(manifest, dict) or manifest.get("format_version") != FORMAT_VERSION:
        raise BuildError("the manifest has an unsupported format_version")
    if manifest.get("firecracker_version") != pins["firecracker"]["version"]:
        raise BuildError("the image was built for another Firecracker version")
    if manifest.get("pins_sha256") != pins_sha256:
        raise BuildError("the image was built from other pins; rebuild it")
    arch = manifest.get("arch")
    if arch not in ARCHES:
        raise BuildError("the manifest has an unknown arch")
    kernel_expected = pins["kernel"][arch]["sha256"]
    for key, expected in (("kernel", kernel_expected), ("rootfs", None)):
        entry = manifest.get(key)
        expected_name = KERNEL_FILE if key == "kernel" else ROOTFS_FILE
        if not isinstance(entry, dict) or entry.get("file") != expected_name:
            raise BuildError(f"the manifest names the wrong {key} file")
        try:
            actual = sha256_file(image_dir / expected_name)
        except OSError as error:
            raise BuildError(f"cannot read {expected_name}: {error}") from error
        if actual != entry.get("sha256"):
            raise BuildError(f"{expected_name} does not match its recorded SHA-256")
        if expected is not None and actual != expected:
            raise BuildError(f"{expected_name} does not match the pinned SHA-256")
    verify_agent_copy(image_dir, manifest)
    return manifest


def verify_agent_copy(image_dir, manifest):
    """Check the agent copy for the gVisor backend against the manifest, when the folder has one.

    Images built before the copy existed have none; they still boot on Firecracker, and the gVisor
    backend asks for a rebuild.
    """
    copy = Path(image_dir) / AGENT_NAME
    if not copy.exists():
        return
    agent = manifest.get("agent")
    expected = agent.get("sha256") if isinstance(agent, dict) else None
    try:
        actual = sha256_file(copy)
    except OSError as error:
        raise BuildError(f"cannot read {AGENT_NAME}: {error}") from error
    if actual != expected:
        raise BuildError(f"{AGENT_NAME} does not match the agent SHA-256 in the manifest")


def command_fetch(arguments):
    """fetch-firecracker command."""
    pins, _ = load_pins(PINS_PATH)
    tools = fetch_firecracker(pins, arguments.arch, arguments.dest)
    for tool, path in tools.items():
        print(f"{tool}: {path} (sha256 {sha256_file(path)})")
    return 0


def command_fetch_gvisor(arguments):
    """fetch-gvisor command."""
    pins = load_gvisor_pins(GVISOR_PINS_PATH)
    files = fetch_gvisor(pins, arguments.arch, arguments.dest)
    for name, path in files.items():
        print(f"{name}: {path} (sha256 {sha256_file(path)})")
    print(f"pinned version: {pins['gvisor']['version_line']}")
    return 0


def command_fetch_model(arguments):
    """fetch-model command."""
    model_pins, _ = load_model_pins(MODEL_PINS_PATH)
    path = fetch_model(model_pins, resolve_model_cache(arguments.cache))
    print(f"model: {path} (sha256 {model_pins['model']['sha256']}, {model_pins['model']['spdx_license']})")
    return 0


def command_build_llama_server(arguments):
    """build-llama-server command."""
    model_pins, _ = load_model_pins(MODEL_PINS_PATH)
    record = build_llama_server(model_pins, arguments.arch, arguments.out, arguments.engine, arguments.cache)
    print(f"built {arguments.out}/{LLAMA_SERVER_FILE}: sha256 {record['sha256']}")
    return 0


def command_build(arguments):
    """build command."""
    pins, pins_sha256 = load_pins(PINS_PATH)
    if arguments.recipe == "model-server":
        model_pins, model_pins_sha256 = load_model_pins(MODEL_PINS_PATH)
        inputs = {
            "agent_binary": arguments.agent_binary,
            "llama_server": arguments.llama_server,
            "model_cache": arguments.model_cache,
            "kernel_cache": arguments.cache,
        }
        manifest = build_model_image(
            pins, pins_sha256, model_pins, model_pins_sha256, arguments.arch, arguments.out, inputs,
            arguments.check_reproducible,
        )
        print(f"built {arguments.out}: rootfs sha256 {manifest['rootfs']['sha256']}, "
              f"weights sha256 {manifest['weights']['sha256']}")
        return 0
    if arguments.llama_server or arguments.model_cache:
        raise BuildError("--llama-server and --model-cache only apply to --recipe model-server")
    manifest = build_image(
        pins,
        pins_sha256,
        arguments.arch,
        arguments.out,
        arguments.agent_binary,
        arguments.cache,
        arguments.check_reproducible,
        recipe=arguments.recipe,
    )
    print(f"built {arguments.out} ({manifest['image_name']}): rootfs sha256 {manifest['rootfs']['sha256']}")
    return 0


def command_verify(arguments):
    """verify command."""
    pins, pins_sha256 = load_pins(PINS_PATH)
    if (Path(arguments.dir) / MODEL_MANIFEST_FILE).exists():
        model_pins, model_pins_sha256 = load_model_pins(MODEL_PINS_PATH)
        settings = load_recipe("model-server")["llama_server"]
        verify_model_image(pins, pins_sha256, model_pins, model_pins_sha256, arguments.dir, settings)
    else:
        verify_image(pins, pins_sha256, arguments.dir)
    print(f"{arguments.dir}: all hashes match the manifest and the pins")
    return 0


def make_parser():
    """Build the argument parser."""
    parser = argparse.ArgumentParser(prog="build-guest-image.py", description=__doc__.split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    fetch = commands.add_parser("fetch-firecracker", help="download the pinned firecracker and jailer")
    fetch.add_argument("--arch", required=True, choices=ARCHES)
    fetch.add_argument("--dest", required=True)
    fetch.set_defaults(handler=command_fetch)
    gvisor = commands.add_parser("fetch-gvisor", help="download the pinned runsc and its helpers")
    gvisor.add_argument("--arch", required=True, choices=ARCHES)
    gvisor.add_argument("--dest", required=True)
    gvisor.set_defaults(handler=command_fetch_gvisor)
    model = commands.add_parser("fetch-model", help="download and verify the pinned model weights")
    model.add_argument("--cache", help="cache folder (default ${LUIGI_SANDBOX_ROOT}/cache/models)")
    model.set_defaults(handler=command_fetch_model)
    server = commands.add_parser("build-llama-server", help="build the static llama-server in a container")
    server.add_argument("--arch", required=True, choices=ARCHES)
    server.add_argument("--out", required=True)
    server.add_argument("--engine", choices=CONTAINER_ENGINES, default="docker")
    server.add_argument("--cache", help="folder that keeps the verified source archive")
    server.set_defaults(handler=command_build_llama_server)
    build = commands.add_parser("build", help="build a guest image from a recipe")
    build.add_argument("--arch", required=True, choices=ARCHES)
    build.add_argument("--out", required=True)
    build.add_argument("--recipe", choices=tuple(RECIPE_FILES), default="guest-agent")
    build.add_argument("--agent-binary")
    build.add_argument("--cache")
    build.add_argument("--llama-server")
    build.add_argument("--model-cache")
    build.add_argument("--check-reproducible", action="store_true")
    build.set_defaults(handler=command_build)
    verify = commands.add_parser("verify", help="verify an image folder")
    verify.add_argument("--dir", required=True)
    verify.set_defaults(handler=command_verify)
    return parser


def main(argv=None):
    """Run the tool and return the exit code."""
    try:
        arguments = make_parser().parse_args(argv)
    except SystemExit as error:
        return 0 if error.code in (0, None) else 2
    try:
        return arguments.handler(arguments)
    except BuildError as error:
        print(f"build-guest-image: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
