#!/usr/bin/env python3
"""Build the Luigi guest image from pinned, SHA-256-verified inputs (ADR-0054 (j), ADR-0026).

Run it with `python3 -I sandbox-images/build-guest-image.py <command> ...`. It uses only the
Python standard library, never a shell, and never runs a downloaded file.

Commands:
    fetch-firecracker --arch ARCH --dest DIR
    build --arch ARCH --out DIR [--agent-binary PATH] [--cache DIR] [--check-reproducible]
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
PT_INTERP = 3
REPO_ROOT = Path(__file__).resolve().parent.parent
PINS_PATH = REPO_ROOT / "sandbox-images" / "pins.toml"
ROOTFS_SPEC_PATH = REPO_ROOT / "sandbox-images" / "guest-agent-rootfs.toml"
AGENT_MANIFEST_PATH = REPO_ROOT / "sandbox-images" / "guest-agent" / "Cargo.toml"
MESSAGES_PATH = REPO_ROOT / "crates" / "luigi-guest-agent" / "src" / "protocol" / "messages.rs"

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


def download_verified(url, expected_sha256, dest_file, opener=None):
    """Download an https URL to dest_file and verify its SHA-256 before anything uses it.

    The file is deleted and BuildError raised on a size or hash problem. The parent directory
    must be a fresh directory that this build owns.
    """
    if urllib.parse.urlparse(url).scheme != "https":
        raise BuildError(f"refusing a non-https URL: {url}")
    opener = opener or urllib.request.build_opener(HttpsOnlyRedirects)
    digest = hashlib.sha256()
    written = 0
    try:
        with opener.open(url, timeout=DOWNLOAD_TIMEOUT_SECONDS) as response:
            with open(dest_file, "wb") as out:
                while chunk := response.read(CHUNK_BYTES):
                    written += len(chunk)
                    if written > MAX_DOWNLOAD_BYTES:
                        raise BuildError(f"{url} is larger than {MAX_DOWNLOAD_BYTES} bytes")
                    digest.update(chunk)
                    out.write(chunk)
    except (OSError, urllib.error.URLError) as error:
        Path(dest_file).unlink(missing_ok=True)
        raise BuildError(f"download of {url} failed: {error}") from error
    except BuildError:
        Path(dest_file).unlink(missing_ok=True)
        raise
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


def parse_rootfs_spec(text):
    """Parse and validate guest-agent-rootfs.toml; return {'directories': [...], 'files': [...]}."""
    try:
        spec = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise BuildError(f"guest-agent-rootfs.toml is malformed: {error}") from error
    if spec.get("schema_version") != 1:
        raise BuildError("guest-agent-rootfs.toml: only schema_version 1 is supported")
    directories = spec.get("directory", [])
    files = spec.get("file", [])
    seen = set()
    for kind, entries in (("directory", directories), ("file", files)):
        for entry in entries:
            path = entry.get("path")
            mode = entry.get("mode")
            if not isinstance(path, str) or not path.startswith("/") or path == "/":
                raise BuildError(f"guest-agent-rootfs.toml: a {kind} needs an absolute path")
            pure = PurePosixPath(path)
            if ".." in pure.parts or "." in pure.parts or "//" in path or path.endswith("/"):
                raise BuildError(f"guest-agent-rootfs.toml: unsafe path {path}")
            if not isinstance(mode, int) or not 0 <= mode <= 0o7777:
                raise BuildError(f"guest-agent-rootfs.toml: {path} needs an octal mode")
            if path in seen:
                raise BuildError(f"guest-agent-rootfs.toml: {path} is listed twice")
            seen.add(path)
    directory_paths = {entry["path"] for entry in directories}
    for entry in files:
        has_content = "content" in entry
        has_source = entry.get("source") == "agent"
        if has_content == has_source:
            raise BuildError(
                f"guest-agent-rootfs.toml: {entry['path']} needs either content or source = \"agent\""
            )
        if has_content and not isinstance(entry["content"], str):
            raise BuildError(f"guest-agent-rootfs.toml: {entry['path']} content must be text")
        parent = str(PurePosixPath(entry["path"]).parent)
        if parent != "/" and parent not in directory_paths:
            raise BuildError(f"guest-agent-rootfs.toml: the folder of {entry['path']} is not listed")
    for entry in directories:
        parent = str(PurePosixPath(entry["path"]).parent)
        if parent != "/" and parent not in directory_paths:
            raise BuildError(f"guest-agent-rootfs.toml: the folder of {entry['path']} is not listed")
    agent_files = [entry for entry in files if entry.get("source") == "agent"]
    if len(agent_files) != 1:
        raise BuildError("guest-agent-rootfs.toml: exactly one file must have source = \"agent\"")
    return {"directories": list(directories), "files": list(files)}


def fix_times(staging, epoch):
    """Set the access and modification time of every entry under staging to the fixed epoch.

    Reading the tree (as mkfs does) moves the access times, so this runs before every build.
    Deepest entries go first so that changing a child never moves a parent's time.
    """
    staging = Path(staging)
    everything = [staging, *staging.rglob("*")]
    for target in sorted(everything, key=lambda item: len(item.parts), reverse=True):
        os.utime(target, (epoch, epoch), follow_symlinks=False)


def stage_rootfs(spec, agent_path, staging, epoch):
    """Create the files and folders of the spec under staging with fixed modes and mtimes."""
    staging = Path(staging)
    staging.mkdir(parents=True, exist_ok=True)
    created = []
    for entry in sorted(spec["directories"], key=lambda item: item["path"]):
        target = staging / entry["path"].lstrip("/")
        target.mkdir(parents=True, exist_ok=True)
        created.append((target, entry["mode"]))
    for entry in sorted(spec["files"], key=lambda item: item["path"]):
        target = staging / entry["path"].lstrip("/")
        if entry.get("source") == "agent":
            shutil.copyfile(agent_path, target)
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


def mkfs_command(staging, image_file, image_pins):
    """Return the argument list that builds the ext4 file system without root."""
    return [
        "mkfs.ext4",
        "-q",
        "-F",
        "-d",
        str(staging),
        "-L",
        "luigi-root",
        "-U",
        image_pins["filesystem_uuid"],
        "-E",
        f"root_owner=0:0,hash_seed={image_pins['hash_seed']}",
        "-b",
        "4096",
        "-O",
        "^has_journal",
        str(image_file),
        f"{image_pins['rootfs_size_mib']}M",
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


def build_ext4(staging, image_file, pins, work_dir):
    """Build the root file system image from the staging folder."""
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
    run_tool(mkfs_command(staging, image_file, pins["guest_image"]), environment, "mkfs.ext4")
    script = Path(work_dir) / "ctime.debugfs"
    script.write_text(ctime_commands(staging, pins["source_date_epoch"]), encoding="utf-8")
    result = run_tool(["debugfs", "-w", "-f", str(script), str(image_file)], environment, "debugfs")
    failures = [line for line in result.stderr.splitlines() if not line.startswith("debugfs ")]
    if failures:
        raise BuildError(f"debugfs could not fix the change times: {failures[0]}")
    return image_file


def assemble_manifest(pins, pins_sha256, arch, kernel_sha256, rootfs_sha256, agent_sha256, protocol):
    """Return the guest-image.json content as a dict (matches images/manifest.rs exactly)."""
    return {
        "format_version": FORMAT_VERSION,
        "image_name": pins["guest_image"]["name"],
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
# Commands
# ----------------------------------------------------------------------------------------------


def build_agent(arch):
    """Build the static agent with cargo and return the binary path."""
    triple = f"{arch}-unknown-linux-musl"
    command = [
        "cargo",
        "build",
        "--manifest-path",
        str(AGENT_MANIFEST_PATH),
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
    target_dir = os.environ.get("CARGO_TARGET_DIR") or str(AGENT_MANIFEST_PATH.parent / "target")
    return Path(target_dir) / triple / "release" / AGENT_NAME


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


def build_image(pins, pins_sha256, arch, out_dir, agent_binary, cache, check_reproducible):
    """Build the whole image into out_dir and return the manifest dict."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="luigi-image-") as work:
        work = Path(work)
        kernel = fetch_kernel(pins, arch, cache, work)
        agent = Path(agent_binary) if agent_binary else build_agent(arch)
        try:
            agent_bytes = agent.read_bytes()
        except OSError as error:
            raise BuildError(f"cannot read the agent binary {agent}: {error}") from error
        if not is_static_elf(agent_bytes):
            raise BuildError("the agent binary is dynamically linked; build the musl target")
        try:
            spec = parse_rootfs_spec(ROOTFS_SPEC_PATH.read_text(encoding="utf-8"))
        except OSError as error:
            raise BuildError(f"cannot read {ROOTFS_SPEC_PATH}: {error}") from error
        staging = stage_rootfs(spec, agent, work / "staging", pins["source_date_epoch"])
        rootfs = build_ext4(staging, out_dir / ROOTFS_FILE, pins, work)
        rootfs_sha256 = sha256_file(rootfs)
        if check_reproducible:
            second = build_ext4(staging, work / "second.ext4", pins, work)
            if sha256_file(second) != rootfs_sha256:
                raise BuildError("the root file system is not reproducible: two builds differ")
        shutil.copyfile(kernel, out_dir / KERNEL_FILE)
        manifest = assemble_manifest(
            pins,
            pins_sha256,
            arch,
            sha256_file(out_dir / KERNEL_FILE),
            rootfs_sha256,
            hashlib.sha256(agent_bytes).hexdigest(),
            read_protocol_version(agent, arch),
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
    return manifest


def command_fetch(arguments):
    """fetch-firecracker command."""
    pins, _ = load_pins(PINS_PATH)
    tools = fetch_firecracker(pins, arguments.arch, arguments.dest)
    for tool, path in tools.items():
        print(f"{tool}: {path} (sha256 {sha256_file(path)})")
    return 0


def command_build(arguments):
    """build command."""
    pins, pins_sha256 = load_pins(PINS_PATH)
    manifest = build_image(
        pins,
        pins_sha256,
        arguments.arch,
        arguments.out,
        arguments.agent_binary,
        arguments.cache,
        arguments.check_reproducible,
    )
    print(f"built {arguments.out}: rootfs sha256 {manifest['rootfs']['sha256']}")
    return 0


def command_verify(arguments):
    """verify command."""
    pins, pins_sha256 = load_pins(PINS_PATH)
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
    build = commands.add_parser("build", help="build the guest image")
    build.add_argument("--arch", required=True, choices=ARCHES)
    build.add_argument("--out", required=True)
    build.add_argument("--agent-binary")
    build.add_argument("--cache")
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
