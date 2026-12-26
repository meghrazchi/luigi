"""Unit tests for the pure functions of build-guest-image.py (run with python3 -I -m unittest)."""

import hashlib
import importlib.util
import io
import os
import struct
import tarfile
import tempfile
import unittest
import unittest.mock
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parent / "build-guest-image.py"
PINS_FILE = HERE.parent / "pins.toml"
ROOTFS_FILE = HERE.parent / "guest-agent-rootfs.toml"
GVISOR_PINS_FILE = HERE.parent / "gvisor-pins.toml"

spec = importlib.util.spec_from_file_location("build_guest_image", SCRIPT)
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)


def elf64(program_types):
    """A minimal little-endian ELF64 header followed by program headers of the given types."""
    header = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9)
    header += struct.pack("<HHIQQQIHHHHHH", 2, 183, 1, 0, 64, 0, 0, 64, 56, len(program_types), 0, 0, 0)
    body = b"".join(struct.pack("<IIQQQQQQ", kind, 0, 0, 0, 0, 0, 0, 0) for kind in program_types)
    return header + body


def elf32(program_types):
    """A minimal little-endian ELF32 header followed by program headers of the given types."""
    header = b"\x7fELF" + bytes([1, 1, 1]) + bytes(9)
    header += struct.pack("<HHIIIIIHHHHHH", 2, 40, 1, 0, 52, 0, 0, 52, 32, len(program_types), 0, 0, 0)
    body = b"".join(struct.pack("<IIIIIIII", kind, 0, 0, 0, 0, 0, 0, 0) for kind in program_types)
    return header + body


def good_download(char):
    return {"url": "https://example.test/file", "sha256": char * 64}


def good_pins():
    pins, _ = tool.load_pins(PINS_FILE)
    return pins


class PinsTests(unittest.TestCase):
    def test_bundled_pins_are_valid_and_filled_in(self):
        pins, digest = tool.load_pins(PINS_FILE)
        self.assertEqual(digest, hashlib.sha256(PINS_FILE.read_bytes()).hexdigest())
        self.assertEqual(pins["schema_version"], 1)

    def test_all_zero_sha256_is_refused_as_not_filled_in(self):
        with self.assertRaisesRegex(tool.BuildError, "pins.toml is not filled in"):
            tool.validate_sha256("0" * 64, "kernel.x86_64.sha256")

    def test_uppercase_or_short_sha256_is_refused(self):
        for value in ("A" * 64, "a" * 63, 5, None):
            with self.assertRaises(tool.BuildError):
                tool.validate_sha256(value, "field")

    def test_http_url_is_refused(self):
        with self.assertRaisesRegex(tool.BuildError, "https"):
            tool.validate_download({"url": "http://x.test/a", "sha256": "a" * 64}, "kernel.x86_64")

    def test_download_that_is_not_a_table_is_refused(self):
        with self.assertRaises(tool.BuildError):
            tool.validate_download("x", "kernel.x86_64")

    def test_pins_with_a_zero_kernel_hash_are_refused(self):
        pins = good_pins()
        pins["kernel"]["aarch64"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(tool.BuildError, "not filled in"):
            tool.validate_pins(pins)

    def test_pins_with_a_leading_v_version_are_refused(self):
        pins = good_pins()
        pins["firecracker"]["version"] = "v1.0.0"
        with self.assertRaises(tool.BuildError):
            tool.validate_pins(pins)

    def test_pins_with_a_wrong_schema_are_refused(self):
        pins = good_pins()
        pins["schema_version"] = 2
        with self.assertRaises(tool.BuildError):
            tool.validate_pins(pins)

    def test_pins_with_a_missing_section_are_refused(self):
        for section in ("firecracker", "kernel", "guest_image"):
            pins = good_pins()
            del pins[section]
            with self.assertRaises(tool.BuildError):
                tool.validate_pins(pins)

    def test_pins_with_bad_image_fields_are_refused(self):
        for key, value in (("rootfs_size_mib", 0), ("filesystem_uuid", "nope"), ("name", "")):
            pins = good_pins()
            pins["guest_image"][key] = value
            with self.assertRaises(tool.BuildError):
                tool.validate_pins(pins)

    def test_pins_with_a_negative_epoch_are_refused(self):
        pins = good_pins()
        pins["source_date_epoch"] = -1
        with self.assertRaises(tool.BuildError):
            tool.validate_pins(pins)

    def test_missing_or_malformed_pins_file_is_reported(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(tool.BuildError):
                tool.load_pins(Path(folder) / "none.toml")
            broken = Path(folder) / "broken.toml"
            broken.write_text("this is = = not toml", encoding="utf-8")
            with self.assertRaisesRegex(tool.BuildError, "malformed"):
                tool.load_pins(broken)


class DownloadTests(unittest.TestCase):
    class FakeResponse(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.close()

    class FakeOpener:
        def __init__(self, payload):
            self.payload = payload

        def open(self, url, timeout):
            return DownloadTests.FakeResponse(self.payload)

    def test_matching_hash_keeps_the_file(self):
        payload = b"hello"
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "file"
            tool.download_verified(
                "https://example.test/x", hashlib.sha256(payload).hexdigest(), target, self.FakeOpener(payload)
            )
            self.assertEqual(target.read_bytes(), payload)

    def test_mismatching_hash_deletes_the_file(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "file"
            with self.assertRaisesRegex(tool.BuildError, "mismatch"):
                tool.download_verified("https://example.test/x", "a" * 64, target, self.FakeOpener(b"hello"))
            self.assertFalse(target.exists())

    def test_non_https_url_is_refused(self):
        with self.assertRaises(tool.BuildError):
            tool.download_verified("http://example.test/x", "a" * 64, "/nonexistent/file")

    def test_oversize_download_is_refused_and_deleted(self):
        original = tool.MAX_DOWNLOAD_BYTES
        tool.MAX_DOWNLOAD_BYTES = 4
        try:
            with tempfile.TemporaryDirectory() as folder:
                target = Path(folder) / "file"
                with self.assertRaisesRegex(tool.BuildError, "larger"):
                    tool.download_verified("https://example.test/x", "a" * 64, target, self.FakeOpener(b"hello"))
                self.assertFalse(target.exists())
        finally:
            tool.MAX_DOWNLOAD_BYTES = original


class ArchiveTests(unittest.TestCase):
    def test_expected_members_use_the_release_layout(self):
        members = tool.expected_archive_members("1.2.3", "aarch64")
        self.assertEqual(members["firecracker"], "release-v1.2.3-aarch64/firecracker-v1.2.3-aarch64")
        self.assertEqual(members["jailer"], "release-v1.2.3-aarch64/jailer-v1.2.3-aarch64")

    def test_select_takes_only_the_exact_names(self):
        wanted = {"firecracker": "r/fc", "jailer": "r/jl"}
        self.assertEqual(tool.select_safe_members(["r/fc", "r/jl", "r/other"], wanted), wanted)

    def test_select_refuses_a_missing_member(self):
        with self.assertRaisesRegex(tool.BuildError, "does not contain"):
            tool.select_safe_members(["r/fc"], {"firecracker": "r/fc", "jailer": "r/jl"})

    def test_select_refuses_traversal_and_absolute_names(self):
        for name in ("../fc", "/etc/fc", "r/../fc", "r\\fc"):
            with self.assertRaisesRegex(tool.BuildError, "unsafe"):
                tool.select_safe_members([name], {"firecracker": name})

    def build_archive(self, folder, members):
        archive = Path(folder) / "a.tgz"
        with tarfile.open(archive, "w:gz") as tar:
            for name, data in members.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        return archive

    def test_extract_writes_two_executables_and_ignores_the_rest(self):
        names = tool.expected_archive_members("1.0.0", "x86_64")
        with tempfile.TemporaryDirectory() as folder:
            archive = self.build_archive(
                folder, {names["firecracker"]: b"fc", names["jailer"]: b"jl", "release/extra": b"x"}
            )
            dest = Path(folder) / "out"
            tools = tool.extract_firecracker(archive, "1.0.0", "x86_64", dest)
            self.assertEqual(sorted(path.name for path in dest.iterdir()), ["firecracker", "jailer"])
            self.assertEqual(tools["jailer"].read_bytes(), b"jl")
            self.assertEqual(os.stat(dest / "firecracker").st_mode & 0o777, 0o755)

    def test_extract_refuses_an_archive_without_the_tools(self):
        with tempfile.TemporaryDirectory() as folder:
            archive = self.build_archive(folder, {"other": b"x"})
            with self.assertRaises(tool.BuildError):
                tool.extract_firecracker(archive, "1.0.0", "x86_64", Path(folder) / "out")

    def test_extract_refuses_a_member_that_is_not_a_regular_file(self):
        names = tool.expected_archive_members("1.0.0", "x86_64")
        with tempfile.TemporaryDirectory() as folder:
            archive = Path(folder) / "a.tgz"
            with tarfile.open(archive, "w:gz") as tar:
                for name in names.values():
                    info = tarfile.TarInfo(name)
                    info.type = tarfile.SYMTYPE
                    info.linkname = "/etc/passwd"
                    tar.addfile(info)
            with self.assertRaises(tool.BuildError):
                tool.extract_firecracker(archive, "1.0.0", "x86_64", Path(folder) / "out")

    def test_extract_refuses_a_file_that_is_not_a_tar(self):
        with tempfile.TemporaryDirectory() as folder:
            bad = Path(folder) / "bad.tgz"
            bad.write_bytes(b"not a tar")
            with self.assertRaises(tool.BuildError):
                tool.extract_firecracker(bad, "1.0.0", "x86_64", Path(folder) / "out")


class ElfTests(unittest.TestCase):
    def test_static_elf64_without_interp_is_static(self):
        self.assertTrue(tool.is_static_elf(elf64([1, 1])))

    def test_elf64_with_interp_is_dynamic(self):
        self.assertFalse(tool.is_static_elf(elf64([1, 3])))

    def test_elf32_is_checked_too(self):
        self.assertTrue(tool.is_static_elf(elf32([1])))
        self.assertFalse(tool.is_static_elf(elf32([3])))

    def test_non_elf_data_is_refused(self):
        with self.assertRaisesRegex(tool.BuildError, "not an ELF"):
            tool.is_static_elf(b"#!/bin/sh\n" + bytes(64))

    def test_big_endian_elf_is_refused(self):
        data = bytearray(elf64([1]))
        data[5] = 2
        with self.assertRaisesRegex(tool.BuildError, "little-endian"):
            tool.is_static_elf(bytes(data))

    def test_unknown_class_is_refused(self):
        data = bytearray(elf64([1]))
        data[4] = 9
        with self.assertRaisesRegex(tool.BuildError, "class"):
            tool.is_static_elf(bytes(data))

    def test_elf_without_program_headers_is_refused(self):
        with self.assertRaisesRegex(tool.BuildError, "no program headers"):
            tool.is_static_elf(elf64([]))

    def test_cut_off_program_headers_are_refused(self):
        with self.assertRaisesRegex(tool.BuildError, "cut-off"):
            tool.is_static_elf(elf64([1, 1])[:-60])


class RootfsSpecTests(unittest.TestCase):
    def test_bundled_spec_has_the_expected_layout_and_no_shell(self):
        parsed = tool.parse_rootfs_spec(ROOTFS_FILE.read_text(encoding="utf-8"))
        directories = {entry["path"]: entry["mode"] for entry in parsed["directories"]}
        for path in ("/sbin", "/proc", "/sys", "/dev", "/tmp", "/run", "/etc", "/snapshot"):
            self.assertIn(path, directories)
        self.assertEqual(directories["/tmp"], 0o1777)
        files = {entry["path"]: entry for entry in parsed["files"]}
        self.assertEqual(sorted(files), ["/etc/group", "/etc/passwd", "/sbin/luigi-guest-agent"])
        self.assertEqual(files["/sbin/luigi-guest-agent"]["mode"], 0o555)
        for entry in parsed["files"]:
            self.assertNotIn("/bin/sh", entry.get("content", ""))
            self.assertNotIn("bash", entry.get("content", ""))

    def spec_text(self, extra=""):
        return (
            "schema_version = 1\n"
            '[[directory]]\npath = "/sbin"\nmode = 0o755\n'
            '[[file]]\npath = "/sbin/agent"\nmode = 0o555\nsource = "agent"\n' + extra
        )

    def test_minimal_spec_is_accepted(self):
        self.assertEqual(len(tool.parse_rootfs_spec(self.spec_text())["files"]), 1)

    def test_bad_specs_are_refused(self):
        bad = [
            "not = = toml",
            "schema_version = 2",
            self.spec_text('[[directory]]\npath = "/sbin"\nmode = 0o755\n'),
            self.spec_text('[[directory]]\npath = "rel"\nmode = 0o755\n'),
            self.spec_text('[[directory]]\npath = "/a/../b"\nmode = 0o755\n'),
            self.spec_text('[[directory]]\npath = "/x"\n'),
            self.spec_text('[[directory]]\npath = "/x/y"\nmode = 0o755\n'),
            self.spec_text('[[file]]\npath = "/sbin/two"\nmode = 0o555\nsource = "agent"\n'),
            self.spec_text('[[file]]\npath = "/sbin/c"\nmode = 0o444\n'),
            self.spec_text('[[file]]\npath = "/sbin/c"\nmode = 0o444\ncontent = 5\n'),
            self.spec_text('[[file]]\npath = "/nodir/c"\nmode = 0o444\ncontent = "x"\n'),
            "schema_version = 1\n",
        ]
        for text in bad:
            with self.assertRaises(tool.BuildError, msg=text):
                tool.parse_rootfs_spec(text)

    def test_staging_applies_fixed_modes_and_times(self):
        parsed = tool.parse_rootfs_spec(ROOTFS_FILE.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as folder:
            agent = Path(folder) / "agent"
            agent.write_bytes(b"agent")
            previous_umask = os.umask(0o077)
            try:
                staging = tool.stage_rootfs(parsed, agent, Path(folder) / "stage", 1767225600)
            finally:
                os.umask(previous_umask)
            self.assertEqual(os.stat(staging).st_mode & 0o7777, 0o755)
            self.assertEqual(os.stat(staging / "tmp").st_mode & 0o7777, 0o1777)
            self.assertEqual(os.stat(staging / "sbin/luigi-guest-agent").st_mode & 0o7777, 0o555)
            for path in (staging, staging / "etc", staging / "etc/passwd", staging / "sbin/luigi-guest-agent"):
                self.assertEqual(int(os.stat(path).st_mtime), 1767225600)
            self.assertIn("nobody:x:65534", (staging / "etc/passwd").read_text(encoding="utf-8"))


class FixTimesTests(unittest.TestCase):
    def test_fix_times_resets_access_and_modification_times_of_the_tree(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "stage"
            (root / "dir").mkdir(parents=True)
            (root / "dir" / "file").write_text("x", encoding="utf-8")
            tool.fix_times(root, 1000)
            os.utime(root / "dir" / "file", (5000, 6000))
            tool.fix_times(root, 1000)
            for path in (root, root / "dir", root / "dir" / "file"):
                self.assertEqual(int(os.stat(path).st_atime), 1000)
                self.assertEqual(int(os.stat(path).st_mtime), 1000)


class ManifestTests(unittest.TestCase):
    def test_manifest_has_exactly_the_fields_the_rust_reader_expects(self):
        pins = good_pins()
        manifest = tool.assemble_manifest(pins, "a" * 64, "aarch64", "b" * 64, "c" * 64, "d" * 64, 1)
        self.assertEqual(
            sorted(manifest),
            ["agent", "arch", "firecracker_version", "format_version", "image_name", "kernel",
             "pins_sha256", "rootfs"],
        )
        self.assertEqual(manifest["kernel"], {"file": "vmlinux", "sha256": "b" * 64})
        self.assertEqual(manifest["rootfs"], {"file": "rootfs.ext4", "sha256": "c" * 64})
        self.assertEqual(manifest["agent"], {"sha256": "d" * 64, "protocol_version": 1})
        self.assertEqual(manifest["format_version"], 1)
        self.assertEqual(manifest["firecracker_version"], pins["firecracker"]["version"])

    def test_protocol_version_is_parsed_from_the_source(self):
        self.assertEqual(tool.parse_protocol_version("pub const PROTOCOL_VERSION: u16 = 7;"), 7)
        with self.assertRaises(tool.BuildError):
            tool.parse_protocol_version("nothing here")

    def test_protocol_version_of_a_foreign_arch_comes_from_the_source(self):
        foreign = "x86_64" if tool.host_arch() != "x86_64" else "aarch64"
        version = tool.read_protocol_version(Path("/nonexistent/agent"), foreign)
        self.assertEqual(version, tool.parse_protocol_version(tool.MESSAGES_PATH.read_text(encoding="utf-8")))

    def test_mkfs_command_is_an_argument_list_with_the_pinned_options(self):
        pins = good_pins()["guest_image"]
        command = tool.mkfs_command("/s", "/o", pins)
        self.assertEqual(command[0], "mkfs.ext4")
        self.assertIn(pins["filesystem_uuid"], command)
        self.assertIn(f"root_owner=0:0,hash_seed={pins['hash_seed']}", command)
        self.assertEqual(command[-1], f"{pins['rootfs_size_mib']}M")
        self.assertIn("^has_journal", command)

    def test_ctime_commands_cover_the_root_and_every_staged_entry(self):
        with tempfile.TemporaryDirectory() as folder:
            staging = Path(folder)
            (staging / "etc").mkdir()
            (staging / "etc" / "hostname").write_text("x", encoding="utf-8")
            os.symlink("hostname", staging / "etc" / "name")
            script = tool.ctime_commands(staging, 1700000000)
        self.assertEqual(
            script.splitlines(),
            [
                'set_inode_field "/" ctime @1700000000',
                'set_inode_field "/etc" ctime @1700000000',
                'set_inode_field "/etc/hostname" ctime @1700000000',
                'set_inode_field "/etc/name" ctime @1700000000',
            ],
        )

    def test_ctime_commands_refuse_a_name_debugfs_cannot_quote(self):
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / 'bad"name').write_text("x", encoding="utf-8")
            with self.assertRaises(tool.BuildError):
                tool.ctime_commands(folder, 1700000000)

    def test_verify_refuses_an_empty_folder(self):
        pins, digest = tool.load_pins(PINS_FILE)
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(tool.BuildError):
                tool.verify_image(pins, digest, folder)

    def test_verify_accepts_a_consistent_image_and_detects_changes(self):
        pins, digest = tool.load_pins(PINS_FILE)
        with tempfile.TemporaryDirectory() as folder:
            image = Path(folder)
            kernel = b"kernel"
            pins["kernel"]["aarch64"]["sha256"] = hashlib.sha256(kernel).hexdigest()
            (image / "vmlinux").write_bytes(kernel)
            (image / "rootfs.ext4").write_bytes(b"root")
            manifest = tool.assemble_manifest(
                pins, digest, "aarch64", hashlib.sha256(kernel).hexdigest(),
                hashlib.sha256(b"root").hexdigest(), "d" * 64, 1,
            )
            import json
            (image / "guest-image.json").write_text(json.dumps(manifest), encoding="utf-8")
            tool.verify_image(pins, digest, image)
            (image / "rootfs.ext4").write_bytes(b"changed")
            with self.assertRaisesRegex(tool.BuildError, "rootfs"):
                tool.verify_image(pins, digest, image)
            with self.assertRaisesRegex(tool.BuildError, "other pins"):
                tool.verify_image(pins, "e" * 64, image)


class GvisorTests(unittest.TestCase):
    """fetch-gvisor: the pins, the archive extraction and the agent copy (ADR-0079)."""

    def pins(self):
        return tool.load_gvisor_pins(GVISOR_PINS_FILE)

    def test_bundled_pins_pin_runsc_and_its_helpers_for_both_arches(self):
        pins = self.pins()
        release = pins["gvisor"]["release"]
        self.assertEqual(pins["gvisor"]["version_line"], f"runsc version release-{release}")
        for arch in tool.ARCHES:
            files = pins["gvisor"][arch]["files"]
            self.assertIn("runsc", files)
            self.assertIn("gvisor-bin/gvisor_sentry", files)
            self.assertIn(f"/{release}/", pins["gvisor"][arch]["url"])

    def raw_pins(self):
        return tool.tomllib.loads(Path(GVISOR_PINS_FILE).read_text(encoding="utf-8"))

    def test_validate_accepts_the_bundled_file_with_hashes_on_their_own_lines(self):
        tool.validate_gvisor_pins(self.raw_pins())
        for line in Path(GVISOR_PINS_FILE).read_text(encoding="utf-8").splitlines():
            if "sentry" in line:
                self.assertNotRegex(line, "[0-9a-f]{64}")

    def test_validate_refuses_each_broken_field(self):
        def broken(change):
            pins = self.raw_pins()
            change(pins)
            with self.assertRaises(tool.BuildError):
                tool.validate_gvisor_pins(pins)

        def files(pins):
            return pins["gvisor"]["x86_64"]["files"]

        broken(lambda pins: pins.update(schema_version=2))
        broken(lambda pins: pins.pop("gvisor"))
        broken(lambda pins: pins["gvisor"].update(release="latest"))
        broken(lambda pins: pins["gvisor"].update(version_line="runsc version release-1"))
        broken(lambda pins: pins["gvisor"].pop("aarch64"))
        broken(lambda pins: pins["gvisor"]["x86_64"].update(url="http://example.test/a"))
        broken(lambda pins: pins["gvisor"]["x86_64"].update(archive_sha256="0" * 64))
        broken(lambda pins: files(pins).pop(0))
        broken(lambda pins: files(pins).append({"sha256": "a" * 64, "path": "../runsc"}))
        broken(lambda pins: files(pins).append({"sha256": "bad", "path": "gvisor-bin/x"}))
        broken(lambda pins: files(pins).append(dict(files(pins)[0])))
        broken(lambda pins: files(pins).append({"path": "gvisor-bin/x"}))
        broken(lambda pins: pins["gvisor"]["x86_64"].update(files={"runsc": "a" * 64}))

    def test_load_refuses_an_unreadable_file(self):
        with self.assertRaisesRegex(tool.BuildError, "gvisor-pins.toml"):
            tool.load_gvisor_pins("/nonexistent/gvisor-pins.toml")

    def build_archive(self, folder, members):
        archive = Path(folder) / "gvisor.tar.bz2"
        with tarfile.open(archive, "w:bz2") as tar:
            for name, data in members.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        return archive

    @staticmethod
    def digest(data):
        return hashlib.sha256(data).hexdigest()

    def test_extract_writes_only_the_pinned_files_and_checks_each_hash(self):
        files = {"runsc": self.digest(b"runsc"), "gvisor-bin/gvisor_sentry": self.digest(b"sentry")}
        with tempfile.TemporaryDirectory() as folder:
            archive = self.build_archive(
                folder,
                {"runsc": b"runsc", "gvisor-bin/gvisor_sentry": b"sentry", "containerd-shim-runsc-v1": b"x"},
            )
            dest = Path(folder) / "out"
            extracted = tool.extract_gvisor(archive, files, dest)
            self.assertEqual(sorted(path.name for path in dest.iterdir()), ["gvisor-bin", "runsc"])
            self.assertEqual(extracted["gvisor-bin/gvisor_sentry"].read_bytes(), b"sentry")
            self.assertEqual(os.stat(dest / "runsc").st_mode & 0o777, 0o755)

    def test_extract_deletes_a_file_that_does_not_match_its_pin(self):
        with tempfile.TemporaryDirectory() as folder:
            archive = self.build_archive(folder, {"runsc": b"changed"})
            dest = Path(folder) / "out"
            with self.assertRaisesRegex(tool.BuildError, "runsc does not match"):
                tool.extract_gvisor(archive, {"runsc": self.digest(b"runsc")}, dest)
            self.assertFalse((dest / "runsc").exists())

    def test_extract_refuses_missing_members_links_and_non_archives(self):
        with tempfile.TemporaryDirectory() as folder:
            archive = self.build_archive(folder, {"other": b"x"})
            with self.assertRaisesRegex(tool.BuildError, "does not contain"):
                tool.extract_gvisor(archive, {"runsc": "a" * 64}, Path(folder) / "out")
            linked = Path(folder) / "linked.tar.bz2"
            with tarfile.open(linked, "w:bz2") as tar:
                info = tarfile.TarInfo("runsc")
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                tar.addfile(info)
            with self.assertRaisesRegex(tool.BuildError, "regular file"):
                tool.extract_gvisor(linked, {"runsc": "a" * 64}, Path(folder) / "out")
            bad = Path(folder) / "bad.tar.bz2"
            bad.write_bytes(b"not a tar")
            with self.assertRaisesRegex(tool.BuildError, "cannot extract"):
                tool.extract_gvisor(bad, {"runsc": "a" * 64}, Path(folder) / "out")

    def test_fetch_downloads_verifies_and_extracts_the_pinned_archive(self):
        with tempfile.TemporaryDirectory() as folder:
            archive = self.build_archive(folder, {"runsc": b"runsc"})
            payload = archive.read_bytes()
            pins = {
                "gvisor": {
                    "x86_64": {
                        "url": "https://example.test/gvisor.tar.bz2",
                        "archive_sha256": self.digest(payload),
                        "files": {"runsc": self.digest(b"runsc")},
                    }
                }
            }
            opener = DownloadTests.FakeOpener(payload)
            extracted = tool.fetch_gvisor(pins, "x86_64", Path(folder) / "out", opener)
            self.assertEqual(extracted["runsc"].read_bytes(), b"runsc")

    def test_command_fetch_gvisor_prints_every_file_and_the_pinned_version(self):
        arguments = tool.make_parser().parse_args(["fetch-gvisor", "--arch", "aarch64", "--dest", "/d"])
        with tempfile.TemporaryDirectory() as folder:
            runsc = Path(folder) / "runsc"
            runsc.write_bytes(b"runsc")
            with unittest.mock.patch.object(tool, "fetch_gvisor", return_value={"runsc": runsc}) as fetch, \
                    unittest.mock.patch.object(tool.sys, "stdout", io.StringIO()) as output:
                self.assertEqual(tool.command_fetch_gvisor(arguments), 0)
        self.assertEqual(fetch.call_args.args[1:], ("aarch64", "/d"))
        self.assertIn(self.digest(b"runsc"), output.getvalue())
        self.assertIn("runsc version release-", output.getvalue())

    def test_verify_agent_copy_accepts_a_match_or_no_copy_and_refuses_a_mismatch(self):
        manifest = {"agent": {"sha256": self.digest(b"agent")}}
        with tempfile.TemporaryDirectory() as folder:
            image = Path(folder)
            tool.verify_agent_copy(image, manifest)
            (image / "luigi-guest-agent").write_bytes(b"agent")
            tool.verify_agent_copy(image, manifest)
            with self.assertRaisesRegex(tool.BuildError, "does not match"):
                tool.verify_agent_copy(image, {"agent": None})
            (image / "luigi-guest-agent").unlink()
            (image / "luigi-guest-agent").mkdir()
            with self.assertRaisesRegex(tool.BuildError, "cannot read"):
                tool.verify_agent_copy(image, manifest)


class CliTests(unittest.TestCase):
    def test_missing_command_is_a_usage_error(self):
        original = (tool.sys.stderr, tool.sys.stdout)
        tool.sys.stderr = io.StringIO()
        tool.sys.stdout = io.StringIO()
        try:
            self.assertEqual(tool.main([]), 2)
            self.assertEqual(tool.main(["--help"]), 0)
        finally:
            tool.sys.stderr, tool.sys.stdout = original

    def test_verify_of_a_missing_folder_exits_one(self):
        original = tool.sys.stderr
        tool.sys.stderr = io.StringIO()
        try:
            self.assertEqual(tool.main(["verify", "--dir", "/nonexistent/image"]), 1)
        finally:
            tool.sys.stderr = original


if __name__ == "__main__":
    unittest.main()
