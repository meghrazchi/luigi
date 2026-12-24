"""Unit tests of the ai-guest recipe of build-guest-image.py (ADR-0068 (c)).

Run with python3 -I -m unittest discover -s sandbox-images/tests.
"""

import hashlib
import importlib.util
import io
import json
import os
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parent / "build-guest-image.py"
PINS_FILE = HERE.parent / "pins.toml"
AI_GUEST_RECIPE = HERE.parent / "ai-guest-rootfs.toml"

spec = importlib.util.spec_from_file_location("build_guest_image", SCRIPT)
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)


def static_elf():
    """A minimal static little-endian ELF64: one PT_LOAD program header and no PT_INTERP."""
    header = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9)
    header += struct.pack("<HHIQQQIHHHHHH", 2, 183, 1, 0, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    return header + struct.pack("<IIQQQQQQ", 1, 0, 0, 0, 0, 0, 0, 0)


def recipe_text(image=None, agent_path="/sbin/luigi-guest-agent", kind="ai-guest"):
    """A small recipe of the given kind with an [image] table (the bundled one by default)."""
    if image is None:
        image = (
            '[image]\nname = "luigi-ai-guest"\nrootfs_size_mib = 32\n'
            'filesystem_uuid = "941e0ec7-1d55-48e1-84ef-3bba753c90d7"\n'
            'hash_seed = "0a415575-f988-4113-82b3-2c972c108a95"\n'
        )
    return (
        f'schema_version = 1\nkind = "{kind}"\n{image}'
        '[[directory]]\npath = "/sbin"\nmode = 0o755\n'
        f'[[file]]\npath = "{agent_path}"\nmode = 0o555\nsource = "agent"\n'
    )


class AiGuestRecipeTests(unittest.TestCase):
    def test_bundled_recipe_is_the_probe_layout_with_the_ai_guest_image_settings(self):
        recipe = tool.load_recipe("ai-guest")
        probe = tool.load_recipe("guest-agent")

        self.assertEqual(recipe["kind"], "ai-guest")
        self.assertIsNone(recipe["llama_server"])
        self.assertEqual(recipe["image"]["name"], "luigi-ai-guest")
        self.assertEqual(recipe["directories"], probe["directories"])
        self.assertEqual(recipe["files"], probe["files"])
        files = {entry["path"]: entry for entry in recipe["files"]}
        self.assertEqual(files["/sbin/luigi-guest-agent"], {
            "path": "/sbin/luigi-guest-agent", "mode": 0o555, "source": "agent",
        })
        for entry in recipe["files"]:
            self.assertNotIn("/bin/sh", entry.get("content", ""))

    def test_bundled_recipe_has_its_own_file_system_uuid_and_hash_seed(self):
        pins, _ = tool.load_pins(PINS_FILE)
        image = tool.load_recipe("ai-guest")["image"]

        self.assertNotEqual(image["filesystem_uuid"], pins["guest_image"]["filesystem_uuid"])
        self.assertNotEqual(image["hash_seed"], pins["guest_image"]["hash_seed"])
        self.assertNotEqual(image["name"], pins["guest_image"]["name"])

    def test_image_settings_pick_the_recipe_table_or_the_pins(self):
        pins, _ = tool.load_pins(PINS_FILE)

        ai_guest = tool.image_settings(pins, tool.load_recipe("ai-guest"))
        probe = tool.image_settings(pins, tool.load_recipe("guest-agent"))

        self.assertEqual(ai_guest["name"], "luigi-ai-guest")
        self.assertIs(probe, pins["guest_image"])
        command = tool.mkfs_command("/s", "/o", ai_guest)
        self.assertIn("941e0ec7-1d55-48e1-84ef-3bba753c90d7", command)
        self.assertIn("root_owner=0:0,hash_seed=0a415575-f988-4113-82b3-2c972c108a95", command)

    def test_minimal_recipe_is_accepted(self):
        parsed = tool.parse_rootfs_spec(recipe_text(), "test.toml")
        self.assertEqual(parsed["image"]["rootfs_size_mib"], 32)

    def test_recipe_without_or_with_a_bad_image_table_is_refused(self):
        uuid = '"941e0ec7-1d55-48e1-84ef-3bba753c90d7"'
        cases = {
            "": "needs an \\[image\\] table",
            'image = "x"\n': "needs an \\[image\\] table",
            '[image]\nname = "luigi-guest-agent"\nrootfs_size_mib = 32\n'
            f'filesystem_uuid = {uuid}\nhash_seed = {uuid}\n': "image.name must be 'luigi-ai-guest'",
            '[image]\nname = "luigi-ai-guest"\nrootfs_size_mib = 0\n'
            f'filesystem_uuid = {uuid}\nhash_seed = {uuid}\n': "rootfs_size_mib",
            '[image]\nname = "luigi-ai-guest"\nrootfs_size_mib = true\n'
            f'filesystem_uuid = {uuid}\nhash_seed = {uuid}\n': "rootfs_size_mib",
            '[image]\nname = "luigi-ai-guest"\nrootfs_size_mib = 32\n'
            f'filesystem_uuid = "UPPER"\nhash_seed = {uuid}\n': "filesystem_uuid",
            '[image]\nname = "luigi-ai-guest"\nrootfs_size_mib = 32\n'
            f'filesystem_uuid = {uuid}\n': "hash_seed",
            '[image]\nname = "luigi-ai-guest"\nrootfs_size_mib = 32\n'
            f'filesystem_uuid = {uuid}\nhash_seed = {uuid}\nnetwork = "on"\n': "unknown keys: network",
        }
        for image, message in cases.items():
            with self.assertRaisesRegex(tool.BuildError, message, msg=image):
                tool.parse_rootfs_spec(recipe_text(image=image), "test.toml")

    def test_recipe_with_the_agent_off_the_init_path_is_refused(self):
        with self.assertRaisesRegex(tool.BuildError, "must be installed at /sbin/luigi-guest-agent"):
            tool.parse_rootfs_spec(recipe_text(agent_path="/sbin/luigi-ai-guest"), "test.toml")

    def test_image_table_in_another_kind_of_recipe_is_refused(self):
        with self.assertRaisesRegex(tool.BuildError, "only an ai-guest recipe may have an \\[image\\]"):
            tool.parse_rootfs_spec(recipe_text(kind="guest-agent"), "test.toml")

    def test_ai_guest_recipe_may_not_use_the_model_sources(self):
        text = recipe_text() + '[[file]]\npath = "/sbin/server"\nmode = 0o555\nsource = "llama-server"\n'
        with self.assertRaisesRegex(tool.BuildError, "a source a ai-guest recipe cannot use"):
            tool.parse_rootfs_spec(text, "test.toml")

    def test_ai_guest_recipe_may_not_have_llama_server_settings(self):
        text = recipe_text() + "[llama_server]\nparallel = 1\n"
        with self.assertRaisesRegex(tool.BuildError, "only a model-server recipe"):
            tool.parse_rootfs_spec(text, "test.toml")

    def test_staging_the_ai_guest_installs_the_binary_at_the_agent_path(self):
        recipe = tool.load_recipe("ai-guest")
        with tempfile.TemporaryDirectory() as folder:
            binary = Path(folder) / "luigi-ai-guest"
            binary.write_bytes(b"ai guest")
            staging = tool.stage_rootfs(recipe, binary, Path(folder) / "stage", 1767225600)
            installed = staging / "sbin" / "luigi-guest-agent"
            self.assertEqual(installed.read_bytes(), b"ai guest")
            self.assertEqual(os.stat(installed).st_mode & 0o7777, 0o555)
            self.assertEqual(sorted(path.name for path in (staging / "sbin").iterdir()), ["luigi-guest-agent"])


class AiGuestManifestTests(unittest.TestCase):
    def test_manifest_records_the_ai_guest_name_in_the_probe_format(self):
        pins, digest = tool.load_pins(PINS_FILE)
        probe = tool.assemble_manifest(pins, digest, "x86_64", "b" * 64, "c" * 64, "d" * 64, 2)

        manifest = tool.assemble_manifest(
            pins, digest, "x86_64", "b" * 64, "c" * 64, "d" * 64, 2, image_name="luigi-ai-guest",
        )

        self.assertEqual(sorted(manifest), sorted(probe))
        self.assertEqual(manifest["image_name"], "luigi-ai-guest")
        self.assertEqual(probe["image_name"], pins["guest_image"]["name"])
        self.assertEqual(manifest["pins_sha256"], digest)

    def test_verify_accepts_an_ai_guest_image_folder(self):
        pins, digest = tool.load_pins(PINS_FILE)
        with tempfile.TemporaryDirectory() as folder:
            image = Path(folder)
            kernel = b"kernel"
            pins["kernel"]["x86_64"]["sha256"] = hashlib.sha256(kernel).hexdigest()
            (image / "vmlinux").write_bytes(kernel)
            (image / "rootfs.ext4").write_bytes(b"root")
            manifest = tool.assemble_manifest(
                pins, digest, "x86_64", hashlib.sha256(kernel).hexdigest(),
                hashlib.sha256(b"root").hexdigest(), "d" * 64, 2, image_name="luigi-ai-guest",
            )
            (image / "guest-image.json").write_text(json.dumps(manifest), encoding="utf-8")

            self.assertEqual(tool.verify_image(pins, digest, image)["image_name"], "luigi-ai-guest")


class AiGuestBuildTests(unittest.TestCase):
    def test_build_agent_for_the_ai_guest_builds_its_own_crate_and_binary(self):
        completed = mock.Mock(returncode=0)
        with mock.patch.object(tool.subprocess, "run", return_value=completed) as run, \
                mock.patch.dict(tool.os.environ, {"CARGO_TARGET_DIR": "/t"}):
            binary = tool.build_agent("aarch64", "ai-guest")
        command = run.call_args.args[0]
        self.assertEqual(command[command.index("--manifest-path") + 1], str(tool.AI_GUEST_MANIFEST_PATH))
        self.assertIn("--locked", command)
        self.assertEqual(command[command.index("--target") + 1], "aarch64-unknown-linux-musl")
        self.assertEqual(binary, Path("/t/aarch64-unknown-linux-musl/release/luigi-ai-guest"))

    def test_build_agent_for_the_model_server_builds_the_model_guest(self):
        completed = mock.Mock(returncode=0)
        with mock.patch.object(tool.subprocess, "run", return_value=completed) as run, \
                mock.patch.dict(tool.os.environ, {"CARGO_TARGET_DIR": "/t"}):
            binary = tool.build_agent("x86_64", "model-server")
        command = run.call_args.args[0]
        self.assertEqual(command[command.index("--manifest-path") + 1], str(tool.MODEL_GUEST_MANIFEST_PATH))
        self.assertEqual(binary, Path("/t/x86_64-unknown-linux-musl/release/luigi-model-guest"))

    def test_build_agent_defaults_to_the_probe_agent(self):
        completed = mock.Mock(returncode=0)
        with mock.patch.object(tool.subprocess, "run", return_value=completed) as run, \
                mock.patch.dict(tool.os.environ, {"CARGO_TARGET_DIR": "/t"}):
            binary = tool.build_agent("x86_64")
        command = run.call_args.args[0]
        self.assertEqual(command[command.index("--manifest-path") + 1], str(tool.AGENT_MANIFEST_PATH))
        self.assertEqual(binary.name, "luigi-guest-agent")

    def test_build_image_with_the_ai_guest_recipe_uses_its_settings_and_name(self):
        pins, digest = tool.load_pins(PINS_FILE)
        calls = []

        def fake_build_ext4(staging, image_file, pins_argument, work, image_pins=None, **options):
            calls.append((Path(image_file).name, image_pins["filesystem_uuid"]))
            self.assertTrue((Path(staging) / "sbin" / "luigi-guest-agent").is_file())
            Path(image_file).write_bytes(b"rootfs of " + image_pins["name"].encode("utf-8"))
            return Path(image_file)

        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            kernel = folder / "vmlinux-cached"
            kernel.write_bytes(b"kernel")
            binary = folder / "luigi-ai-guest"
            binary.write_bytes(static_elf())
            with mock.patch.object(tool, "fetch_kernel", return_value=kernel), \
                    mock.patch.object(tool, "build_ext4", side_effect=fake_build_ext4), \
                    mock.patch.object(tool, "read_protocol_version", return_value=2) as protocol:
                manifest = tool.build_image(
                    pins, digest, "x86_64", folder / "out", str(binary), None, True,
                    recipe="ai-guest",
                )
            written = json.loads((folder / "out" / "guest-image.json").read_text(encoding="utf-8"))
            agent_copy = (folder / "out" / "luigi-guest-agent").read_bytes()
            tool.verify_agent_copy(folder / "out", manifest)

        self.assertEqual(manifest, written)
        self.assertEqual(agent_copy, static_elf())
        self.assertEqual(manifest["image_name"], "luigi-ai-guest")
        self.assertEqual(manifest["agent"]["sha256"], hashlib.sha256(static_elf()).hexdigest())
        self.assertEqual(manifest["agent"]["protocol_version"], 2)
        self.assertEqual(protocol.call_args.args, (binary, "x86_64"))
        uuid = "941e0ec7-1d55-48e1-84ef-3bba753c90d7"
        self.assertEqual(calls, [("rootfs.ext4", uuid), ("second.ext4", uuid)])

    def test_build_image_when_the_two_ai_guest_builds_differ_fails(self):
        pins, digest = tool.load_pins(PINS_FILE)
        counter = iter(range(10))

        def drifting_build_ext4(staging, image_file, pins_argument, work, image_pins=None, **options):
            Path(image_file).write_bytes(f"build {next(counter)}".encode("utf-8"))
            return Path(image_file)

        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            kernel = folder / "vmlinux-cached"
            kernel.write_bytes(b"kernel")
            binary = folder / "luigi-ai-guest"
            binary.write_bytes(static_elf())
            with mock.patch.object(tool, "fetch_kernel", return_value=kernel), \
                    mock.patch.object(tool, "build_ext4", side_effect=drifting_build_ext4), \
                    self.assertRaisesRegex(tool.BuildError, "not reproducible"):
                tool.build_image(
                    pins, digest, "x86_64", folder / "out", str(binary), None, True,
                    recipe="ai-guest",
                )

    def test_command_build_passes_the_ai_guest_recipe_on(self):
        arguments = tool.make_parser().parse_args(
            ["build", "--arch", "x86_64", "--out", "/o", "--recipe", "ai-guest", "--check-reproducible"]
        )
        manifest = {"image_name": "luigi-ai-guest", "rootfs": {"sha256": "c" * 64}}
        with mock.patch.object(tool, "build_image", return_value=manifest) as build, \
                mock.patch.object(tool.sys, "stdout", io.StringIO()) as output:
            self.assertEqual(tool.command_build(arguments), 0)
        self.assertEqual(build.call_args.kwargs, {"recipe": "ai-guest"})
        self.assertTrue(build.call_args.args[6])
        self.assertIn("luigi-ai-guest", output.getvalue())

    def test_command_build_refuses_model_inputs_for_the_ai_guest(self):
        arguments = tool.make_parser().parse_args(
            ["build", "--arch", "x86_64", "--out", "/o", "--recipe", "ai-guest", "--llama-server", "/l"]
        )
        with self.assertRaisesRegex(tool.BuildError, "only apply to --recipe model-server"):
            tool.command_build(arguments)


if __name__ == "__main__":
    unittest.main()
