"""Unit tests for the model image parts of build-guest-image.py (ADR-0069).

Run with python3 -I -m unittest discover -s sandbox-images/tests. Nothing here downloads.
"""

import copy
import hashlib
import io
import json
import os
import tarfile
import tempfile
import unittest
from pathlib import Path

import importlib.util

HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parent / "build-guest-image.py"
PINS_FILE = HERE.parent / "pins.toml"
MODEL_PINS_FILE = HERE.parent / "model-pins.toml"
MODEL_ROOTFS_FILE = HERE.parent / "model-rootfs.toml"

spec = importlib.util.spec_from_file_location("build_guest_image_model", SCRIPT)
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)

COMMIT = "7b923e60af99239b876f33c192b736623ab573cf"


def model_pins():
    pins, _ = tool.load_model_pins(MODEL_PINS_FILE)
    return pins


def model_settings():
    return tool.load_recipe("model-server")["llama_server"]


class FakeResponse(io.BytesIO):
    def __init__(self, payload, length=None):
        super().__init__(payload)
        self.headers = {} if length is None else {"Content-Length": str(length)}

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


class FakeOpener:
    def __init__(self, payload, length=None):
        self.payload = payload
        self.length = length
        self.calls = 0

    def open(self, url, timeout):
        self.calls += 1
        return FakeResponse(self.payload, self.length)


class ModelPinsTests(unittest.TestCase):
    def test_bundled_model_pins_are_valid_and_filled_in(self):
        pins, digest = tool.load_model_pins(MODEL_PINS_FILE)
        self.assertEqual(digest, hashlib.sha256(MODEL_PINS_FILE.read_bytes()).hexdigest())
        self.assertEqual(pins["model"]["spdx_license"], "Apache-2.0")
        self.assertEqual(pins["llama_cpp"]["spdx_license"], "MIT")
        self.assertIn(pins["model"]["revision"], pins["model"]["url"])
        self.assertIn(pins["llama_cpp"]["commit"], pins["llama_cpp"]["url"])
        self.assertIn("@sha256:", pins["llama_cpp"]["builder"]["image"])

    def test_model_has_its_own_cap_above_the_default_and_fits_it(self):
        model = model_pins()["model"]
        self.assertGreater(model["max_bytes"], tool.MAX_DOWNLOAD_BYTES)
        self.assertLessEqual(model["size_bytes"], model["max_bytes"])
        self.assertLessEqual(model["max_bytes"], tool.HARD_MAX_ARTIFACT_BYTES)

    def test_guest_agent_pins_stay_free_of_model_sections(self):
        pins, _ = tool.load_pins(PINS_FILE)
        self.assertNotIn("model", pins)
        self.assertNotIn("llama_cpp", pins)

    def assert_refused(self, change, pattern):
        pins = copy.deepcopy(model_pins())
        change(pins)
        with self.assertRaisesRegex(tool.BuildError, pattern):
            tool.validate_model_pins(pins)

    def test_licence_must_be_permissive_and_present(self):
        self.assert_refused(lambda pins: pins["model"].update(spdx_license="GPL-3.0-only"), "spdx_license")
        self.assert_refused(lambda pins: pins["model"].pop("spdx_license"), "spdx_license")
        self.assert_refused(lambda pins: pins["llama_cpp"].update(spdx_license="LLAMA-3.2"), "spdx_license")

    def test_size_caps_are_enforced(self):
        self.assert_refused(lambda pins: pins["model"].pop("max_bytes"), "max_bytes")
        self.assert_refused(lambda pins: pins["model"].update(max_bytes=True), "max_bytes")
        self.assert_refused(lambda pins: pins["model"].update(max_bytes=2**31), "ceiling")
        self.assert_refused(lambda pins: pins["model"].update(max_bytes=1000), "larger than")
        self.assert_refused(lambda pins: pins["model"].update(size_bytes=0), "size_bytes")
        self.assert_refused(lambda pins: pins["llama_cpp"].update(max_bytes=0), "max_bytes")

    def test_hashes_must_be_real(self):
        self.assert_refused(lambda pins: pins["model"].update(sha256="0" * 64), "not filled in")
        self.assert_refused(lambda pins: pins["model"].update(license_sha256="XYZ"), "license_sha256")
        self.assert_refused(lambda pins: pins["llama_cpp"].update(sha256="0" * 64), "not filled in")

    def test_urls_must_name_the_pinned_revision_and_commit(self):
        self.assert_refused(
            lambda pins: pins["model"].update(url=pins["model"]["url"].replace(pins["model"]["revision"], "main")),
            "pinned revision",
        )
        self.assert_refused(lambda pins: pins["model"].update(license_url="https://x.test/LICENSE"), "LICENSE")
        self.assert_refused(lambda pins: pins["model"].update(revision="main"), "revision")
        self.assert_refused(lambda pins: pins["model"].update(file="weights.bin"), ".gguf")
        self.assert_refused(
            lambda pins: pins["llama_cpp"].update(url="https://github.com/ggml-org/llama.cpp/archive/master.tar.gz"),
            "pinned commit",
        )

    def test_builder_must_be_pinned_by_digest_with_exact_packages(self):
        self.assert_refused(
            lambda pins: pins["llama_cpp"]["builder"].update(image="docker.io/library/alpine:3.25.1"), "image"
        )
        self.assert_refused(lambda pins: pins["llama_cpp"]["builder"].update(packages=["cmake"]), "unpinned")
        self.assert_refused(lambda pins: pins["llama_cpp"]["builder"].update(packages=[]), "packages")
        self.assert_refused(lambda pins: pins["llama_cpp"].pop("builder"), "builder")

    def test_structure_problems_are_refused(self):
        self.assert_refused(lambda pins: pins.update(schema_version=2), "schema_version")
        self.assert_refused(lambda pins: pins.update(source_date_epoch=-1), "source_date_epoch")
        self.assert_refused(lambda pins: pins.pop("llama_cpp"), "llama_cpp")
        self.assert_refused(lambda pins: pins["llama_cpp"].update(version="v1.2.0"), "leading v")
        self.assert_refused(lambda pins: pins.pop("model"), "model")
        self.assert_refused(lambda pins: pins.pop("model_image"), "model_image")
        self.assert_refused(lambda pins: pins["model_image"].update(weights_size_mib=0), "weights_size_mib")
        self.assert_refused(lambda pins: pins["model_image"].update(weights_size_mib=400), "too small")
        self.assert_refused(lambda pins: pins["model_image"].update(hash_seed="nope"), "hash_seed")

    def test_unreadable_and_malformed_files_are_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaisesRegex(tool.BuildError, "cannot read"):
                tool.load_model_pins(Path(folder) / "missing.toml")
            bad = Path(folder) / "bad.toml"
            bad.write_text("not = = toml", encoding="utf-8")
            with self.assertRaisesRegex(tool.BuildError, "malformed"):
                tool.load_model_pins(bad)


class CappedDownloadTests(unittest.TestCase):
    def test_per_artifact_cap_allows_more_than_the_default(self):
        payload = b"x" * 10
        original = tool.MAX_DOWNLOAD_BYTES
        tool.MAX_DOWNLOAD_BYTES = 4
        try:
            with tempfile.TemporaryDirectory() as folder:
                target = Path(folder) / "file"
                tool.download_verified(
                    "https://example.test/x", hashlib.sha256(payload).hexdigest(), target, FakeOpener(payload),
                    max_bytes=16, expected_size=10,
                )
                self.assertEqual(target.read_bytes(), payload)
                with self.assertRaisesRegex(tool.BuildError, "larger"):
                    tool.download_verified(
                        "https://example.test/x", hashlib.sha256(payload).hexdigest(), target, FakeOpener(payload)
                    )
        finally:
            tool.MAX_DOWNLOAD_BYTES = original

    def test_announced_length_over_the_cap_is_refused_before_reading(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "file"
            with self.assertRaisesRegex(tool.BuildError, "announces"):
                tool.download_verified(
                    "https://example.test/x", "a" * 64, target, FakeOpener(b"x", length=10**9), max_bytes=100
                )
            self.assertFalse(target.exists())

    def test_size_mismatch_deletes_the_file(self):
        payload = b"hello"
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "file"
            with self.assertRaisesRegex(tool.BuildError, "size mismatch"):
                tool.download_verified(
                    "https://example.test/x", hashlib.sha256(payload).hexdigest(), target, FakeOpener(payload),
                    expected_size=6,
                )
            self.assertFalse(target.exists())

    def test_unparsable_content_length_is_ignored(self):
        response = FakeResponse(b"")
        response.headers = {"Content-Length": "lots"}
        self.assertIsNone(tool.announced_length(response))
        self.assertIsNone(tool.announced_length(object()))


class ModelFetchTests(unittest.TestCase):
    def small_pins(self, payload):
        pins = copy.deepcopy(model_pins())
        pins["model"].update(sha256=hashlib.sha256(payload).hexdigest(), size_bytes=len(payload), max_bytes=64)
        return pins

    def test_fetch_verifies_then_reuses_the_cache(self):
        payload = b"GGUF-test-weights"
        pins = self.small_pins(payload)
        with tempfile.TemporaryDirectory() as folder:
            opener = FakeOpener(payload)
            path = tool.fetch_model(pins, folder, opener)
            self.assertEqual(path.read_bytes(), payload)
            self.assertEqual(os.stat(path).st_mode & 0o222, 0)
            self.assertEqual(path, tool.cached_model_path(folder, pins["model"]))
            self.assertEqual(tool.fetch_model(pins, folder, opener), path)
            self.assertEqual(opener.calls, 1)
            self.assertEqual(sorted(item.name for item in Path(folder).iterdir()), [path.name])

    def test_corrupt_cache_entry_is_replaced(self):
        payload = b"GGUF-test-weights"
        pins = self.small_pins(payload)
        with tempfile.TemporaryDirectory() as folder:
            cached = tool.cached_model_path(folder, pins["model"])
            cached.write_bytes(b"GGUF-test-weightz")
            opener = FakeOpener(payload)
            self.assertEqual(tool.fetch_model(pins, folder, opener).read_bytes(), payload)
            self.assertEqual(opener.calls, 1)

    def test_wrong_hash_leaves_nothing_in_the_cache(self):
        pins = self.small_pins(b"expected")
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaisesRegex(tool.BuildError, "mismatch"):
                tool.fetch_model(pins, folder, FakeOpener(b"tampered"))
            self.assertEqual(list(Path(folder).iterdir()), [])

    def test_over_max_bytes_is_refused(self):
        payload = b"x" * 100
        pins = self.small_pins(payload)
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaisesRegex(tool.BuildError, "larger"):
                tool.fetch_model(pins, folder, FakeOpener(payload))
            self.assertEqual(list(Path(folder).iterdir()), [])


class ModelCacheTests(unittest.TestCase):
    def test_explicit_cache_outside_the_repository_is_used(self):
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(tool.resolve_model_cache(folder, {}), Path(folder))

    def test_default_cache_is_under_the_sandbox_root(self):
        with tempfile.TemporaryDirectory() as folder:
            cache = tool.resolve_model_cache(None, {"LUIGI_SANDBOX_ROOT": folder})
            self.assertEqual(cache, Path(folder) / "cache" / "models")

    def test_cache_inside_the_repository_is_refused(self):
        with self.assertRaisesRegex(tool.BuildError, "inside the repository"):
            tool.resolve_model_cache(str(tool.REPO_ROOT / "sandbox-images" / "models"), {})
        with self.assertRaisesRegex(tool.BuildError, "inside the repository"):
            tool.resolve_model_cache(None, {"LUIGI_SANDBOX_ROOT": str(tool.REPO_ROOT)})

    def test_missing_or_relative_cache_is_refused(self):
        with self.assertRaisesRegex(tool.BuildError, "LUIGI_SANDBOX_ROOT"):
            tool.resolve_model_cache(None, {})
        with self.assertRaisesRegex(tool.BuildError, "absolute"):
            tool.resolve_model_cache("relative/cache", {})


class RecipeSelectionTests(unittest.TestCase):
    def test_each_recipe_name_loads_its_own_file_and_kind(self):
        self.assertEqual(tool.load_recipe("guest-agent")["kind"], "guest-agent")
        self.assertIsNone(tool.load_recipe("guest-agent")["llama_server"])
        model = tool.load_recipe("model-server")
        self.assertEqual(model["kind"], "model-server")
        files = {entry["path"]: entry for entry in model["files"]}
        self.assertEqual(files["/usr/bin/llama-server"]["source"], "llama-server")
        self.assertEqual(files["/sbin/luigi-guest-agent"]["source"], "agent")
        self.assertEqual(files["/etc/luigi/llama-server.json"]["mode"], 0o444)
        self.assertIn("/models", {entry["path"] for entry in model["directories"]})

    def test_unknown_recipe_is_refused(self):
        with self.assertRaisesRegex(tool.BuildError, "unknown recipe"):
            tool.load_recipe("everything")

    def test_recipe_with_the_wrong_kind_is_refused(self):
        original = dict(tool.RECIPE_FILES)
        tool.RECIPE_FILES["model-server"] = tool.ROOTFS_SPEC_PATH
        try:
            with self.assertRaisesRegex(tool.BuildError, "expected 'model-server'"):
                tool.load_recipe("model-server")
        finally:
            tool.RECIPE_FILES.clear()
            tool.RECIPE_FILES.update(original)

    def test_unreadable_recipe_is_refused(self):
        original = dict(tool.RECIPE_FILES)
        tool.RECIPE_FILES["model-server"] = Path("/nonexistent/model-rootfs.toml")
        try:
            with self.assertRaisesRegex(tool.BuildError, "cannot read"):
                tool.load_recipe("model-server")
        finally:
            tool.RECIPE_FILES.clear()
            tool.RECIPE_FILES.update(original)

    def model_text(self, replace=None, append=""):
        text = MODEL_ROOTFS_FILE.read_text(encoding="utf-8")
        for old, new in (replace or {}).items():
            self.assertIn(old, text)
            text = text.replace(old, new)
        return text + append

    def test_bad_model_recipes_are_refused(self):
        bad = {
            "unknown kind": self.model_text({'kind = "model-server"': 'kind = "other"'}),
            "llama-server path": self.model_text({'path = "/usr/bin/llama-server"': 'path = "/sbin/llama-server"'}),
            "range": self.model_text({"parallel = 2": "parallel = 0"}),
            "bool": self.model_text({"threads = 4": "threads = true"}),
            "unknown key": self.model_text({"port = 8080": "port = 8080\nslot_save_path = \"/tmp\""}),
            "no table": self.model_text({"[llama_server]": "[unused]"}),
            "no mount point": self.model_text({'path = "/models"': 'path = "/weights"'}),
            "two servers": self.model_text(
                append='\n[[file]]\npath = "/usr/bin/second"\nmode = 0o555\nsource = "llama-server"\n'
            ),
        }
        for name, text in bad.items():
            with self.assertRaises(tool.BuildError, msg=name):
                tool.parse_rootfs_spec(text, "model-rootfs.toml")

    def test_guest_agent_recipe_cannot_use_model_sources_or_settings(self):
        base = tool.ROOTFS_SPEC_PATH.read_text(encoding="utf-8")
        with self.assertRaisesRegex(tool.BuildError, "cannot use"):
            tool.parse_rootfs_spec(
                base + '\n[[file]]\npath = "/sbin/llama-server"\nmode = 0o555\nsource = "llama-server"\n'
            )
        with self.assertRaisesRegex(tool.BuildError, "only a model-server"):
            tool.parse_rootfs_spec(base + "\n[llama_server]\nparallel = 1\n")

    def test_staging_a_model_recipe_writes_every_source(self):
        model = tool.load_recipe("model-server")
        document = tool.llama_server_launch_document(model["llama_server"])
        with tempfile.TemporaryDirectory() as folder:
            agent = Path(folder) / "agent"
            agent.write_bytes(b"agent")
            server = Path(folder) / "server"
            server.write_bytes(b"server")
            staging = tool.stage_rootfs(
                model, agent, Path(folder) / "stage", 1767225600,
                sources={"llama-server": server, "llama-server-arguments": document},
            )
            self.assertEqual((staging / "usr/bin/llama-server").read_bytes(), b"server")
            self.assertEqual(os.stat(staging / "usr/bin/llama-server").st_mode & 0o7777, 0o555)
            self.assertEqual((staging / "etc/luigi/llama-server.json").read_bytes(), document)
            self.assertTrue((staging / "models").is_dir())
            self.assertEqual(list((staging / "models").iterdir()), [])

    def test_staging_without_an_input_for_a_source_is_refused(self):
        model = tool.load_recipe("model-server")
        with tempfile.TemporaryDirectory() as folder:
            agent = Path(folder) / "agent"
            agent.write_bytes(b"agent")
            with self.assertRaisesRegex(tool.BuildError, "no input"):
                tool.stage_rootfs(model, agent, Path(folder) / "stage", 1767225600)


class LlamaServerArgumentTests(unittest.TestCase):
    def test_arguments_are_fixed_and_loopback_only(self):
        settings = model_settings()
        command = tool.llama_server_command(settings)
        self.assertEqual(command[0], "/usr/bin/llama-server")
        self.assertEqual(command[command.index("--host") + 1], "127.0.0.1")
        self.assertEqual(command[command.index("--model") + 1], "/models/model.gguf")
        self.assertEqual(command[command.index("--parallel") + 1], str(settings["parallel"]))
        self.assertEqual(
            command[command.index("--ctx-size") + 1], str(settings["parallel"] * settings["ctx_per_slot"])
        )
        for flag in ("--jinja", "--no-webui", "--no-cache-prompt", "--no-slots", "--offline"):
            self.assertIn(flag, command)
        self.assertEqual(command[command.index("--cache-reuse") + 1], "0")
        self.assertEqual(command[command.index("--load-mode") + 1], "none")
        self.assertEqual(command[command.index("--cache-ram") + 1], "0")

    def test_no_risky_flag_is_ever_passed(self):
        command = tool.llama_server_command(model_settings())
        forbidden = (
            "--slot-save-path", "--tools", "--tools-runtime", "--props", "--metrics", "--api-key",
            "--media-path", "--models-dir", "--webui", "--ui", "--connect", "--ui-mcp-proxy", "--cache-prompt",
            "--slots", "--lora", "--rpc", "--no-mmap", "--mmap", "-lm", "-cram",
        )
        for flag in forbidden:
            self.assertNotIn(flag, command)
        self.assertNotIn("0.0.0.0", command)

    def test_bundled_recipe_pins_the_expected_values(self):
        self.assertEqual(
            tool.llama_server_command(model_settings()),
            [
                "/usr/bin/llama-server", "--model", "/models/model.gguf", "--host", "127.0.0.1", "--port", "8080",
                "--parallel", "2", "--ctx-size", "8192", "--threads", "4", "--threads-batch", "4",
                "--n-predict", "512", "--load-mode", "none", "--cache-ram", "0", "--jinja", "--no-webui",
                "--no-cache-prompt", "--cache-reuse", "0", "--no-slots", "--offline",
            ],
        )

    def test_launch_document_runs_as_nobody_with_an_empty_environment(self):
        document = json.loads(tool.llama_server_launch_document(model_settings()))
        self.assertEqual(document["uid"], 65534)
        self.assertEqual(document["gid"], 65534)
        self.assertEqual(document["environment"], {})
        self.assertEqual(document["argv"], tool.llama_server_command(model_settings()))
        self.assertEqual(document["parallel"], 2)


class LlamaBuildTests(unittest.TestCase):
    def test_cmake_arguments_are_static_offline_and_cpu_fixed(self):
        for arch in ("x86_64", "aarch64"):
            arguments = tool.llama_cmake_arguments(arch, COMMIT)
            for option in (
                "-DGGML_NATIVE=OFF", "-DGGML_OPENMP=OFF", "-DLLAMA_OPENSSL=OFF", "-DBUILD_SHARED_LIBS=OFF",
                "-DLLAMA_USE_PREBUILT_UI=OFF", "-DLLAMA_BUILD_UI=OFF", "-DLLAMA_SUBPROCESS=OFF",
                "-DLLAMA_CONNECT=OFF", "-DCMAKE_EXE_LINKER_FLAGS=-static -s", "-DLLAMA_BUILD_COMMIT=7b923e60af99",
            ):
                self.assertIn(option, arguments, msg=arch)
        self.assertIn("-DGGML_AVX2=ON", tool.llama_cmake_arguments("x86_64", COMMIT))
        self.assertIn("-DGGML_AVX512=OFF", tool.llama_cmake_arguments("x86_64", COMMIT))
        self.assertIn("-DGGML_CPU_ARM_ARCH=armv8-a", tool.llama_cmake_arguments("aarch64", COMMIT))
        self.assertNotIn("-DGGML_AVX2=ON", tool.llama_cmake_arguments("aarch64", COMMIT))
        with self.assertRaisesRegex(tool.BuildError, "unsupported"):
            tool.llama_cmake_arguments("riscv64", COMMIT)

    def test_builder_uses_only_the_pinned_image_and_packages(self):
        builder = model_pins()["llama_cpp"]["builder"]
        containerfile = tool.builder_containerfile(builder)
        self.assertTrue(containerfile.startswith(f"FROM {builder['image']}\n"))
        for package in builder["packages"]:
            self.assertIn(package, containerfile)
        self.assertNotEqual(tool.builder_image_tag(builder, "x86_64"), tool.builder_image_tag(builder, "aarch64"))

    def test_compile_container_has_no_network_and_a_read_only_source(self):
        command = tool.container_run_command("docker", "tag", "x86_64", "/s", "/b", "/o", COMMIT, 1767225600)
        self.assertEqual(command[:2], ["docker", "run"])
        self.assertIn("--network=none", command)
        self.assertIn("--cap-drop=ALL", command)
        self.assertIn("/s:/src:ro", command)
        self.assertIn("--platform=linux/amd64", command)
        self.assertIn("SOURCE_DATE_EPOCH=1767225600", command)
        script = command[-1]
        self.assertIn("'-DCMAKE_EXE_LINKER_FLAGS=-static -s'", script)
        self.assertIn("--target llama-server", script)

    def test_shell_quoting_keeps_plain_words_and_quotes_the_rest(self):
        self.assertEqual(tool.shlex_quote("-DGGML_NATIVE=OFF"), "-DGGML_NATIVE=OFF")
        self.assertEqual(tool.shlex_quote("a b"), "'a b'")
        self.assertEqual(tool.shlex_quote("it's"), "'it'\"'\"'s'")

    def make_archive(self, folder, members):
        archive = Path(folder) / "source.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            for name, kind in members:
                info = tarfile.TarInfo(name)
                if kind == "dir":
                    info.type = tarfile.DIRTYPE
                    tar.addfile(info)
                elif kind == "link":
                    info.type = tarfile.SYMTYPE
                    info.linkname = "/etc/passwd"
                    tar.addfile(info)
                else:
                    data = b"int main(void) { return 0; }\n"
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))
        return archive

    def test_source_archive_extracts_only_its_own_folder(self):
        top = f"llama.cpp-{COMMIT}"
        with tempfile.TemporaryDirectory() as folder:
            archive = self.make_archive(folder, [(top, "dir"), (f"{top}/CMakeLists.txt", "file")])
            source = tool.extract_source_archive(archive, Path(folder) / "out", COMMIT)
            self.assertTrue((source / "CMakeLists.txt").is_file())

    def test_unsafe_source_archives_are_refused(self):
        top = f"llama.cpp-{COMMIT}"
        cases = {
            "link": [(top, "dir"), (f"{top}/evil", "link")],
            "outside": [("other/file.c", "file")],
            "parent": [(f"{top}/../escape.c", "file")],
        }
        for name, members in cases.items():
            with tempfile.TemporaryDirectory() as folder:
                archive = self.make_archive(folder, members)
                with self.assertRaises(tool.BuildError, msg=name):
                    tool.extract_source_archive(archive, Path(folder) / "out", COMMIT)

    def test_broken_archive_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            archive = Path(folder) / "broken.tar.gz"
            archive.write_bytes(b"not a tarball")
            with self.assertRaisesRegex(tool.BuildError, "cannot extract"):
                tool.extract_source_archive(archive, Path(folder) / "out", COMMIT)


class WeightsDriveTests(unittest.TestCase):
    def test_weights_mkfs_uses_its_own_label_size_and_uuid(self):
        image = model_pins()["model_image"]
        command = tool.mkfs_command(
            "/s", "/o", image, label="luigi-weights", size_key="weights_size_mib",
            uuid_key="weights_filesystem_uuid", extra_options=("-m", "0", "-N", "16"),
        )
        self.assertIn("luigi-weights", command)
        self.assertIn(image["weights_filesystem_uuid"], command)
        self.assertEqual(command[-1], f"{image['weights_size_mib']}M")
        self.assertEqual(command[command.index("-m") + 1], "0")

    def test_default_mkfs_command_is_unchanged_for_the_guest_agent(self):
        pins, _ = tool.load_pins(PINS_FILE)
        command = tool.mkfs_command("/s", "/o", pins["guest_image"])
        self.assertEqual(command[command.index("-L") + 1], "luigi-root")
        self.assertEqual(command[-2:], ["/o", f"{pins['guest_image']['rootfs_size_mib']}M"])
        self.assertNotIn("-N", command)


class ModelManifestTests(unittest.TestCase):
    def build_folder(self, folder):
        pins, pins_digest = tool.load_pins(PINS_FILE)
        model, model_digest = tool.load_model_pins(MODEL_PINS_FILE)
        settings = model_settings()
        image = Path(folder)
        kernel = b"kernel"
        pins["kernel"]["x86_64"]["sha256"] = hashlib.sha256(kernel).hexdigest()
        (image / "vmlinux").write_bytes(kernel)
        (image / "rootfs.ext4").write_bytes(b"root")
        (image / "weights.ext4").write_bytes(b"weights")
        hashes = {
            "kernel": hashlib.sha256(kernel).hexdigest(),
            "rootfs": hashlib.sha256(b"root").hexdigest(),
            "weights": hashlib.sha256(b"weights").hexdigest(),
            "agent": "d" * 64,
            "llama_server": "e" * 64,
        }
        manifest = tool.assemble_model_manifest(pins, pins_digest, model, model_digest, "x86_64", hashes, 2, settings)
        (image / "model-image.json").write_text(json.dumps(manifest), encoding="utf-8")
        return pins, pins_digest, model, model_digest, settings, manifest

    def test_manifest_records_model_licence_hashes_and_fixed_arguments(self):
        with tempfile.TemporaryDirectory() as folder:
            _, _, model, _, settings, manifest = self.build_folder(folder)
        self.assertEqual(manifest["kind"], "model-server")
        self.assertEqual(manifest["model"]["sha256"], model["model"]["sha256"])
        self.assertEqual(manifest["model"]["spdx_license"], "Apache-2.0")
        self.assertEqual(manifest["weights"]["read_only"], True)
        self.assertEqual(manifest["weights"]["mount_point"], "/models")
        self.assertEqual(manifest["llama_server"]["argv"], tool.llama_server_command(settings))
        self.assertEqual(manifest["llama_server"]["uid"], 65534)
        self.assertEqual(manifest["llama_cpp"]["commit"], COMMIT)

    def test_verify_accepts_a_consistent_image_and_detects_changes(self):
        with tempfile.TemporaryDirectory() as folder:
            pins, pins_digest, model, model_digest, settings, manifest = self.build_folder(folder)
            image = Path(folder)
            tool.verify_model_image(pins, pins_digest, model, model_digest, image, settings)
            with self.assertRaisesRegex(tool.BuildError, "other pins"):
                tool.verify_model_image(pins, pins_digest, model, "f" * 64, image, settings)
            changed = dict(settings, parallel=8)
            with self.assertRaisesRegex(tool.BuildError, "arguments"):
                tool.verify_model_image(pins, pins_digest, model, model_digest, image, changed)
            other = copy.deepcopy(model)
            other["model"]["sha256"] = "a" * 64
            with self.assertRaisesRegex(tool.BuildError, "other weights"):
                tool.verify_model_image(pins, pins_digest, other, model_digest, image, settings)
            (image / "weights.ext4").write_bytes(b"swapped")
            with self.assertRaisesRegex(tool.BuildError, "weights.ext4"):
                tool.verify_model_image(pins, pins_digest, model, model_digest, image, settings)

    def test_verify_refuses_a_bad_manifest(self):
        with tempfile.TemporaryDirectory() as folder:
            pins, pins_digest, model, model_digest, settings, manifest = self.build_folder(folder)
            image = Path(folder)
            for change, pattern in (
                ({"format_version": 9}, "format_version"),
                ({"kind": "guest-agent"}, "model-server"),
                ({"arch": "sparc"}, "arch"),
                ({"rootfs": {"file": "other.ext4"}}, "rootfs"),
            ):
                (image / "model-image.json").write_text(json.dumps({**manifest, **change}), encoding="utf-8")
                with self.assertRaisesRegex(tool.BuildError, pattern):
                    tool.verify_model_image(pins, pins_digest, model, model_digest, image, settings)
            (image / "model-image.json").unlink()
            with self.assertRaisesRegex(tool.BuildError, "cannot read"):
                tool.verify_model_image(pins, pins_digest, model, model_digest, image, settings)

    def test_model_build_needs_its_inputs(self):
        pins, pins_digest = tool.load_pins(PINS_FILE)
        model, model_digest = tool.load_model_pins(MODEL_PINS_FILE)
        with tempfile.TemporaryDirectory() as folder:
            for inputs, pattern in (
                ({"agent_binary": "/a"}, "--llama-server"),
                ({}, "--llama-server"),
                ({"agent_binary": "/a", "llama_server": "/b", "model_cache": folder}, "fetch-model"),
                ({"llama_server": "/b", "model_cache": folder}, "fetch-model"),
            ):
                with self.assertRaisesRegex(tool.BuildError, pattern):
                    tool.build_model_image(
                        pins, pins_digest, model, model_digest, "x86_64", Path(folder) / "out", inputs, False
                    )


class ModelCliTests(unittest.TestCase):
    def run_main(self, argv):
        original = (tool.sys.stderr, tool.sys.stdout)
        tool.sys.stderr = io.StringIO()
        tool.sys.stdout = io.StringIO()
        try:
            return tool.main(argv), tool.sys.stderr.getvalue()
        finally:
            tool.sys.stderr, tool.sys.stdout = original

    def test_model_options_are_refused_for_the_guest_agent_recipe(self):
        code, error = self.run_main(
            ["build", "--arch", "x86_64", "--out", "/nonexistent", "--llama-server", "/x"]
        )
        self.assertEqual(code, 1)
        self.assertIn("--recipe model-server", error)

    def test_unknown_recipe_is_a_usage_error(self):
        code, _ = self.run_main(["build", "--arch", "x86_64", "--out", "/x", "--recipe", "other"])
        self.assertEqual(code, 2)

    def test_fetch_model_into_the_repository_is_refused(self):
        code, error = self.run_main(["fetch-model", "--cache", str(tool.REPO_ROOT / "models")])
        self.assertEqual(code, 1)
        self.assertIn("inside the repository", error)


if __name__ == "__main__":
    unittest.main()
