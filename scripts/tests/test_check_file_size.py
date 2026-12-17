"""Unit tests for scripts/check_file_size.py (run with python3 -I -m unittest discover -s scripts/tests)."""

import importlib.util
import io
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "check_file_size.py"
spec = importlib.util.spec_from_file_location("check_file_size", SCRIPT)
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)


class CheckFileSizeTests(unittest.TestCase):
    def test_small_file_passes(self):
        self.assertIsNone(tool.problem_with("docs/readme.md", 10))

    def test_file_over_the_limit_is_refused(self):
        problem = tool.problem_with("data/big.json", tool.MAX_FILE_BYTES + 1)
        self.assertIn("over the", problem)

    def test_file_at_the_limit_passes(self):
        self.assertIsNone(tool.problem_with("data/edge.json", tool.MAX_FILE_BYTES))

    def test_allowlisted_large_file_passes(self):
        original = tool.ALLOWED_LARGE_FILES
        tool.ALLOWED_LARGE_FILES = frozenset({"assets/video.webm"})
        try:
            self.assertIsNone(tool.problem_with("assets/video.webm", tool.MAX_FILE_BYTES * 2))
        finally:
            tool.ALLOWED_LARGE_FILES = original

    def test_weights_are_refused_at_any_size(self):
        for name in ("model.gguf", "x/MODEL.GGUF", "w.safetensors"):
            self.assertIn("weights", tool.problem_with(name, 1))

    def test_main_reports_problems_and_skips_deleted_paths(self):
        with tempfile.TemporaryDirectory() as folder:
            weights = Path(folder) / "tiny.gguf"
            weights.write_bytes(b"GGUF")
            fine = Path(folder) / "fine.txt"
            fine.write_text("ok", encoding="utf-8")
            stderr = io.StringIO()
            original = tool.sys.stderr
            tool.sys.stderr = stderr
            try:
                self.assertEqual(tool.main([str(fine), str(Path(folder) / "deleted.txt")]), 0)
                self.assertEqual(tool.main([str(weights)]), 1)
            finally:
                tool.sys.stderr = original
            self.assertIn("tiny.gguf", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
