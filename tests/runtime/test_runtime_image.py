import importlib.util
from pathlib import Path
import unittest
from unittest import mock
import tempfile

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("build_image", ROOT / "tools/runtime/build_image.py")
image = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(image)


class ImageDependencyTests(unittest.TestCase):
    def test_preserves_loader_and_sonames(self):
        parsed = image.parse_ldd("""linux-vdso.so.1 (0x1234)
libstdc++.so.6 => /lib/x86_64-linux-gnu/libstdc++.so.6 (0x2345)
/lib64/ld-linux-x86-64.so.2 (0x3456)
""")
        self.assertEqual(parsed["libstdc++.so.6"], "/lib/x86_64-linux-gnu/libstdc++.so.6")
        self.assertEqual(parsed["ld-linux-x86-64.so.2"], "/lib64/ld-linux-x86-64.so.2")

    def test_missing_and_non_system_dependencies_fail(self):
        for text in ("libx.so => not found", "libx.so => /tmp/libx.so (0x1)",
                     "../../x => /lib/libx.so (0x1)", "statically linked", ""):
            with self.subTest(text=text), self.assertRaises(ValueError):
                image.parse_ldd(text)

    def test_conflicting_sonames_fail(self):
        with self.assertRaises(ValueError):
            image.parse_ldd("libx.so => /lib/libx.so (0x1)\nlibx.so => /usr/lib/other.so (0x2)")

    def test_native_tool_only_dependencies_are_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            role = Path(directory) / "role"
            supervisor = Path(directory) / "supervisor"
            for binary in (role, supervisor):
                binary.write_text("fixture")
                binary.chmod(0o700)
            def command(argv):
                if argv[0] == "readelf":
                    return "[Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]"
                return ("libbase.so => /lib/libbase.so (0x1)\n" +
                        ("libtool.so => /lib/libtool.so (0x2)\n" if argv[-1] == str(supervisor) else ""))
            with mock.patch.object(image, "run", side_effect=command):
                deps, loader = image.resolve_elf_dependencies([role, supervisor])
            self.assertEqual(deps["libtool.so"], "/lib/libtool.so")
            self.assertEqual(loader, "/lib64/ld-linux-x86-64.so.2")

    def test_interpreter_is_exact_and_bounded(self):
        text = "[Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]"
        self.assertEqual(image.interpreter(text), "/lib64/ld-linux-x86-64.so.2")
        for invalid in ("", text + text, "[Requesting program interpreter: /tmp/loader]"):
            with self.subTest(text=invalid), self.assertRaises(ValueError):
                image.interpreter(invalid)


if __name__ == "__main__":
    unittest.main()
