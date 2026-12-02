"""Fix advice (the upgrade version OSV-Scanner findings recommend) and path normalisation for Windows."""
import unittest

from scanners.s5_osv import _fixed_version


def vuln(name, *ranges):
    return {"affected": [{"package": {"name": name}, "ranges": [{"events": [{"introduced": "0"}, *({"fixed": f} for f in r)]} for r in ranges]}]}


class FixedVersion(unittest.TestCase):
    def test_first_fix_after_installed_version(self):
        self.assertEqual(_fixed_version([vuln("django", ["1.11.5", "2.0.1"])], "django", "1.11.0"), "1.11.5")

    def test_every_advisory_must_be_fixed(self):
        self.assertEqual(_fixed_version([vuln("lodash", ["4.17.19"]), vuln("lodash", ["4.17.21"])], "lodash", "4.17.15"), "4.17.21")

    def test_prefers_stable_release(self):
        self.assertEqual(_fixed_version([vuln("pyyaml", ["5.2b1", "5.2"])], "PyYAML", "5.1"), "5.2")
        self.assertEqual(_fixed_version([vuln("pyyaml", ["5.2b1"])], "pyyaml", "5.1"), "5.2b1")

    def test_numeric_not_text_order(self):
        self.assertEqual(_fixed_version([vuln("x", ["1.10.0"])], "x", "1.9.0"), "1.10.0")

    def test_no_fix_published(self):
        self.assertIsNone(_fixed_version([vuln("x", [])], "x", "1.0"))
        self.assertIsNone(_fixed_version([vuln("other", ["2.0"])], "x", "1.0"))


if __name__ == "__main__":
    unittest.main()


class WindowsPaths(unittest.TestCase):
    """Windows tools report backslash paths; findings must always use forward slashes."""

    def test_backslashes_are_normalised(self):
        from scanner_kit.adapter import Context
        ws = r"C:\Users\ta\AppData\Local\Temp\repo-auditor-x"
        ctx = Context(ws, [], {}, 5)
        self.assertEqual(ctx.rel(ws + r"\config\.env"), "config/.env")
        self.assertEqual(ctx.rel(r"config\.env"), "config/.env")
        self.assertEqual(ctx.rel("./Dockerfile"), "Dockerfile")
        self.assertEqual(ctx.rel("/tmp/x/Dockerfile"), "/tmp/x/Dockerfile")
