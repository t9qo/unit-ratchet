import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import unit_ratchet as ur  # noqa: E402


def diff(old, new):
    a, b = (ur.parse_unit(["[Service]\n" + t]) for t in (old, new))
    return {c.directive: c.verdict for c in ur.compare_units("x.service", a, b)}


class Parsing(unittest.TestCase):
    def test_continuation_comments_and_sections(self):
        text = "[Unit]\nUser=no\n[Service]\nReadWritePaths=/a \\\n# note\n  /b\n;x\nUser=app\n"
        self.assertEqual(ur.parse_unit([text]), [("ReadWritePaths", "/a  /b"), ("User", "app")])

    def test_boolean_spellings_are_equal(self):
        self.assertEqual(diff("NoNewPrivileges=yes", "NoNewPrivileges=1"), {})

    def test_last_assignment_wins_and_empty_resets(self):
        self.assertEqual(diff("ProtectSystem=full\nProtectSystem=strict", "ProtectSystem=strict"), {})
        self.assertEqual(diff("ProtectSystem=strict", "ProtectSystem=strict\nProtectSystem="),
                         {"ProtectSystem": "weaker"})


class Verdicts(unittest.TestCase):
    CASES = [
        ("NoNewPrivileges=yes", "", "NoNewPrivileges", "weaker"),
        ("ProtectSystem=strict", "ProtectSystem=full", "ProtectSystem", "weaker"),
        ("ProtectHome=read-only", "ProtectHome=yes", "ProtectHome", "stronger"),
        ("ReadWritePaths=/var/lib/a", "ReadWritePaths=/", "ReadWritePaths", "weaker"),
        ("ReadWritePaths=/var/lib/a", "ReadWritePaths=/var/lib/ab", "ReadWritePaths", "review"),
        ("ReadWritePaths=/a", "ReadWritePaths=/a\nReadWritePaths=/", "ReadWritePaths", "weaker"),
        ("InaccessiblePaths=/etc/shadow", "", "InaccessiblePaths", "weaker"),
        ("CapabilityBoundingSet=", "CapabilityBoundingSet=CAP_SYS_ADMIN", "CapabilityBoundingSet", "weaker"),
        ("CapabilityBoundingSet=CAP_KILL", "", "CapabilityBoundingSet", "weaker"),
        ("CapabilityBoundingSet=~CAP_KILL", "CapabilityBoundingSet=~CAP_KILL CAP_CHOWN",
         "CapabilityBoundingSet", "stronger"),
        ("CapabilityBoundingSet=~CAP_KILL", "CapabilityBoundingSet=CAP_CHOWN",
         "CapabilityBoundingSet", "stronger"),
        ("CapabilityBoundingSet=~CAP_KILL", "CapabilityBoundingSet=CAP_KILL",
         "CapabilityBoundingSet", "review"),
        ("", "AmbientCapabilities=CAP_NET_ADMIN", "AmbientCapabilities", "weaker"),
        ("SystemCallFilter=@system-service", "SystemCallFilter=@system-service bpf",
         "SystemCallFilter", "weaker"),
        ("SystemCallFilter=@system-service\nSystemCallFilter=~@privileged",
         "SystemCallFilter=@system-service", "SystemCallFilter", "weaker"),
        ("SystemCallFilter=@basic-io", "SystemCallFilter=@file-system", "SystemCallFilter", "review"),
        ("RestrictAddressFamilies=AF_UNIX", "RestrictAddressFamilies=AF_UNIX AF_PACKET",
         "RestrictAddressFamilies", "weaker"),
        ("RestrictNamespaces=yes", "RestrictNamespaces=user", "RestrictNamespaces", "weaker"),
        ("RestrictNamespaces=yes", "RestrictNamespaces=no", "RestrictNamespaces", "weaker"),
        ("User=app", "User=root", "User", "weaker"),
        ("User=app", "", "User", "weaker"),
        ("ExecStart=/bin/a", "ExecStart=+/bin/a", "ExecStart", "weaker"),
        ("ExecStart=-+/bin/a", "ExecStart=-/bin/a", "ExecStart", "stronger"),
        ("UMask=0077", "UMask=0022", "UMask", "weaker"),
        ("ProtectSystem=strict", "ProtectSystem=future-mode", "ProtectSystem", "review"),
    ]

    def test_table(self):
        for old, new, key, verdict in self.CASES:
            with self.subTest(old=old, new=new):
                self.assertEqual(diff(old, new), {key: verdict})

    def test_reversing_a_change_reverses_the_verdict(self):
        flip = {"weaker": "stronger", "stronger": "weaker", "review": "review"}
        for old, new, key, verdict in self.CASES:
            with self.subTest(old=old, new=new):
                self.assertEqual(diff(new, old), {key: flip[verdict]})

    def test_errno_suffix_and_order_are_not_changes(self):
        self.assertEqual(diff("SystemCallFilter=read write", "SystemCallFilter=write:EPERM read"), {})

    def test_dynamic_user_implies_hardening(self):
        full = "DynamicUser=yes\nProtectSystem=strict\nNoNewPrivileges=yes\nPrivateTmp=yes"
        self.assertEqual(diff(full, "DynamicUser=yes"), {})
        self.assertEqual(diff("DynamicUser=yes", "User=app")["ProtectSystem"], "weaker")


    def test_implied_settings_are_not_reported(self):
        self.assertEqual(diff("PrivateDevices=yes\nDevicePolicy=closed\nPrivateMounts=yes",
                              "PrivateDevices=yes"), {})
        self.assertEqual(diff("PrivateMounts=yes", ""), {"PrivateMounts": "weaker"})


class CommandLine(unittest.TestCase):
    def run_cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = ur.main([str(a) for a in args])
        return code, out.getvalue()

    def test_tree_with_dropins_and_allow(self):
        with tempfile.TemporaryDirectory() as tmp:
            old, new = Path(tmp, "old"), Path(tmp, "new")
            for root in (old, new):
                root.mkdir()
                (root / "a.service").write_text("[Service]\nProtectSystem=strict\n")
                (root / "b.service").write_text("[Service]\nUser=app\n")
            (new / "a.service.d").mkdir()
            (new / "a.service.d" / "10-local.conf").write_text("[Service]\nProtectSystem=no\n")
            code, out = self.run_cli(old, new)
            self.assertEqual(code, 1)
            self.assertIn("a.service", out)
            self.assertNotIn("b.service", out)
            self.assertEqual(self.run_cli(old, new, "--allow", "a.service:ProtectSystem")[0], 0)
            self.assertEqual(self.run_cli(old, old)[0], 0)
            self.assertEqual(self.run_cli(old, Path(tmp, "nope"))[0], 2)


if __name__ == "__main__":
    unittest.main()
