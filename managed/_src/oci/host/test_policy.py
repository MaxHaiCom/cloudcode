"""Pure admission checks. Never call privileged launch code in this test."""
from pathlib import Path
import runpy
import unittest

here = Path(__file__).resolve().parent
host = runpy.run_path(str(here / "ocic-host"))
valid = "/usr/local/libexec/ocic _guest /run/oci-claude/" + "b"*32 + ".sock"


class HostPolicy(unittest.TestCase):
    def test_operations(self):
        for mode in ("_guest", "_login", "_probe"):
            self.assertEqual(host["parse"](valid.replace("_guest", mode))[0], mode)

    def test_invalid_commands(self):
        for bad in ["", "sh", valid+"\n", valid+" extra", valid.replace("_guest", "_relay"),
                    valid.replace("/run/", "/tmp/"), valid.replace("bb", "Z"),
                    valid.replace(" _guest", "  _guest"), valid.replace(".sock", "/other.sock")]:
            with self.assertRaises(RuntimeError):
                host["parse"](bad)

    def test_mount_context(self):
        for opt in ("--net", "--mount", "--pid", "--mount-proc", "--kill-child=KILL", "private"):
            self.assertIn(opt, host["UNSHARE"])

    def test_ssh_boundary(self):
        conf = (here / "sshd.conf.in").read_text().splitlines()
        for option in ["AllowTcpForwarding remote", "PermitListen none", "PermitOpen none",
                       "AllowStreamLocalForwarding remote", "ClientAliveInterval 10", "ClientAliveCountMax 2",
                       "AllowAgentForwarding no", "ForceCommand /usr/local/libexec/ocic-ssh"]:
            self.assertIn("    " + option, conf)


if __name__ == "__main__":
    unittest.main()
