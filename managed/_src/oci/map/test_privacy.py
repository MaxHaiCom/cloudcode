"""Build-time invariants for the isolated Primary Chromium profile."""
import hashlib
import json
from pathlib import Path
import runpy
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
BUILD = runpy.run_path(str(HERE / "build.py"))


class BrowserPolicy(unittest.TestCase):
    def test_capability_defaults(self):
        p = json.loads((HERE / "restrict.json").read_bytes())
        for name in ("AudioCaptureAllowed", "VideoCaptureAllowed", "ScreenCaptureAllowed",
                     "RemoteDebuggingAllowed", "MetricsReportingEnabled",
                     "UrlKeyedAnonymizedDataCollectionEnabled", "SearchSuggestEnabled",
                     "PasswordManagerEnabled", "AutofillCreditCardEnabled", "AutofillAddressEnabled"):
            self.assertIs(p[name], False, name)
        for name in ("Geolocation", "Notifications", "Sensors", "WebUsbGuard",
                     "WebHidGuard", "WebBluetoothGuard", "SerialGuard", "WindowManagement"):
            self.assertEqual(p["Default" + name + "Setting"], 2, name)
        for name in ("LocalNetwork", "LoopbackNetwork", "LocalNetworkAccess"):
            self.assertEqual(p[name + "BlockedForUrls"], ["*"])
        self.assertIs(p["SyncDisabled"], True)
        self.assertEqual(p["BrowserSignin"], 0)
        self.assertEqual(p["DownloadRestrictions"], 3)
        self.assertEqual(p["ExtensionInstallBlocklist"], ["*"])
        for name in ("DefaultAudioCaptureSetting", "DefaultVideoCaptureSetting",
                     "ClearBrowsingDataOnExitList", "DefaultCookiesSetting", "DefaultClipboardSetting"):
            self.assertNotIn(name, p)

    def test_pins_and_preflight_order(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            digest = BUILD["build"](out)
            control = out / "map-control.py"
            self.assertEqual(digest, hashlib.sha256(control.read_bytes()).hexdigest())
            source = control.read_text()
            session = (out / "map-session.py").read_text()
            policy = (out / "map-restrict.json").read_bytes()
            self.assertEqual(policy, (HERE / "restrict.json").read_bytes())
            pins = runpy.run_path(str(control))["PINS"]
            remote = BUILD["DIRECT"] + "/restrict.json"
            self.assertEqual(pins[remote], hashlib.sha256(policy).hexdigest())
            self.assertEqual(pins["os" + BUILD["MANAGED"]], BUILD["BASE_POLICY"])
            self.assertIn(pins[remote], session)
            self.assertTrue(any("BindReadOnlyPaths=" in line and remote + ":" + BUILD["MANAGED"] in line
                                for line in source.splitlines()))
            self.assertIn("--user-data-dir=/tmp/privacy-test", session)
            self.assertIn("WEB_FAIL_PRIVACY", session)
            start = session.index("try:permission_preflight()")
            self.assertLess(start, session.index("for i,site in enumerate(sites)"))
            self.assertLess(start, session.index("gui=child("))
            self.assertIn('mode in ("check","view")', source)
            self.assertIn('if mode=="view":props+=["BindPaths="', source)


if __name__ == "__main__":
    unittest.main()
