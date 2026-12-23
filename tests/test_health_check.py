import datetime as dt
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import dotnet_health_check as hc  # noqa: E402

DAY = dt.date(2026, 12, 23)


def scan(files):
    with tempfile.TemporaryDirectory() as tmp:
        for name, text in files.items():
            path = Path(tmp) / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(text if isinstance(text, bytes) else text.encode())
        return hc.Scanner(Path(tmp), DAY).run()


def titles(s):
    return [f.title for f in s.findings]


def web(inner):
    return {"web.config": f"<configuration><system.web>{inner}</system.web></configuration>"}


class Checks(unittest.TestCase):
    def test_sample_project(self):
        s = hc.Scanner(ROOT / "examples" / "sample-shop", DAY).run()
        self.assertEqual(hc.to_dict(s)["summary"], {"high": 3, "medium": 6, "low": 0})
        self.assertEqual(s.counts[".aspx"], 2)

    def test_password_never_in_report(self):
        s = hc.Scanner(ROOT / "examples" / "sample-shop", DAY).run()
        self.assertNotIn("not-a-real-password", hc.to_markdown(s) + str(hc.to_dict(s)))

    def test_safe_config_is_quiet(self):
        s = scan(web('<customErrors mode="RemoteOnly"/><compilation debug="false"/>'
                     '<authentication><forms requireSSL="true"/></authentication>'))
        self.assertEqual(s.findings, [])

    def test_integrated_security_is_quiet(self):
        s = scan({"web.config": '<configuration><connectionStrings><add name="a" '
                                'connectionString="Server=x;Integrated Security=true"/></connectionStrings></configuration>'})
        self.assertEqual(s.findings, [])

    def test_framework_dates(self):
        proj = '<Project><PropertyGroup><TargetFramework>{}</TargetFramework></PropertyGroup></Project>'
        self.assertIn(".NET Framework 4.6.2 support ends soon", titles(scan({"a.csproj": proj.format("net462")})))
        self.assertIn(".NET 8.0 is no longer supported", titles(scan({"a.csproj": proj.format("net8.0-windows")})))
        for quiet in ("net20", "net35", "net48", "net481", "net10.0", "netstandard2.0"):
            self.assertEqual(titles(scan({"a.csproj": proj.format(quiet)})), [], quiet)

    def test_package_reference_and_versions(self):
        ref = '<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="{}"/></ItemGroup></Project>'
        self.assertEqual(len(scan({"a.csproj": ref.format("12.0.3")}).findings), 1)
        self.assertEqual(scan({"a.csproj": ref.format("13.0.3")}).findings, [])

    def test_code_rules(self):
        s = scan({"a.cs": 'var u = (MyPrincipal)HttpContext.Current.User;\n// new BinaryFormatter()\n'
                          'var q = "SELECT * FROM T WHERE Id=" + id;\nvar ok = "Please select" + x;\n'})
        self.assertEqual([(f.line, f.level) for f in s.findings], [(3, "high"), (1, "medium")])

    def test_trace_levels(self):
        self.assertEqual(scan(web('<trace enabled="true" localOnly="false"/>')).findings[0].level, "high")
        self.assertEqual(scan(web('<trace enabled="true"/>')).findings[0].level, "low")

    def test_utf16_broken_and_skipped(self):
        self.assertEqual(len(scan({"web.config": web('<customErrors mode="Off"/>')["web.config"].encode("utf-16")}).findings), 1)
        self.assertEqual(scan({"web.config": "<configuration>"}).unreadable, ["web.config"])
        self.assertEqual(scan({"bin/web.config": web('<customErrors mode="Off"/>')["web.config"]}).findings, [])

    def test_fail_on(self):
        sample = str(ROOT / "examples" / "sample-shop")
        with tempfile.TemporaryDirectory() as tmp:
            out = ["--out", str(Path(tmp) / "r.md")]
            self.assertEqual(hc.main([sample, "--fail-on", "high", *out]), 1)
            self.assertEqual(hc.main([sample, *out]), 0)


if __name__ == "__main__":
    unittest.main()
