#!/usr/bin/env python3
"""Legacy .NET Health Check.

Reads the source folder of an older .NET system and writes a plain-language
report: framework versions, risky web.config settings, old libraries and the
size of an upgrade. Read-only, offline, no dependencies outside Python 3.9+.

    python dotnet_health_check.py path/to/project
    python dotnet_health_check.py path/to/project --format json --out report.json
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path

__version__ = "0.1.0"

SKIP_DIRS = {".git", ".vs", ".svn", "bin", "obj", "node_modules", "packages", "testresults"}
MAX_BYTES = 2_000_000
LEVELS = ["high", "medium", "low"]

# End of Microsoft support. None = follows the Windows version it runs on.
# 2.0 and 3.0 are supported as parts of 3.5 SP1, so they share its date.
# https://learn.microsoft.com/lifecycle/products/microsoft-net-framework
# https://dotnet.microsoft.com/platform/support/policy/dotnet-core
FRAMEWORK_END = {
    "2.0": "2029-01-09", "3.0": "2029-01-09", "3.5": "2029-01-09",
    "4.0": "2016-01-12", "4.5": "2016-01-12", "4.5.1": "2016-01-12",
    "4.5.2": "2022-04-26", "4.6": "2022-04-26", "4.6.1": "2022-04-26",
    "4.6.2": "2027-01-12",
    "4.7": None, "4.7.1": None, "4.7.2": None, "4.8": None, "4.8.1": None,
}
MODERN_END = {
    "1.0": "2019-06-27", "1.1": "2019-06-27", "2.0": "2018-10-01",
    "2.1": "2021-08-21", "2.2": "2019-12-23", "3.0": "2020-03-03",
    "3.1": "2022-12-13", "5.0": "2022-05-10", "6.0": "2024-11-12",
    "7.0": "2024-05-14", "8.0": "2026-11-10", "9.0": "2026-11-10",
}

# package -> (first version without the known problem, why it matters)
OLD_PACKAGES = {
    "newtonsoft.json": ("13.0.1", "crafted JSON can crash the application (CVE-2024-21907)"),
    "log4net": ("2.0.10", "unsafe XML handling in its config files (CVE-2018-1285)"),
    "jquery": ("3.5.0", "cross-site scripting risk (CVE-2020-11022)"),
}


@dataclass
class Finding:
    level: str
    title: str
    why: str
    fix: str
    file: str
    line: int = 0


def version_tuple(text: str) -> tuple[int, ...]:
    parts = [int(p) for p in re.findall(r"\d+", text)[:4]]
    return tuple(parts + [0] * (4 - len(parts)))


def read_text(path: Path) -> str:
    try:
        with path.open("rb") as fh:
            raw = fh.read(MAX_BYTES)
    except OSError:
        return ""
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", "replace")
    return raw.decode("utf-8-sig", "replace")


def parse_xml(text: str):
    if "<!DOCTYPE" in text.upper():
        return None  # config and project files never need one
    try:
        return ET.fromstring(text.strip())
    except ET.ParseError:
        return None


def local(tag) -> str:
    return tag.rsplit("}", 1)[-1].lower() if isinstance(tag, str) else ""


def attr(el, name: str) -> str:
    for key, value in el.attrib.items():
        if key.lower() == name.lower():
            return value.strip()
    return ""


def line_of(text: str, pattern: str) -> int:
    match = re.search(pattern, text, re.I)
    return text.count("\n", 0, match.start()) + 1 if match else 0


class Scanner:
    def __init__(self, root: Path, today: dt.date | None = None):
        self.root = root.resolve()
        self.today = today or dt.date.today()
        self.findings: list[Finding] = []
        self.counts: Counter = Counter()
        self.lines: Counter = Counter()
        self.frameworks: dict[str, set[str]] = {}
        self.unreadable: list[str] = []

    def add(self, level, title, why, fix, file, line=0):
        self.findings.append(Finding(level, title, why, fix, file, line))

    def run(self) -> "Scanner":
        for folder, dirs, files in os.walk(self.root):
            dirs[:] = sorted(d for d in dirs if d.lower() not in SKIP_DIRS)
            for name in sorted(files):
                path = Path(folder) / name
                if not path.is_symlink():
                    self.check_file(path)
        self.check_frameworks()
        self.findings.sort(key=lambda f: (LEVELS.index(f.level), f.title, f.file, f.line))
        return self

    def check_file(self, path: Path):
        rel = path.relative_to(self.root).as_posix()
        name, ext = path.name.lower(), path.suffix.lower()
        if ext in {".aspx", ".ascx", ".master", ".asmx", ".svc", ".cshtml", ".vbhtml", ".razor", ".asp"}:
            self.counts[ext] += 1
        if ext in {".vb", ".cs"}:
            self.counts[ext] += 1
            text = read_text(path)
            self.lines[ext] += text.count("\n") + 1
            if not name.endswith((".designer.vb", ".designer.cs")):
                self.check_code(rel, text)
        elif ext in {".csproj", ".vbproj"}:
            self.counts["project"] += 1
            self.check_project(rel, read_text(path))
        elif name == "web.config":
            self.check_web_config(rel, read_text(path))
        elif name == "packages.config":
            self.check_packages(rel, read_text(path))
        elif re.fullmatch(r"jquery-(\d+\.\d+(?:\.\d+)?)(?:\.slim)?(?:\.min)?\.js", name):
            self.check_version("jquery", re.search(r"\d+(?:\.\d+)+", name).group(), rel, 0)

    # --- framework versions -------------------------------------------------
    def check_project(self, rel: str, text: str):
        root = parse_xml(text)
        if root is None:
            self.unreadable.append(rel)
            return
        for el in root.iter():
            tag, value = local(el.tag), (el.text or "").strip()
            if tag == "targetframeworkversion" and value:
                self.frameworks.setdefault(value.lstrip("vV"), set()).add(rel)
            elif tag in {"targetframework", "targetframeworks"}:
                for moniker in filter(None, value.split(";")):
                    self.add_moniker(moniker.strip().lower(), rel)
            elif tag == "packagereference":
                version = attr(el, "Version") or next(
                    ((c.text or "") for c in el if local(c.tag) == "version"), "")
                pkg = attr(el, "Include")
                self.check_version(pkg, version, rel, line_of(text, re.escape(pkg)) if pkg else 0)

    def add_moniker(self, moniker: str, rel: str):
        old = re.fullmatch(r"net(\d)(\d)(\d)?", moniker)
        new = re.match(r"(?:netcoreapp|net)(\d+\.\d+)", moniker)
        if old:
            self.frameworks.setdefault(".".join(filter(None, old.groups())), set()).add(rel)
        elif new:
            self.frameworks.setdefault("core " + new.group(1), set()).add(rel)

    def check_frameworks(self):
        for version, files in sorted(self.frameworks.items()):
            modern = version.startswith("core ")
            number = version.removeprefix("core ")
            end = (MODERN_END if modern else FRAMEWORK_END).get(number)
            if not end:
                continue
            label = (".NET " if modern else ".NET Framework ") + number
            days = (dt.date.fromisoformat(end) - self.today).days
            where = ", ".join(sorted(files)[:3]) + (f" (+{len(files) - 3} more)" if len(files) > 3 else "")
            target = "a supported .NET release" if modern else ".NET Framework 4.8 or 4.8.1"
            if days < 0 and not modern:
                self.add("medium", f"Project targets {label}, which is out of support",
                         f"Microsoft support ended on {end}. The version installed on the server matters most: "
                         "if .NET Framework 4.8 is installed there, the system already runs on a supported version.",
                         "Check the version on the server, then retarget the project to 4.8 or 4.8.1 and test.", where)
            elif days < 0:
                self.add("high", f"{label} is no longer supported",
                         f"Microsoft support ended on {end}, so it gets no security fixes.",
                         f"Move to {target} and test.", where)
            elif days <= 365:
                self.add("medium", f"{label} support ends soon",
                         f"Microsoft support ends on {end} ({days} days left).",
                         f"Plan a move to {target} before that date.", where)

    # --- web.config ---------------------------------------------------------
    def check_web_config(self, rel: str, text: str):
        self.counts["web.config"] += 1
        root = parse_xml(text)
        if root is None:
            self.unreadable.append(rel)
            return
        for el in root.iter():
            tag = local(el.tag)
            at = lambda: line_of(text, r"<\s*" + re.escape(tag) + r"\b")
            if tag == "customerrors" and attr(el, "mode").lower() == "off":
                self.add("high", "Error pages show source code to visitors",
                         "customErrors is Off, so any crash shows code, file paths and stack traces.",
                         'Set customErrors mode="RemoteOnly" and add a friendly error page.', rel, at())
            elif tag == "compilation" and attr(el, "debug").lower() == "true":
                self.add("medium", "Debug mode is on",
                         "Slower pages and more memory use; errors reveal more detail.",
                         'Set compilation debug="false" on the live server.', rel, at())
            elif tag == "trace" and attr(el, "enabled").lower() == "true":
                remote = attr(el, "localOnly").lower() == "false"
                self.add("high" if remote else "low", "Page tracing is on",
                         "trace.axd can reveal sessions, cookies and form data" +
                         (" to anyone on the internet." if remote else " to people on the server."),
                         'Set trace enabled="false".', rel, at())
            elif tag == "pages":
                if attr(el, "validateRequest").lower() == "false":
                    self.add("medium", "Request validation is off for the whole site",
                             "ASP.NET stops blocking script code typed into forms.",
                             "Turn it on, and switch it off only on pages that need HTML input.", rel, at())
                if attr(el, "enableViewStateMac").lower() == "false":
                    self.add("high", "ViewState protection is off",
                             "Attackers can change ViewState, which can lead to code running on the server.",
                             "Remove enableViewStateMac=false.", rel, at())
            elif tag == "machinekey" and attr(el, "validationKey") and "autogenerate" not in attr(el, "validationKey").lower():
                self.add("medium", "Encryption keys are stored in web.config",
                         "Anyone who gets this file can forge logins and ViewState.",
                         "Keep the keys out of source control, and replace them if the code was ever shared.", rel, at())
            elif tag == "forms" and attr(el, "requireSSL").lower() != "true":
                self.add("medium", "Login cookie can travel without HTTPS",
                         "forms authentication does not have requireSSL on.",
                         'Set requireSSL="true" once the whole site uses HTTPS.', rel, at())
            elif tag == "add" and attr(el, "connectionString"):
                if re.search(r"\b(password|pwd)\s*=\s*[^;\s]", attr(el, "connectionString"), re.I):
                    name = attr(el, "name") or "unnamed"
                    self.add("high", "Database password is readable in web.config",
                             f"Connection string '{name}' has a password in plain text (value not shown here).",
                             "Use Windows authentication, or encrypt the section with aspnet_regiis.",
                             rel, line_of(text, r'name\s*=\s*"' + re.escape(name) + '"'))

    # --- libraries ----------------------------------------------------------
    def check_packages(self, rel: str, text: str):
        root = parse_xml(text)
        if root is None:
            self.unreadable.append(rel)
            return
        for el in root.iter():
            if local(el.tag) == "package":
                pkg = attr(el, "id")
                self.check_version(pkg, attr(el, "version"), rel, line_of(text, r'id\s*=\s*"' + re.escape(pkg) + '"'))

    def check_version(self, pkg: str, version: str, rel: str, line: int):
        known = OLD_PACKAGES.get(pkg.lower())
        if known and re.match(r"\d", version) and version_tuple(version) < version_tuple(known[0]):
            self.add("medium", f"Old library: {pkg} {version}", f"Known problem: {known[1]}.",
                     f"Update to {known[0]} or later and test.", rel, line)

    # --- code ---------------------------------------------------------------
    CODE_RULES = [
        (re.compile(r"(CType|DirectCast)\s*\(\s*(HttpContext\.Current\.|Page\.)?User\s*,|\(\s*\w*Principal\s*\)\s*(HttpContext\.Current\.|Page\.)?User\b", re.I),
         "medium", "Page may crash for visitors who are not signed in",
         "The code assumes the user is always signed in with a custom login object.",
         "Check that the user is signed in (or use TryCast / as) before converting."),
        (re.compile(r"\bBinaryFormatter\b"), "medium", "Uses BinaryFormatter",
         "Unsafe with untrusted data, and removed in .NET 9.",
         "Replace it with JSON or another safe format."),
        (re.compile(r"\"\s*(select|insert|update|delete)\b[^\"]*\"\s*(&|\+)\s*(?!_?\s*$)[\w(]", re.I),
         "high", "Possible SQL injection",
         "A database command is built by joining text. If any part comes from a user, it is unsafe.",
         "Use SqlParameter. A person should confirm each case."),
    ]

    def check_code(self, rel: str, text: str):
        comment = "'" if rel.lower().endswith(".vb") else "//"
        for number, line in enumerate(text.splitlines(), 1):
            if len(line) > 2000 or line.lstrip().startswith(comment):
                continue
            for pattern, level, title, why, fix in self.CODE_RULES:
                if pattern.search(line):
                    self.add(level, title, why, fix, rel, number)


def upgrade_notes(counts: Counter) -> list[str]:
    notes = []
    webforms = counts[".aspx"] + counts[".ascx"] + counts[".master"]
    if webforms:
        notes.append(f"{webforms} Web Forms files have no direct match in modern .NET. Each screen needs a rewrite, "
                     "for example in Blazor or Razor Pages. Staying on .NET Framework 4.8.1 is a valid choice.")
    if counts[".asmx"] or counts[".svc"]:
        notes.append(f"{counts['.asmx'] + counts['.svc']} web service files (ASMX/WCF) need CoreWCF or a REST replacement.")
    if counts[".asp"]:
        notes.append(f"{counts['.asp']} Classic ASP files are outside .NET and need separate work.")
    return notes


def to_dict(s: Scanner) -> dict:
    return {"tool": "legacy-dotnet-health-check", "version": __version__, "project": s.root.name,
            "date": s.today.isoformat(),
            "frameworks": {k: sorted(v) for k, v in sorted(s.frameworks.items())},
            "files": dict(sorted(s.counts.items())), "code_lines": dict(sorted(s.lines.items())),
            "summary": {lv: sum(f.level == lv for f in s.findings) for lv in LEVELS},
            "findings": [asdict(f) for f in s.findings], "upgrade_notes": upgrade_notes(s.counts),
            "unreadable_files": s.unreadable}


def to_markdown(s: Scanner) -> str:
    d = to_dict(s)
    names = [(".NET " + k[5:]) if k.startswith("core ") else ".NET Framework " + k for k in d["frameworks"]]
    out = [f"# .NET health check: {d['project']}", "", f"Date: {d['date']}", "",
           f"**{d['summary']['high']} high, {d['summary']['medium']} medium, {d['summary']['low']} low**", "",
           "## The system", "",
           f"- Framework: {', '.join(names) or 'not found in project files'}",
           f"- Projects: {s.counts['project']}",
           f"- Web Forms files: {s.counts['.aspx'] + s.counts['.ascx'] + s.counts['.master']}",
           f"- Code: {s.lines['.vb']:,} lines of VB.NET, {s.lines['.cs']:,} lines of C#", "", "## Findings", ""]
    groups: dict[tuple, list[Finding]] = {}
    for f in s.findings:
        groups.setdefault((f.level, f.title, f.why, f.fix), []).append(f)
    if not groups:
        out += ["Nothing found by these checks.", ""]
    for (level, title, why, fix), items in groups.items():
        out += [f"### [{level.upper()}] {title}", "", why, "", f"**Fix:** {fix}", ""]
        out += [f"- `{f.file}`" + (f" line {f.line}" if f.line else "") for f in items[:10]]
        if len(items) > 10:
            out.append(f"- and {len(items) - 10} more")
        out.append("")
    if d["upgrade_notes"]:
        out += ["## If you want to upgrade", ""] + [f"- {n}" for n in d["upgrade_notes"]] + [""]
    if s.unreadable:
        out += ["## Files that could not be read", ""] + [f"- `{u}`" for u in s.unreadable] + [""]
    out += ["---", "", "This is an automatic first look at source files, not a full security audit. "
            "Some findings may be false alarms, and a person should confirm each one.", ""]
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Health check for older .NET projects.")
    ap.add_argument("folder", type=Path)
    ap.add_argument("--format", choices=["md", "json"], default="md")
    ap.add_argument("--out", type=Path, help="write the report to this file")
    ap.add_argument("--fail-on", choices=LEVELS, help="exit with code 1 if a finding is this level or higher")
    ap.add_argument("--version", action="version", version=__version__)
    args = ap.parse_args(argv)
    if not args.folder.is_dir():
        ap.error(f"folder not found: {args.folder}")
    scan = Scanner(args.folder).run()
    report = to_markdown(scan) if args.format == "md" else json.dumps(to_dict(scan), indent=2, ensure_ascii=False) + "\n"
    if args.out:
        args.out.write_text(report, encoding="utf-8")
        print(f"Report saved: {args.out}")
    else:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8")
        print(report)
    if args.fail_on:
        limit = LEVELS.index(args.fail_on)
        return int(any(LEVELS.index(f.level) <= limit for f in scan.findings))
    return 0


if __name__ == "__main__":
    sys.exit(main())
