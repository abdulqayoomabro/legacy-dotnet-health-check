# Legacy .NET Health Check

**Point it at the source folder of an older .NET system and get a plain-language report: what is risky, what is old, and how big an upgrade would be.**

For owners and developers who look after VB.NET, C#, ASP.NET Web Forms, MVC and WCF systems. One Python file, nothing to install, works offline. It only reads your files and sends nothing anywhere.

## Use

```
python dotnet_health_check.py path/to/project
python dotnet_health_check.py path/to/project --out report.md
python dotnet_health_check.py path/to/project --format json --out report.json
```

Needs Python 3.9 or later. Add `--fail-on high` to make a build fail when something serious is found.

👉 See an [example report](examples/sample-report.md) from a [fictional project](examples/sample-shop).

## What it checks

| Area | Checks |
|---|---|
| **Versions** | .NET Framework and .NET versions that are out of support, or will be within a year |
| **web.config** | Error pages that show source code, debug mode, tracing, request validation, ViewState protection, login cookies without HTTPS, stored keys, readable database passwords |
| **Libraries** | Old jQuery, Newtonsoft.Json and log4net versions with known problems |
| **Code** | Possible SQL injection, pages that may crash for visitors who are not signed in, `BinaryFormatter` |
| **Upgrade size** | Web Forms, ASMX/WCF and Classic ASP files, lines of VB.NET and C# |

Passwords and keys are never printed in the report.

## Limits

- This is a first look, not a full security audit. Findings can be false alarms, so a person should confirm each one.
- It reads source files only. It cannot see which .NET version is installed on your server.
- The code checks look at one line at a time, so they will miss some problems.

Run it only on code you own or have permission to review.

## Tests

```
python tests/test_health_check.py
```

## About
Description: Plain-language health check for older .NET systems: VB.NET, Web Forms, MVC and WCF. Offline, read-only.
Topics: dotnet, vbnet, webforms, aspnet, legacy-code, modernization

Built by [Abdul Qayoom Abro](https://github.com/abdulqayoomabro), founder of ITwala. If you have an older .NET system that needs care, [get in touch on LinkedIn](https://www.linkedin.com/in/abdulqayoom-abro/).

MIT licence.
