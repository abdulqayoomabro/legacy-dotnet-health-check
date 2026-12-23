# .NET health check: sample-shop

Date: 2026-12-23

**3 high, 6 medium, 0 low**

## The system

- Framework: .NET Framework 4.5
- Projects: 1
- Web Forms files: 2
- Code: 11 lines of VB.NET, 0 lines of C#

## Findings

### [HIGH] Database password is readable in web.config

Connection string 'ShopDb' has a password in plain text (value not shown here).

**Fix:** Use Windows authentication, or encrypt the section with aspnet_regiis.

- `web.config` line 4

### [HIGH] Error pages show source code to visitors

customErrors is Off, so any crash shows code, file paths and stack traces.

**Fix:** Set customErrors mode="RemoteOnly" and add a friendly error page.

- `web.config` line 7

### [HIGH] Possible SQL injection

A database command is built by joining text. If any part comes from a user, it is unsafe.

**Fix:** Use SqlParameter. A person should confirm each case.

- `App_Code/Orders.vb` line 8

### [MEDIUM] Debug mode is on

Slower pages and more memory use; errors reveal more detail.

**Fix:** Set compilation debug="false" on the live server.

- `web.config` line 8

### [MEDIUM] Login cookie can travel without HTTPS

forms authentication does not have requireSSL on.

**Fix:** Set requireSSL="true" once the whole site uses HTTPS.

- `web.config` line 10

### [MEDIUM] Old library: Newtonsoft.Json 6.0.4

Known problem: crafted JSON can crash the application (CVE-2024-21907).

**Fix:** Update to 13.0.1 or later and test.

- `packages.config` line 3

### [MEDIUM] Old library: jquery 1.10.2

Known problem: cross-site scripting risk (CVE-2020-11022).

**Fix:** Update to 3.5.0 or later and test.

- `Scripts/jquery-1.10.2.min.js`

### [MEDIUM] Page may crash for visitors who are not signed in

The code assumes the user is always signed in with a custom login object.

**Fix:** Check that the user is signed in (or use TryCast / as) before converting.

- `App_Code/Orders.vb` line 4

### [MEDIUM] Project targets .NET Framework 4.5, which is out of support

Microsoft support ended on 2016-01-12. The version installed on the server matters most: if .NET Framework 4.8 is installed there, the system already runs on a supported version.

**Fix:** Check the version on the server, then retarget the project to 4.8 or 4.8.1 and test.

- `SampleShop.vbproj`

## If you want to upgrade

- 2 Web Forms files have no direct match in modern .NET. Each screen needs a rewrite, for example in Blazor or Razor Pages. Staying on .NET Framework 4.8.1 is a valid choice.

---

This is an automatic first look at source files, not a full security audit. Some findings may be false alarms, and a person should confirm each one.
