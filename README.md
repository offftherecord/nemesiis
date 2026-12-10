# NemesIIS — CVE-2026-142748

Detection and proof-of-concept tooling for **CVE-2026-142748 ("NemesIIS")**, a
pre-authentication remote code execution vulnerability in Microsoft IIS with the
ASP.NET Framework (CVSS 9.8, CWE-94).

A cookieless `(X(...))` session segment in the request path, combined with legacy
path normalization, lets an unauthenticated attacker reach a stock Visual Basic
`default.aspx` under `C:\Windows\WinSxS\...aspnet_webadmin...`. The request path is
written unescaped into that page's `#ExternalSource` line pragma, so a crafted path
closes the pragma and injects VB that runs in the page type's static constructor
(`Shared Sub New`) — executing attacker code from a single HTTP request, before any
authentication. Applications targeting a framework below 4.6.2 (legacy path
handling, the default) with anonymous access enabled are affected.

## ⚠️ Authorized use only

This repository contains working exploit tooling. Use it **only** against systems
you own or are explicitly authorized in writing to test. Running it executes code on
the target, and exploitation attempts can crash the IIS worker process
(`w3wp.exe`) and trip app-pool rapid-fail protection — an availability impact — so it
is not a safe probe for production. You are responsible for complying with all
applicable laws and agreements.

## Contents

| File | Purpose |
| --- | --- |
| `CVE-2026-142748.yaml` | Nuclei **detection** template — safe, benign scanning. |
| `nemesiis_tool.py` | Standalone Python **proof-of-concept** — graduated verification actions. |

---

## `CVE-2026-142748.yaml` — detection

A [Nuclei](https://github.com/projectdiscovery/nuclei) template that detects whether
a host is exploitable **without extracting any data**. It sends the exploit chain
with a minimal payload that only sets a response header (`X-Marker`) to a random
per-scan value, and matches a `200` response that echoes that marker back. A match
means injected .NET code ran; no files are read and no commands are executed.

The template fans out across 103 WinSxS component paths covering x86, amd64 and
arm64 builds of .NET Framework 4.x and 2.0/3.5 across Windows 7/Server 2008 R2
through Server 2025, stopping at the first match (the target only has the path for
its installed build). Each entry carries its own stock page — usually
`default.aspx`, but `error.aspx` on some recent builds and `WebFeed.aspx` /
`Default.aspx` on the RD Web (tsportal) components.

```bash
# single host
nuclei -t CVE-2026-142748.yaml -u https://host.example

# a list of hosts
nuclei -t CVE-2026-142748.yaml -l hosts.txt

# validate the template
nuclei -validate -t CVE-2026-142748.yaml
```

Credits: based on the ProjectDiscovery `nuclei-templates` work for this CVE
(authors `slcyber`, `assetnote`, `DhiyaneshDk`, `s4e-io`) with the expanded
component list from community contributions.

---

## `nemesiis_tool.py` — proof-of-concept

A dependency-free Python 3 script (standard library only) for authorized impact
verification. It builds the exploit request with raw sockets — `requests`/`urllib`
cannot be used because they normalize the URL and would destroy the hand-crafted
path the chain depends on — and tries each WinSxS directory until one responds.

### Actions

| Flag | What it does |
| --- | --- |
| `--detect` | Shortest payload; reports whether the host is vulnerable. No data read. |
| `--whoami` | Writes the worker's current directory — proof of code execution. |
| `--echo TEXT` | Writes an arbitrary string to the response body. |
| `--read FILE` | Reads a file via `System.IO.File.ReadAllText` (prefer an absolute path). |
| `--path DIR` | Lists a directory via `System.IO.Directory` (default action; default `c:/`). |
| `--cmd COMMAND` | Runs `cmd.exe /c COMMAND` and returns stdout (long payload — see note). |
| `--probe` | Binary-searches the host's largest accepted URL-segment length. |

### Options

| Flag | Meaning |
| --- | --- |
| `--marker VALUE` | Marker header value used to confirm a hit (default `NEMESIISpoc1`). |
| `--max-segment N` | Refuse a payload longer than N bytes (IIS default 260). |
| `--dir NAME` | Try only one named WinSxS target (`<dir>/<page>`) instead of all 103. |
| `--proxy URL` | Route through an HTTP proxy, e.g. Burp at `http://127.0.0.1:8080`. |
| `--insecure` | Skip TLS verification (implied by `--proxy`). |
| `--timeout SEC` | Socket timeout (default 10). |
| `-v`, `--verbose` | Print status and a body snippet for every attempt. |

### Examples

```bash
# confirm exposure (no data read)
python3 nemesiis_tool.py https://host.example --detect

# prove unauthenticated code execution
python3 nemesiis_tool.py https://host.example --whoami

# read a file / list a directory
python3 nemesiis_tool.py https://host.example --read c:/windows/win.ini
python3 nemesiis_tool.py https://host.example --path c:/inetpub/wwwroot

# measure the host's segment limit, then size payloads to it
python3 nemesiis_tool.py https://host.example --probe

# route through Burp for inspection
python3 nemesiis_tool.py https://host.example --whoami --proxy http://127.0.0.1:8080 -v
```

### Why payloads are kept short

The entire injected VB is a single URL path segment, bounded by the IIS
`UrlSegmentMaxLength` limit (default 260 bytes). A longer segment is rejected with
`404.14` *before* ASP.NET compiles the page. The actions therefore use compact
in-process .NET calls; `--cmd` (~330 chars) exceeds the default limit and only fits
hosts with a raised limit — use `--probe` to check first.

---

## Remediation

Update to the latest .NET Framework. Microsoft shipped fixes on 2026-12-08.
As an interim mitigation, Azure WAF and equivalent rules can block the cookieless
`(X(...))` request pattern. See the references below.

## References

- https://www.slcyber.io/research/nemesiis
- https://www.slcyber.io/research/nemesiis-writeup
- https://nvd.nist.gov/vuln/detail/CVE-2026-142748
- https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/addressing-cve-2026-142748-upgrade-guidance-and-azure-waf-mitigations/4580359
- https://cert.europa.eu/publications/security-advisories/2026-024/
