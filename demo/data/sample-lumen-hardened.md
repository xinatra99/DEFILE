> Recorded engine heuristics over project-authored fixtures. Component banners and applet names are synthetic; third-party software and CVE implementations are not bundled. A version match is not proof of applicability or exploitability.

# Firmware analysis report: samples/sample-lumen-hardened

*Generated 2026-12-31T13:21:00.368167+00:00 by defile 2.8.0+defile.3*

## Executive summary

- Binaries analyzed: **3**
- Findings: **11** (critical 0, high 0, medium 6, low 4)
- Known CVEs correlated: CVE-2026-157324, CVE-2026-38753, CVE-2026-38754, CVE-2026-38755

## Binaries

| Path | Arch | Bits | Endian | NX | Canary | RELRO | PIE | Stripped |
|------|------|------|--------|----|--------|-------|-----|----------|
| `samples/sample-lumen-hardened/bin/busybox` | arm | 32 | little | yes | yes | full | yes | **no** |
| `samples/sample-lumen-hardened/usr/sbin/video-agent` | arm | 32 | little | yes | yes | full | yes | **no** |
| `samples/sample-lumen-hardened/usr/sbin/lighttpd` | arm | 32 | little | yes | yes | full | yes | **no** |

## Findings

### 1. [MEDIUM] busybox 1.38.0: CVE-2026-157324

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `f841862320725750` (triage: new)  
- **CVE:** CVE-2026-157324  

CGI proxy-environment injection in BusyBox httpd; review whether CGI invokes outbound HTTP clients.

Evidence — `samples/sample-lumen-hardened/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 2. [MEDIUM] busybox 1.38.0: CVE-2026-38754

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `1af613c4772550cb` (triage: new)  
- **CVE:** CVE-2026-38754  

BusyBox ash word-splitting heap overflow; review untrusted shell-script handling.

Evidence — `samples/sample-lumen-hardened/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 3. [MEDIUM] busybox 1.38.0: CVE-2026-38753

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `6943f170359ae16c` (triage: new)  
- **CVE:** CVE-2026-38753  

BusyBox awk substitution use-after-free with crafted AWK input.

Evidence — `samples/sample-lumen-hardened/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 4. [MEDIUM] Untrusted input from getenv() may reach printf()

- **Class:** format_string  
- **Confidence:** 50%  
- **Component:** `samples/sample-lumen-hardened/bin/busybox`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `d3b2281a077247b7` (triage: new)  

In review_request_path, data from source getenv() can reach sink printf() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-lumen-hardened/bin/busybox` @ `review_request_path` `0x710`:

```
getenv -> review_request_path -> normalize_profile -> format_event -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 5. [MEDIUM] Untrusted input from getenv() may reach printf()

- **Class:** format_string  
- **Confidence:** 50%  
- **Component:** `samples/sample-lumen-hardened/usr/sbin/video-agent`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `85deb48f97391d85` (triage: new)  

In review_request_path, data from source getenv() can reach sink printf() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-lumen-hardened/usr/sbin/video-agent` @ `review_request_path` `0x710`:

```
getenv -> review_request_path -> normalize_profile -> format_event -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 6. [MEDIUM] Untrusted input from getenv() may reach printf()

- **Class:** format_string  
- **Confidence:** 50%  
- **Component:** `samples/sample-lumen-hardened/usr/sbin/lighttpd`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `dcf265355fe48bf4` (triage: new)  

In review_request_path, data from source getenv() can reach sink printf() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-lumen-hardened/usr/sbin/lighttpd` @ `review_request_path` `0x710`:

```
getenv -> review_request_path -> normalize_profile -> format_event -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 7. [LOW] Review call to printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-lumen-hardened/bin/busybox`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `abf0ec7de0e095a9` (triage: new)  

printf: format-string risk if arg is attacker-controlled. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

Evidence — `samples/sample-lumen-hardened/bin/busybox` @ `format_event` `0x6d0`:

```asm
bl #0x4cc  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 8. [LOW] Review call to printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-lumen-hardened/usr/sbin/video-agent`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `27a1a84978576bea` (triage: new)  

printf: format-string risk if arg is attacker-controlled. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

Evidence — `samples/sample-lumen-hardened/usr/sbin/video-agent` @ `format_event` `0x6d0`:

```asm
bl #0x4cc  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 9. [LOW] Review call to printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-lumen-hardened/usr/sbin/lighttpd`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `5c780123e87f1b28` (triage: new)  

printf: format-string risk if arg is attacker-controlled. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

Evidence — `samples/sample-lumen-hardened/usr/sbin/lighttpd` @ `format_event` `0x6d0`:

```asm
bl #0x4cc  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 10. [LOW] busybox 1.38.0: CVE-2026-38755

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `8e38be077b4c7fe2` (triage: new)  
- **CVE:** CVE-2026-38755  

BusyBox ash command-evaluation memory corruption with crafted shell input.

Evidence — `samples/sample-lumen-hardened/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 11. [INFO] Startup/service script: S20management

- **Class:** init_script  
- **Confidence:** 60%  
- **Component:** `/etc/init.d/S20management`  
- **Rule:** `fs-hardening`  
- **Finding ID:** `1c86446e02f1fa7d` (triage: new)  

/etc/init.d/S20management runs at boot/service start; review the services it launches as part of the attack surface.

Evidence — `samples/sample-lumen-hardened/etc/init.d/S20management` @ `(module)`:

```asm
-rwxr-xr-x
```

**Remediation:** Disable unnecessary services.
