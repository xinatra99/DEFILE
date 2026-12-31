> Recorded engine heuristics over project-authored fixtures. Component banners and applet names are synthetic; third-party software and CVE implementations are not bundled. A version match is not proof of applicability or exploitability.

# Firmware analysis report: samples/sample-lumen-hardened

*Generated 2026-12-31T11:46:21.721457+00:00 by defile 2.8.0+defile.2*

## Executive summary

- Binaries analyzed: **3**
- Findings: **19** (critical 0, high 2, medium 12, low 4)
- Known CVEs correlated: CVE-2026-157324, CVE-2026-38753, CVE-2026-38754, CVE-2026-38755

## Binaries

| Path | Arch | Bits | Endian | NX | Canary | RELRO | PIE | Stripped |
|------|------|------|--------|----|--------|-------|-----|----------|
| `samples/sample-lumen-hardened/bin/busybox` | arm | 32 | little | yes | yes | full | yes | **no** |
| `samples/sample-lumen-hardened/usr/sbin/video-agent` | arm | 32 | little | yes | yes | full | yes | **no** |
| `samples/sample-lumen-hardened/usr/sbin/lighttpd` | arm | 32 | little | yes | yes | full | yes | **no** |

## Findings

### 1. [HIGH] passwd: standalone binary shadows busybox applet

- **Class:** suspected_backdoor  
- **Confidence:** 65%  
- **Component:** `/etc/passwd`  
- **Rule:** `non-busybox-command`  
- **Finding ID:** `d4321dc47cb7ab17` (triage: new)  

/etc/passwd is a standalone file implementing 'passwd', a command busybox (present in this firmware) conventionally provides via symlink. This deviates from the expected pattern for a security-sensitive command and may indicate a planted replacement (backdoor) rather than a legitimate separately-built utility.

Evidence — `samples/sample-lumen-hardened/etc/passwd` @ `(module)`:

**Remediation:** Verify /etc/passwd's provenance and behavior; if unintended, remove it and restore the busybox symlink.

### 2. [HIGH] dropbear: standalone binary shadows busybox applet

- **Class:** suspected_backdoor  
- **Confidence:** 65%  
- **Component:** `/etc/config/dropbear`  
- **Rule:** `non-busybox-command`  
- **Finding ID:** `beac90b60190dcfb` (triage: new)  

/etc/config/dropbear is a standalone file implementing 'dropbear', a command busybox (present in this firmware) conventionally provides via symlink. This deviates from the expected pattern for a security-sensitive command and may indicate a planted replacement (backdoor) rather than a legitimate separately-built utility.

Evidence — `samples/sample-lumen-hardened/etc/config/dropbear` @ `(module)`:

**Remediation:** Verify /etc/config/dropbear's provenance and behavior; if unintended, remove it and restore the busybox symlink.

### 3. [MEDIUM] busybox 1.38.0: CVE-2026-157324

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

### 4. [MEDIUM] busybox 1.38.0: CVE-2026-38754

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

### 5. [MEDIUM] busybox 1.38.0: CVE-2026-38753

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

### 6. [MEDIUM] Untrusted input from getenv() may reach printf()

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

### 7. [MEDIUM] Untrusted input from getenv() may reach printf()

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

### 8. [MEDIUM] Untrusted input from getenv() may reach printf()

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

### 9. [MEDIUM] Cross-binary: getenv() in busybox may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-lumen-hardened/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `f21cf95675e5155a` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-lumen-hardened/bin/busybox` @ `review_request_path` `0x710`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> format_event @ video-agent (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 10. [MEDIUM] Cross-binary: getenv() in busybox may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-lumen-hardened/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `b376647eff982339` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-lumen-hardened/bin/busybox` @ `review_request_path` `0x710`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> format_event @ lighttpd (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 11. [MEDIUM] Cross-binary: getenv() in video-agent may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-lumen-hardened/usr/sbin/video-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `0b58494ea978559b` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-lumen-hardened/usr/sbin/video-agent` @ `review_request_path` `0x710`:

```
getenv() -> review_request_path @ video-agent -> normalize_profile @ video-agent -> format_event @ busybox (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 12. [MEDIUM] Cross-binary: getenv() in video-agent may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-lumen-hardened/usr/sbin/video-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `a550abce28ad79ab` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-lumen-hardened/usr/sbin/video-agent` @ `review_request_path` `0x710`:

```
getenv() -> review_request_path @ video-agent -> normalize_profile @ video-agent -> format_event @ lighttpd (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 13. [MEDIUM] Cross-binary: getenv() in lighttpd may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-lumen-hardened/usr/sbin/lighttpd`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `64cd492305f21a6d` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-lumen-hardened/usr/sbin/lighttpd` @ `review_request_path` `0x710`:

```
getenv() -> review_request_path @ lighttpd -> normalize_profile @ lighttpd -> format_event @ busybox (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 14. [MEDIUM] Cross-binary: getenv() in lighttpd may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-lumen-hardened/usr/sbin/lighttpd`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `bf8b7d43e017c1c9` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-lumen-hardened/usr/sbin/lighttpd` @ `review_request_path` `0x710`:

```
getenv() -> review_request_path @ lighttpd -> normalize_profile @ lighttpd -> format_event @ video-agent (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 15. [LOW] Call to unsafe function printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-lumen-hardened/bin/busybox`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `647f8960fd2b6366` (triage: new)  

printf: format-string risk if arg is attacker-controlled.

Evidence — `samples/sample-lumen-hardened/bin/busybox` @ `format_event` `0x6d0`:

```asm
bl #0x4cc  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 16. [LOW] Call to unsafe function printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-lumen-hardened/usr/sbin/video-agent`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `20a50270b188db15` (triage: new)  

printf: format-string risk if arg is attacker-controlled.

Evidence — `samples/sample-lumen-hardened/usr/sbin/video-agent` @ `format_event` `0x6d0`:

```asm
bl #0x4cc  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 17. [LOW] Call to unsafe function printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-lumen-hardened/usr/sbin/lighttpd`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `cac1f2c7eddf1b2e` (triage: new)  

printf: format-string risk if arg is attacker-controlled.

Evidence — `samples/sample-lumen-hardened/usr/sbin/lighttpd` @ `format_event` `0x6d0`:

```asm
bl #0x4cc  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 18. [LOW] busybox 1.38.0: CVE-2026-38755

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

### 19. [INFO] Startup/service script: S20management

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
