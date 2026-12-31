> Recorded engine heuristics over project-authored fixtures. Component banners and applet names are synthetic; third-party software and CVE implementations are not bundled. A version match is not proof of applicability or exploitability.

# Firmware analysis report: samples/sample-harbor-hardened

*Generated 2026-12-31T13:21:04.675358+00:00 by defile 2.8.0+defile.3*

## Executive summary

- Binaries analyzed: **4**
- Findings: **13** (critical 0, high 0, medium 7, low 5)
- Known CVEs correlated: CVE-2026-157324, CVE-2026-38753, CVE-2026-38754, CVE-2026-38755

## Binaries

| Path | Arch | Bits | Endian | NX | Canary | RELRO | PIE | Stripped |
|------|------|------|--------|----|--------|-------|-----|----------|
| `samples/sample-harbor-hardened/bin/busybox` | x86_64 | 64 | little | yes | yes | full | yes | **no** |
| `samples/sample-harbor-hardened/usr/sbin/sshd` | x86_64 | 64 | little | yes | yes | full | yes | **no** |
| `samples/sample-harbor-hardened/usr/sbin/edge-agent` | x86_64 | 64 | little | yes | yes | full | yes | **no** |
| `samples/sample-harbor-hardened/usr/bin/sudo` | x86_64 | 64 | little | yes | yes | full | yes | **no** |

## Findings

### 1. [MEDIUM] busybox 1.38.0: CVE-2026-157324

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `7a9ad28a6f43f3c7` (triage: new)  
- **CVE:** CVE-2026-157324  

CGI proxy-environment injection in BusyBox httpd; review whether CGI invokes outbound HTTP clients.

Evidence — `samples/sample-harbor-hardened/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 2. [MEDIUM] busybox 1.38.0: CVE-2026-38754

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `5bbd9cb9d2e73cf5` (triage: new)  
- **CVE:** CVE-2026-38754  

BusyBox ash word-splitting heap overflow; review untrusted shell-script handling.

Evidence — `samples/sample-harbor-hardened/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 3. [MEDIUM] busybox 1.38.0: CVE-2026-38753

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `6d13b34f1b871700` (triage: new)  
- **CVE:** CVE-2026-38753  

BusyBox awk substitution use-after-free with crafted AWK input.

Evidence — `samples/sample-harbor-hardened/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 4. [MEDIUM] Untrusted input from getenv() may reach printf()

- **Class:** format_string  
- **Confidence:** 50%  
- **Component:** `samples/sample-harbor-hardened/bin/busybox`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `3a5b52424f9b0822` (triage: new)  

In review_request_path, data from source getenv() can reach sink printf() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-harbor-hardened/bin/busybox` @ `review_request_path` `0x129a`:

```
getenv -> review_request_path -> normalize_profile -> format_event -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 5. [MEDIUM] Untrusted input from getenv() may reach printf()

- **Class:** format_string  
- **Confidence:** 50%  
- **Component:** `samples/sample-harbor-hardened/usr/sbin/sshd`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `ea1a9d7c201d82f4` (triage: new)  

In review_request_path, data from source getenv() can reach sink printf() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-harbor-hardened/usr/sbin/sshd` @ `review_request_path` `0x129a`:

```
getenv -> review_request_path -> normalize_profile -> format_event -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 6. [MEDIUM] Untrusted input from getenv() may reach printf()

- **Class:** format_string  
- **Confidence:** 50%  
- **Component:** `samples/sample-harbor-hardened/usr/sbin/edge-agent`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `da7051577420d301` (triage: new)  

In review_request_path, data from source getenv() can reach sink printf() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-harbor-hardened/usr/sbin/edge-agent` @ `review_request_path` `0x129a`:

```
getenv -> review_request_path -> normalize_profile -> format_event -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 7. [MEDIUM] Untrusted input from getenv() may reach printf()

- **Class:** format_string  
- **Confidence:** 50%  
- **Component:** `samples/sample-harbor-hardened/usr/bin/sudo`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `dd14f940fb054bf3` (triage: new)  

In review_request_path, data from source getenv() can reach sink printf() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-harbor-hardened/usr/bin/sudo` @ `review_request_path` `0x129a`:

```
getenv -> review_request_path -> normalize_profile -> format_event -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 8. [LOW] Review call to printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-harbor-hardened/bin/busybox`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `649121babeee1273` (triage: new)  

printf: format-string risk if arg is attacker-controlled. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

Evidence — `samples/sample-harbor-hardened/bin/busybox` @ `format_event` `0x1267`:

```asm
call 0x10c0  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 9. [LOW] Review call to printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-harbor-hardened/usr/sbin/sshd`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `1e111e60050f557f` (triage: new)  

printf: format-string risk if arg is attacker-controlled. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

Evidence — `samples/sample-harbor-hardened/usr/sbin/sshd` @ `format_event` `0x1267`:

```asm
call 0x10c0  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 10. [LOW] Review call to printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-harbor-hardened/usr/sbin/edge-agent`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `1332778ca52aaba4` (triage: new)  

printf: format-string risk if arg is attacker-controlled. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

Evidence — `samples/sample-harbor-hardened/usr/sbin/edge-agent` @ `format_event` `0x1267`:

```asm
call 0x10c0  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 11. [LOW] Review call to printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-harbor-hardened/usr/bin/sudo`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `9638b91bb1ecc14e` (triage: new)  

printf: format-string risk if arg is attacker-controlled. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

Evidence — `samples/sample-harbor-hardened/usr/bin/sudo` @ `format_event` `0x1267`:

```asm
call 0x10c0  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 12. [LOW] busybox 1.38.0: CVE-2026-38755

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `0d88b49632ff6531` (triage: new)  
- **CVE:** CVE-2026-38755  

BusyBox ash command-evaluation memory corruption with crafted shell input.

Evidence — `samples/sample-harbor-hardened/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 13. [INFO] Startup/service script: S20management

- **Class:** init_script  
- **Confidence:** 60%  
- **Component:** `/etc/init.d/S20management`  
- **Rule:** `fs-hardening`  
- **Finding ID:** `2143b4638b83da4d` (triage: new)  

/etc/init.d/S20management runs at boot/service start; review the services it launches as part of the attack surface.

Evidence — `samples/sample-harbor-hardened/etc/init.d/S20management` @ `(module)`:

```asm
-rwxr-xr-x
```

**Remediation:** Disable unnecessary services.
