> Recorded engine heuristics over project-authored fixtures. Component banners and applet names are synthetic; third-party software and CVE implementations are not bundled. A version match is not proof of applicability or exploitability.

# Firmware analysis report: samples/sample-harbor-hardened

*Generated 2026-12-31T11:46:24.546906+00:00 by defile 2.8.0+defile.2*

## Executive summary

- Binaries analyzed: **4**
- Findings: **28** (critical 0, high 3, medium 19, low 5)
- Known CVEs correlated: CVE-2026-157324, CVE-2026-38753, CVE-2026-38754, CVE-2026-38755

## Binaries

| Path | Arch | Bits | Endian | NX | Canary | RELRO | PIE | Stripped |
|------|------|------|--------|----|--------|-------|-----|----------|
| `samples/sample-harbor-hardened/bin/busybox` | x86_64 | 64 | little | yes | yes | full | yes | **no** |
| `samples/sample-harbor-hardened/usr/sbin/sshd` | x86_64 | 64 | little | yes | yes | full | yes | **no** |
| `samples/sample-harbor-hardened/usr/sbin/edge-agent` | x86_64 | 64 | little | yes | yes | full | yes | **no** |
| `samples/sample-harbor-hardened/usr/bin/sudo` | x86_64 | 64 | little | yes | yes | full | yes | **no** |

## Findings

### 1. [HIGH] passwd: standalone binary shadows busybox applet

- **Class:** suspected_backdoor  
- **Confidence:** 65%  
- **Component:** `/etc/passwd`  
- **Rule:** `non-busybox-command`  
- **Finding ID:** `7fd99ff64906435b` (triage: new)  

/etc/passwd is a standalone file implementing 'passwd', a command busybox (present in this firmware) conventionally provides via symlink. This deviates from the expected pattern for a security-sensitive command and may indicate a planted replacement (backdoor) rather than a legitimate separately-built utility.

Evidence — `samples/sample-harbor-hardened/etc/passwd` @ `(module)`:

**Remediation:** Verify /etc/passwd's provenance and behavior; if unintended, remove it and restore the busybox symlink.

### 2. [HIGH] dropbear: standalone binary shadows busybox applet

- **Class:** suspected_backdoor  
- **Confidence:** 65%  
- **Component:** `/etc/config/dropbear`  
- **Rule:** `non-busybox-command`  
- **Finding ID:** `db93fa607b90c77f` (triage: new)  

/etc/config/dropbear is a standalone file implementing 'dropbear', a command busybox (present in this firmware) conventionally provides via symlink. This deviates from the expected pattern for a security-sensitive command and may indicate a planted replacement (backdoor) rather than a legitimate separately-built utility.

Evidence — `samples/sample-harbor-hardened/etc/config/dropbear` @ `(module)`:

**Remediation:** Verify /etc/config/dropbear's provenance and behavior; if unintended, remove it and restore the busybox symlink.

### 3. [HIGH] sshd: standalone binary shadows busybox applet

- **Class:** suspected_backdoor  
- **Confidence:** 65%  
- **Component:** `/usr/sbin/sshd`  
- **Rule:** `non-busybox-command`  
- **Finding ID:** `be1e3b5ec50b323a` (triage: new)  

/usr/sbin/sshd is a standalone ELF binary implementing 'sshd', a command busybox (present in this firmware) conventionally provides via symlink. This deviates from the expected pattern for a security-sensitive command and may indicate a planted replacement (backdoor) rather than a legitimate separately-built utility.

Evidence — `samples/sample-harbor-hardened/usr/sbin/sshd` @ `(module)`:

**Remediation:** Verify /usr/sbin/sshd's provenance and behavior; if unintended, remove it and restore the busybox symlink.

### 4. [MEDIUM] busybox 1.38.0: CVE-2026-157324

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

### 5. [MEDIUM] busybox 1.38.0: CVE-2026-38754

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

### 6. [MEDIUM] busybox 1.38.0: CVE-2026-38753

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

### 7. [MEDIUM] Untrusted input from getenv() may reach printf()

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

### 8. [MEDIUM] Untrusted input from getenv() may reach printf()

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

### 9. [MEDIUM] Untrusted input from getenv() may reach printf()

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

### 10. [MEDIUM] Untrusted input from getenv() may reach printf()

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

### 11. [MEDIUM] Cross-binary: getenv() in busybox may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-hardened/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `34f876ae443dc257` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-hardened/bin/busybox` @ `review_request_path` `0x129a`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> format_event @ sshd (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 12. [MEDIUM] Cross-binary: getenv() in busybox may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-hardened/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `e5c50fd1271fc8b8` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-hardened/bin/busybox` @ `review_request_path` `0x129a`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> format_event @ edge-agent (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 13. [MEDIUM] Cross-binary: getenv() in busybox may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-hardened/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `5d2e7479287dfd9d` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-hardened/bin/busybox` @ `review_request_path` `0x129a`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> format_event @ sudo (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 14. [MEDIUM] Cross-binary: getenv() in sshd may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-hardened/usr/sbin/sshd`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `15af77a4d03cbd18` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-hardened/usr/sbin/sshd` @ `review_request_path` `0x129a`:

```
getenv() -> review_request_path @ sshd -> normalize_profile @ sshd -> format_event @ busybox (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 15. [MEDIUM] Cross-binary: getenv() in sshd may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-hardened/usr/sbin/sshd`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `57081b2cdd6909f1` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-hardened/usr/sbin/sshd` @ `review_request_path` `0x129a`:

```
getenv() -> review_request_path @ sshd -> normalize_profile @ sshd -> format_event @ edge-agent (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 16. [MEDIUM] Cross-binary: getenv() in sshd may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-hardened/usr/sbin/sshd`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `91bc04938aa19797` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-hardened/usr/sbin/sshd` @ `review_request_path` `0x129a`:

```
getenv() -> review_request_path @ sshd -> normalize_profile @ sshd -> format_event @ sudo (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 17. [MEDIUM] Cross-binary: getenv() in edge-agent may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-hardened/usr/sbin/edge-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `f513d63aae1d306f` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-hardened/usr/sbin/edge-agent` @ `review_request_path` `0x129a`:

```
getenv() -> review_request_path @ edge-agent -> normalize_profile @ edge-agent -> format_event @ busybox (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 18. [MEDIUM] Cross-binary: getenv() in edge-agent may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-hardened/usr/sbin/edge-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `4a20c622ab7e1460` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-hardened/usr/sbin/edge-agent` @ `review_request_path` `0x129a`:

```
getenv() -> review_request_path @ edge-agent -> normalize_profile @ edge-agent -> format_event @ sshd (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 19. [MEDIUM] Cross-binary: getenv() in edge-agent may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-hardened/usr/sbin/edge-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `4a6634eae4af9a44` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-hardened/usr/sbin/edge-agent` @ `review_request_path` `0x129a`:

```
getenv() -> review_request_path @ edge-agent -> normalize_profile @ edge-agent -> format_event @ sudo (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 20. [MEDIUM] Cross-binary: getenv() in sudo may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-hardened/usr/bin/sudo`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `7db4c36c5b6c0d05` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-hardened/usr/bin/sudo` @ `review_request_path` `0x129a`:

```
getenv() -> review_request_path @ sudo -> normalize_profile @ sudo -> format_event @ busybox (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 21. [MEDIUM] Cross-binary: getenv() in sudo may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-hardened/usr/bin/sudo`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `2bbd946c19c8afd4` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-hardened/usr/bin/sudo` @ `review_request_path` `0x129a`:

```
getenv() -> review_request_path @ sudo -> normalize_profile @ sudo -> format_event @ sshd (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 22. [MEDIUM] Cross-binary: getenv() in sudo may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-hardened/usr/bin/sudo`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `81885fc9f5a6586e` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-hardened/usr/bin/sudo` @ `review_request_path` `0x129a`:

```
getenv() -> review_request_path @ sudo -> normalize_profile @ sudo -> format_event @ edge-agent (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 23. [LOW] Call to unsafe function printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-harbor-hardened/bin/busybox`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `6300818ad47a7b3e` (triage: new)  

printf: format-string risk if arg is attacker-controlled.

Evidence — `samples/sample-harbor-hardened/bin/busybox` @ `format_event` `0x1267`:

```asm
call 0x10c0  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 24. [LOW] Call to unsafe function printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-harbor-hardened/usr/sbin/sshd`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `ae00006d335567e6` (triage: new)  

printf: format-string risk if arg is attacker-controlled.

Evidence — `samples/sample-harbor-hardened/usr/sbin/sshd` @ `format_event` `0x1267`:

```asm
call 0x10c0  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 25. [LOW] Call to unsafe function printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-harbor-hardened/usr/sbin/edge-agent`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `8a01c79a773bfdf2` (triage: new)  

printf: format-string risk if arg is attacker-controlled.

Evidence — `samples/sample-harbor-hardened/usr/sbin/edge-agent` @ `format_event` `0x1267`:

```asm
call 0x10c0  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 26. [LOW] Call to unsafe function printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-harbor-hardened/usr/bin/sudo`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `5bd4255ca993476d` (triage: new)  

printf: format-string risk if arg is attacker-controlled.

Evidence — `samples/sample-harbor-hardened/usr/bin/sudo` @ `format_event` `0x1267`:

```asm
call 0x10c0  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 27. [LOW] busybox 1.38.0: CVE-2026-38755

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

### 28. [INFO] Startup/service script: S20management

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
