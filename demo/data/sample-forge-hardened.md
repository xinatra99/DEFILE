> Recorded engine heuristics over project-authored fixtures. Component banners and applet names are synthetic; third-party software and CVE implementations are not bundled. A version match is not proof of applicability or exploitability.

# Firmware analysis report: samples/sample-forge-hardened

*Generated 2026-12-31T11:46:18.473776+00:00 by defile 2.8.0+defile.2*

## Executive summary

- Binaries analyzed: **4**
- Findings: **28** (critical 0, high 3, medium 19, low 5)
- Known CVEs correlated: CVE-2026-157324, CVE-2026-38753, CVE-2026-38754, CVE-2026-38755

## Binaries

| Path | Arch | Bits | Endian | NX | Canary | RELRO | PIE | Stripped |
|------|------|------|--------|----|--------|-------|-----|----------|
| `samples/sample-forge-hardened/bin/busybox` | aarch64 | 64 | little | yes | yes | full | yes | **no** |
| `samples/sample-forge-hardened/usr/sbin/dropbear` | aarch64 | 64 | little | yes | yes | full | yes | **no** |
| `samples/sample-forge-hardened/usr/sbin/field-agent` | aarch64 | 64 | little | yes | yes | full | yes | **no** |
| `samples/sample-forge-hardened/usr/sbin/lighttpd` | aarch64 | 64 | little | yes | yes | full | yes | **no** |

## Findings

### 1. [HIGH] passwd: standalone binary shadows busybox applet

- **Class:** suspected_backdoor  
- **Confidence:** 65%  
- **Component:** `/etc/passwd`  
- **Rule:** `non-busybox-command`  
- **Finding ID:** `819b4f1c59b8163f` (triage: new)  

/etc/passwd is a standalone file implementing 'passwd', a command busybox (present in this firmware) conventionally provides via symlink. This deviates from the expected pattern for a security-sensitive command and may indicate a planted replacement (backdoor) rather than a legitimate separately-built utility.

Evidence — `samples/sample-forge-hardened/etc/passwd` @ `(module)`:

**Remediation:** Verify /etc/passwd's provenance and behavior; if unintended, remove it and restore the busybox symlink.

### 2. [HIGH] dropbear: standalone binary shadows busybox applet

- **Class:** suspected_backdoor  
- **Confidence:** 65%  
- **Component:** `/etc/config/dropbear`  
- **Rule:** `non-busybox-command`  
- **Finding ID:** `3555a30aaa06a1aa` (triage: new)  

/etc/config/dropbear is a standalone file implementing 'dropbear', a command busybox (present in this firmware) conventionally provides via symlink. This deviates from the expected pattern for a security-sensitive command and may indicate a planted replacement (backdoor) rather than a legitimate separately-built utility.

Evidence — `samples/sample-forge-hardened/etc/config/dropbear` @ `(module)`:

**Remediation:** Verify /etc/config/dropbear's provenance and behavior; if unintended, remove it and restore the busybox symlink.

### 3. [HIGH] dropbear: standalone binary shadows busybox applet

- **Class:** suspected_backdoor  
- **Confidence:** 65%  
- **Component:** `/usr/sbin/dropbear`  
- **Rule:** `non-busybox-command`  
- **Finding ID:** `140cbea1477f3ac2` (triage: new)  

/usr/sbin/dropbear is a standalone ELF binary implementing 'dropbear', a command busybox (present in this firmware) conventionally provides via symlink. This deviates from the expected pattern for a security-sensitive command and may indicate a planted replacement (backdoor) rather than a legitimate separately-built utility.

Evidence — `samples/sample-forge-hardened/usr/sbin/dropbear` @ `(module)`:

**Remediation:** Verify /usr/sbin/dropbear's provenance and behavior; if unintended, remove it and restore the busybox symlink.

### 4. [MEDIUM] busybox 1.38.0: CVE-2026-157324

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `b10e425d40261efb` (triage: new)  
- **CVE:** CVE-2026-157324  

CGI proxy-environment injection in BusyBox httpd; review whether CGI invokes outbound HTTP clients.

Evidence — `samples/sample-forge-hardened/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 5. [MEDIUM] busybox 1.38.0: CVE-2026-38754

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `db91c8efc71ee81c` (triage: new)  
- **CVE:** CVE-2026-38754  

BusyBox ash word-splitting heap overflow; review untrusted shell-script handling.

Evidence — `samples/sample-forge-hardened/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 6. [MEDIUM] busybox 1.38.0: CVE-2026-38753

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `0f0f64e341a714f6` (triage: new)  
- **CVE:** CVE-2026-38753  

BusyBox awk substitution use-after-free with crafted AWK input.

Evidence — `samples/sample-forge-hardened/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 7. [MEDIUM] Untrusted input from getenv() may reach printf()

- **Class:** format_string  
- **Confidence:** 50%  
- **Component:** `samples/sample-forge-hardened/bin/busybox`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `85da382b1079f769` (triage: new)  

In review_request_path, data from source getenv() can reach sink printf() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-forge-hardened/bin/busybox` @ `review_request_path` `0xa30`:

```
getenv -> review_request_path -> normalize_profile -> format_event -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 8. [MEDIUM] Untrusted input from getenv() may reach printf()

- **Class:** format_string  
- **Confidence:** 50%  
- **Component:** `samples/sample-forge-hardened/usr/sbin/dropbear`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `5ec9ff596c08e6aa` (triage: new)  

In review_request_path, data from source getenv() can reach sink printf() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-forge-hardened/usr/sbin/dropbear` @ `review_request_path` `0xa30`:

```
getenv -> review_request_path -> normalize_profile -> format_event -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 9. [MEDIUM] Untrusted input from getenv() may reach printf()

- **Class:** format_string  
- **Confidence:** 50%  
- **Component:** `samples/sample-forge-hardened/usr/sbin/field-agent`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `139aa1ddd5757e48` (triage: new)  

In review_request_path, data from source getenv() can reach sink printf() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-forge-hardened/usr/sbin/field-agent` @ `review_request_path` `0xa30`:

```
getenv -> review_request_path -> normalize_profile -> format_event -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 10. [MEDIUM] Untrusted input from getenv() may reach printf()

- **Class:** format_string  
- **Confidence:** 50%  
- **Component:** `samples/sample-forge-hardened/usr/sbin/lighttpd`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `d53127957e8107eb` (triage: new)  

In review_request_path, data from source getenv() can reach sink printf() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-forge-hardened/usr/sbin/lighttpd` @ `review_request_path` `0xa30`:

```
getenv -> review_request_path -> normalize_profile -> format_event -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 11. [MEDIUM] Cross-binary: getenv() in busybox may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-hardened/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `7b3f917f93c173e3` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-hardened/bin/busybox` @ `review_request_path` `0xa30`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> format_event @ dropbear (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 12. [MEDIUM] Cross-binary: getenv() in busybox may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-hardened/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `c6b0d097af3b7446` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-hardened/bin/busybox` @ `review_request_path` `0xa30`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> format_event @ field-agent (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 13. [MEDIUM] Cross-binary: getenv() in busybox may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-hardened/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `2d7a3f7448f37263` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-hardened/bin/busybox` @ `review_request_path` `0xa30`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> format_event @ lighttpd (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 14. [MEDIUM] Cross-binary: getenv() in dropbear may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-hardened/usr/sbin/dropbear`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `75bc4a5f02b8cad6` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-hardened/usr/sbin/dropbear` @ `review_request_path` `0xa30`:

```
getenv() -> review_request_path @ dropbear -> normalize_profile @ dropbear -> format_event @ busybox (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 15. [MEDIUM] Cross-binary: getenv() in dropbear may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-hardened/usr/sbin/dropbear`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `06800619d70de8e1` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-hardened/usr/sbin/dropbear` @ `review_request_path` `0xa30`:

```
getenv() -> review_request_path @ dropbear -> normalize_profile @ dropbear -> format_event @ field-agent (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 16. [MEDIUM] Cross-binary: getenv() in dropbear may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-hardened/usr/sbin/dropbear`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `d5106129fb5b47f1` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-hardened/usr/sbin/dropbear` @ `review_request_path` `0xa30`:

```
getenv() -> review_request_path @ dropbear -> normalize_profile @ dropbear -> format_event @ lighttpd (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 17. [MEDIUM] Cross-binary: getenv() in field-agent may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-hardened/usr/sbin/field-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `890614964d335a83` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-hardened/usr/sbin/field-agent` @ `review_request_path` `0xa30`:

```
getenv() -> review_request_path @ field-agent -> normalize_profile @ field-agent -> format_event @ busybox (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 18. [MEDIUM] Cross-binary: getenv() in field-agent may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-hardened/usr/sbin/field-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `01f0c760a906ad50` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-hardened/usr/sbin/field-agent` @ `review_request_path` `0xa30`:

```
getenv() -> review_request_path @ field-agent -> normalize_profile @ field-agent -> format_event @ dropbear (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 19. [MEDIUM] Cross-binary: getenv() in field-agent may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-hardened/usr/sbin/field-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `d3dd202c9533f3aa` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-hardened/usr/sbin/field-agent` @ `review_request_path` `0xa30`:

```
getenv() -> review_request_path @ field-agent -> normalize_profile @ field-agent -> format_event @ lighttpd (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 20. [MEDIUM] Cross-binary: getenv() in lighttpd may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-hardened/usr/sbin/lighttpd`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `c92b723a3af4646f` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-hardened/usr/sbin/lighttpd` @ `review_request_path` `0xa30`:

```
getenv() -> review_request_path @ lighttpd -> normalize_profile @ lighttpd -> format_event @ busybox (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 21. [MEDIUM] Cross-binary: getenv() in lighttpd may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-hardened/usr/sbin/lighttpd`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `60e62ff68280e43f` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-hardened/usr/sbin/lighttpd` @ `review_request_path` `0xa30`:

```
getenv() -> review_request_path @ lighttpd -> normalize_profile @ lighttpd -> format_event @ dropbear (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 22. [MEDIUM] Cross-binary: getenv() in lighttpd may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-hardened/usr/sbin/lighttpd`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `8e6154908b80caaa` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-hardened/usr/sbin/lighttpd` @ `review_request_path` `0xa30`:

```
getenv() -> review_request_path @ lighttpd -> normalize_profile @ lighttpd -> format_event @ field-agent (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 23. [LOW] Call to unsafe function printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-forge-hardened/bin/busybox`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `97a6c5918c09b493` (triage: new)  

printf: format-string risk if arg is attacker-controlled.

Evidence — `samples/sample-forge-hardened/bin/busybox` @ `format_event` `0x9f8`:

```asm
bl #0x7f0  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 24. [LOW] Call to unsafe function printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-forge-hardened/usr/sbin/dropbear`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `558ce735f66bd58a` (triage: new)  

printf: format-string risk if arg is attacker-controlled.

Evidence — `samples/sample-forge-hardened/usr/sbin/dropbear` @ `format_event` `0x9f8`:

```asm
bl #0x7f0  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 25. [LOW] Call to unsafe function printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-forge-hardened/usr/sbin/field-agent`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `29ec3564fa4a2bec` (triage: new)  

printf: format-string risk if arg is attacker-controlled.

Evidence — `samples/sample-forge-hardened/usr/sbin/field-agent` @ `format_event` `0x9f8`:

```asm
bl #0x7f0  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 26. [LOW] Call to unsafe function printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-forge-hardened/usr/sbin/lighttpd`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `e8fc0e0a2365d438` (triage: new)  

printf: format-string risk if arg is attacker-controlled.

Evidence — `samples/sample-forge-hardened/usr/sbin/lighttpd` @ `format_event` `0x9f8`:

```asm
bl #0x7f0  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 27. [LOW] busybox 1.38.0: CVE-2026-38755

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `f46c1edccc6e4aed` (triage: new)  
- **CVE:** CVE-2026-38755  

BusyBox ash command-evaluation memory corruption with crafted shell input.

Evidence — `samples/sample-forge-hardened/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 28. [INFO] Startup/service script: S20management

- **Class:** init_script  
- **Confidence:** 60%  
- **Component:** `/etc/init.d/S20management`  
- **Rule:** `fs-hardening`  
- **Finding ID:** `1a1a71e0f9616497` (triage: new)  

/etc/init.d/S20management runs at boot/service start; review the services it launches as part of the attack surface.

Evidence — `samples/sample-forge-hardened/etc/init.d/S20management` @ `(module)`:

```asm
-rwxr-xr-x
```

**Remediation:** Disable unnecessary services.
