> Recorded engine heuristics over project-authored fixtures. Component banners and applet names are synthetic; third-party software and CVE implementations are not bundled. A version match is not proof of applicability or exploitability.

# Firmware analysis report: samples/sample-atlas-fleet

*Generated 2026-12-31T11:46:26.222044+00:00 by defile 2.8.0+defile.2*

## Executive summary

- Binaries analyzed: **6**
- Findings: **60** (critical 0, high 28, medium 22, low 7)
- Known CVEs correlated: CVE-2026-157324, CVE-2026-38753, CVE-2026-38754, CVE-2026-38755

## Binaries

| Path | Arch | Bits | Endian | NX | Canary | RELRO | PIE | Stripped |
|------|------|------|--------|----|--------|-------|-----|----------|
| `samples/sample-atlas-fleet/bin/busybox` | x86_64 | 64 | little | yes | **no** | partial | **no** | **no** |
| `samples/sample-atlas-fleet/opt/mips/usr/sbin/router-agent` | mips | 32 | little | yes | **no** | none | yes | **no** |
| `samples/sample-atlas-fleet/opt/arm/usr/sbin/camera-agent` | arm | 32 | little | yes | **no** | partial | **no** | **no** |
| `samples/sample-atlas-fleet/opt/arm64/usr/sbin/gateway-agent` | aarch64 | 64 | little | yes | **no** | partial | **no** | **no** |
| `samples/sample-atlas-fleet/opt/thumb/usr/sbin/sensor-agent` | arm | 32 | little | yes | **no** | partial | **no** | **no** |
| `samples/sample-atlas-fleet/opt/mipsbe/usr/sbin/recovery-agent` | mips | 32 | big | yes | **no** | none | yes | **no** |

## Findings

### 1. [HIGH] World-readable shadow

- **Class:** weak_permissions  
- **Confidence:** 85%  
- **Component:** `/etc/shadow`  
- **Rule:** `fs-hardening`  
- **Finding ID:** `f5f3eeff4675927f` (triage: new)  

/etc/shadow contains password hashes and is world-readable.

Evidence — `samples/sample-atlas-fleet/etc/shadow` @ `(module)`:

```asm
-rw-r--r--
```

**Remediation:** chmod 600 (root-only).

### 2. [HIGH] Call to unsafe function strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-atlas-fleet/bin/busybox`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `7cd4e70ce378814a` (triage: new)  

strcpy: unbounded copy into fixed buffer.

Evidence — `samples/sample-atlas-fleet/bin/busybox` @ `copy_profile` `0x4011bd`:

```asm
call 0x401080  <strcpy>
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 3. [HIGH] Call to unsafe function strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-atlas-fleet/opt/arm/usr/sbin/camera-agent`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `c3d7fa2025120ee9` (triage: new)  

strcpy: unbounded copy into fixed buffer.

Evidence — `samples/sample-atlas-fleet/opt/arm/usr/sbin/camera-agent` @ `copy_profile` `0x104b4`:

```asm
bl #0x1038c  <strcpy>
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 4. [HIGH] Call to unsafe function strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-atlas-fleet/opt/arm64/usr/sbin/gateway-agent`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `2d4976e8491fdc8e` (triage: new)  

strcpy: unbounded copy into fixed buffer.

Evidence — `samples/sample-atlas-fleet/opt/arm64/usr/sbin/gateway-agent` @ `copy_profile` `0x400780`:

```asm
bl #0x400610  <strcpy>
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 5. [HIGH] Call to unsafe function strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-atlas-fleet/opt/thumb/usr/sbin/sensor-agent`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `3a37971e8b68b80c` (triage: new)  

strcpy: unbounded copy into fixed buffer.

Evidence — `samples/sample-atlas-fleet/opt/thumb/usr/sbin/sensor-agent` @ `copy_profile` `0x104a8`:

```asm
blx #0x1038c  <strcpy>
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 6. [HIGH] eval on dynamic data

- **Class:** command_injection  
- **Confidence:** 70%  
- **Component:** `samples/sample-atlas-fleet/www/cgi-bin/diagnostics.cgi`  
- **Rule:** `script-cmd-injection`  
- **Finding ID:** `52c63b56dc49f44a` (triage: new)  

eval re-parses and executes a constructed string; if any part is attacker-influenced this is command injection.

Evidence — `samples/sample-atlas-fleet/www/cgi-bin/diagnostics.cgi` @ `line 5`:

```asm
eval "$query"
```

**Remediation:** Validate/allowlist inputs; avoid eval and shell interpolation; quote variables; use fixed argument vectors.

### 7. [HIGH] PHP command execution on dynamic data

- **Class:** command_injection  
- **Confidence:** 70%  
- **Component:** `samples/sample-atlas-fleet/www/status.php`  
- **Rule:** `script-cmd-injection:php`  
- **Finding ID:** `b48052a1d0cd70de` (triage: new)  

Untrusted/dynamic data reaches a PHP shell-exec sink; shell metacharacters in the input yield command injection.

Evidence — `samples/sample-atlas-fleet/www/status.php` @ `line 5`:

```asm
system($query);
```

**Remediation:** Validate/allowlist inputs; avoid eval and shell interpolation; use parameterized/argument-vector APIs; for includes use a fixed allowlist of paths.

### 8. [HIGH] Python os.system/os.popen on dynamic data

- **Class:** command_injection  
- **Confidence:** 70%  
- **Component:** `samples/sample-atlas-fleet/usr/lib/maintenance.py`  
- **Rule:** `script-cmd-injection:python`  
- **Finding ID:** `e87edbf81fbd2f1e` (triage: new)  

Dynamic data passed to os.system/os.popen runs through the shell.

Evidence — `samples/sample-atlas-fleet/usr/lib/maintenance.py` @ `line 5`:

```asm
os.system(command)
```

**Remediation:** Validate/allowlist inputs; avoid eval and shell interpolation; use parameterized/argument-vector APIs; for includes use a fixed allowlist of paths.

### 9. [HIGH] passwd: standalone binary shadows busybox applet

- **Class:** suspected_backdoor  
- **Confidence:** 65%  
- **Component:** `/etc/passwd`  
- **Rule:** `non-busybox-command`  
- **Finding ID:** `13ccf51461b17e46` (triage: new)  

/etc/passwd is a standalone file implementing 'passwd', a command busybox (present in this firmware) conventionally provides via symlink. This deviates from the expected pattern for a security-sensitive command and may indicate a planted replacement (backdoor) rather than a legitimate separately-built utility.

Evidence — `samples/sample-atlas-fleet/etc/passwd` @ `(module)`:

**Remediation:** Verify /etc/passwd's provenance and behavior; if unintended, remove it and restore the busybox symlink.

### 10. [HIGH] dropbear: standalone binary shadows busybox applet

- **Class:** suspected_backdoor  
- **Confidence:** 65%  
- **Component:** `/etc/config/dropbear`  
- **Rule:** `non-busybox-command`  
- **Finding ID:** `34c54cedb30b19d1` (triage: new)  

/etc/config/dropbear is a standalone file implementing 'dropbear', a command busybox (present in this firmware) conventionally provides via symlink. This deviates from the expected pattern for a security-sensitive command and may indicate a planted replacement (backdoor) rather than a legitimate separately-built utility.

Evidence — `samples/sample-atlas-fleet/etc/config/dropbear` @ `(module)`:

**Remediation:** Verify /etc/config/dropbear's provenance and behavior; if unintended, remove it and restore the busybox symlink.

### 11. [HIGH] Hardcoded credential (admin_password)

- **Class:** hardcoded_credential  
- **Confidence:** 60%  
- **Component:** `samples/sample-atlas-fleet/etc/config/management.conf`  
- **Rule:** `embedded-secret`  
- **Finding ID:** `34a2769ba753ed64` (triage: new)  

Assignment of admin_password to a literal value.

Evidence — `samples/sample-atlas-fleet/etc/config/management.conf` @ `(module)`:

```asm
admin_password=DEM…RD (len 29)
```

**Remediation:** Do not ship literal credentials; load from provisioned secure storage.

### 12. [HIGH] Telnet service enabled in config

- **Class:** insecure_service_enabled  
- **Confidence:** 60%  
- **Component:** `/etc/config/device.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `d7f482c599084b89` (triage: new)  

/etc/config/device.conf: Telnet service enabled in config -- `telnet_enable=1`

Evidence — `samples/sample-atlas-fleet/etc/config/device.conf` @ `(module)`:

```asm
telnet_enable=1
```

**Remediation:** Disable telnet; use SSH with key auth or a local-only management interface instead.

### 13. [HIGH] Untrusted input from getenv() may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 50%  
- **Component:** `samples/sample-atlas-fleet/bin/busybox`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `7b204329c6966b70` (triage: new)  

In review_request_path, data from source getenv() can reach sink strcpy() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-atlas-fleet/bin/busybox` @ `review_request_path` `0x401220`:

```
getenv -> review_request_path -> normalize_profile -> copy_profile -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 14. [HIGH] Untrusted input from getenv() may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 50%  
- **Component:** `samples/sample-atlas-fleet/opt/arm/usr/sbin/camera-agent`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `3038542cfa2fe767` (triage: new)  

In review_request_path, data from source getenv() can reach sink strcpy() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-atlas-fleet/opt/arm/usr/sbin/camera-agent` @ `review_request_path` `0x10520`:

```
getenv -> review_request_path -> normalize_profile -> copy_profile -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 15. [HIGH] Untrusted input from getenv() may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 50%  
- **Component:** `samples/sample-atlas-fleet/opt/arm64/usr/sbin/gateway-agent`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `b9fb0a161fb7cbb4` (triage: new)  

In review_request_path, data from source getenv() can reach sink strcpy() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-atlas-fleet/opt/arm64/usr/sbin/gateway-agent` @ `review_request_path` `0x4007e0`:

```
getenv -> review_request_path -> normalize_profile -> copy_profile -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 16. [HIGH] Untrusted input from getenv() may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 50%  
- **Component:** `samples/sample-atlas-fleet/opt/thumb/usr/sbin/sensor-agent`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `43658eb2857e679e` (triage: new)  

In review_request_path, data from source getenv() can reach sink strcpy() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-atlas-fleet/opt/thumb/usr/sbin/sensor-agent` @ `review_request_path` `0x104f0`:

```
getenv -> review_request_path -> normalize_profile -> copy_profile -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 17. [HIGH] Cross-binary: getenv() in busybox may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-atlas-fleet/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `457f07943906f861` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-atlas-fleet/bin/busybox` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> copy_profile @ camera-agent (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 18. [HIGH] Cross-binary: getenv() in busybox may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-atlas-fleet/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `f0d6767d73942a80` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-atlas-fleet/bin/busybox` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> copy_profile @ gateway-agent (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 19. [HIGH] Cross-binary: getenv() in busybox may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-atlas-fleet/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `aa3cea79111790e6` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-atlas-fleet/bin/busybox` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> copy_profile @ sensor-agent (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 20. [HIGH] Cross-binary: getenv() in camera-agent may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-atlas-fleet/opt/arm/usr/sbin/camera-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `71fa3948e9d8ec4e` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-atlas-fleet/opt/arm/usr/sbin/camera-agent` @ `review_request_path` `0x10520`:

```
getenv() -> review_request_path @ camera-agent -> normalize_profile @ camera-agent -> copy_profile @ busybox (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 21. [HIGH] Cross-binary: getenv() in camera-agent may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-atlas-fleet/opt/arm/usr/sbin/camera-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `622d13353c742e96` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-atlas-fleet/opt/arm/usr/sbin/camera-agent` @ `review_request_path` `0x10520`:

```
getenv() -> review_request_path @ camera-agent -> normalize_profile @ camera-agent -> copy_profile @ gateway-agent (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 22. [HIGH] Cross-binary: getenv() in camera-agent may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-atlas-fleet/opt/arm/usr/sbin/camera-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `3da4eb12f6a6fab6` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-atlas-fleet/opt/arm/usr/sbin/camera-agent` @ `review_request_path` `0x10520`:

```
getenv() -> review_request_path @ camera-agent -> normalize_profile @ camera-agent -> copy_profile @ sensor-agent (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 23. [HIGH] Cross-binary: getenv() in gateway-agent may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-atlas-fleet/opt/arm64/usr/sbin/gateway-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `807ed3614db51c7b` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-atlas-fleet/opt/arm64/usr/sbin/gateway-agent` @ `review_request_path` `0x4007e0`:

```
getenv() -> review_request_path @ gateway-agent -> normalize_profile @ gateway-agent -> copy_profile @ busybox (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 24. [HIGH] Cross-binary: getenv() in gateway-agent may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-atlas-fleet/opt/arm64/usr/sbin/gateway-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `8b9aafcf3fc1a039` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-atlas-fleet/opt/arm64/usr/sbin/gateway-agent` @ `review_request_path` `0x4007e0`:

```
getenv() -> review_request_path @ gateway-agent -> normalize_profile @ gateway-agent -> copy_profile @ camera-agent (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 25. [HIGH] Cross-binary: getenv() in gateway-agent may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-atlas-fleet/opt/arm64/usr/sbin/gateway-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `82c7be4860ae5aa4` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-atlas-fleet/opt/arm64/usr/sbin/gateway-agent` @ `review_request_path` `0x4007e0`:

```
getenv() -> review_request_path @ gateway-agent -> normalize_profile @ gateway-agent -> copy_profile @ sensor-agent (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 26. [HIGH] Cross-binary: getenv() in sensor-agent may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-atlas-fleet/opt/thumb/usr/sbin/sensor-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `33fcede6df4fe6c7` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-atlas-fleet/opt/thumb/usr/sbin/sensor-agent` @ `review_request_path` `0x104f0`:

```
getenv() -> review_request_path @ sensor-agent -> normalize_profile @ sensor-agent -> copy_profile @ busybox (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 27. [HIGH] Cross-binary: getenv() in sensor-agent may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-atlas-fleet/opt/thumb/usr/sbin/sensor-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `42c5fa6b49cf7528` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-atlas-fleet/opt/thumb/usr/sbin/sensor-agent` @ `review_request_path` `0x104f0`:

```
getenv() -> review_request_path @ sensor-agent -> normalize_profile @ sensor-agent -> copy_profile @ camera-agent (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 28. [HIGH] Cross-binary: getenv() in sensor-agent may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-atlas-fleet/opt/thumb/usr/sbin/sensor-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `e07310a9623c42c4` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-atlas-fleet/opt/thumb/usr/sbin/sensor-agent` @ `review_request_path` `0x104f0`:

```
getenv() -> review_request_path @ sensor-agent -> normalize_profile @ sensor-agent -> copy_profile @ gateway-agent (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 29. [MEDIUM] busybox 1.38.0: CVE-2026-157324

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `fe49084c6ee7f91c` (triage: new)  
- **CVE:** CVE-2026-157324  

CGI proxy-environment injection in BusyBox httpd; review whether CGI invokes outbound HTTP clients.

Evidence — `samples/sample-atlas-fleet/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 30. [MEDIUM] busybox 1.38.0: CVE-2026-38754

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `db20e62b1a6c5d78` (triage: new)  
- **CVE:** CVE-2026-38754  

BusyBox ash word-splitting heap overflow; review untrusted shell-script handling.

Evidence — `samples/sample-atlas-fleet/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 31. [MEDIUM] busybox 1.38.0: CVE-2026-38753

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `58d4fbf7afa47fdc` (triage: new)  
- **CVE:** CVE-2026-38753  

BusyBox awk substitution use-after-free with crafted AWK input.

Evidence — `samples/sample-atlas-fleet/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 32. [MEDIUM] Untrusted input from getenv() may reach printf()

- **Class:** format_string  
- **Confidence:** 50%  
- **Component:** `samples/sample-atlas-fleet/bin/busybox`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `295fa94fc6e4ea95` (triage: new)  

In review_request_path, data from source getenv() can reach sink printf() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-atlas-fleet/bin/busybox` @ `review_request_path` `0x401220`:

```
getenv -> review_request_path -> normalize_profile -> format_event -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 33. [MEDIUM] Untrusted input from getenv() may reach printf()

- **Class:** format_string  
- **Confidence:** 50%  
- **Component:** `samples/sample-atlas-fleet/opt/arm/usr/sbin/camera-agent`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `79fb3dc9f92e5d3a` (triage: new)  

In review_request_path, data from source getenv() can reach sink printf() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-atlas-fleet/opt/arm/usr/sbin/camera-agent` @ `review_request_path` `0x10520`:

```
getenv -> review_request_path -> normalize_profile -> format_event -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 34. [MEDIUM] Untrusted input from getenv() may reach printf()

- **Class:** format_string  
- **Confidence:** 50%  
- **Component:** `samples/sample-atlas-fleet/opt/arm64/usr/sbin/gateway-agent`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `dd425512c0d842f0` (triage: new)  

In review_request_path, data from source getenv() can reach sink printf() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-atlas-fleet/opt/arm64/usr/sbin/gateway-agent` @ `review_request_path` `0x4007e0`:

```
getenv -> review_request_path -> normalize_profile -> format_event -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 35. [MEDIUM] Untrusted input from getenv() may reach printf()

- **Class:** format_string  
- **Confidence:** 50%  
- **Component:** `samples/sample-atlas-fleet/opt/thumb/usr/sbin/sensor-agent`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `1b13a46a8f7267d0` (triage: new)  

In review_request_path, data from source getenv() can reach sink printf() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-atlas-fleet/opt/thumb/usr/sbin/sensor-agent` @ `review_request_path` `0x104f0`:

```
getenv -> review_request_path -> normalize_profile -> format_event -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 36. [MEDIUM] Cross-binary: getenv() in busybox may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-atlas-fleet/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `ffd68666dadf37e4` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-atlas-fleet/bin/busybox` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> format_event @ camera-agent (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 37. [MEDIUM] Cross-binary: getenv() in busybox may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-atlas-fleet/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `86db527fe0118137` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-atlas-fleet/bin/busybox` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> format_event @ gateway-agent (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 38. [MEDIUM] Cross-binary: getenv() in busybox may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-atlas-fleet/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `a6755dc823241603` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-atlas-fleet/bin/busybox` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> format_event @ sensor-agent (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 39. [MEDIUM] Cross-binary: getenv() in camera-agent may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-atlas-fleet/opt/arm/usr/sbin/camera-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `3110fa3af48cd077` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-atlas-fleet/opt/arm/usr/sbin/camera-agent` @ `review_request_path` `0x10520`:

```
getenv() -> review_request_path @ camera-agent -> normalize_profile @ camera-agent -> format_event @ busybox (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 40. [MEDIUM] Cross-binary: getenv() in camera-agent may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-atlas-fleet/opt/arm/usr/sbin/camera-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `5cdb42e3ee1a09b2` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-atlas-fleet/opt/arm/usr/sbin/camera-agent` @ `review_request_path` `0x10520`:

```
getenv() -> review_request_path @ camera-agent -> normalize_profile @ camera-agent -> format_event @ gateway-agent (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 41. [MEDIUM] Cross-binary: getenv() in camera-agent may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-atlas-fleet/opt/arm/usr/sbin/camera-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `a065242df15202dd` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-atlas-fleet/opt/arm/usr/sbin/camera-agent` @ `review_request_path` `0x10520`:

```
getenv() -> review_request_path @ camera-agent -> normalize_profile @ camera-agent -> format_event @ sensor-agent (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 42. [MEDIUM] Cross-binary: getenv() in gateway-agent may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-atlas-fleet/opt/arm64/usr/sbin/gateway-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `2245249ecf3e72fa` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-atlas-fleet/opt/arm64/usr/sbin/gateway-agent` @ `review_request_path` `0x4007e0`:

```
getenv() -> review_request_path @ gateway-agent -> normalize_profile @ gateway-agent -> format_event @ busybox (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 43. [MEDIUM] Cross-binary: getenv() in gateway-agent may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-atlas-fleet/opt/arm64/usr/sbin/gateway-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `d68c65f88130b56d` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-atlas-fleet/opt/arm64/usr/sbin/gateway-agent` @ `review_request_path` `0x4007e0`:

```
getenv() -> review_request_path @ gateway-agent -> normalize_profile @ gateway-agent -> format_event @ camera-agent (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 44. [MEDIUM] Cross-binary: getenv() in gateway-agent may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-atlas-fleet/opt/arm64/usr/sbin/gateway-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `28a4a7362ebc93a8` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-atlas-fleet/opt/arm64/usr/sbin/gateway-agent` @ `review_request_path` `0x4007e0`:

```
getenv() -> review_request_path @ gateway-agent -> normalize_profile @ gateway-agent -> format_event @ sensor-agent (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 45. [MEDIUM] Cross-binary: getenv() in sensor-agent may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-atlas-fleet/opt/thumb/usr/sbin/sensor-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `b0f4344aca68a05f` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-atlas-fleet/opt/thumb/usr/sbin/sensor-agent` @ `review_request_path` `0x104f0`:

```
getenv() -> review_request_path @ sensor-agent -> normalize_profile @ sensor-agent -> format_event @ busybox (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 46. [MEDIUM] Cross-binary: getenv() in sensor-agent may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-atlas-fleet/opt/thumb/usr/sbin/sensor-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `6b386bdb2e18eafa` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-atlas-fleet/opt/thumb/usr/sbin/sensor-agent` @ `review_request_path` `0x104f0`:

```
getenv() -> review_request_path @ sensor-agent -> normalize_profile @ sensor-agent -> format_event @ camera-agent (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 47. [MEDIUM] Cross-binary: getenv() in sensor-agent may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-atlas-fleet/opt/thumb/usr/sbin/sensor-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `492f42421fcfa4c5` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-atlas-fleet/opt/thumb/usr/sbin/sensor-agent` @ `review_request_path` `0x104f0`:

```
getenv() -> review_request_path @ sensor-agent -> normalize_profile @ sensor-agent -> format_event @ gateway-agent (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 48. [MEDIUM] Imports unsafe function strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 40%  
- **Component:** `samples/sample-atlas-fleet/opt/mips/usr/sbin/router-agent`  
- **Rule:** `unsafe-api:import`  
- **Finding ID:** `c4acd4555074cd45` (triage: new)  

strcpy is imported (unbounded copy into fixed buffer); call sites not resolved on this arch.

Evidence — `samples/sample-atlas-fleet/opt/mips/usr/sbin/router-agent` @ `(module)`:

```asm
imports strcpy
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 49. [MEDIUM] Imports unsafe function strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 40%  
- **Component:** `samples/sample-atlas-fleet/opt/mipsbe/usr/sbin/recovery-agent`  
- **Rule:** `unsafe-api:import`  
- **Finding ID:** `31279f7c5da270ff` (triage: new)  

strcpy is imported (unbounded copy into fixed buffer); call sites not resolved on this arch.

Evidence — `samples/sample-atlas-fleet/opt/mipsbe/usr/sbin/recovery-agent` @ `(module)`:

```asm
imports strcpy
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 50. [MEDIUM] WPS enabled in config

- **Class:** weak_wifi_config  
- **Confidence:** 40%  
- **Component:** `/etc/config/device.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `d4288ce86f9a3978` (triage: new)  

/etc/config/device.conf: WPS enabled in config -- `wps_enable=1`

Evidence — `samples/sample-atlas-fleet/etc/config/device.conf` @ `(module)`:

```asm
wps_enable=1
```

**Remediation:** Disable WPS; its PIN mechanism is brute-forceable and a common Wi-Fi compromise vector.

### 51. [LOW] Call to unsafe function printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-atlas-fleet/bin/busybox`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `d970ec36f24249b1` (triage: new)  

printf: format-string risk if arg is attacker-controlled.

Evidence — `samples/sample-atlas-fleet/bin/busybox` @ `format_event` `0x4011ed`:

```asm
call 0x4010a0  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 52. [LOW] Call to unsafe function printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-atlas-fleet/opt/arm/usr/sbin/camera-agent`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `def3284afa5aeef0` (triage: new)  

printf: format-string risk if arg is attacker-controlled.

Evidence — `samples/sample-atlas-fleet/opt/arm/usr/sbin/camera-agent` @ `format_event` `0x104e4`:

```asm
bl #0x10380  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 53. [LOW] Call to unsafe function printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-atlas-fleet/opt/arm64/usr/sbin/gateway-agent`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `26d305a1641ec350` (triage: new)  

printf: format-string risk if arg is attacker-controlled.

Evidence — `samples/sample-atlas-fleet/opt/arm64/usr/sbin/gateway-agent` @ `format_event` `0x4007a8`:

```asm
bl #0x400620  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 54. [LOW] Call to unsafe function printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-atlas-fleet/opt/thumb/usr/sbin/sensor-agent`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `295ed50157015427` (triage: new)  

printf: format-string risk if arg is attacker-controlled.

Evidence — `samples/sample-atlas-fleet/opt/thumb/usr/sbin/sensor-agent` @ `format_event` `0x104c8`:

```asm
blx #0x10380  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 55. [LOW] busybox 1.38.0: CVE-2026-38755

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `c87a1b4e865a6b9b` (triage: new)  
- **CVE:** CVE-2026-38755  

BusyBox ash command-evaluation memory corruption with crafted shell input.

Evidence — `samples/sample-atlas-fleet/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 56. [LOW] Debug/verbose mode enabled in config

- **Class:** debug_mode_enabled  
- **Confidence:** 40%  
- **Component:** `/etc/config/device.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `5a3b4873916984d4` (triage: new)  

/etc/config/device.conf: Debug/verbose mode enabled in config -- `debug_enable=1`

Evidence — `samples/sample-atlas-fleet/etc/config/device.conf` @ `(module)`:

```asm
debug_enable=1
```

**Remediation:** Disable debug logging in production builds; it can leak internal state and credentials.

### 57. [LOW] UPnP enabled in config

- **Class:** expanded_attack_surface  
- **Confidence:** 35%  
- **Component:** `/etc/config/device.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `011c2450e01f2913` (triage: new)  

/etc/config/device.conf: UPnP enabled in config -- `upnp_enable=1`

Evidence — `samples/sample-atlas-fleet/etc/config/device.conf` @ `(module)`:

```asm
upnp_enable=1
```

**Remediation:** Disable UPnP unless required; it lets LAN devices open arbitrary ports on the WAN side.

### 58. [INFO] Startup/service script: S20management

- **Class:** init_script  
- **Confidence:** 60%  
- **Component:** `/etc/init.d/S20management`  
- **Rule:** `fs-hardening`  
- **Finding ID:** `acb785a7c4b31762` (triage: new)  

/etc/init.d/S20management runs at boot/service start; review the services it launches as part of the attack surface.

Evidence — `samples/sample-atlas-fleet/etc/init.d/S20management` @ `(module)`:

```asm
-rwxr-xr-x
```

**Remediation:** Disable unnecessary services.

### 59. [INFO] Imports unsafe function printf()

- **Class:** format_string  
- **Confidence:** 40%  
- **Component:** `samples/sample-atlas-fleet/opt/mips/usr/sbin/router-agent`  
- **Rule:** `unsafe-api:import`  
- **Finding ID:** `3285b8a2617846dc` (triage: new)  

printf is imported (format-string risk if arg is attacker-controlled); call sites not resolved on this arch.

Evidence — `samples/sample-atlas-fleet/opt/mips/usr/sbin/router-agent` @ `(module)`:

```asm
imports printf
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 60. [INFO] Imports unsafe function printf()

- **Class:** format_string  
- **Confidence:** 40%  
- **Component:** `samples/sample-atlas-fleet/opt/mipsbe/usr/sbin/recovery-agent`  
- **Rule:** `unsafe-api:import`  
- **Finding ID:** `eb542f4831ffad1d` (triage: new)  

printf is imported (format-string risk if arg is attacker-controlled); call sites not resolved on this arch.

Evidence — `samples/sample-atlas-fleet/opt/mipsbe/usr/sbin/recovery-agent` @ `(module)`:

```asm
imports printf
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.
