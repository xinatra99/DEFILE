> Recorded engine heuristics over project-authored fixtures. Component banners and applet names are synthetic; third-party software and CVE implementations are not bundled. A version match is not proof of applicability or exploitability.

# Firmware analysis report: samples/sample-relay-sensor

*Generated 2026-12-31T11:46:22.537782+00:00 by defile 2.8.0+defile.2*

## Executive summary

- Binaries analyzed: **3**
- Findings: **42** (critical 0, high 21, medium 13, low 7)
- Known CVEs correlated: CVE-2026-157324, CVE-2026-38753, CVE-2026-38754, CVE-2026-38755

## Binaries

| Path | Arch | Bits | Endian | NX | Canary | RELRO | PIE | Stripped |
|------|------|------|--------|----|--------|-------|-----|----------|
| `samples/sample-relay-sensor/bin/busybox` | arm | 32 | little | yes | **no** | partial | **no** | **no** |
| `samples/sample-relay-sensor/usr/sbin/dropbear` | arm | 32 | little | yes | **no** | partial | **no** | **no** |
| `samples/sample-relay-sensor/usr/sbin/telemetry-agent` | arm | 32 | little | yes | **no** | partial | **no** | **no** |

## Findings

### 1. [HIGH] World-readable shadow

- **Class:** weak_permissions  
- **Confidence:** 85%  
- **Component:** `/etc/shadow`  
- **Rule:** `fs-hardening`  
- **Finding ID:** `b8f32da9fd1d24e1` (triage: new)  

/etc/shadow contains password hashes and is world-readable.

Evidence — `samples/sample-relay-sensor/etc/shadow` @ `(module)`:

```asm
-rw-r--r--
```

**Remediation:** chmod 600 (root-only).

### 2. [HIGH] Call to unsafe function strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-relay-sensor/bin/busybox`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `1d673700cc769259` (triage: new)  

strcpy: unbounded copy into fixed buffer.

Evidence — `samples/sample-relay-sensor/bin/busybox` @ `copy_profile` `0x104a8`:

```asm
blx #0x1038c  <strcpy>
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 3. [HIGH] Call to unsafe function strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-relay-sensor/usr/sbin/dropbear`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `7df0eb6eaf5371c5` (triage: new)  

strcpy: unbounded copy into fixed buffer.

Evidence — `samples/sample-relay-sensor/usr/sbin/dropbear` @ `copy_profile` `0x104a8`:

```asm
blx #0x1038c  <strcpy>
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 4. [HIGH] Call to unsafe function strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-relay-sensor/usr/sbin/telemetry-agent`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `b40f87c3c996c1b1` (triage: new)  

strcpy: unbounded copy into fixed buffer.

Evidence — `samples/sample-relay-sensor/usr/sbin/telemetry-agent` @ `copy_profile` `0x104a8`:

```asm
blx #0x1038c  <strcpy>
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 5. [HIGH] eval on dynamic data

- **Class:** command_injection  
- **Confidence:** 70%  
- **Component:** `samples/sample-relay-sensor/www/cgi-bin/diagnostics.cgi`  
- **Rule:** `script-cmd-injection`  
- **Finding ID:** `9b9a085226703107` (triage: new)  

eval re-parses and executes a constructed string; if any part is attacker-influenced this is command injection.

Evidence — `samples/sample-relay-sensor/www/cgi-bin/diagnostics.cgi` @ `line 5`:

```asm
eval "$query"
```

**Remediation:** Validate/allowlist inputs; avoid eval and shell interpolation; quote variables; use fixed argument vectors.

### 6. [HIGH] PHP command execution on dynamic data

- **Class:** command_injection  
- **Confidence:** 70%  
- **Component:** `samples/sample-relay-sensor/www/status.php`  
- **Rule:** `script-cmd-injection:php`  
- **Finding ID:** `a61096bd57e016ae` (triage: new)  

Untrusted/dynamic data reaches a PHP shell-exec sink; shell metacharacters in the input yield command injection.

Evidence — `samples/sample-relay-sensor/www/status.php` @ `line 5`:

```asm
system($query);
```

**Remediation:** Validate/allowlist inputs; avoid eval and shell interpolation; use parameterized/argument-vector APIs; for includes use a fixed allowlist of paths.

### 7. [HIGH] Python os.system/os.popen on dynamic data

- **Class:** command_injection  
- **Confidence:** 70%  
- **Component:** `samples/sample-relay-sensor/usr/lib/maintenance.py`  
- **Rule:** `script-cmd-injection:python`  
- **Finding ID:** `3d32e23429b2f13d` (triage: new)  

Dynamic data passed to os.system/os.popen runs through the shell.

Evidence — `samples/sample-relay-sensor/usr/lib/maintenance.py` @ `line 5`:

```asm
os.system(command)
```

**Remediation:** Validate/allowlist inputs; avoid eval and shell interpolation; use parameterized/argument-vector APIs; for includes use a fixed allowlist of paths.

### 8. [HIGH] passwd: standalone binary shadows busybox applet

- **Class:** suspected_backdoor  
- **Confidence:** 65%  
- **Component:** `/etc/passwd`  
- **Rule:** `non-busybox-command`  
- **Finding ID:** `6b4e27409e875b5d` (triage: new)  

/etc/passwd is a standalone file implementing 'passwd', a command busybox (present in this firmware) conventionally provides via symlink. This deviates from the expected pattern for a security-sensitive command and may indicate a planted replacement (backdoor) rather than a legitimate separately-built utility.

Evidence — `samples/sample-relay-sensor/etc/passwd` @ `(module)`:

**Remediation:** Verify /etc/passwd's provenance and behavior; if unintended, remove it and restore the busybox symlink.

### 9. [HIGH] dropbear: standalone binary shadows busybox applet

- **Class:** suspected_backdoor  
- **Confidence:** 65%  
- **Component:** `/etc/config/dropbear`  
- **Rule:** `non-busybox-command`  
- **Finding ID:** `ca161a381156260b` (triage: new)  

/etc/config/dropbear is a standalone file implementing 'dropbear', a command busybox (present in this firmware) conventionally provides via symlink. This deviates from the expected pattern for a security-sensitive command and may indicate a planted replacement (backdoor) rather than a legitimate separately-built utility.

Evidence — `samples/sample-relay-sensor/etc/config/dropbear` @ `(module)`:

**Remediation:** Verify /etc/config/dropbear's provenance and behavior; if unintended, remove it and restore the busybox symlink.

### 10. [HIGH] dropbear: standalone binary shadows busybox applet

- **Class:** suspected_backdoor  
- **Confidence:** 65%  
- **Component:** `/usr/sbin/dropbear`  
- **Rule:** `non-busybox-command`  
- **Finding ID:** `5967145761c7d537` (triage: new)  

/usr/sbin/dropbear is a standalone ELF binary implementing 'dropbear', a command busybox (present in this firmware) conventionally provides via symlink. This deviates from the expected pattern for a security-sensitive command and may indicate a planted replacement (backdoor) rather than a legitimate separately-built utility.

Evidence — `samples/sample-relay-sensor/usr/sbin/dropbear` @ `(module)`:

**Remediation:** Verify /usr/sbin/dropbear's provenance and behavior; if unintended, remove it and restore the busybox symlink.

### 11. [HIGH] Hardcoded credential (admin_password)

- **Class:** hardcoded_credential  
- **Confidence:** 60%  
- **Component:** `samples/sample-relay-sensor/etc/config/management.conf`  
- **Rule:** `embedded-secret`  
- **Finding ID:** `7ffa156523d67561` (triage: new)  

Assignment of admin_password to a literal value.

Evidence — `samples/sample-relay-sensor/etc/config/management.conf` @ `(module)`:

```asm
admin_password=DEM…RD (len 29)
```

**Remediation:** Do not ship literal credentials; load from provisioned secure storage.

### 12. [HIGH] Telnet service enabled in config

- **Class:** insecure_service_enabled  
- **Confidence:** 60%  
- **Component:** `/etc/config/device.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `a6633552489beaf7` (triage: new)  

/etc/config/device.conf: Telnet service enabled in config -- `telnet_enable=1`

Evidence — `samples/sample-relay-sensor/etc/config/device.conf` @ `(module)`:

```asm
telnet_enable=1
```

**Remediation:** Disable telnet; use SSH with key auth or a local-only management interface instead.

### 13. [HIGH] Untrusted input from getenv() may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 50%  
- **Component:** `samples/sample-relay-sensor/bin/busybox`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `7bb2ce7c83d6a5fe` (triage: new)  

In review_request_path, data from source getenv() can reach sink strcpy() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-relay-sensor/bin/busybox` @ `review_request_path` `0x104f0`:

```
getenv -> review_request_path -> normalize_profile -> copy_profile -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 14. [HIGH] Untrusted input from getenv() may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 50%  
- **Component:** `samples/sample-relay-sensor/usr/sbin/dropbear`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `6b4f857475ce74a3` (triage: new)  

In review_request_path, data from source getenv() can reach sink strcpy() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-relay-sensor/usr/sbin/dropbear` @ `review_request_path` `0x104f0`:

```
getenv -> review_request_path -> normalize_profile -> copy_profile -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 15. [HIGH] Untrusted input from getenv() may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 50%  
- **Component:** `samples/sample-relay-sensor/usr/sbin/telemetry-agent`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `7860f1ebe517238b` (triage: new)  

In review_request_path, data from source getenv() can reach sink strcpy() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-relay-sensor/usr/sbin/telemetry-agent` @ `review_request_path` `0x104f0`:

```
getenv -> review_request_path -> normalize_profile -> copy_profile -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 16. [HIGH] Cross-binary: getenv() in busybox may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-relay-sensor/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `5f474fa3846a5621` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-relay-sensor/bin/busybox` @ `review_request_path` `0x104f0`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> copy_profile @ dropbear (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 17. [HIGH] Cross-binary: getenv() in busybox may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-relay-sensor/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `898d02f7df98c1a2` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-relay-sensor/bin/busybox` @ `review_request_path` `0x104f0`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> copy_profile @ telemetry-agent (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 18. [HIGH] Cross-binary: getenv() in dropbear may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-relay-sensor/usr/sbin/dropbear`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `c320e160f848ff8e` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-relay-sensor/usr/sbin/dropbear` @ `review_request_path` `0x104f0`:

```
getenv() -> review_request_path @ dropbear -> normalize_profile @ dropbear -> copy_profile @ busybox (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 19. [HIGH] Cross-binary: getenv() in dropbear may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-relay-sensor/usr/sbin/dropbear`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `fea98994a70858e0` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-relay-sensor/usr/sbin/dropbear` @ `review_request_path` `0x104f0`:

```
getenv() -> review_request_path @ dropbear -> normalize_profile @ dropbear -> copy_profile @ telemetry-agent (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 20. [HIGH] Cross-binary: getenv() in telemetry-agent may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-relay-sensor/usr/sbin/telemetry-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `d319173f8ee0ce2f` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-relay-sensor/usr/sbin/telemetry-agent` @ `review_request_path` `0x104f0`:

```
getenv() -> review_request_path @ telemetry-agent -> normalize_profile @ telemetry-agent -> copy_profile @ busybox (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 21. [HIGH] Cross-binary: getenv() in telemetry-agent may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-relay-sensor/usr/sbin/telemetry-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `52272be4c00f6961` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-relay-sensor/usr/sbin/telemetry-agent` @ `review_request_path` `0x104f0`:

```
getenv() -> review_request_path @ telemetry-agent -> normalize_profile @ telemetry-agent -> copy_profile @ dropbear (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 22. [MEDIUM] busybox 1.38.0: CVE-2026-157324

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `57b70a2cc4a53d1c` (triage: new)  
- **CVE:** CVE-2026-157324  

CGI proxy-environment injection in BusyBox httpd; review whether CGI invokes outbound HTTP clients.

Evidence — `samples/sample-relay-sensor/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 23. [MEDIUM] busybox 1.38.0: CVE-2026-38754

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `97554349a3f947ac` (triage: new)  
- **CVE:** CVE-2026-38754  

BusyBox ash word-splitting heap overflow; review untrusted shell-script handling.

Evidence — `samples/sample-relay-sensor/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 24. [MEDIUM] busybox 1.38.0: CVE-2026-38753

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `46202641c9c6c3b6` (triage: new)  
- **CVE:** CVE-2026-38753  

BusyBox awk substitution use-after-free with crafted AWK input.

Evidence — `samples/sample-relay-sensor/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 25. [MEDIUM] Untrusted input from getenv() may reach printf()

- **Class:** format_string  
- **Confidence:** 50%  
- **Component:** `samples/sample-relay-sensor/bin/busybox`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `a469c62319a0bc8e` (triage: new)  

In review_request_path, data from source getenv() can reach sink printf() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-relay-sensor/bin/busybox` @ `review_request_path` `0x104f0`:

```
getenv -> review_request_path -> normalize_profile -> format_event -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 26. [MEDIUM] Untrusted input from getenv() may reach printf()

- **Class:** format_string  
- **Confidence:** 50%  
- **Component:** `samples/sample-relay-sensor/usr/sbin/dropbear`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `b5946bd247992ded` (triage: new)  

In review_request_path, data from source getenv() can reach sink printf() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-relay-sensor/usr/sbin/dropbear` @ `review_request_path` `0x104f0`:

```
getenv -> review_request_path -> normalize_profile -> format_event -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 27. [MEDIUM] Untrusted input from getenv() may reach printf()

- **Class:** format_string  
- **Confidence:** 50%  
- **Component:** `samples/sample-relay-sensor/usr/sbin/telemetry-agent`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `02ad23c156ade785` (triage: new)  

In review_request_path, data from source getenv() can reach sink printf() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-relay-sensor/usr/sbin/telemetry-agent` @ `review_request_path` `0x104f0`:

```
getenv -> review_request_path -> normalize_profile -> format_event -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 28. [MEDIUM] Cross-binary: getenv() in busybox may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-relay-sensor/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `13ad02aa691732a8` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-relay-sensor/bin/busybox` @ `review_request_path` `0x104f0`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> format_event @ dropbear (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 29. [MEDIUM] Cross-binary: getenv() in busybox may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-relay-sensor/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `9b6afe8e4b23e724` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-relay-sensor/bin/busybox` @ `review_request_path` `0x104f0`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> format_event @ telemetry-agent (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 30. [MEDIUM] Cross-binary: getenv() in dropbear may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-relay-sensor/usr/sbin/dropbear`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `3441ade758a519f4` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-relay-sensor/usr/sbin/dropbear` @ `review_request_path` `0x104f0`:

```
getenv() -> review_request_path @ dropbear -> normalize_profile @ dropbear -> format_event @ busybox (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 31. [MEDIUM] Cross-binary: getenv() in dropbear may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-relay-sensor/usr/sbin/dropbear`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `270abfc5c1dd90ba` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-relay-sensor/usr/sbin/dropbear` @ `review_request_path` `0x104f0`:

```
getenv() -> review_request_path @ dropbear -> normalize_profile @ dropbear -> format_event @ telemetry-agent (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 32. [MEDIUM] Cross-binary: getenv() in telemetry-agent may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-relay-sensor/usr/sbin/telemetry-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `39c707b747b26098` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-relay-sensor/usr/sbin/telemetry-agent` @ `review_request_path` `0x104f0`:

```
getenv() -> review_request_path @ telemetry-agent -> normalize_profile @ telemetry-agent -> format_event @ busybox (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 33. [MEDIUM] Cross-binary: getenv() in telemetry-agent may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-relay-sensor/usr/sbin/telemetry-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `2eb96d204fdf23cf` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-relay-sensor/usr/sbin/telemetry-agent` @ `review_request_path` `0x104f0`:

```
getenv() -> review_request_path @ telemetry-agent -> normalize_profile @ telemetry-agent -> format_event @ dropbear (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 34. [MEDIUM] WPS enabled in config

- **Class:** weak_wifi_config  
- **Confidence:** 40%  
- **Component:** `/etc/config/device.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `23f857539a89441e` (triage: new)  

/etc/config/device.conf: WPS enabled in config -- `wps_enable=1`

Evidence — `samples/sample-relay-sensor/etc/config/device.conf` @ `(module)`:

```asm
wps_enable=1
```

**Remediation:** Disable WPS; its PIN mechanism is brute-forceable and a common Wi-Fi compromise vector.

### 35. [LOW] Call to unsafe function printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-relay-sensor/bin/busybox`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `020aed8fd229460e` (triage: new)  

printf: format-string risk if arg is attacker-controlled.

Evidence — `samples/sample-relay-sensor/bin/busybox` @ `format_event` `0x104c8`:

```asm
blx #0x10380  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 36. [LOW] Call to unsafe function printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-relay-sensor/usr/sbin/dropbear`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `82af8c59234485b4` (triage: new)  

printf: format-string risk if arg is attacker-controlled.

Evidence — `samples/sample-relay-sensor/usr/sbin/dropbear` @ `format_event` `0x104c8`:

```asm
blx #0x10380  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 37. [LOW] Call to unsafe function printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-relay-sensor/usr/sbin/telemetry-agent`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `e304a266a90a1c43` (triage: new)  

printf: format-string risk if arg is attacker-controlled.

Evidence — `samples/sample-relay-sensor/usr/sbin/telemetry-agent` @ `format_event` `0x104c8`:

```asm
blx #0x10380  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 38. [LOW] busybox 1.38.0: CVE-2026-38755

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `dbcb9d6ae443791b` (triage: new)  
- **CVE:** CVE-2026-38755  

BusyBox ash command-evaluation memory corruption with crafted shell input.

Evidence — `samples/sample-relay-sensor/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 39. [LOW] Debug/verbose mode enabled in config

- **Class:** debug_mode_enabled  
- **Confidence:** 40%  
- **Component:** `/etc/config/telemetry.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `b6238d6b7b72dac0` (triage: new)  

/etc/config/telemetry.conf: Debug/verbose mode enabled in config -- `debug_enable=1`

Evidence — `samples/sample-relay-sensor/etc/config/telemetry.conf` @ `(module)`:

```asm
debug_enable=1
```

**Remediation:** Disable debug logging in production builds; it can leak internal state and credentials.

### 40. [LOW] Debug/verbose mode enabled in config

- **Class:** debug_mode_enabled  
- **Confidence:** 40%  
- **Component:** `/etc/config/device.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `b41c2f53844a023d` (triage: new)  

/etc/config/device.conf: Debug/verbose mode enabled in config -- `debug_enable=1`

Evidence — `samples/sample-relay-sensor/etc/config/device.conf` @ `(module)`:

```asm
debug_enable=1
```

**Remediation:** Disable debug logging in production builds; it can leak internal state and credentials.

### 41. [LOW] UPnP enabled in config

- **Class:** expanded_attack_surface  
- **Confidence:** 35%  
- **Component:** `/etc/config/device.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `c73e7ef4c9872de0` (triage: new)  

/etc/config/device.conf: UPnP enabled in config -- `upnp_enable=1`

Evidence — `samples/sample-relay-sensor/etc/config/device.conf` @ `(module)`:

```asm
upnp_enable=1
```

**Remediation:** Disable UPnP unless required; it lets LAN devices open arbitrary ports on the WAN side.

### 42. [INFO] Startup/service script: S20management

- **Class:** init_script  
- **Confidence:** 60%  
- **Component:** `/etc/init.d/S20management`  
- **Rule:** `fs-hardening`  
- **Finding ID:** `ca63ff43c48244e6` (triage: new)  

/etc/init.d/S20management runs at boot/service start; review the services it launches as part of the attack surface.

Evidence — `samples/sample-relay-sensor/etc/init.d/S20management` @ `(module)`:

```asm
-rwxr-xr-x
```

**Remediation:** Disable unnecessary services.
