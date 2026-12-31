> Recorded engine heuristics over project-authored fixtures. Component banners and applet names are synthetic; third-party software and CVE implementations are not bundled. A version match is not proof of applicability or exploitability.

# Firmware analysis report: samples/sample-forge-baseline

*Generated 2026-12-31T11:46:17.299891+00:00 by defile 2.8.0+defile.2*

## Executive summary

- Binaries analyzed: **4**
- Findings: **57** (critical 0, high 29, medium 20, low 7)
- Known CVEs correlated: CVE-2026-157324, CVE-2026-38753, CVE-2026-38754, CVE-2026-38755

## Binaries

| Path | Arch | Bits | Endian | NX | Canary | RELRO | PIE | Stripped |
|------|------|------|--------|----|--------|-------|-----|----------|
| `samples/sample-forge-baseline/bin/busybox` | aarch64 | 64 | little | yes | **no** | partial | **no** | **no** |
| `samples/sample-forge-baseline/usr/sbin/dropbear` | aarch64 | 64 | little | yes | **no** | partial | **no** | **no** |
| `samples/sample-forge-baseline/usr/sbin/field-agent` | aarch64 | 64 | little | yes | **no** | partial | **no** | **no** |
| `samples/sample-forge-baseline/usr/sbin/lighttpd` | aarch64 | 64 | little | yes | **no** | partial | **no** | **no** |

## Findings

### 1. [HIGH] World-readable shadow

- **Class:** weak_permissions  
- **Confidence:** 85%  
- **Component:** `/etc/shadow`  
- **Rule:** `fs-hardening`  
- **Finding ID:** `e64ad1e0afbc4e9d` (triage: new)  

/etc/shadow contains password hashes and is world-readable.

Evidence — `samples/sample-forge-baseline/etc/shadow` @ `(module)`:

```asm
-rw-r--r--
```

**Remediation:** chmod 600 (root-only).

### 2. [HIGH] Call to unsafe function strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-forge-baseline/bin/busybox`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `75c9554a3fba8cf4` (triage: new)  

strcpy: unbounded copy into fixed buffer.

Evidence — `samples/sample-forge-baseline/bin/busybox` @ `copy_profile` `0x400780`:

```asm
bl #0x400610  <strcpy>
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 3. [HIGH] Call to unsafe function strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/dropbear`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `5ef3edf72b44e37e` (triage: new)  

strcpy: unbounded copy into fixed buffer.

Evidence — `samples/sample-forge-baseline/usr/sbin/dropbear` @ `copy_profile` `0x400780`:

```asm
bl #0x400610  <strcpy>
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 4. [HIGH] Call to unsafe function strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/field-agent`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `a60005cb2fc88481` (triage: new)  

strcpy: unbounded copy into fixed buffer.

Evidence — `samples/sample-forge-baseline/usr/sbin/field-agent` @ `copy_profile` `0x400780`:

```asm
bl #0x400610  <strcpy>
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 5. [HIGH] Call to unsafe function strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/lighttpd`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `8aa43813f3016f44` (triage: new)  

strcpy: unbounded copy into fixed buffer.

Evidence — `samples/sample-forge-baseline/usr/sbin/lighttpd` @ `copy_profile` `0x400780`:

```asm
bl #0x400610  <strcpy>
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 6. [HIGH] eval on dynamic data

- **Class:** command_injection  
- **Confidence:** 70%  
- **Component:** `samples/sample-forge-baseline/www/cgi-bin/diagnostics.cgi`  
- **Rule:** `script-cmd-injection`  
- **Finding ID:** `29ef87cc9f8469e8` (triage: new)  

eval re-parses and executes a constructed string; if any part is attacker-influenced this is command injection.

Evidence — `samples/sample-forge-baseline/www/cgi-bin/diagnostics.cgi` @ `line 5`:

```asm
eval "$query"
```

**Remediation:** Validate/allowlist inputs; avoid eval and shell interpolation; quote variables; use fixed argument vectors.

### 7. [HIGH] PHP command execution on dynamic data

- **Class:** command_injection  
- **Confidence:** 70%  
- **Component:** `samples/sample-forge-baseline/www/status.php`  
- **Rule:** `script-cmd-injection:php`  
- **Finding ID:** `75266bf2d2cae20d` (triage: new)  

Untrusted/dynamic data reaches a PHP shell-exec sink; shell metacharacters in the input yield command injection.

Evidence — `samples/sample-forge-baseline/www/status.php` @ `line 5`:

```asm
system($query);
```

**Remediation:** Validate/allowlist inputs; avoid eval and shell interpolation; use parameterized/argument-vector APIs; for includes use a fixed allowlist of paths.

### 8. [HIGH] Python os.system/os.popen on dynamic data

- **Class:** command_injection  
- **Confidence:** 70%  
- **Component:** `samples/sample-forge-baseline/usr/lib/maintenance.py`  
- **Rule:** `script-cmd-injection:python`  
- **Finding ID:** `5bfc247727f690a3` (triage: new)  

Dynamic data passed to os.system/os.popen runs through the shell.

Evidence — `samples/sample-forge-baseline/usr/lib/maintenance.py` @ `line 5`:

```asm
os.system(command)
```

**Remediation:** Validate/allowlist inputs; avoid eval and shell interpolation; use parameterized/argument-vector APIs; for includes use a fixed allowlist of paths.

### 9. [HIGH] passwd: standalone binary shadows busybox applet

- **Class:** suspected_backdoor  
- **Confidence:** 65%  
- **Component:** `/etc/passwd`  
- **Rule:** `non-busybox-command`  
- **Finding ID:** `3517fcb8b9d822ab` (triage: new)  

/etc/passwd is a standalone file implementing 'passwd', a command busybox (present in this firmware) conventionally provides via symlink. This deviates from the expected pattern for a security-sensitive command and may indicate a planted replacement (backdoor) rather than a legitimate separately-built utility.

Evidence — `samples/sample-forge-baseline/etc/passwd` @ `(module)`:

**Remediation:** Verify /etc/passwd's provenance and behavior; if unintended, remove it and restore the busybox symlink.

### 10. [HIGH] dropbear: standalone binary shadows busybox applet

- **Class:** suspected_backdoor  
- **Confidence:** 65%  
- **Component:** `/etc/config/dropbear`  
- **Rule:** `non-busybox-command`  
- **Finding ID:** `f822e54a00e826ab` (triage: new)  

/etc/config/dropbear is a standalone file implementing 'dropbear', a command busybox (present in this firmware) conventionally provides via symlink. This deviates from the expected pattern for a security-sensitive command and may indicate a planted replacement (backdoor) rather than a legitimate separately-built utility.

Evidence — `samples/sample-forge-baseline/etc/config/dropbear` @ `(module)`:

**Remediation:** Verify /etc/config/dropbear's provenance and behavior; if unintended, remove it and restore the busybox symlink.

### 11. [HIGH] dropbear: standalone binary shadows busybox applet

- **Class:** suspected_backdoor  
- **Confidence:** 65%  
- **Component:** `/usr/sbin/dropbear`  
- **Rule:** `non-busybox-command`  
- **Finding ID:** `becb05a1ff295719` (triage: new)  

/usr/sbin/dropbear is a standalone ELF binary implementing 'dropbear', a command busybox (present in this firmware) conventionally provides via symlink. This deviates from the expected pattern for a security-sensitive command and may indicate a planted replacement (backdoor) rather than a legitimate separately-built utility.

Evidence — `samples/sample-forge-baseline/usr/sbin/dropbear` @ `(module)`:

**Remediation:** Verify /usr/sbin/dropbear's provenance and behavior; if unintended, remove it and restore the busybox symlink.

### 12. [HIGH] Hardcoded credential (admin_password)

- **Class:** hardcoded_credential  
- **Confidence:** 60%  
- **Component:** `samples/sample-forge-baseline/etc/config/management.conf`  
- **Rule:** `embedded-secret`  
- **Finding ID:** `b631870bd425eb4f` (triage: new)  

Assignment of admin_password to a literal value.

Evidence — `samples/sample-forge-baseline/etc/config/management.conf` @ `(module)`:

```asm
admin_password=DEM…RD (len 29)
```

**Remediation:** Do not ship literal credentials; load from provisioned secure storage.

### 13. [HIGH] Telnet service enabled in config

- **Class:** insecure_service_enabled  
- **Confidence:** 60%  
- **Component:** `/etc/config/device.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `cbb255aa711d1bd6` (triage: new)  

/etc/config/device.conf: Telnet service enabled in config -- `telnet_enable=1`

Evidence — `samples/sample-forge-baseline/etc/config/device.conf` @ `(module)`:

```asm
telnet_enable=1
```

**Remediation:** Disable telnet; use SSH with key auth or a local-only management interface instead.

### 14. [HIGH] Untrusted input from getenv() may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 50%  
- **Component:** `samples/sample-forge-baseline/bin/busybox`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `734a42db40de8e29` (triage: new)  

In review_request_path, data from source getenv() can reach sink strcpy() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-forge-baseline/bin/busybox` @ `review_request_path` `0x4007e0`:

```
getenv -> review_request_path -> normalize_profile -> copy_profile -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 15. [HIGH] Untrusted input from getenv() may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 50%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/dropbear`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `41c862567f9629b8` (triage: new)  

In review_request_path, data from source getenv() can reach sink strcpy() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-forge-baseline/usr/sbin/dropbear` @ `review_request_path` `0x4007e0`:

```
getenv -> review_request_path -> normalize_profile -> copy_profile -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 16. [HIGH] Untrusted input from getenv() may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 50%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/field-agent`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `2289298747e7ba81` (triage: new)  

In review_request_path, data from source getenv() can reach sink strcpy() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-forge-baseline/usr/sbin/field-agent` @ `review_request_path` `0x4007e0`:

```
getenv -> review_request_path -> normalize_profile -> copy_profile -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 17. [HIGH] Untrusted input from getenv() may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 50%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/lighttpd`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `3985727c00c37717` (triage: new)  

In review_request_path, data from source getenv() can reach sink strcpy() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-forge-baseline/usr/sbin/lighttpd` @ `review_request_path` `0x4007e0`:

```
getenv -> review_request_path -> normalize_profile -> copy_profile -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 18. [HIGH] Cross-binary: getenv() in busybox may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-baseline/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `63ed0fcde3add609` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-baseline/bin/busybox` @ `review_request_path` `0x4007e0`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> copy_profile @ dropbear (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 19. [HIGH] Cross-binary: getenv() in busybox may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-baseline/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `3d070ec571e0169d` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-baseline/bin/busybox` @ `review_request_path` `0x4007e0`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> copy_profile @ field-agent (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 20. [HIGH] Cross-binary: getenv() in busybox may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-baseline/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `90fc1ad87b32be7d` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-baseline/bin/busybox` @ `review_request_path` `0x4007e0`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> copy_profile @ lighttpd (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 21. [HIGH] Cross-binary: getenv() in dropbear may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/dropbear`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `81cb256ae95db098` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-baseline/usr/sbin/dropbear` @ `review_request_path` `0x4007e0`:

```
getenv() -> review_request_path @ dropbear -> normalize_profile @ dropbear -> copy_profile @ busybox (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 22. [HIGH] Cross-binary: getenv() in dropbear may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/dropbear`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `985fec329a8b339e` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-baseline/usr/sbin/dropbear` @ `review_request_path` `0x4007e0`:

```
getenv() -> review_request_path @ dropbear -> normalize_profile @ dropbear -> copy_profile @ field-agent (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 23. [HIGH] Cross-binary: getenv() in dropbear may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/dropbear`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `f7a47f4fde06db56` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-baseline/usr/sbin/dropbear` @ `review_request_path` `0x4007e0`:

```
getenv() -> review_request_path @ dropbear -> normalize_profile @ dropbear -> copy_profile @ lighttpd (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 24. [HIGH] Cross-binary: getenv() in field-agent may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/field-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `123f3743a58f3e74` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-baseline/usr/sbin/field-agent` @ `review_request_path` `0x4007e0`:

```
getenv() -> review_request_path @ field-agent -> normalize_profile @ field-agent -> copy_profile @ busybox (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 25. [HIGH] Cross-binary: getenv() in field-agent may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/field-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `0c817fb068197eb6` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-baseline/usr/sbin/field-agent` @ `review_request_path` `0x4007e0`:

```
getenv() -> review_request_path @ field-agent -> normalize_profile @ field-agent -> copy_profile @ dropbear (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 26. [HIGH] Cross-binary: getenv() in field-agent may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/field-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `2127c8e356871154` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-baseline/usr/sbin/field-agent` @ `review_request_path` `0x4007e0`:

```
getenv() -> review_request_path @ field-agent -> normalize_profile @ field-agent -> copy_profile @ lighttpd (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 27. [HIGH] Cross-binary: getenv() in lighttpd may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/lighttpd`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `951ef0b6bd6e8387` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-baseline/usr/sbin/lighttpd` @ `review_request_path` `0x4007e0`:

```
getenv() -> review_request_path @ lighttpd -> normalize_profile @ lighttpd -> copy_profile @ busybox (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 28. [HIGH] Cross-binary: getenv() in lighttpd may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/lighttpd`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `cd8f75191f43acb4` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-baseline/usr/sbin/lighttpd` @ `review_request_path` `0x4007e0`:

```
getenv() -> review_request_path @ lighttpd -> normalize_profile @ lighttpd -> copy_profile @ dropbear (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 29. [HIGH] Cross-binary: getenv() in lighttpd may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/lighttpd`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `e717ac49a595b3ac` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-baseline/usr/sbin/lighttpd` @ `review_request_path` `0x4007e0`:

```
getenv() -> review_request_path @ lighttpd -> normalize_profile @ lighttpd -> copy_profile @ field-agent (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 30. [MEDIUM] busybox 1.38.0: CVE-2026-157324

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `c1c80fb7c50ef523` (triage: new)  
- **CVE:** CVE-2026-157324  

CGI proxy-environment injection in BusyBox httpd; review whether CGI invokes outbound HTTP clients.

Evidence — `samples/sample-forge-baseline/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 31. [MEDIUM] busybox 1.38.0: CVE-2026-38754

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `7c251ee082c5e7fd` (triage: new)  
- **CVE:** CVE-2026-38754  

BusyBox ash word-splitting heap overflow; review untrusted shell-script handling.

Evidence — `samples/sample-forge-baseline/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 32. [MEDIUM] busybox 1.38.0: CVE-2026-38753

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `dc1cf73bd13dd2e8` (triage: new)  
- **CVE:** CVE-2026-38753  

BusyBox awk substitution use-after-free with crafted AWK input.

Evidence — `samples/sample-forge-baseline/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 33. [MEDIUM] Untrusted input from getenv() may reach printf()

- **Class:** format_string  
- **Confidence:** 50%  
- **Component:** `samples/sample-forge-baseline/bin/busybox`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `fbd8c829ba1788bc` (triage: new)  

In review_request_path, data from source getenv() can reach sink printf() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-forge-baseline/bin/busybox` @ `review_request_path` `0x4007e0`:

```
getenv -> review_request_path -> normalize_profile -> format_event -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 34. [MEDIUM] Untrusted input from getenv() may reach printf()

- **Class:** format_string  
- **Confidence:** 50%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/dropbear`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `1ff512b6497e9ff3` (triage: new)  

In review_request_path, data from source getenv() can reach sink printf() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-forge-baseline/usr/sbin/dropbear` @ `review_request_path` `0x4007e0`:

```
getenv -> review_request_path -> normalize_profile -> format_event -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 35. [MEDIUM] Untrusted input from getenv() may reach printf()

- **Class:** format_string  
- **Confidence:** 50%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/field-agent`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `c14c5781d70734a4` (triage: new)  

In review_request_path, data from source getenv() can reach sink printf() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-forge-baseline/usr/sbin/field-agent` @ `review_request_path` `0x4007e0`:

```
getenv -> review_request_path -> normalize_profile -> format_event -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 36. [MEDIUM] Untrusted input from getenv() may reach printf()

- **Class:** format_string  
- **Confidence:** 50%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/lighttpd`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `ce4a3b638439b350` (triage: new)  

In review_request_path, data from source getenv() can reach sink printf() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-forge-baseline/usr/sbin/lighttpd` @ `review_request_path` `0x4007e0`:

```
getenv -> review_request_path -> normalize_profile -> format_event -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 37. [MEDIUM] Cross-binary: getenv() in busybox may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-baseline/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `67519aff29865672` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-baseline/bin/busybox` @ `review_request_path` `0x4007e0`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> format_event @ dropbear (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 38. [MEDIUM] Cross-binary: getenv() in busybox may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-baseline/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `87322d43c0d0d67f` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-baseline/bin/busybox` @ `review_request_path` `0x4007e0`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> format_event @ field-agent (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 39. [MEDIUM] Cross-binary: getenv() in busybox may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-baseline/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `f2100b4f95ce4033` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-baseline/bin/busybox` @ `review_request_path` `0x4007e0`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> format_event @ lighttpd (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 40. [MEDIUM] Cross-binary: getenv() in dropbear may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/dropbear`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `3f4f2b19464b4bca` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-baseline/usr/sbin/dropbear` @ `review_request_path` `0x4007e0`:

```
getenv() -> review_request_path @ dropbear -> normalize_profile @ dropbear -> format_event @ busybox (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 41. [MEDIUM] Cross-binary: getenv() in dropbear may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/dropbear`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `e2e94a6191320c52` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-baseline/usr/sbin/dropbear` @ `review_request_path` `0x4007e0`:

```
getenv() -> review_request_path @ dropbear -> normalize_profile @ dropbear -> format_event @ field-agent (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 42. [MEDIUM] Cross-binary: getenv() in dropbear may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/dropbear`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `123b05d9b70ce7ce` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-baseline/usr/sbin/dropbear` @ `review_request_path` `0x4007e0`:

```
getenv() -> review_request_path @ dropbear -> normalize_profile @ dropbear -> format_event @ lighttpd (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 43. [MEDIUM] Cross-binary: getenv() in field-agent may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/field-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `08a2dcbe29388260` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-baseline/usr/sbin/field-agent` @ `review_request_path` `0x4007e0`:

```
getenv() -> review_request_path @ field-agent -> normalize_profile @ field-agent -> format_event @ busybox (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 44. [MEDIUM] Cross-binary: getenv() in field-agent may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/field-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `231ffba4f23f2078` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-baseline/usr/sbin/field-agent` @ `review_request_path` `0x4007e0`:

```
getenv() -> review_request_path @ field-agent -> normalize_profile @ field-agent -> format_event @ dropbear (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 45. [MEDIUM] Cross-binary: getenv() in field-agent may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/field-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `d37c07459f47eb64` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-baseline/usr/sbin/field-agent` @ `review_request_path` `0x4007e0`:

```
getenv() -> review_request_path @ field-agent -> normalize_profile @ field-agent -> format_event @ lighttpd (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 46. [MEDIUM] Cross-binary: getenv() in lighttpd may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/lighttpd`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `994ae03bc20e64a0` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-baseline/usr/sbin/lighttpd` @ `review_request_path` `0x4007e0`:

```
getenv() -> review_request_path @ lighttpd -> normalize_profile @ lighttpd -> format_event @ busybox (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 47. [MEDIUM] Cross-binary: getenv() in lighttpd may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/lighttpd`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `1df7f9c1808e5b0b` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-baseline/usr/sbin/lighttpd` @ `review_request_path` `0x4007e0`:

```
getenv() -> review_request_path @ lighttpd -> normalize_profile @ lighttpd -> format_event @ dropbear (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 48. [MEDIUM] Cross-binary: getenv() in lighttpd may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/lighttpd`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `ba633f92d11f4578` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-forge-baseline/usr/sbin/lighttpd` @ `review_request_path` `0x4007e0`:

```
getenv() -> review_request_path @ lighttpd -> normalize_profile @ lighttpd -> format_event @ field-agent (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 49. [MEDIUM] WPS enabled in config

- **Class:** weak_wifi_config  
- **Confidence:** 40%  
- **Component:** `/etc/config/device.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `3d33978b589713c1` (triage: new)  

/etc/config/device.conf: WPS enabled in config -- `wps_enable=1`

Evidence — `samples/sample-forge-baseline/etc/config/device.conf` @ `(module)`:

```asm
wps_enable=1
```

**Remediation:** Disable WPS; its PIN mechanism is brute-forceable and a common Wi-Fi compromise vector.

### 50. [LOW] Call to unsafe function printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-forge-baseline/bin/busybox`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `67b354d497ea76a5` (triage: new)  

printf: format-string risk if arg is attacker-controlled.

Evidence — `samples/sample-forge-baseline/bin/busybox` @ `format_event` `0x4007a8`:

```asm
bl #0x400620  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 51. [LOW] Call to unsafe function printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/dropbear`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `819309f207abead0` (triage: new)  

printf: format-string risk if arg is attacker-controlled.

Evidence — `samples/sample-forge-baseline/usr/sbin/dropbear` @ `format_event` `0x4007a8`:

```asm
bl #0x400620  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 52. [LOW] Call to unsafe function printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/field-agent`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `1c53890274786442` (triage: new)  

printf: format-string risk if arg is attacker-controlled.

Evidence — `samples/sample-forge-baseline/usr/sbin/field-agent` @ `format_event` `0x4007a8`:

```asm
bl #0x400620  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 53. [LOW] Call to unsafe function printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/lighttpd`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `5b5810a239754ae4` (triage: new)  

printf: format-string risk if arg is attacker-controlled.

Evidence — `samples/sample-forge-baseline/usr/sbin/lighttpd` @ `format_event` `0x4007a8`:

```asm
bl #0x400620  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 54. [LOW] busybox 1.38.0: CVE-2026-38755

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `b338eb5aae3f66c3` (triage: new)  
- **CVE:** CVE-2026-38755  

BusyBox ash command-evaluation memory corruption with crafted shell input.

Evidence — `samples/sample-forge-baseline/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 55. [LOW] Debug/verbose mode enabled in config

- **Class:** debug_mode_enabled  
- **Confidence:** 40%  
- **Component:** `/etc/config/device.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `1acaa7d68e52862d` (triage: new)  

/etc/config/device.conf: Debug/verbose mode enabled in config -- `debug_enable=1`

Evidence — `samples/sample-forge-baseline/etc/config/device.conf` @ `(module)`:

```asm
debug_enable=1
```

**Remediation:** Disable debug logging in production builds; it can leak internal state and credentials.

### 56. [LOW] UPnP enabled in config

- **Class:** expanded_attack_surface  
- **Confidence:** 35%  
- **Component:** `/etc/config/device.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `1c3e1bcd4b21f486` (triage: new)  

/etc/config/device.conf: UPnP enabled in config -- `upnp_enable=1`

Evidence — `samples/sample-forge-baseline/etc/config/device.conf` @ `(module)`:

```asm
upnp_enable=1
```

**Remediation:** Disable UPnP unless required; it lets LAN devices open arbitrary ports on the WAN side.

### 57. [INFO] Startup/service script: S20management

- **Class:** init_script  
- **Confidence:** 60%  
- **Component:** `/etc/init.d/S20management`  
- **Rule:** `fs-hardening`  
- **Finding ID:** `c4ed00d16d4bbd62` (triage: new)  

/etc/init.d/S20management runs at boot/service start; review the services it launches as part of the attack surface.

Evidence — `samples/sample-forge-baseline/etc/init.d/S20management` @ `(module)`:

```asm
-rwxr-xr-x
```

**Remediation:** Disable unnecessary services.
