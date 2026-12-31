> Recorded engine heuristics over project-authored fixtures. Component banners and applet names are synthetic; third-party software and CVE implementations are not bundled. A version match is not proof of applicability or exploitability.

# Firmware analysis report: samples/sample-vista-applicability

*Generated 2026-12-31T11:46:27.000226+00:00 by defile 2.8.0+defile.2*

## Executive summary

- Binaries analyzed: **3**
- Findings: **41** (critical 0, high 21, medium 13, low 6)
- Known CVEs correlated: CVE-2026-157324, CVE-2026-38753, CVE-2026-38754, CVE-2026-38755

## Binaries

| Path | Arch | Bits | Endian | NX | Canary | RELRO | PIE | Stripped |
|------|------|------|--------|----|--------|-------|-----|----------|
| `samples/sample-vista-applicability/bin/busybox` | x86_64 | 64 | little | yes | **no** | partial | **no** | **no** |
| `samples/sample-vista-applicability/usr/sbin/document-agent` | x86_64 | 64 | little | yes | **no** | partial | **no** | **no** |
| `samples/sample-vista-applicability/usr/bin/curl` | x86_64 | 64 | little | yes | **no** | partial | **no** | **no** |

## Findings

### 1. [HIGH] World-readable shadow

- **Class:** weak_permissions  
- **Confidence:** 85%  
- **Component:** `/etc/shadow`  
- **Rule:** `fs-hardening`  
- **Finding ID:** `ff040e7d9621da79` (triage: new)  

/etc/shadow contains password hashes and is world-readable.

Evidence — `samples/sample-vista-applicability/etc/shadow` @ `(module)`:

```asm
-rw-r--r--
```

**Remediation:** chmod 600 (root-only).

### 2. [HIGH] Call to unsafe function strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-vista-applicability/bin/busybox`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `0b70657487bc47aa` (triage: new)  

strcpy: unbounded copy into fixed buffer.

Evidence — `samples/sample-vista-applicability/bin/busybox` @ `copy_profile` `0x4011bd`:

```asm
call 0x401080  <strcpy>
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 3. [HIGH] Call to unsafe function strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-vista-applicability/usr/sbin/document-agent`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `439de21b8cdfe818` (triage: new)  

strcpy: unbounded copy into fixed buffer.

Evidence — `samples/sample-vista-applicability/usr/sbin/document-agent` @ `copy_profile` `0x4011bd`:

```asm
call 0x401080  <strcpy>
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 4. [HIGH] Call to unsafe function strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-vista-applicability/usr/bin/curl`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `fe07d2c9f26182a0` (triage: new)  

strcpy: unbounded copy into fixed buffer.

Evidence — `samples/sample-vista-applicability/usr/bin/curl` @ `copy_profile` `0x4011bd`:

```asm
call 0x401080  <strcpy>
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 5. [HIGH] eval on dynamic data

- **Class:** command_injection  
- **Confidence:** 70%  
- **Component:** `samples/sample-vista-applicability/www/cgi-bin/diagnostics.cgi`  
- **Rule:** `script-cmd-injection`  
- **Finding ID:** `1ced1c0f57d2170a` (triage: new)  

eval re-parses and executes a constructed string; if any part is attacker-influenced this is command injection.

Evidence — `samples/sample-vista-applicability/www/cgi-bin/diagnostics.cgi` @ `line 5`:

```asm
eval "$query"
```

**Remediation:** Validate/allowlist inputs; avoid eval and shell interpolation; quote variables; use fixed argument vectors.

### 6. [HIGH] PHP command execution on dynamic data

- **Class:** command_injection  
- **Confidence:** 70%  
- **Component:** `samples/sample-vista-applicability/www/status.php`  
- **Rule:** `script-cmd-injection:php`  
- **Finding ID:** `51cfaf2229898ef1` (triage: new)  

Untrusted/dynamic data reaches a PHP shell-exec sink; shell metacharacters in the input yield command injection.

Evidence — `samples/sample-vista-applicability/www/status.php` @ `line 5`:

```asm
system($query);
```

**Remediation:** Validate/allowlist inputs; avoid eval and shell interpolation; use parameterized/argument-vector APIs; for includes use a fixed allowlist of paths.

### 7. [HIGH] Python os.system/os.popen on dynamic data

- **Class:** command_injection  
- **Confidence:** 70%  
- **Component:** `samples/sample-vista-applicability/usr/lib/maintenance.py`  
- **Rule:** `script-cmd-injection:python`  
- **Finding ID:** `f737ebcd62c34739` (triage: new)  

Dynamic data passed to os.system/os.popen runs through the shell.

Evidence — `samples/sample-vista-applicability/usr/lib/maintenance.py` @ `line 5`:

```asm
os.system(command)
```

**Remediation:** Validate/allowlist inputs; avoid eval and shell interpolation; use parameterized/argument-vector APIs; for includes use a fixed allowlist of paths.

### 8. [HIGH] passwd: standalone binary shadows busybox applet

- **Class:** suspected_backdoor  
- **Confidence:** 65%  
- **Component:** `/etc/passwd`  
- **Rule:** `non-busybox-command`  
- **Finding ID:** `062852e1c1f88439` (triage: new)  

/etc/passwd is a standalone file implementing 'passwd', a command busybox (present in this firmware) conventionally provides via symlink. This deviates from the expected pattern for a security-sensitive command and may indicate a planted replacement (backdoor) rather than a legitimate separately-built utility.

Evidence — `samples/sample-vista-applicability/etc/passwd` @ `(module)`:

**Remediation:** Verify /etc/passwd's provenance and behavior; if unintended, remove it and restore the busybox symlink.

### 9. [HIGH] dropbear: standalone binary shadows busybox applet

- **Class:** suspected_backdoor  
- **Confidence:** 65%  
- **Component:** `/etc/config/dropbear`  
- **Rule:** `non-busybox-command`  
- **Finding ID:** `5c763a06353750b5` (triage: new)  

/etc/config/dropbear is a standalone file implementing 'dropbear', a command busybox (present in this firmware) conventionally provides via symlink. This deviates from the expected pattern for a security-sensitive command and may indicate a planted replacement (backdoor) rather than a legitimate separately-built utility.

Evidence — `samples/sample-vista-applicability/etc/config/dropbear` @ `(module)`:

**Remediation:** Verify /etc/config/dropbear's provenance and behavior; if unintended, remove it and restore the busybox symlink.

### 10. [HIGH] httpd: standalone binary shadows busybox applet

- **Class:** suspected_backdoor  
- **Confidence:** 65%  
- **Component:** `/etc/conf.d/httpd`  
- **Rule:** `non-busybox-command`  
- **Finding ID:** `c793413cca5b6d2f` (triage: new)  

/etc/conf.d/httpd is a standalone file implementing 'httpd', a command busybox (present in this firmware) conventionally provides via symlink. This deviates from the expected pattern for a security-sensitive command and may indicate a planted replacement (backdoor) rather than a legitimate separately-built utility.

Evidence — `samples/sample-vista-applicability/etc/conf.d/httpd` @ `(module)`:

**Remediation:** Verify /etc/conf.d/httpd's provenance and behavior; if unintended, remove it and restore the busybox symlink.

### 11. [HIGH] Hardcoded credential (admin_password)

- **Class:** hardcoded_credential  
- **Confidence:** 60%  
- **Component:** `samples/sample-vista-applicability/etc/config/management.conf`  
- **Rule:** `embedded-secret`  
- **Finding ID:** `d9274237395f61c2` (triage: new)  

Assignment of admin_password to a literal value.

Evidence — `samples/sample-vista-applicability/etc/config/management.conf` @ `(module)`:

```asm
admin_password=DEM…RD (len 29)
```

**Remediation:** Do not ship literal credentials; load from provisioned secure storage.

### 12. [HIGH] Telnet service enabled in config

- **Class:** insecure_service_enabled  
- **Confidence:** 60%  
- **Component:** `/etc/config/device.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `c50a6a467505291b` (triage: new)  

/etc/config/device.conf: Telnet service enabled in config -- `telnet_enable=1`

Evidence — `samples/sample-vista-applicability/etc/config/device.conf` @ `(module)`:

```asm
telnet_enable=1
```

**Remediation:** Disable telnet; use SSH with key auth or a local-only management interface instead.

### 13. [HIGH] Untrusted input from getenv() may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 50%  
- **Component:** `samples/sample-vista-applicability/bin/busybox`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `c8483cba493187b5` (triage: new)  

In review_request_path, data from source getenv() can reach sink strcpy() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-vista-applicability/bin/busybox` @ `review_request_path` `0x401220`:

```
getenv -> review_request_path -> normalize_profile -> copy_profile -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 14. [HIGH] Untrusted input from getenv() may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 50%  
- **Component:** `samples/sample-vista-applicability/usr/sbin/document-agent`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `791f7cceca14bfff` (triage: new)  

In review_request_path, data from source getenv() can reach sink strcpy() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-vista-applicability/usr/sbin/document-agent` @ `review_request_path` `0x401220`:

```
getenv -> review_request_path -> normalize_profile -> copy_profile -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 15. [HIGH] Untrusted input from getenv() may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 50%  
- **Component:** `samples/sample-vista-applicability/usr/bin/curl`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `595dd1d1405c9d4c` (triage: new)  

In review_request_path, data from source getenv() can reach sink strcpy() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-vista-applicability/usr/bin/curl` @ `review_request_path` `0x401220`:

```
getenv -> review_request_path -> normalize_profile -> copy_profile -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 16. [HIGH] Cross-binary: getenv() in busybox may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-vista-applicability/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `70c2a77263c4960d` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-vista-applicability/bin/busybox` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> copy_profile @ document-agent (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 17. [HIGH] Cross-binary: getenv() in busybox may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-vista-applicability/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `41282fc4b482320a` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-vista-applicability/bin/busybox` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> copy_profile @ curl (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 18. [HIGH] Cross-binary: getenv() in document-agent may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-vista-applicability/usr/sbin/document-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `0c9684590ec80779` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-vista-applicability/usr/sbin/document-agent` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ document-agent -> normalize_profile @ document-agent -> copy_profile @ busybox (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 19. [HIGH] Cross-binary: getenv() in document-agent may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-vista-applicability/usr/sbin/document-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `d4f74ea135febc75` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-vista-applicability/usr/sbin/document-agent` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ document-agent -> normalize_profile @ document-agent -> copy_profile @ curl (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 20. [HIGH] Cross-binary: getenv() in curl may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-vista-applicability/usr/bin/curl`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `5b1df834816e3b4f` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-vista-applicability/usr/bin/curl` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ curl -> normalize_profile @ curl -> copy_profile @ busybox (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 21. [HIGH] Cross-binary: getenv() in curl may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-vista-applicability/usr/bin/curl`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `9f6d103b2df3423a` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-vista-applicability/usr/bin/curl` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ curl -> normalize_profile @ curl -> copy_profile @ document-agent (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 22. [MEDIUM] busybox 1.38.0: CVE-2026-157324

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `2bd6fda49be449e8` (triage: new)  
- **CVE:** CVE-2026-157324  

CGI proxy-environment injection in BusyBox httpd; review whether CGI invokes outbound HTTP clients.

Evidence — `samples/sample-vista-applicability/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 23. [MEDIUM] busybox 1.38.0: CVE-2026-38754

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `98c73308b7de4fc9` (triage: new)  
- **CVE:** CVE-2026-38754  

BusyBox ash word-splitting heap overflow; review untrusted shell-script handling.

Evidence — `samples/sample-vista-applicability/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 24. [MEDIUM] busybox 1.38.0: CVE-2026-38753

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `b5c6678b9ee480f1` (triage: new)  
- **CVE:** CVE-2026-38753  

BusyBox awk substitution use-after-free with crafted AWK input.

Evidence — `samples/sample-vista-applicability/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 25. [MEDIUM] Untrusted input from getenv() may reach printf()

- **Class:** format_string  
- **Confidence:** 50%  
- **Component:** `samples/sample-vista-applicability/bin/busybox`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `04336b3b81f22f13` (triage: new)  

In review_request_path, data from source getenv() can reach sink printf() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-vista-applicability/bin/busybox` @ `review_request_path` `0x401220`:

```
getenv -> review_request_path -> normalize_profile -> format_event -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 26. [MEDIUM] Untrusted input from getenv() may reach printf()

- **Class:** format_string  
- **Confidence:** 50%  
- **Component:** `samples/sample-vista-applicability/usr/sbin/document-agent`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `02b4bde631f61dc6` (triage: new)  

In review_request_path, data from source getenv() can reach sink printf() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-vista-applicability/usr/sbin/document-agent` @ `review_request_path` `0x401220`:

```
getenv -> review_request_path -> normalize_profile -> format_event -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 27. [MEDIUM] Untrusted input from getenv() may reach printf()

- **Class:** format_string  
- **Confidence:** 50%  
- **Component:** `samples/sample-vista-applicability/usr/bin/curl`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `decf823d64c00c24` (triage: new)  

In review_request_path, data from source getenv() can reach sink printf() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-vista-applicability/usr/bin/curl` @ `review_request_path` `0x401220`:

```
getenv -> review_request_path -> normalize_profile -> format_event -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 28. [MEDIUM] Cross-binary: getenv() in busybox may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-vista-applicability/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `c0d3640a4f0f457d` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-vista-applicability/bin/busybox` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> format_event @ document-agent (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 29. [MEDIUM] Cross-binary: getenv() in busybox may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-vista-applicability/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `2d8df815f63612fc` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-vista-applicability/bin/busybox` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> format_event @ curl (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 30. [MEDIUM] Cross-binary: getenv() in document-agent may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-vista-applicability/usr/sbin/document-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `5b7118938322be09` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-vista-applicability/usr/sbin/document-agent` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ document-agent -> normalize_profile @ document-agent -> format_event @ busybox (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 31. [MEDIUM] Cross-binary: getenv() in document-agent may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-vista-applicability/usr/sbin/document-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `217697eeef4b9a4e` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-vista-applicability/usr/sbin/document-agent` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ document-agent -> normalize_profile @ document-agent -> format_event @ curl (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 32. [MEDIUM] Cross-binary: getenv() in curl may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-vista-applicability/usr/bin/curl`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `d19279367f463eff` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-vista-applicability/usr/bin/curl` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ curl -> normalize_profile @ curl -> format_event @ busybox (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 33. [MEDIUM] Cross-binary: getenv() in curl may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-vista-applicability/usr/bin/curl`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `b2010585ca6fc6cf` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-vista-applicability/usr/bin/curl` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ curl -> normalize_profile @ curl -> format_event @ document-agent (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 34. [MEDIUM] WPS enabled in config

- **Class:** weak_wifi_config  
- **Confidence:** 40%  
- **Component:** `/etc/config/device.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `96aa1a60860383b5` (triage: new)  

/etc/config/device.conf: WPS enabled in config -- `wps_enable=1`

Evidence — `samples/sample-vista-applicability/etc/config/device.conf` @ `(module)`:

```asm
wps_enable=1
```

**Remediation:** Disable WPS; its PIN mechanism is brute-forceable and a common Wi-Fi compromise vector.

### 35. [LOW] Call to unsafe function printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-vista-applicability/bin/busybox`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `0346b707fead0fe3` (triage: new)  

printf: format-string risk if arg is attacker-controlled.

Evidence — `samples/sample-vista-applicability/bin/busybox` @ `format_event` `0x4011ed`:

```asm
call 0x4010a0  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 36. [LOW] Call to unsafe function printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-vista-applicability/usr/sbin/document-agent`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `1e12865b3bd88913` (triage: new)  

printf: format-string risk if arg is attacker-controlled.

Evidence — `samples/sample-vista-applicability/usr/sbin/document-agent` @ `format_event` `0x4011ed`:

```asm
call 0x4010a0  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 37. [LOW] Call to unsafe function printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-vista-applicability/usr/bin/curl`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `65bc613de22f45dc` (triage: new)  

printf: format-string risk if arg is attacker-controlled.

Evidence — `samples/sample-vista-applicability/usr/bin/curl` @ `format_event` `0x4011ed`:

```asm
call 0x4010a0  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 38. [LOW] busybox 1.38.0: CVE-2026-38755

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `68cc08bf71ef2cf8` (triage: new)  
- **CVE:** CVE-2026-38755  

BusyBox ash command-evaluation memory corruption with crafted shell input.

Evidence — `samples/sample-vista-applicability/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 39. [LOW] Debug/verbose mode enabled in config

- **Class:** debug_mode_enabled  
- **Confidence:** 40%  
- **Component:** `/etc/config/device.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `3a8916115128ac08` (triage: new)  

/etc/config/device.conf: Debug/verbose mode enabled in config -- `debug_enable=1`

Evidence — `samples/sample-vista-applicability/etc/config/device.conf` @ `(module)`:

```asm
debug_enable=1
```

**Remediation:** Disable debug logging in production builds; it can leak internal state and credentials.

### 40. [LOW] UPnP enabled in config

- **Class:** expanded_attack_surface  
- **Confidence:** 35%  
- **Component:** `/etc/config/device.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `1c85d15ce446958f` (triage: new)  

/etc/config/device.conf: UPnP enabled in config -- `upnp_enable=1`

Evidence — `samples/sample-vista-applicability/etc/config/device.conf` @ `(module)`:

```asm
upnp_enable=1
```

**Remediation:** Disable UPnP unless required; it lets LAN devices open arbitrary ports on the WAN side.

### 41. [INFO] Startup/service script: S20management

- **Class:** init_script  
- **Confidence:** 60%  
- **Component:** `/etc/init.d/S20management`  
- **Rule:** `fs-hardening`  
- **Finding ID:** `35cdcb165498dcea` (triage: new)  

/etc/init.d/S20management runs at boot/service start; review the services it launches as part of the attack surface.

Evidence — `samples/sample-vista-applicability/etc/init.d/S20management` @ `(module)`:

```asm
-rwxr-xr-x
```

**Remediation:** Disable unnecessary services.
