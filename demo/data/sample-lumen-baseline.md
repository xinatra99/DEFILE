> Recorded engine heuristics over project-authored fixtures. Component banners and applet names are synthetic; third-party software and CVE implementations are not bundled. A version match is not proof of applicability or exploitability.

# Firmware analysis report: samples/sample-lumen-baseline

*Generated 2026-12-31T11:46:20.975974+00:00 by defile 2.8.0+defile.2*

## Executive summary

- Binaries analyzed: **3**
- Findings: **42** (critical 0, high 21, medium 13, low 7)
- Known CVEs correlated: CVE-2026-157324, CVE-2026-38753, CVE-2026-38754, CVE-2026-38755

## Binaries

| Path | Arch | Bits | Endian | NX | Canary | RELRO | PIE | Stripped |
|------|------|------|--------|----|--------|-------|-----|----------|
| `samples/sample-lumen-baseline/bin/busybox` | arm | 32 | little | yes | **no** | partial | **no** | **no** |
| `samples/sample-lumen-baseline/usr/sbin/video-agent` | arm | 32 | little | yes | **no** | partial | **no** | **no** |
| `samples/sample-lumen-baseline/usr/sbin/lighttpd` | arm | 32 | little | yes | **no** | partial | **no** | **no** |

## Findings

### 1. [HIGH] World-readable shadow

- **Class:** weak_permissions  
- **Confidence:** 85%  
- **Component:** `/etc/shadow`  
- **Rule:** `fs-hardening`  
- **Finding ID:** `242c6bd183601ade` (triage: new)  

/etc/shadow contains password hashes and is world-readable.

Evidence — `samples/sample-lumen-baseline/etc/shadow` @ `(module)`:

```asm
-rw-r--r--
```

**Remediation:** chmod 600 (root-only).

### 2. [HIGH] Call to unsafe function strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-lumen-baseline/bin/busybox`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `b071369ef794ad66` (triage: new)  

strcpy: unbounded copy into fixed buffer.

Evidence — `samples/sample-lumen-baseline/bin/busybox` @ `copy_profile` `0x104b4`:

```asm
bl #0x1038c  <strcpy>
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 3. [HIGH] Call to unsafe function strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-lumen-baseline/usr/sbin/video-agent`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `4ea34e3a9f626244` (triage: new)  

strcpy: unbounded copy into fixed buffer.

Evidence — `samples/sample-lumen-baseline/usr/sbin/video-agent` @ `copy_profile` `0x104b4`:

```asm
bl #0x1038c  <strcpy>
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 4. [HIGH] Call to unsafe function strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-lumen-baseline/usr/sbin/lighttpd`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `6fe09abf90b8fa51` (triage: new)  

strcpy: unbounded copy into fixed buffer.

Evidence — `samples/sample-lumen-baseline/usr/sbin/lighttpd` @ `copy_profile` `0x104b4`:

```asm
bl #0x1038c  <strcpy>
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 5. [HIGH] eval on dynamic data

- **Class:** command_injection  
- **Confidence:** 70%  
- **Component:** `samples/sample-lumen-baseline/www/cgi-bin/diagnostics.cgi`  
- **Rule:** `script-cmd-injection`  
- **Finding ID:** `9e59fe46d894e226` (triage: new)  

eval re-parses and executes a constructed string; if any part is attacker-influenced this is command injection.

Evidence — `samples/sample-lumen-baseline/www/cgi-bin/diagnostics.cgi` @ `line 5`:

```asm
eval "$query"
```

**Remediation:** Validate/allowlist inputs; avoid eval and shell interpolation; quote variables; use fixed argument vectors.

### 6. [HIGH] PHP command execution on dynamic data

- **Class:** command_injection  
- **Confidence:** 70%  
- **Component:** `samples/sample-lumen-baseline/www/status.php`  
- **Rule:** `script-cmd-injection:php`  
- **Finding ID:** `f716dac4e96564ab` (triage: new)  

Untrusted/dynamic data reaches a PHP shell-exec sink; shell metacharacters in the input yield command injection.

Evidence — `samples/sample-lumen-baseline/www/status.php` @ `line 5`:

```asm
system($query);
```

**Remediation:** Validate/allowlist inputs; avoid eval and shell interpolation; use parameterized/argument-vector APIs; for includes use a fixed allowlist of paths.

### 7. [HIGH] Python os.system/os.popen on dynamic data

- **Class:** command_injection  
- **Confidence:** 70%  
- **Component:** `samples/sample-lumen-baseline/usr/lib/maintenance.py`  
- **Rule:** `script-cmd-injection:python`  
- **Finding ID:** `2564977bfd76878d` (triage: new)  

Dynamic data passed to os.system/os.popen runs through the shell.

Evidence — `samples/sample-lumen-baseline/usr/lib/maintenance.py` @ `line 5`:

```asm
os.system(command)
```

**Remediation:** Validate/allowlist inputs; avoid eval and shell interpolation; use parameterized/argument-vector APIs; for includes use a fixed allowlist of paths.

### 8. [HIGH] passwd: standalone binary shadows busybox applet

- **Class:** suspected_backdoor  
- **Confidence:** 65%  
- **Component:** `/etc/passwd`  
- **Rule:** `non-busybox-command`  
- **Finding ID:** `4eddf85095d95dac` (triage: new)  

/etc/passwd is a standalone file implementing 'passwd', a command busybox (present in this firmware) conventionally provides via symlink. This deviates from the expected pattern for a security-sensitive command and may indicate a planted replacement (backdoor) rather than a legitimate separately-built utility.

Evidence — `samples/sample-lumen-baseline/etc/passwd` @ `(module)`:

**Remediation:** Verify /etc/passwd's provenance and behavior; if unintended, remove it and restore the busybox symlink.

### 9. [HIGH] dropbear: standalone binary shadows busybox applet

- **Class:** suspected_backdoor  
- **Confidence:** 65%  
- **Component:** `/etc/config/dropbear`  
- **Rule:** `non-busybox-command`  
- **Finding ID:** `65891133d409a5ef` (triage: new)  

/etc/config/dropbear is a standalone file implementing 'dropbear', a command busybox (present in this firmware) conventionally provides via symlink. This deviates from the expected pattern for a security-sensitive command and may indicate a planted replacement (backdoor) rather than a legitimate separately-built utility.

Evidence — `samples/sample-lumen-baseline/etc/config/dropbear` @ `(module)`:

**Remediation:** Verify /etc/config/dropbear's provenance and behavior; if unintended, remove it and restore the busybox symlink.

### 10. [HIGH] Hardcoded credential (admin_password)

- **Class:** hardcoded_credential  
- **Confidence:** 60%  
- **Component:** `samples/sample-lumen-baseline/etc/config/management.conf`  
- **Rule:** `embedded-secret`  
- **Finding ID:** `602656079250eda2` (triage: new)  

Assignment of admin_password to a literal value.

Evidence — `samples/sample-lumen-baseline/etc/config/management.conf` @ `(module)`:

```asm
admin_password=DEM…RD (len 29)
```

**Remediation:** Do not ship literal credentials; load from provisioned secure storage.

### 11. [HIGH] Telnet service enabled in config

- **Class:** insecure_service_enabled  
- **Confidence:** 60%  
- **Component:** `/etc/config/device.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `f003468f7371feae` (triage: new)  

/etc/config/device.conf: Telnet service enabled in config -- `telnet_enable=1`

Evidence — `samples/sample-lumen-baseline/etc/config/device.conf` @ `(module)`:

```asm
telnet_enable=1
```

**Remediation:** Disable telnet; use SSH with key auth or a local-only management interface instead.

### 12. [HIGH] Anonymous FTP enabled in config

- **Class:** insecure_service_enabled  
- **Confidence:** 55%  
- **Component:** `/etc/config/video.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `4c8bde52cd21f89d` (triage: new)  

/etc/config/video.conf: Anonymous FTP enabled in config -- `anonymous_ftp_enable=1`

Evidence — `samples/sample-lumen-baseline/etc/config/video.conf` @ `(module)`:

```asm
anonymous_ftp_enable=1
```

**Remediation:** Disable anonymous FTP access; require authentication or remove the FTP service.

### 13. [HIGH] Untrusted input from getenv() may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 50%  
- **Component:** `samples/sample-lumen-baseline/bin/busybox`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `f5633384d7707c1e` (triage: new)  

In review_request_path, data from source getenv() can reach sink strcpy() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-lumen-baseline/bin/busybox` @ `review_request_path` `0x10520`:

```
getenv -> review_request_path -> normalize_profile -> copy_profile -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 14. [HIGH] Untrusted input from getenv() may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 50%  
- **Component:** `samples/sample-lumen-baseline/usr/sbin/video-agent`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `bab043a806becf73` (triage: new)  

In review_request_path, data from source getenv() can reach sink strcpy() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-lumen-baseline/usr/sbin/video-agent` @ `review_request_path` `0x10520`:

```
getenv -> review_request_path -> normalize_profile -> copy_profile -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 15. [HIGH] Untrusted input from getenv() may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 50%  
- **Component:** `samples/sample-lumen-baseline/usr/sbin/lighttpd`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `410b582d87c85842` (triage: new)  

In review_request_path, data from source getenv() can reach sink strcpy() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-lumen-baseline/usr/sbin/lighttpd` @ `review_request_path` `0x10520`:

```
getenv -> review_request_path -> normalize_profile -> copy_profile -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 16. [HIGH] Cross-binary: getenv() in busybox may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-lumen-baseline/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `5f44d94bdb0eb398` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-lumen-baseline/bin/busybox` @ `review_request_path` `0x10520`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> copy_profile @ video-agent (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 17. [HIGH] Cross-binary: getenv() in busybox may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-lumen-baseline/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `1aa0a2bde6b86803` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-lumen-baseline/bin/busybox` @ `review_request_path` `0x10520`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> copy_profile @ lighttpd (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 18. [HIGH] Cross-binary: getenv() in video-agent may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-lumen-baseline/usr/sbin/video-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `259f385f73130dbc` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-lumen-baseline/usr/sbin/video-agent` @ `review_request_path` `0x10520`:

```
getenv() -> review_request_path @ video-agent -> normalize_profile @ video-agent -> copy_profile @ busybox (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 19. [HIGH] Cross-binary: getenv() in video-agent may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-lumen-baseline/usr/sbin/video-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `cf487a87c1391283` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-lumen-baseline/usr/sbin/video-agent` @ `review_request_path` `0x10520`:

```
getenv() -> review_request_path @ video-agent -> normalize_profile @ video-agent -> copy_profile @ lighttpd (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 20. [HIGH] Cross-binary: getenv() in lighttpd may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-lumen-baseline/usr/sbin/lighttpd`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `6d13711dc8e501da` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-lumen-baseline/usr/sbin/lighttpd` @ `review_request_path` `0x10520`:

```
getenv() -> review_request_path @ lighttpd -> normalize_profile @ lighttpd -> copy_profile @ busybox (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 21. [HIGH] Cross-binary: getenv() in lighttpd may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-lumen-baseline/usr/sbin/lighttpd`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `dfffa1dbe4803052` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-lumen-baseline/usr/sbin/lighttpd` @ `review_request_path` `0x10520`:

```
getenv() -> review_request_path @ lighttpd -> normalize_profile @ lighttpd -> copy_profile @ video-agent (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 22. [MEDIUM] busybox 1.38.0: CVE-2026-157324

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `aaec4edac8c86123` (triage: new)  
- **CVE:** CVE-2026-157324  

CGI proxy-environment injection in BusyBox httpd; review whether CGI invokes outbound HTTP clients.

Evidence — `samples/sample-lumen-baseline/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 23. [MEDIUM] busybox 1.38.0: CVE-2026-38754

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `570667e8688a9f24` (triage: new)  
- **CVE:** CVE-2026-38754  

BusyBox ash word-splitting heap overflow; review untrusted shell-script handling.

Evidence — `samples/sample-lumen-baseline/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 24. [MEDIUM] busybox 1.38.0: CVE-2026-38753

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `672dbf5e49d44b89` (triage: new)  
- **CVE:** CVE-2026-38753  

BusyBox awk substitution use-after-free with crafted AWK input.

Evidence — `samples/sample-lumen-baseline/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 25. [MEDIUM] Untrusted input from getenv() may reach printf()

- **Class:** format_string  
- **Confidence:** 50%  
- **Component:** `samples/sample-lumen-baseline/bin/busybox`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `e5418aff5918f9b3` (triage: new)  

In review_request_path, data from source getenv() can reach sink printf() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-lumen-baseline/bin/busybox` @ `review_request_path` `0x10520`:

```
getenv -> review_request_path -> normalize_profile -> format_event -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 26. [MEDIUM] Untrusted input from getenv() may reach printf()

- **Class:** format_string  
- **Confidence:** 50%  
- **Component:** `samples/sample-lumen-baseline/usr/sbin/video-agent`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `ea3382affec4180d` (triage: new)  

In review_request_path, data from source getenv() can reach sink printf() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-lumen-baseline/usr/sbin/video-agent` @ `review_request_path` `0x10520`:

```
getenv -> review_request_path -> normalize_profile -> format_event -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 27. [MEDIUM] Untrusted input from getenv() may reach printf()

- **Class:** format_string  
- **Confidence:** 50%  
- **Component:** `samples/sample-lumen-baseline/usr/sbin/lighttpd`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `a4d0eb8f0f6b1856` (triage: new)  

In review_request_path, data from source getenv() can reach sink printf() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-lumen-baseline/usr/sbin/lighttpd` @ `review_request_path` `0x10520`:

```
getenv -> review_request_path -> normalize_profile -> format_event -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 28. [MEDIUM] Cross-binary: getenv() in busybox may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-lumen-baseline/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `69f512d52c75478e` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-lumen-baseline/bin/busybox` @ `review_request_path` `0x10520`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> format_event @ video-agent (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 29. [MEDIUM] Cross-binary: getenv() in busybox may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-lumen-baseline/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `147dc468f147150d` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-lumen-baseline/bin/busybox` @ `review_request_path` `0x10520`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> format_event @ lighttpd (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 30. [MEDIUM] Cross-binary: getenv() in video-agent may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-lumen-baseline/usr/sbin/video-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `5421a0f4e1dedc48` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-lumen-baseline/usr/sbin/video-agent` @ `review_request_path` `0x10520`:

```
getenv() -> review_request_path @ video-agent -> normalize_profile @ video-agent -> format_event @ busybox (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 31. [MEDIUM] Cross-binary: getenv() in video-agent may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-lumen-baseline/usr/sbin/video-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `d189249cba869095` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-lumen-baseline/usr/sbin/video-agent` @ `review_request_path` `0x10520`:

```
getenv() -> review_request_path @ video-agent -> normalize_profile @ video-agent -> format_event @ lighttpd (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 32. [MEDIUM] Cross-binary: getenv() in lighttpd may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-lumen-baseline/usr/sbin/lighttpd`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `8da8ff31b78af380` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-lumen-baseline/usr/sbin/lighttpd` @ `review_request_path` `0x10520`:

```
getenv() -> review_request_path @ lighttpd -> normalize_profile @ lighttpd -> format_event @ busybox (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 33. [MEDIUM] Cross-binary: getenv() in lighttpd may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-lumen-baseline/usr/sbin/lighttpd`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `8c5ec0444e9a050a` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-lumen-baseline/usr/sbin/lighttpd` @ `review_request_path` `0x10520`:

```
getenv() -> review_request_path @ lighttpd -> normalize_profile @ lighttpd -> format_event @ video-agent (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 34. [MEDIUM] WPS enabled in config

- **Class:** weak_wifi_config  
- **Confidence:** 40%  
- **Component:** `/etc/config/device.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `bff487f5b4c66028` (triage: new)  

/etc/config/device.conf: WPS enabled in config -- `wps_enable=1`

Evidence — `samples/sample-lumen-baseline/etc/config/device.conf` @ `(module)`:

```asm
wps_enable=1
```

**Remediation:** Disable WPS; its PIN mechanism is brute-forceable and a common Wi-Fi compromise vector.

### 35. [LOW] Call to unsafe function printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-lumen-baseline/bin/busybox`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `08ea03946fd9ccfe` (triage: new)  

printf: format-string risk if arg is attacker-controlled.

Evidence — `samples/sample-lumen-baseline/bin/busybox` @ `format_event` `0x104e4`:

```asm
bl #0x10380  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 36. [LOW] Call to unsafe function printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-lumen-baseline/usr/sbin/video-agent`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `8b99c5a7c2a5a547` (triage: new)  

printf: format-string risk if arg is attacker-controlled.

Evidence — `samples/sample-lumen-baseline/usr/sbin/video-agent` @ `format_event` `0x104e4`:

```asm
bl #0x10380  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 37. [LOW] Call to unsafe function printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-lumen-baseline/usr/sbin/lighttpd`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `eecac2c33da7857f` (triage: new)  

printf: format-string risk if arg is attacker-controlled.

Evidence — `samples/sample-lumen-baseline/usr/sbin/lighttpd` @ `format_event` `0x104e4`:

```asm
bl #0x10380  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 38. [LOW] busybox 1.38.0: CVE-2026-38755

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `1826f9a6e28277aa` (triage: new)  
- **CVE:** CVE-2026-38755  

BusyBox ash command-evaluation memory corruption with crafted shell input.

Evidence — `samples/sample-lumen-baseline/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 39. [LOW] Debug/verbose mode enabled in config

- **Class:** debug_mode_enabled  
- **Confidence:** 40%  
- **Component:** `/etc/config/video.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `20d32f89520c581a` (triage: new)  

/etc/config/video.conf: Debug/verbose mode enabled in config -- `debug_capture=1`

Evidence — `samples/sample-lumen-baseline/etc/config/video.conf` @ `(module)`:

```asm
debug_capture=1
```

**Remediation:** Disable debug logging in production builds; it can leak internal state and credentials.

### 40. [LOW] Debug/verbose mode enabled in config

- **Class:** debug_mode_enabled  
- **Confidence:** 40%  
- **Component:** `/etc/config/device.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `5647701bac89db58` (triage: new)  

/etc/config/device.conf: Debug/verbose mode enabled in config -- `debug_enable=1`

Evidence — `samples/sample-lumen-baseline/etc/config/device.conf` @ `(module)`:

```asm
debug_enable=1
```

**Remediation:** Disable debug logging in production builds; it can leak internal state and credentials.

### 41. [LOW] UPnP enabled in config

- **Class:** expanded_attack_surface  
- **Confidence:** 35%  
- **Component:** `/etc/config/device.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `701cd3d61c72a68e` (triage: new)  

/etc/config/device.conf: UPnP enabled in config -- `upnp_enable=1`

Evidence — `samples/sample-lumen-baseline/etc/config/device.conf` @ `(module)`:

```asm
upnp_enable=1
```

**Remediation:** Disable UPnP unless required; it lets LAN devices open arbitrary ports on the WAN side.

### 42. [INFO] Startup/service script: S20management

- **Class:** init_script  
- **Confidence:** 60%  
- **Component:** `/etc/init.d/S20management`  
- **Rule:** `fs-hardening`  
- **Finding ID:** `28d40a6322a62dd9` (triage: new)  

/etc/init.d/S20management runs at boot/service start; review the services it launches as part of the attack surface.

Evidence — `samples/sample-lumen-baseline/etc/init.d/S20management` @ `(module)`:

```asm
-rwxr-xr-x
```

**Remediation:** Disable unnecessary services.
