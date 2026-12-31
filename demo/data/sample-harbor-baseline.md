> Recorded engine heuristics over project-authored fixtures. Component banners and applet names are synthetic; third-party software and CVE implementations are not bundled. A version match is not proof of applicability or exploitability.

# Firmware analysis report: samples/sample-harbor-baseline

*Generated 2026-12-31T11:46:23.599435+00:00 by defile 2.8.0+defile.2*

## Executive summary

- Binaries analyzed: **4**
- Findings: **58** (critical 0, high 29, medium 20, low 8)
- Known CVEs correlated: CVE-2026-157324, CVE-2026-38753, CVE-2026-38754, CVE-2026-38755

## Binaries

| Path | Arch | Bits | Endian | NX | Canary | RELRO | PIE | Stripped |
|------|------|------|--------|----|--------|-------|-----|----------|
| `samples/sample-harbor-baseline/bin/busybox` | x86_64 | 64 | little | yes | **no** | partial | **no** | **no** |
| `samples/sample-harbor-baseline/usr/sbin/sshd` | x86_64 | 64 | little | yes | **no** | partial | **no** | **no** |
| `samples/sample-harbor-baseline/usr/sbin/edge-agent` | x86_64 | 64 | little | yes | **no** | partial | **no** | **no** |
| `samples/sample-harbor-baseline/usr/bin/sudo` | x86_64 | 64 | little | yes | **no** | partial | **no** | **no** |

## Findings

### 1. [HIGH] World-readable shadow

- **Class:** weak_permissions  
- **Confidence:** 85%  
- **Component:** `/etc/shadow`  
- **Rule:** `fs-hardening`  
- **Finding ID:** `4749bf5a27ce2b5b` (triage: new)  

/etc/shadow contains password hashes and is world-readable.

Evidence — `samples/sample-harbor-baseline/etc/shadow` @ `(module)`:

```asm
-rw-r--r--
```

**Remediation:** chmod 600 (root-only).

### 2. [HIGH] Call to unsafe function strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-harbor-baseline/bin/busybox`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `d599c54e028d7e04` (triage: new)  

strcpy: unbounded copy into fixed buffer.

Evidence — `samples/sample-harbor-baseline/bin/busybox` @ `copy_profile` `0x4011bd`:

```asm
call 0x401080  <strcpy>
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 3. [HIGH] Call to unsafe function strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-harbor-baseline/usr/sbin/sshd`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `9ad5e88eafa6626a` (triage: new)  

strcpy: unbounded copy into fixed buffer.

Evidence — `samples/sample-harbor-baseline/usr/sbin/sshd` @ `copy_profile` `0x4011bd`:

```asm
call 0x401080  <strcpy>
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 4. [HIGH] Call to unsafe function strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-harbor-baseline/usr/sbin/edge-agent`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `d9705dcf73640f51` (triage: new)  

strcpy: unbounded copy into fixed buffer.

Evidence — `samples/sample-harbor-baseline/usr/sbin/edge-agent` @ `copy_profile` `0x4011bd`:

```asm
call 0x401080  <strcpy>
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 5. [HIGH] Call to unsafe function strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-harbor-baseline/usr/bin/sudo`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `25886565328a68cb` (triage: new)  

strcpy: unbounded copy into fixed buffer.

Evidence — `samples/sample-harbor-baseline/usr/bin/sudo` @ `copy_profile` `0x4011bd`:

```asm
call 0x401080  <strcpy>
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 6. [HIGH] eval on dynamic data

- **Class:** command_injection  
- **Confidence:** 70%  
- **Component:** `samples/sample-harbor-baseline/www/cgi-bin/diagnostics.cgi`  
- **Rule:** `script-cmd-injection`  
- **Finding ID:** `2c31d0baf59a0e7f` (triage: new)  

eval re-parses and executes a constructed string; if any part is attacker-influenced this is command injection.

Evidence — `samples/sample-harbor-baseline/www/cgi-bin/diagnostics.cgi` @ `line 5`:

```asm
eval "$query"
```

**Remediation:** Validate/allowlist inputs; avoid eval and shell interpolation; quote variables; use fixed argument vectors.

### 7. [HIGH] PHP command execution on dynamic data

- **Class:** command_injection  
- **Confidence:** 70%  
- **Component:** `samples/sample-harbor-baseline/www/status.php`  
- **Rule:** `script-cmd-injection:php`  
- **Finding ID:** `9a8dadc2ef0c5683` (triage: new)  

Untrusted/dynamic data reaches a PHP shell-exec sink; shell metacharacters in the input yield command injection.

Evidence — `samples/sample-harbor-baseline/www/status.php` @ `line 5`:

```asm
system($query);
```

**Remediation:** Validate/allowlist inputs; avoid eval and shell interpolation; use parameterized/argument-vector APIs; for includes use a fixed allowlist of paths.

### 8. [HIGH] Python os.system/os.popen on dynamic data

- **Class:** command_injection  
- **Confidence:** 70%  
- **Component:** `samples/sample-harbor-baseline/usr/lib/maintenance.py`  
- **Rule:** `script-cmd-injection:python`  
- **Finding ID:** `e72f3e42ae806de5` (triage: new)  

Dynamic data passed to os.system/os.popen runs through the shell.

Evidence — `samples/sample-harbor-baseline/usr/lib/maintenance.py` @ `line 5`:

```asm
os.system(command)
```

**Remediation:** Validate/allowlist inputs; avoid eval and shell interpolation; use parameterized/argument-vector APIs; for includes use a fixed allowlist of paths.

### 9. [HIGH] passwd: standalone binary shadows busybox applet

- **Class:** suspected_backdoor  
- **Confidence:** 65%  
- **Component:** `/etc/passwd`  
- **Rule:** `non-busybox-command`  
- **Finding ID:** `89ac79a854ff86e3` (triage: new)  

/etc/passwd is a standalone file implementing 'passwd', a command busybox (present in this firmware) conventionally provides via symlink. This deviates from the expected pattern for a security-sensitive command and may indicate a planted replacement (backdoor) rather than a legitimate separately-built utility.

Evidence — `samples/sample-harbor-baseline/etc/passwd` @ `(module)`:

**Remediation:** Verify /etc/passwd's provenance and behavior; if unintended, remove it and restore the busybox symlink.

### 10. [HIGH] dropbear: standalone binary shadows busybox applet

- **Class:** suspected_backdoor  
- **Confidence:** 65%  
- **Component:** `/etc/config/dropbear`  
- **Rule:** `non-busybox-command`  
- **Finding ID:** `bcaaf6ca5af42694` (triage: new)  

/etc/config/dropbear is a standalone file implementing 'dropbear', a command busybox (present in this firmware) conventionally provides via symlink. This deviates from the expected pattern for a security-sensitive command and may indicate a planted replacement (backdoor) rather than a legitimate separately-built utility.

Evidence — `samples/sample-harbor-baseline/etc/config/dropbear` @ `(module)`:

**Remediation:** Verify /etc/config/dropbear's provenance and behavior; if unintended, remove it and restore the busybox symlink.

### 11. [HIGH] sshd: standalone binary shadows busybox applet

- **Class:** suspected_backdoor  
- **Confidence:** 65%  
- **Component:** `/usr/sbin/sshd`  
- **Rule:** `non-busybox-command`  
- **Finding ID:** `7f92c24ef0419d36` (triage: new)  

/usr/sbin/sshd is a standalone ELF binary implementing 'sshd', a command busybox (present in this firmware) conventionally provides via symlink. This deviates from the expected pattern for a security-sensitive command and may indicate a planted replacement (backdoor) rather than a legitimate separately-built utility.

Evidence — `samples/sample-harbor-baseline/usr/sbin/sshd` @ `(module)`:

**Remediation:** Verify /usr/sbin/sshd's provenance and behavior; if unintended, remove it and restore the busybox symlink.

### 12. [HIGH] Hardcoded credential (admin_password)

- **Class:** hardcoded_credential  
- **Confidence:** 60%  
- **Component:** `samples/sample-harbor-baseline/etc/config/management.conf`  
- **Rule:** `embedded-secret`  
- **Finding ID:** `be2a83c9b2eb4370` (triage: new)  

Assignment of admin_password to a literal value.

Evidence — `samples/sample-harbor-baseline/etc/config/management.conf` @ `(module)`:

```asm
admin_password=DEM…RD (len 29)
```

**Remediation:** Do not ship literal credentials; load from provisioned secure storage.

### 13. [HIGH] Telnet service enabled in config

- **Class:** insecure_service_enabled  
- **Confidence:** 60%  
- **Component:** `/etc/config/device.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `2d8c02307bcb3dff` (triage: new)  

/etc/config/device.conf: Telnet service enabled in config -- `telnet_enable=1`

Evidence — `samples/sample-harbor-baseline/etc/config/device.conf` @ `(module)`:

```asm
telnet_enable=1
```

**Remediation:** Disable telnet; use SSH with key auth or a local-only management interface instead.

### 14. [HIGH] Untrusted input from getenv() may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 50%  
- **Component:** `samples/sample-harbor-baseline/bin/busybox`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `c26e11550e70f051` (triage: new)  

In review_request_path, data from source getenv() can reach sink strcpy() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-harbor-baseline/bin/busybox` @ `review_request_path` `0x401220`:

```
getenv -> review_request_path -> normalize_profile -> copy_profile -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 15. [HIGH] Untrusted input from getenv() may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 50%  
- **Component:** `samples/sample-harbor-baseline/usr/sbin/sshd`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `08f652ff66dd6c40` (triage: new)  

In review_request_path, data from source getenv() can reach sink strcpy() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-harbor-baseline/usr/sbin/sshd` @ `review_request_path` `0x401220`:

```
getenv -> review_request_path -> normalize_profile -> copy_profile -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 16. [HIGH] Untrusted input from getenv() may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 50%  
- **Component:** `samples/sample-harbor-baseline/usr/sbin/edge-agent`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `f2a83d641a54fb6d` (triage: new)  

In review_request_path, data from source getenv() can reach sink strcpy() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-harbor-baseline/usr/sbin/edge-agent` @ `review_request_path` `0x401220`:

```
getenv -> review_request_path -> normalize_profile -> copy_profile -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 17. [HIGH] Untrusted input from getenv() may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 50%  
- **Component:** `samples/sample-harbor-baseline/usr/bin/sudo`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `4f2ceb042d4b344d` (triage: new)  

In review_request_path, data from source getenv() can reach sink strcpy() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-harbor-baseline/usr/bin/sudo` @ `review_request_path` `0x401220`:

```
getenv -> review_request_path -> normalize_profile -> copy_profile -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 18. [HIGH] Cross-binary: getenv() in busybox may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-baseline/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `05685d8bd6d1778d` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-baseline/bin/busybox` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> copy_profile @ sshd (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 19. [HIGH] Cross-binary: getenv() in busybox may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-baseline/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `09f04c8143f40b2f` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-baseline/bin/busybox` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> copy_profile @ edge-agent (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 20. [HIGH] Cross-binary: getenv() in busybox may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-baseline/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `1a5323aa92c9e367` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-baseline/bin/busybox` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> copy_profile @ sudo (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 21. [HIGH] Cross-binary: getenv() in sshd may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-baseline/usr/sbin/sshd`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `289dc5e6f6dfd475` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-baseline/usr/sbin/sshd` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ sshd -> normalize_profile @ sshd -> copy_profile @ busybox (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 22. [HIGH] Cross-binary: getenv() in sshd may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-baseline/usr/sbin/sshd`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `db413bd1302f5e87` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-baseline/usr/sbin/sshd` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ sshd -> normalize_profile @ sshd -> copy_profile @ edge-agent (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 23. [HIGH] Cross-binary: getenv() in sshd may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-baseline/usr/sbin/sshd`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `d026c1f32af854c6` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-baseline/usr/sbin/sshd` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ sshd -> normalize_profile @ sshd -> copy_profile @ sudo (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 24. [HIGH] Cross-binary: getenv() in edge-agent may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-baseline/usr/sbin/edge-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `049107312c19310d` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-baseline/usr/sbin/edge-agent` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ edge-agent -> normalize_profile @ edge-agent -> copy_profile @ busybox (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 25. [HIGH] Cross-binary: getenv() in edge-agent may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-baseline/usr/sbin/edge-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `c0b40b186bcb6f62` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-baseline/usr/sbin/edge-agent` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ edge-agent -> normalize_profile @ edge-agent -> copy_profile @ sshd (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 26. [HIGH] Cross-binary: getenv() in edge-agent may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-baseline/usr/sbin/edge-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `416a49843e1eb761` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-baseline/usr/sbin/edge-agent` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ edge-agent -> normalize_profile @ edge-agent -> copy_profile @ sudo (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 27. [HIGH] Cross-binary: getenv() in sudo may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-baseline/usr/bin/sudo`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `f93b399d38ace1da` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-baseline/usr/bin/sudo` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ sudo -> normalize_profile @ sudo -> copy_profile @ busybox (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 28. [HIGH] Cross-binary: getenv() in sudo may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-baseline/usr/bin/sudo`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `373f1f191666fef4` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-baseline/usr/bin/sudo` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ sudo -> normalize_profile @ sudo -> copy_profile @ sshd (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 29. [HIGH] Cross-binary: getenv() in sudo may reach strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-baseline/usr/bin/sudo`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `82867086df557934` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink strcpy() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-baseline/usr/bin/sudo` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ sudo -> normalize_profile @ sudo -> copy_profile @ edge-agent (cross) -> strcpy()
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 30. [MEDIUM] busybox 1.38.0: CVE-2026-157324

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `80822398a0728f25` (triage: new)  
- **CVE:** CVE-2026-157324  

CGI proxy-environment injection in BusyBox httpd; review whether CGI invokes outbound HTTP clients.

Evidence — `samples/sample-harbor-baseline/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 31. [MEDIUM] busybox 1.38.0: CVE-2026-38754

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `5b1450fa15baa3b6` (triage: new)  
- **CVE:** CVE-2026-38754  

BusyBox ash word-splitting heap overflow; review untrusted shell-script handling.

Evidence — `samples/sample-harbor-baseline/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 32. [MEDIUM] busybox 1.38.0: CVE-2026-38753

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `8e410c3b349568ab` (triage: new)  
- **CVE:** CVE-2026-38753  

BusyBox awk substitution use-after-free with crafted AWK input.

Evidence — `samples/sample-harbor-baseline/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 33. [MEDIUM] Untrusted input from getenv() may reach printf()

- **Class:** format_string  
- **Confidence:** 50%  
- **Component:** `samples/sample-harbor-baseline/bin/busybox`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `e6803942b3976e98` (triage: new)  

In review_request_path, data from source getenv() can reach sink printf() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-harbor-baseline/bin/busybox` @ `review_request_path` `0x401220`:

```
getenv -> review_request_path -> normalize_profile -> format_event -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 34. [MEDIUM] Untrusted input from getenv() may reach printf()

- **Class:** format_string  
- **Confidence:** 50%  
- **Component:** `samples/sample-harbor-baseline/usr/sbin/sshd`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `baeae7de803495ba` (triage: new)  

In review_request_path, data from source getenv() can reach sink printf() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-harbor-baseline/usr/sbin/sshd` @ `review_request_path` `0x401220`:

```
getenv -> review_request_path -> normalize_profile -> format_event -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 35. [MEDIUM] Untrusted input from getenv() may reach printf()

- **Class:** format_string  
- **Confidence:** 50%  
- **Component:** `samples/sample-harbor-baseline/usr/sbin/edge-agent`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `7af8fa7b9b150f44` (triage: new)  

In review_request_path, data from source getenv() can reach sink printf() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-harbor-baseline/usr/sbin/edge-agent` @ `review_request_path` `0x401220`:

```
getenv -> review_request_path -> normalize_profile -> format_event -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 36. [MEDIUM] Untrusted input from getenv() may reach printf()

- **Class:** format_string  
- **Confidence:** 50%  
- **Component:** `samples/sample-harbor-baseline/usr/bin/sudo`  
- **Rule:** `taint-reachability`  
- **Finding ID:** `e18a020a9cd179dd` (triage: new)  

In review_request_path, data from source getenv() can reach sink printf() via the call graph. Heuristic; verify the data actually flows into the sink argument.

Evidence — `samples/sample-harbor-baseline/usr/bin/sudo` @ `review_request_path` `0x401220`:

```
getenv -> review_request_path -> normalize_profile -> format_event -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 37. [MEDIUM] Cross-binary: getenv() in busybox may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-baseline/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `47749019204e0137` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-baseline/bin/busybox` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> format_event @ sshd (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 38. [MEDIUM] Cross-binary: getenv() in busybox may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-baseline/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `e9186f6c06cdc690` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-baseline/bin/busybox` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> format_event @ edge-agent (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 39. [MEDIUM] Cross-binary: getenv() in busybox may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-baseline/bin/busybox`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `0fd67aebcab6b3b0` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-baseline/bin/busybox` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ busybox -> normalize_profile @ busybox -> format_event @ sudo (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 40. [MEDIUM] Cross-binary: getenv() in sshd may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-baseline/usr/sbin/sshd`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `950c297a2e78804c` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-baseline/usr/sbin/sshd` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ sshd -> normalize_profile @ sshd -> format_event @ busybox (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 41. [MEDIUM] Cross-binary: getenv() in sshd may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-baseline/usr/sbin/sshd`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `168beb6a2dec1ecb` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-baseline/usr/sbin/sshd` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ sshd -> normalize_profile @ sshd -> format_event @ edge-agent (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 42. [MEDIUM] Cross-binary: getenv() in sshd may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-baseline/usr/sbin/sshd`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `f9a5434d7780cc9c` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-baseline/usr/sbin/sshd` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ sshd -> normalize_profile @ sshd -> format_event @ sudo (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 43. [MEDIUM] Cross-binary: getenv() in edge-agent may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-baseline/usr/sbin/edge-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `2387e21d98a4ddf7` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-baseline/usr/sbin/edge-agent` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ edge-agent -> normalize_profile @ edge-agent -> format_event @ busybox (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 44. [MEDIUM] Cross-binary: getenv() in edge-agent may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-baseline/usr/sbin/edge-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `e3d47c9c5593f4d7` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-baseline/usr/sbin/edge-agent` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ edge-agent -> normalize_profile @ edge-agent -> format_event @ sshd (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 45. [MEDIUM] Cross-binary: getenv() in edge-agent may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-baseline/usr/sbin/edge-agent`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `adb02d8830d9af41` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-baseline/usr/sbin/edge-agent` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ edge-agent -> normalize_profile @ edge-agent -> format_event @ sudo (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 46. [MEDIUM] Cross-binary: getenv() in sudo may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-baseline/usr/bin/sudo`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `ff3f56592d7e2926` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-baseline/usr/bin/sudo` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ sudo -> normalize_profile @ sudo -> format_event @ busybox (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 47. [MEDIUM] Cross-binary: getenv() in sudo may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-baseline/usr/bin/sudo`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `1939c98ddebf5f5f` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-baseline/usr/bin/sudo` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ sudo -> normalize_profile @ sudo -> format_event @ sshd (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 48. [MEDIUM] Cross-binary: getenv() in sudo may reach printf()

- **Class:** format_string  
- **Confidence:** 45%  
- **Component:** `samples/sample-harbor-baseline/usr/bin/sudo`  
- **Rule:** `cross-binary-taint`  
- **Finding ID:** `1055d0e26da55d15` (triage: new)  

Untrusted data from getenv() enters review_request_path and can reach sink printf() in another binary via the global call graph. Heuristic; verify the argument actually flows across the boundary.

Evidence — `samples/sample-harbor-baseline/usr/bin/sudo` @ `review_request_path` `0x401220`:

```
getenv() -> review_request_path @ sudo -> normalize_profile @ sudo -> format_event @ edge-agent (cross) -> printf()
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 49. [MEDIUM] WPS enabled in config

- **Class:** weak_wifi_config  
- **Confidence:** 40%  
- **Component:** `/etc/config/device.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `611622b225828d66` (triage: new)  

/etc/config/device.conf: WPS enabled in config -- `wps_enable=1`

Evidence — `samples/sample-harbor-baseline/etc/config/device.conf` @ `(module)`:

```asm
wps_enable=1
```

**Remediation:** Disable WPS; its PIN mechanism is brute-forceable and a common Wi-Fi compromise vector.

### 50. [LOW] Call to unsafe function printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-harbor-baseline/bin/busybox`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `c7d02efc0a4ae19a` (triage: new)  

printf: format-string risk if arg is attacker-controlled.

Evidence — `samples/sample-harbor-baseline/bin/busybox` @ `format_event` `0x4011ed`:

```asm
call 0x4010a0  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 51. [LOW] Call to unsafe function printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-harbor-baseline/usr/sbin/sshd`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `df2fc3670ce3f31e` (triage: new)  

printf: format-string risk if arg is attacker-controlled.

Evidence — `samples/sample-harbor-baseline/usr/sbin/sshd` @ `format_event` `0x4011ed`:

```asm
call 0x4010a0  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 52. [LOW] Call to unsafe function printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-harbor-baseline/usr/sbin/edge-agent`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `a519dcf5b53c9534` (triage: new)  

printf: format-string risk if arg is attacker-controlled.

Evidence — `samples/sample-harbor-baseline/usr/sbin/edge-agent` @ `format_event` `0x4011ed`:

```asm
call 0x4010a0  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 53. [LOW] Call to unsafe function printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-harbor-baseline/usr/bin/sudo`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `732ee6a73eeff152` (triage: new)  

printf: format-string risk if arg is attacker-controlled.

Evidence — `samples/sample-harbor-baseline/usr/bin/sudo` @ `format_event` `0x4011ed`:

```asm
call 0x4010a0  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 54. [LOW] busybox 1.38.0: CVE-2026-38755

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.38.0`  
- **Rule:** `known-cve`  
- **Finding ID:** `926c339bdc44bac2` (triage: new)  
- **CVE:** CVE-2026-38755  

BusyBox ash command-evaluation memory corruption with crafted shell input.

Evidence — `samples/sample-harbor-baseline/bin/busybox` @ `(module)`:

```asm
BusyBox v1.38.0
```

**Remediation:** Upgrade busybox to a fixed release.

### 55. [LOW] World-writable file

- **Class:** world_writable_file  
- **Confidence:** 50%  
- **Component:** `/etc/sudoers`  
- **Rule:** `fs-hardening`  
- **Finding ID:** `c5751ae634a08308` (triage: new)  

/etc/sudoers is writable by any user.

Evidence — `samples/sample-harbor-baseline/etc/sudoers` @ `(module)`:

```asm
-rw-rw-rw-
```

**Remediation:** Remove world-write (chmod o-w).

### 56. [LOW] Debug/verbose mode enabled in config

- **Class:** debug_mode_enabled  
- **Confidence:** 40%  
- **Component:** `/etc/config/device.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `551f0868ea073a61` (triage: new)  

/etc/config/device.conf: Debug/verbose mode enabled in config -- `debug_enable=1`

Evidence — `samples/sample-harbor-baseline/etc/config/device.conf` @ `(module)`:

```asm
debug_enable=1
```

**Remediation:** Disable debug logging in production builds; it can leak internal state and credentials.

### 57. [LOW] UPnP enabled in config

- **Class:** expanded_attack_surface  
- **Confidence:** 35%  
- **Component:** `/etc/config/device.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `28150a04096002e4` (triage: new)  

/etc/config/device.conf: UPnP enabled in config -- `upnp_enable=1`

Evidence — `samples/sample-harbor-baseline/etc/config/device.conf` @ `(module)`:

```asm
upnp_enable=1
```

**Remediation:** Disable UPnP unless required; it lets LAN devices open arbitrary ports on the WAN side.

### 58. [INFO] Startup/service script: S20management

- **Class:** init_script  
- **Confidence:** 60%  
- **Component:** `/etc/init.d/S20management`  
- **Rule:** `fs-hardening`  
- **Finding ID:** `a3a9f6d4178c9f86` (triage: new)  

/etc/init.d/S20management runs at boot/service start; review the services it launches as part of the attack surface.

Evidence — `samples/sample-harbor-baseline/etc/init.d/S20management` @ `(module)`:

```asm
-rwxr-xr-x
```

**Remediation:** Disable unnecessary services.
