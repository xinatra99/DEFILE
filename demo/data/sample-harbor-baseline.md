> Recorded engine heuristics over project-authored fixtures. Component banners and applet names are synthetic; third-party software and CVE implementations are not bundled. A version match is not proof of applicability or exploitability.

# Firmware analysis report: samples/sample-harbor-baseline

*Generated 2026-12-31T13:21:02.446762+00:00 by defile 2.8.0+defile.3*

## Executive summary

- Binaries analyzed: **4**
- Findings: **31** (critical 0, high 14, medium 8, low 8)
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

### 2. [HIGH] Review call to strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-harbor-baseline/bin/busybox`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `2a3b1fdf3bd84a29` (triage: new)  

strcpy: unbounded string copy; verify destination capacity. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

Evidence — `samples/sample-harbor-baseline/bin/busybox` @ `copy_profile` `0x4011bd`:

```asm
call 0x401080  <strcpy>
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 3. [HIGH] Review call to strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-harbor-baseline/usr/sbin/sshd`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `a7a0fe5a86eb25e8` (triage: new)  

strcpy: unbounded string copy; verify destination capacity. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

Evidence — `samples/sample-harbor-baseline/usr/sbin/sshd` @ `copy_profile` `0x4011bd`:

```asm
call 0x401080  <strcpy>
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 4. [HIGH] Review call to strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-harbor-baseline/usr/sbin/edge-agent`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `6cd80ad594e68031` (triage: new)  

strcpy: unbounded string copy; verify destination capacity. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

Evidence — `samples/sample-harbor-baseline/usr/sbin/edge-agent` @ `copy_profile` `0x4011bd`:

```asm
call 0x401080  <strcpy>
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 5. [HIGH] Review call to strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-harbor-baseline/usr/bin/sudo`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `609b426ae58dee78` (triage: new)  

strcpy: unbounded string copy; verify destination capacity. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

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

### 9. [HIGH] Hardcoded credential (admin_password)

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

### 10. [HIGH] Telnet service enabled in config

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

### 11. [HIGH] Untrusted input from getenv() may reach strcpy()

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

### 12. [HIGH] Untrusted input from getenv() may reach strcpy()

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

### 13. [HIGH] Untrusted input from getenv() may reach strcpy()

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

### 14. [HIGH] Untrusted input from getenv() may reach strcpy()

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

### 15. [MEDIUM] busybox 1.38.0: CVE-2026-157324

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

### 16. [MEDIUM] busybox 1.38.0: CVE-2026-38754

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

### 17. [MEDIUM] busybox 1.38.0: CVE-2026-38753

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

### 18. [MEDIUM] Untrusted input from getenv() may reach printf()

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

### 19. [MEDIUM] Untrusted input from getenv() may reach printf()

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

### 20. [MEDIUM] Untrusted input from getenv() may reach printf()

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

### 21. [MEDIUM] Untrusted input from getenv() may reach printf()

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

### 22. [MEDIUM] WPS enabled in config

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

### 23. [LOW] Review call to printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-harbor-baseline/bin/busybox`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `d17867856f4ef750` (triage: new)  

printf: format-string risk if arg is attacker-controlled. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

Evidence — `samples/sample-harbor-baseline/bin/busybox` @ `format_event` `0x4011ed`:

```asm
call 0x4010a0  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 24. [LOW] Review call to printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-harbor-baseline/usr/sbin/sshd`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `252466b5a41555ae` (triage: new)  

printf: format-string risk if arg is attacker-controlled. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

Evidence — `samples/sample-harbor-baseline/usr/sbin/sshd` @ `format_event` `0x4011ed`:

```asm
call 0x4010a0  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 25. [LOW] Review call to printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-harbor-baseline/usr/sbin/edge-agent`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `95beadd8e471e174` (triage: new)  

printf: format-string risk if arg is attacker-controlled. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

Evidence — `samples/sample-harbor-baseline/usr/sbin/edge-agent` @ `format_event` `0x4011ed`:

```asm
call 0x4010a0  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 26. [LOW] Review call to printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-harbor-baseline/usr/bin/sudo`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `0ae0d596e4a9db97` (triage: new)  

printf: format-string risk if arg is attacker-controlled. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

Evidence — `samples/sample-harbor-baseline/usr/bin/sudo` @ `format_event` `0x4011ed`:

```asm
call 0x4010a0  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 27. [LOW] busybox 1.38.0: CVE-2026-38755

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

### 28. [LOW] World-writable file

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

### 29. [LOW] Debug/verbose mode enabled in config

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

### 30. [LOW] UPnP enabled in config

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

### 31. [INFO] Startup/service script: S20management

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
