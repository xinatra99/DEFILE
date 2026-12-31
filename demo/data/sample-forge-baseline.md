> Recorded engine heuristics over project-authored fixtures. Component banners and applet names are synthetic; third-party software and CVE implementations are not bundled. A version match is not proof of applicability or exploitability.

# Firmware analysis report: samples/sample-forge-baseline

*Generated 2026-12-31T13:20:55.724994+00:00 by defile 2.8.0+defile.3*

## Executive summary

- Binaries analyzed: **4**
- Findings: **30** (critical 0, high 14, medium 8, low 7)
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

### 2. [HIGH] Review call to strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-forge-baseline/bin/busybox`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `b9e2039abfc9cb19` (triage: new)  

strcpy: unbounded string copy; verify destination capacity. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

Evidence — `samples/sample-forge-baseline/bin/busybox` @ `copy_profile` `0x400780`:

```asm
bl #0x400610  <strcpy>
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 3. [HIGH] Review call to strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/dropbear`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `945e19347828496a` (triage: new)  

strcpy: unbounded string copy; verify destination capacity. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

Evidence — `samples/sample-forge-baseline/usr/sbin/dropbear` @ `copy_profile` `0x400780`:

```asm
bl #0x400610  <strcpy>
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 4. [HIGH] Review call to strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/field-agent`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `870a29b70ef34a45` (triage: new)  

strcpy: unbounded string copy; verify destination capacity. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

Evidence — `samples/sample-forge-baseline/usr/sbin/field-agent` @ `copy_profile` `0x400780`:

```asm
bl #0x400610  <strcpy>
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 5. [HIGH] Review call to strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/lighttpd`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `736a0c92587ba1c7` (triage: new)  

strcpy: unbounded string copy; verify destination capacity. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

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

### 9. [HIGH] Hardcoded credential (admin_password)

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

### 10. [HIGH] Telnet service enabled in config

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

### 11. [HIGH] Untrusted input from getenv() may reach strcpy()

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

### 12. [HIGH] Untrusted input from getenv() may reach strcpy()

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

### 13. [HIGH] Untrusted input from getenv() may reach strcpy()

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

### 14. [HIGH] Untrusted input from getenv() may reach strcpy()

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

### 15. [MEDIUM] busybox 1.38.0: CVE-2026-157324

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

### 16. [MEDIUM] busybox 1.38.0: CVE-2026-38754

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

### 17. [MEDIUM] busybox 1.38.0: CVE-2026-38753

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

### 18. [MEDIUM] Untrusted input from getenv() may reach printf()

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

### 19. [MEDIUM] Untrusted input from getenv() may reach printf()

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

### 20. [MEDIUM] Untrusted input from getenv() may reach printf()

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

### 21. [MEDIUM] Untrusted input from getenv() may reach printf()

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

### 22. [MEDIUM] WPS enabled in config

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

### 23. [LOW] Review call to printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-forge-baseline/bin/busybox`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `1106dd88692bbb04` (triage: new)  

printf: format-string risk if arg is attacker-controlled. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

Evidence — `samples/sample-forge-baseline/bin/busybox` @ `format_event` `0x4007a8`:

```asm
bl #0x400620  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 24. [LOW] Review call to printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/dropbear`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `e64170cc78ae559b` (triage: new)  

printf: format-string risk if arg is attacker-controlled. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

Evidence — `samples/sample-forge-baseline/usr/sbin/dropbear` @ `format_event` `0x4007a8`:

```asm
bl #0x400620  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 25. [LOW] Review call to printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/field-agent`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `590e0b8ae162e284` (triage: new)  

printf: format-string risk if arg is attacker-controlled. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

Evidence — `samples/sample-forge-baseline/usr/sbin/field-agent` @ `format_event` `0x4007a8`:

```asm
bl #0x400620  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 26. [LOW] Review call to printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-forge-baseline/usr/sbin/lighttpd`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `e9ce50998860f4ca` (triage: new)  

printf: format-string risk if arg is attacker-controlled. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

Evidence — `samples/sample-forge-baseline/usr/sbin/lighttpd` @ `format_event` `0x4007a8`:

```asm
bl #0x400620  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 27. [LOW] busybox 1.38.0: CVE-2026-38755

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

### 28. [LOW] Debug/verbose mode enabled in config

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

### 29. [LOW] UPnP enabled in config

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

### 30. [INFO] Startup/service script: S20management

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
