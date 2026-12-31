> Recorded engine heuristics over project-authored fixtures. Component banners and applet names are synthetic; third-party software and CVE implementations are not bundled. A version match is not proof of applicability or exploitability.

# Firmware analysis report: samples/sample-atlas-fleet

*Generated 2026-12-31T13:21:06.934904+00:00 by defile 2.8.0+defile.3*

## Executive summary

- Binaries analyzed: **6**
- Findings: **34** (critical 0, high 14, medium 10, low 7)
- Known CVEs correlated: CVE-2026-157324, CVE-2026-38753, CVE-2026-38754, CVE-2026-38755

## Binaries

| Path | Arch | Bits | Endian | NX | Canary | RELRO | PIE | Stripped |
|------|------|------|--------|----|--------|-------|-----|----------|
| `samples/sample-atlas-fleet/bin/busybox` | x86_64 | 64 | little | yes | **no** | partial | **no** | **no** |
| `samples/sample-atlas-fleet/opt/mips/usr/sbin/router-agent` | mips | 32 | little | yes | **no** | none | **no** | **no** |
| `samples/sample-atlas-fleet/opt/arm/usr/sbin/camera-agent` | arm | 32 | little | yes | **no** | partial | **no** | **no** |
| `samples/sample-atlas-fleet/opt/arm64/usr/sbin/gateway-agent` | aarch64 | 64 | little | yes | **no** | partial | **no** | **no** |
| `samples/sample-atlas-fleet/opt/thumb/usr/sbin/sensor-agent` | arm | 32 | little | yes | **no** | partial | **no** | **no** |
| `samples/sample-atlas-fleet/opt/mipsbe/usr/sbin/recovery-agent` | mips | 32 | big | yes | **no** | none | **no** | **no** |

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

### 2. [HIGH] Review call to strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-atlas-fleet/bin/busybox`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `cc613827aa20774f` (triage: new)  

strcpy: unbounded string copy; verify destination capacity. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

Evidence — `samples/sample-atlas-fleet/bin/busybox` @ `copy_profile` `0x4011bd`:

```asm
call 0x401080  <strcpy>
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 3. [HIGH] Review call to strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-atlas-fleet/opt/arm/usr/sbin/camera-agent`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `19f80a8e38780935` (triage: new)  

strcpy: unbounded string copy; verify destination capacity. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

Evidence — `samples/sample-atlas-fleet/opt/arm/usr/sbin/camera-agent` @ `copy_profile` `0x104b4`:

```asm
bl #0x1038c  <strcpy>
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 4. [HIGH] Review call to strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-atlas-fleet/opt/arm64/usr/sbin/gateway-agent`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `935a7a87033dc34b` (triage: new)  

strcpy: unbounded string copy; verify destination capacity. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

Evidence — `samples/sample-atlas-fleet/opt/arm64/usr/sbin/gateway-agent` @ `copy_profile` `0x400780`:

```asm
bl #0x400610  <strcpy>
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 5. [HIGH] Review call to strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-atlas-fleet/opt/thumb/usr/sbin/sensor-agent`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `b7cd099106bfb9d5` (triage: new)  

strcpy: unbounded string copy; verify destination capacity. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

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

### 9. [HIGH] Hardcoded credential (admin_password)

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

### 10. [HIGH] Telnet service enabled in config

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

### 11. [HIGH] Untrusted input from getenv() may reach strcpy()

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

### 12. [HIGH] Untrusted input from getenv() may reach strcpy()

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

### 13. [HIGH] Untrusted input from getenv() may reach strcpy()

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

### 14. [HIGH] Untrusted input from getenv() may reach strcpy()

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

### 15. [MEDIUM] busybox 1.38.0: CVE-2026-157324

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

### 16. [MEDIUM] busybox 1.38.0: CVE-2026-38754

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

### 17. [MEDIUM] busybox 1.38.0: CVE-2026-38753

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

### 18. [MEDIUM] Untrusted input from getenv() may reach printf()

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

### 19. [MEDIUM] Untrusted input from getenv() may reach printf()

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

### 20. [MEDIUM] Untrusted input from getenv() may reach printf()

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

### 21. [MEDIUM] Untrusted input from getenv() may reach printf()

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

### 22. [MEDIUM] Imported API requires review: strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 40%  
- **Component:** `samples/sample-atlas-fleet/opt/mips/usr/sbin/router-agent`  
- **Rule:** `unsafe-api:import`  
- **Finding ID:** `1c03afa7242bb54a` (triage: new)  

strcpy is imported (unbounded string copy; verify destination capacity). No call-site evidence was resolved for this import; presence does not prove execution or a vulnerability.

Evidence — `samples/sample-atlas-fleet/opt/mips/usr/sbin/router-agent` @ `(module)`:

```asm
imports strcpy
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 23. [MEDIUM] Imported API requires review: strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 40%  
- **Component:** `samples/sample-atlas-fleet/opt/mipsbe/usr/sbin/recovery-agent`  
- **Rule:** `unsafe-api:import`  
- **Finding ID:** `5fcaf4a636981b40` (triage: new)  

strcpy is imported (unbounded string copy; verify destination capacity). No call-site evidence was resolved for this import; presence does not prove execution or a vulnerability.

Evidence — `samples/sample-atlas-fleet/opt/mipsbe/usr/sbin/recovery-agent` @ `(module)`:

```asm
imports strcpy
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 24. [MEDIUM] WPS enabled in config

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

### 25. [LOW] Review call to printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-atlas-fleet/bin/busybox`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `7f3f4e3e3f3add0f` (triage: new)  

printf: format-string risk if arg is attacker-controlled. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

Evidence — `samples/sample-atlas-fleet/bin/busybox` @ `format_event` `0x4011ed`:

```asm
call 0x4010a0  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 26. [LOW] Review call to printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-atlas-fleet/opt/arm/usr/sbin/camera-agent`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `1478448f57b05eb9` (triage: new)  

printf: format-string risk if arg is attacker-controlled. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

Evidence — `samples/sample-atlas-fleet/opt/arm/usr/sbin/camera-agent` @ `format_event` `0x104e4`:

```asm
bl #0x10380  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 27. [LOW] Review call to printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-atlas-fleet/opt/arm64/usr/sbin/gateway-agent`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `0282c016d4dc6e3b` (triage: new)  

printf: format-string risk if arg is attacker-controlled. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

Evidence — `samples/sample-atlas-fleet/opt/arm64/usr/sbin/gateway-agent` @ `format_event` `0x4007a8`:

```asm
bl #0x400620  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 28. [LOW] Review call to printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-atlas-fleet/opt/thumb/usr/sbin/sensor-agent`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `5925194f74c3aedc` (triage: new)  

printf: format-string risk if arg is attacker-controlled. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

Evidence — `samples/sample-atlas-fleet/opt/thumb/usr/sbin/sensor-agent` @ `format_event` `0x104c8`:

```asm
blx #0x10380  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 29. [LOW] busybox 1.38.0: CVE-2026-38755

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

### 30. [LOW] Debug/verbose mode enabled in config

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

### 31. [LOW] UPnP enabled in config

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

### 32. [INFO] Startup/service script: S20management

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

### 33. [INFO] Imported API requires review: printf()

- **Class:** format_string  
- **Confidence:** 40%  
- **Component:** `samples/sample-atlas-fleet/opt/mips/usr/sbin/router-agent`  
- **Rule:** `unsafe-api:import`  
- **Finding ID:** `7745a317c37cccd7` (triage: new)  

printf is imported (format-string risk if arg is attacker-controlled). No call-site evidence was resolved for this import; presence does not prove execution or a vulnerability.

Evidence — `samples/sample-atlas-fleet/opt/mips/usr/sbin/router-agent` @ `(module)`:

```asm
imports printf
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 34. [INFO] Imported API requires review: printf()

- **Class:** format_string  
- **Confidence:** 40%  
- **Component:** `samples/sample-atlas-fleet/opt/mipsbe/usr/sbin/recovery-agent`  
- **Rule:** `unsafe-api:import`  
- **Finding ID:** `4a2a56ee79ef01f5` (triage: new)  

printf is imported (format-string risk if arg is attacker-controlled). No call-site evidence was resolved for this import; presence does not prove execution or a vulnerability.

Evidence — `samples/sample-atlas-fleet/opt/mipsbe/usr/sbin/recovery-agent` @ `(module)`:

```asm
imports printf
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.
