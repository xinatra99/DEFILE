> Recorded engine heuristics over project-authored fixtures. Component banners and applet names are synthetic; third-party software and CVE implementations are not bundled. A version match is not proof of applicability or exploitability.

# Firmware analysis report: samples/sample-kestrel-baseline

*Generated 2026-12-31T13:20:58.038048+00:00 by defile 2.8.0+defile.3*

## Executive summary

- Binaries analyzed: **3**
- Findings: **19** (critical 0, high 6, medium 6, low 3)
- Known CVEs correlated: CVE-2025-46394, CVE-2026-76014

## Binaries

| Path | Arch | Bits | Endian | NX | Canary | RELRO | PIE | Stripped |
|------|------|------|--------|----|--------|-------|-----|----------|
| `samples/sample-kestrel-baseline/bin/busybox` | mips | 32 | little | yes | **no** | none | **no** | **no** |
| `samples/sample-kestrel-baseline/usr/sbin/lighttpd` | mips | 32 | little | yes | **no** | none | **no** | **no** |
| `samples/sample-kestrel-baseline/usr/sbin/route-agent` | mips | 32 | little | yes | **no** | none | **no** | **no** |

## Findings

### 1. [HIGH] World-readable shadow

- **Class:** weak_permissions  
- **Confidence:** 85%  
- **Component:** `/etc/shadow`  
- **Rule:** `fs-hardening`  
- **Finding ID:** `439a36e7a9443c4c` (triage: new)  

/etc/shadow contains password hashes and is world-readable.

Evidence — `samples/sample-kestrel-baseline/etc/shadow` @ `(module)`:

```asm
-rw-r--r--
```

**Remediation:** chmod 600 (root-only).

### 2. [HIGH] eval on dynamic data

- **Class:** command_injection  
- **Confidence:** 70%  
- **Component:** `samples/sample-kestrel-baseline/www/cgi-bin/diagnostics.cgi`  
- **Rule:** `script-cmd-injection`  
- **Finding ID:** `938dff643658ff12` (triage: new)  

eval re-parses and executes a constructed string; if any part is attacker-influenced this is command injection.

Evidence — `samples/sample-kestrel-baseline/www/cgi-bin/diagnostics.cgi` @ `line 5`:

```asm
eval "$query"
```

**Remediation:** Validate/allowlist inputs; avoid eval and shell interpolation; quote variables; use fixed argument vectors.

### 3. [HIGH] PHP command execution on dynamic data

- **Class:** command_injection  
- **Confidence:** 70%  
- **Component:** `samples/sample-kestrel-baseline/www/status.php`  
- **Rule:** `script-cmd-injection:php`  
- **Finding ID:** `50281610e4733964` (triage: new)  

Untrusted/dynamic data reaches a PHP shell-exec sink; shell metacharacters in the input yield command injection.

Evidence — `samples/sample-kestrel-baseline/www/status.php` @ `line 5`:

```asm
system($query);
```

**Remediation:** Validate/allowlist inputs; avoid eval and shell interpolation; use parameterized/argument-vector APIs; for includes use a fixed allowlist of paths.

### 4. [HIGH] Python os.system/os.popen on dynamic data

- **Class:** command_injection  
- **Confidence:** 70%  
- **Component:** `samples/sample-kestrel-baseline/usr/lib/maintenance.py`  
- **Rule:** `script-cmd-injection:python`  
- **Finding ID:** `33426760bf6303c5` (triage: new)  

Dynamic data passed to os.system/os.popen runs through the shell.

Evidence — `samples/sample-kestrel-baseline/usr/lib/maintenance.py` @ `line 5`:

```asm
os.system(command)
```

**Remediation:** Validate/allowlist inputs; avoid eval and shell interpolation; use parameterized/argument-vector APIs; for includes use a fixed allowlist of paths.

### 5. [HIGH] Hardcoded credential (admin_password)

- **Class:** hardcoded_credential  
- **Confidence:** 60%  
- **Component:** `samples/sample-kestrel-baseline/etc/config/management.conf`  
- **Rule:** `embedded-secret`  
- **Finding ID:** `7bbc61649bd0c648` (triage: new)  

Assignment of admin_password to a literal value.

Evidence — `samples/sample-kestrel-baseline/etc/config/management.conf` @ `(module)`:

```asm
admin_password=DEM…RD (len 29)
```

**Remediation:** Do not ship literal credentials; load from provisioned secure storage.

### 6. [HIGH] Telnet service enabled in config

- **Class:** insecure_service_enabled  
- **Confidence:** 60%  
- **Component:** `/etc/config/device.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `e6cb852a669ac907` (triage: new)  

/etc/config/device.conf: Telnet service enabled in config -- `telnet_enable=1`

Evidence — `samples/sample-kestrel-baseline/etc/config/device.conf` @ `(module)`:

```asm
telnet_enable=1
```

**Remediation:** Disable telnet; use SSH with key auth or a local-only management interface instead.

### 7. [MEDIUM] busybox 1.30.1: CVE-2026-76014

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.30.1`  
- **Rule:** `known-cve`  
- **Finding ID:** `750b5e71c2d530cb` (triage: new)  
- **CVE:** CVE-2026-76014  

BusyBox wget timeout-handler null dereference in older builds.

Evidence — `samples/sample-kestrel-baseline/bin/busybox` @ `(module)`:

```asm
BusyBox v1.30.1
```

**Remediation:** Upgrade busybox to a fixed release.

### 8. [MEDIUM] Imported API requires review: strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 40%  
- **Component:** `samples/sample-kestrel-baseline/bin/busybox`  
- **Rule:** `unsafe-api:import`  
- **Finding ID:** `3e1dadc1ba40a0b2` (triage: new)  

strcpy is imported (unbounded string copy; verify destination capacity). No call-site evidence was resolved for this import; presence does not prove execution or a vulnerability.

Evidence — `samples/sample-kestrel-baseline/bin/busybox` @ `(module)`:

```asm
imports strcpy
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 9. [MEDIUM] Imported API requires review: strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 40%  
- **Component:** `samples/sample-kestrel-baseline/usr/sbin/lighttpd`  
- **Rule:** `unsafe-api:import`  
- **Finding ID:** `d7142d3eb9685d21` (triage: new)  

strcpy is imported (unbounded string copy; verify destination capacity). No call-site evidence was resolved for this import; presence does not prove execution or a vulnerability.

Evidence — `samples/sample-kestrel-baseline/usr/sbin/lighttpd` @ `(module)`:

```asm
imports strcpy
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 10. [MEDIUM] Imported API requires review: strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 40%  
- **Component:** `samples/sample-kestrel-baseline/usr/sbin/route-agent`  
- **Rule:** `unsafe-api:import`  
- **Finding ID:** `bdf94f8a2485b6ba` (triage: new)  

strcpy is imported (unbounded string copy; verify destination capacity). No call-site evidence was resolved for this import; presence does not prove execution or a vulnerability.

Evidence — `samples/sample-kestrel-baseline/usr/sbin/route-agent` @ `(module)`:

```asm
imports strcpy
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 11. [MEDIUM] WPS enabled in config

- **Class:** weak_wifi_config  
- **Confidence:** 40%  
- **Component:** `/etc/config/device.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `0ff34144e4bb450b` (triage: new)  

/etc/config/device.conf: WPS enabled in config -- `wps_enable=1`

Evidence — `samples/sample-kestrel-baseline/etc/config/device.conf` @ `(module)`:

```asm
wps_enable=1
```

**Remediation:** Disable WPS; its PIN mechanism is brute-forceable and a common Wi-Fi compromise vector.

### 12. [MEDIUM] WPS enabled in config

- **Class:** weak_wifi_config  
- **Confidence:** 40%  
- **Component:** `/etc/config/wireless`  
- **Rule:** `config-hardening`  
- **Finding ID:** `cf4fbb7e4daf3f3e` (triage: new)  

/etc/config/wireless: WPS enabled in config -- `option wps_enable '1'`

Evidence — `samples/sample-kestrel-baseline/etc/config/wireless` @ `(module)`:

```asm
option wps_enable '1'
```

**Remediation:** Disable WPS; its PIN mechanism is brute-forceable and a common Wi-Fi compromise vector.

### 13. [LOW] busybox 1.30.1: CVE-2025-46394

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.30.1`  
- **Rule:** `known-cve`  
- **Finding ID:** `9813f829ed93b571` (triage: new)  
- **CVE:** CVE-2025-46394  

BusyBox tar listing may obscure filenames containing terminal controls.

Evidence — `samples/sample-kestrel-baseline/bin/busybox` @ `(module)`:

```asm
BusyBox v1.30.1
```

**Remediation:** Upgrade busybox to a fixed release.

### 14. [LOW] Debug/verbose mode enabled in config

- **Class:** debug_mode_enabled  
- **Confidence:** 40%  
- **Component:** `/etc/config/device.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `ffc5d98174af4d99` (triage: new)  

/etc/config/device.conf: Debug/verbose mode enabled in config -- `debug_enable=1`

Evidence — `samples/sample-kestrel-baseline/etc/config/device.conf` @ `(module)`:

```asm
debug_enable=1
```

**Remediation:** Disable debug logging in production builds; it can leak internal state and credentials.

### 15. [LOW] UPnP enabled in config

- **Class:** expanded_attack_surface  
- **Confidence:** 35%  
- **Component:** `/etc/config/device.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `5894c6bcbb66ecb0` (triage: new)  

/etc/config/device.conf: UPnP enabled in config -- `upnp_enable=1`

Evidence — `samples/sample-kestrel-baseline/etc/config/device.conf` @ `(module)`:

```asm
upnp_enable=1
```

**Remediation:** Disable UPnP unless required; it lets LAN devices open arbitrary ports on the WAN side.

### 16. [INFO] Startup/service script: S20management

- **Class:** init_script  
- **Confidence:** 60%  
- **Component:** `/etc/init.d/S20management`  
- **Rule:** `fs-hardening`  
- **Finding ID:** `e0ef25fb9b9ef558` (triage: new)  

/etc/init.d/S20management runs at boot/service start; review the services it launches as part of the attack surface.

Evidence — `samples/sample-kestrel-baseline/etc/init.d/S20management` @ `(module)`:

```asm
-rwxr-xr-x
```

**Remediation:** Disable unnecessary services.

### 17. [INFO] Imported API requires review: printf()

- **Class:** format_string  
- **Confidence:** 40%  
- **Component:** `samples/sample-kestrel-baseline/bin/busybox`  
- **Rule:** `unsafe-api:import`  
- **Finding ID:** `7dd79d5ebeae0b41` (triage: new)  

printf is imported (format-string risk if arg is attacker-controlled). No call-site evidence was resolved for this import; presence does not prove execution or a vulnerability.

Evidence — `samples/sample-kestrel-baseline/bin/busybox` @ `(module)`:

```asm
imports printf
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 18. [INFO] Imported API requires review: printf()

- **Class:** format_string  
- **Confidence:** 40%  
- **Component:** `samples/sample-kestrel-baseline/usr/sbin/lighttpd`  
- **Rule:** `unsafe-api:import`  
- **Finding ID:** `bef578f520142b0a` (triage: new)  

printf is imported (format-string risk if arg is attacker-controlled). No call-site evidence was resolved for this import; presence does not prove execution or a vulnerability.

Evidence — `samples/sample-kestrel-baseline/usr/sbin/lighttpd` @ `(module)`:

```asm
imports printf
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 19. [INFO] Imported API requires review: printf()

- **Class:** format_string  
- **Confidence:** 40%  
- **Component:** `samples/sample-kestrel-baseline/usr/sbin/route-agent`  
- **Rule:** `unsafe-api:import`  
- **Finding ID:** `20849a78f29f93a9` (triage: new)  

printf is imported (format-string risk if arg is attacker-controlled). No call-site evidence was resolved for this import; presence does not prove execution or a vulnerability.

Evidence — `samples/sample-kestrel-baseline/usr/sbin/route-agent` @ `(module)`:

```asm
imports printf
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.
