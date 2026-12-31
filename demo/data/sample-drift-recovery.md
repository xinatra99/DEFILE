> Recorded engine heuristics over project-authored fixtures. Component banners and applet names are synthetic; third-party software and CVE implementations are not bundled. A version match is not proof of applicability or exploitability.

# Firmware analysis report: samples/sample-drift-recovery

*Generated 2026-12-31T11:46:25.056332+00:00 by defile 2.8.0+defile.2*

## Executive summary

- Binaries analyzed: **2**
- Findings: **20** (critical 0, high 8, medium 4, low 4)
- Known CVEs correlated: CVE-2025-46394, CVE-2026-76014

## Binaries

| Path | Arch | Bits | Endian | NX | Canary | RELRO | PIE | Stripped |
|------|------|------|--------|----|--------|-------|-----|----------|
| `samples/sample-drift-recovery/sbin/recovery-agent` | mips | 32 | big | yes | **no** | none | yes | **no** |
| `samples/sample-drift-recovery/bin/busybox` | mips | 32 | big | yes | **no** | none | yes | **no** |

## Findings

### 1. [HIGH] World-readable shadow

- **Class:** weak_permissions  
- **Confidence:** 85%  
- **Component:** `/etc/shadow`  
- **Rule:** `fs-hardening`  
- **Finding ID:** `3ba527fe1e8fb935` (triage: new)  

/etc/shadow contains password hashes and is world-readable.

Evidence — `samples/sample-drift-recovery/etc/shadow` @ `(module)`:

```asm
-rw-r--r--
```

**Remediation:** chmod 600 (root-only).

### 2. [HIGH] eval on dynamic data

- **Class:** command_injection  
- **Confidence:** 70%  
- **Component:** `samples/sample-drift-recovery/www/cgi-bin/diagnostics.cgi`  
- **Rule:** `script-cmd-injection`  
- **Finding ID:** `5d92035b96159368` (triage: new)  

eval re-parses and executes a constructed string; if any part is attacker-influenced this is command injection.

Evidence — `samples/sample-drift-recovery/www/cgi-bin/diagnostics.cgi` @ `line 5`:

```asm
eval "$query"
```

**Remediation:** Validate/allowlist inputs; avoid eval and shell interpolation; quote variables; use fixed argument vectors.

### 3. [HIGH] PHP command execution on dynamic data

- **Class:** command_injection  
- **Confidence:** 70%  
- **Component:** `samples/sample-drift-recovery/www/status.php`  
- **Rule:** `script-cmd-injection:php`  
- **Finding ID:** `3d50412108b03202` (triage: new)  

Untrusted/dynamic data reaches a PHP shell-exec sink; shell metacharacters in the input yield command injection.

Evidence — `samples/sample-drift-recovery/www/status.php` @ `line 5`:

```asm
system($query);
```

**Remediation:** Validate/allowlist inputs; avoid eval and shell interpolation; use parameterized/argument-vector APIs; for includes use a fixed allowlist of paths.

### 4. [HIGH] Python os.system/os.popen on dynamic data

- **Class:** command_injection  
- **Confidence:** 70%  
- **Component:** `samples/sample-drift-recovery/usr/lib/maintenance.py`  
- **Rule:** `script-cmd-injection:python`  
- **Finding ID:** `b73ca4d8d783c1ff` (triage: new)  

Dynamic data passed to os.system/os.popen runs through the shell.

Evidence — `samples/sample-drift-recovery/usr/lib/maintenance.py` @ `line 5`:

```asm
os.system(command)
```

**Remediation:** Validate/allowlist inputs; avoid eval and shell interpolation; use parameterized/argument-vector APIs; for includes use a fixed allowlist of paths.

### 5. [HIGH] passwd: standalone binary shadows busybox applet

- **Class:** suspected_backdoor  
- **Confidence:** 65%  
- **Component:** `/etc/passwd`  
- **Rule:** `non-busybox-command`  
- **Finding ID:** `3c126fb7d81a0a0b` (triage: new)  

/etc/passwd is a standalone file implementing 'passwd', a command busybox (present in this firmware) conventionally provides via symlink. This deviates from the expected pattern for a security-sensitive command and may indicate a planted replacement (backdoor) rather than a legitimate separately-built utility.

Evidence — `samples/sample-drift-recovery/etc/passwd` @ `(module)`:

**Remediation:** Verify /etc/passwd's provenance and behavior; if unintended, remove it and restore the busybox symlink.

### 6. [HIGH] dropbear: standalone binary shadows busybox applet

- **Class:** suspected_backdoor  
- **Confidence:** 65%  
- **Component:** `/etc/config/dropbear`  
- **Rule:** `non-busybox-command`  
- **Finding ID:** `8894a3ac5484733c` (triage: new)  

/etc/config/dropbear is a standalone file implementing 'dropbear', a command busybox (present in this firmware) conventionally provides via symlink. This deviates from the expected pattern for a security-sensitive command and may indicate a planted replacement (backdoor) rather than a legitimate separately-built utility.

Evidence — `samples/sample-drift-recovery/etc/config/dropbear` @ `(module)`:

**Remediation:** Verify /etc/config/dropbear's provenance and behavior; if unintended, remove it and restore the busybox symlink.

### 7. [HIGH] Hardcoded credential (admin_password)

- **Class:** hardcoded_credential  
- **Confidence:** 60%  
- **Component:** `samples/sample-drift-recovery/etc/config/management.conf`  
- **Rule:** `embedded-secret`  
- **Finding ID:** `a8e1c023ab050650` (triage: new)  

Assignment of admin_password to a literal value.

Evidence — `samples/sample-drift-recovery/etc/config/management.conf` @ `(module)`:

```asm
admin_password=DEM…RD (len 29)
```

**Remediation:** Do not ship literal credentials; load from provisioned secure storage.

### 8. [HIGH] Telnet service enabled in config

- **Class:** insecure_service_enabled  
- **Confidence:** 60%  
- **Component:** `/etc/config/device.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `66d5a45617e3de7c` (triage: new)  

/etc/config/device.conf: Telnet service enabled in config -- `telnet_enable=1`

Evidence — `samples/sample-drift-recovery/etc/config/device.conf` @ `(module)`:

```asm
telnet_enable=1
```

**Remediation:** Disable telnet; use SSH with key auth or a local-only management interface instead.

### 9. [MEDIUM] busybox 1.30.1: CVE-2026-76014

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.30.1`  
- **Rule:** `known-cve`  
- **Finding ID:** `a478cc88b247b7e5` (triage: new)  
- **CVE:** CVE-2026-76014  

BusyBox wget timeout-handler null dereference in older builds.

Evidence — `samples/sample-drift-recovery/bin/busybox` @ `(module)`:

```asm
BusyBox v1.30.1
```

**Remediation:** Upgrade busybox to a fixed release.

### 10. [MEDIUM] Imports unsafe function strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 40%  
- **Component:** `samples/sample-drift-recovery/sbin/recovery-agent`  
- **Rule:** `unsafe-api:import`  
- **Finding ID:** `5a9d8a67749c88cb` (triage: new)  

strcpy is imported (unbounded copy into fixed buffer); call sites not resolved on this arch.

Evidence — `samples/sample-drift-recovery/sbin/recovery-agent` @ `(module)`:

```asm
imports strcpy
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 11. [MEDIUM] Imports unsafe function strcpy()

- **Class:** buffer_overflow  
- **Confidence:** 40%  
- **Component:** `samples/sample-drift-recovery/bin/busybox`  
- **Rule:** `unsafe-api:import`  
- **Finding ID:** `ad8e2bd81545c2fd` (triage: new)  

strcpy is imported (unbounded copy into fixed buffer); call sites not resolved on this arch.

Evidence — `samples/sample-drift-recovery/bin/busybox` @ `(module)`:

```asm
imports strcpy
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 12. [MEDIUM] WPS enabled in config

- **Class:** weak_wifi_config  
- **Confidence:** 40%  
- **Component:** `/etc/config/device.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `8abb1e76abf5feb3` (triage: new)  

/etc/config/device.conf: WPS enabled in config -- `wps_enable=1`

Evidence — `samples/sample-drift-recovery/etc/config/device.conf` @ `(module)`:

```asm
wps_enable=1
```

**Remediation:** Disable WPS; its PIN mechanism is brute-forceable and a common Wi-Fi compromise vector.

### 13. [LOW] busybox 1.30.1: CVE-2025-46394

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.30.1`  
- **Rule:** `known-cve`  
- **Finding ID:** `fc0ddc531518f1a2` (triage: new)  
- **CVE:** CVE-2025-46394  

BusyBox tar listing may obscure filenames containing terminal controls.

Evidence — `samples/sample-drift-recovery/bin/busybox` @ `(module)`:

```asm
BusyBox v1.30.1
```

**Remediation:** Upgrade busybox to a fixed release.

### 14. [LOW] Debug/verbose mode enabled in config

- **Class:** debug_mode_enabled  
- **Confidence:** 40%  
- **Component:** `/etc/config/device.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `b055f43f491ecc94` (triage: new)  

/etc/config/device.conf: Debug/verbose mode enabled in config -- `debug_enable=1`

Evidence — `samples/sample-drift-recovery/etc/config/device.conf` @ `(module)`:

```asm
debug_enable=1
```

**Remediation:** Disable debug logging in production builds; it can leak internal state and credentials.

### 15. [LOW] Debug/verbose mode enabled in config

- **Class:** debug_mode_enabled  
- **Confidence:** 40%  
- **Component:** `/etc/config/recovery.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `f6006a90fd7d8779` (triage: new)  

/etc/config/recovery.conf: Debug/verbose mode enabled in config -- `debug_enable=1`

Evidence — `samples/sample-drift-recovery/etc/config/recovery.conf` @ `(module)`:

```asm
debug_enable=1
```

**Remediation:** Disable debug logging in production builds; it can leak internal state and credentials.

### 16. [LOW] UPnP enabled in config

- **Class:** expanded_attack_surface  
- **Confidence:** 35%  
- **Component:** `/etc/config/device.conf`  
- **Rule:** `config-hardening`  
- **Finding ID:** `aef96cf6fd8dfe12` (triage: new)  

/etc/config/device.conf: UPnP enabled in config -- `upnp_enable=1`

Evidence — `samples/sample-drift-recovery/etc/config/device.conf` @ `(module)`:

```asm
upnp_enable=1
```

**Remediation:** Disable UPnP unless required; it lets LAN devices open arbitrary ports on the WAN side.

### 17. [INFO] Startup/service script: S90recovery

- **Class:** init_script  
- **Confidence:** 60%  
- **Component:** `/etc/init.d/S90recovery`  
- **Rule:** `fs-hardening`  
- **Finding ID:** `d0a60340f3cf1c6f` (triage: new)  

/etc/init.d/S90recovery runs at boot/service start; review the services it launches as part of the attack surface.

Evidence — `samples/sample-drift-recovery/etc/init.d/S90recovery` @ `(module)`:

```asm
-rwxr-xr-x
```

**Remediation:** Disable unnecessary services.

### 18. [INFO] Startup/service script: S20management

- **Class:** init_script  
- **Confidence:** 60%  
- **Component:** `/etc/init.d/S20management`  
- **Rule:** `fs-hardening`  
- **Finding ID:** `07c1195c554a6070` (triage: new)  

/etc/init.d/S20management runs at boot/service start; review the services it launches as part of the attack surface.

Evidence — `samples/sample-drift-recovery/etc/init.d/S20management` @ `(module)`:

```asm
-rwxr-xr-x
```

**Remediation:** Disable unnecessary services.

### 19. [INFO] Imports unsafe function printf()

- **Class:** format_string  
- **Confidence:** 40%  
- **Component:** `samples/sample-drift-recovery/sbin/recovery-agent`  
- **Rule:** `unsafe-api:import`  
- **Finding ID:** `0257282373805adb` (triage: new)  

printf is imported (format-string risk if arg is attacker-controlled); call sites not resolved on this arch.

Evidence — `samples/sample-drift-recovery/sbin/recovery-agent` @ `(module)`:

```asm
imports printf
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 20. [INFO] Imports unsafe function printf()

- **Class:** format_string  
- **Confidence:** 40%  
- **Component:** `samples/sample-drift-recovery/bin/busybox`  
- **Rule:** `unsafe-api:import`  
- **Finding ID:** `f2251f1180a81d13` (triage: new)  

printf is imported (format-string risk if arg is attacker-controlled); call sites not resolved on this arch.

Evidence — `samples/sample-drift-recovery/bin/busybox` @ `(module)`:

```asm
imports printf
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.
