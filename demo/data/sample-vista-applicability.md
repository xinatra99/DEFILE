> Recorded engine heuristics over project-authored fixtures. Component banners and applet names are synthetic; third-party software and CVE implementations are not bundled. A version match is not proof of applicability or exploitability.

# Firmware analysis report: samples/sample-vista-applicability

*Generated 2026-12-31T13:21:08.975212+00:00 by defile 2.8.0+defile.3*

## Executive summary

- Binaries analyzed: **3**
- Findings: **26** (critical 0, high 12, medium 7, low 6)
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

### 2. [HIGH] Review call to strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-vista-applicability/bin/busybox`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `85c37f67d665ffb4` (triage: new)  

strcpy: unbounded string copy; verify destination capacity. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

Evidence — `samples/sample-vista-applicability/bin/busybox` @ `copy_profile` `0x4011bd`:

```asm
call 0x401080  <strcpy>
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 3. [HIGH] Review call to strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-vista-applicability/usr/sbin/document-agent`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `9bf01b080d40e9d6` (triage: new)  

strcpy: unbounded string copy; verify destination capacity. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

Evidence — `samples/sample-vista-applicability/usr/sbin/document-agent` @ `copy_profile` `0x4011bd`:

```asm
call 0x401080  <strcpy>
```

**Remediation:** Use bounded operations (strlcpy/snprintf), validate lengths, and enable FORTIFY_SOURCE.

### 4. [HIGH] Review call to strcpy() in copy_profile

- **Class:** buffer_overflow  
- **Confidence:** 80%  
- **Component:** `samples/sample-vista-applicability/usr/bin/curl`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `b1ac150a8ce89581` (triage: new)  

strcpy: unbounded string copy; verify destination capacity. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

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

### 8. [HIGH] Hardcoded credential (admin_password)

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

### 9. [HIGH] Telnet service enabled in config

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

### 10. [HIGH] Untrusted input from getenv() may reach strcpy()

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

### 11. [HIGH] Untrusted input from getenv() may reach strcpy()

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

### 12. [HIGH] Untrusted input from getenv() may reach strcpy()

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

### 13. [MEDIUM] busybox 1.38.0: CVE-2026-157324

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

### 14. [MEDIUM] busybox 1.38.0: CVE-2026-38754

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

### 15. [MEDIUM] busybox 1.38.0: CVE-2026-38753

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

### 16. [MEDIUM] Untrusted input from getenv() may reach printf()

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

### 17. [MEDIUM] Untrusted input from getenv() may reach printf()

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

### 18. [MEDIUM] Untrusted input from getenv() may reach printf()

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

### 19. [MEDIUM] WPS enabled in config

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

### 20. [LOW] Review call to printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-vista-applicability/bin/busybox`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `ab62beb4f600217d` (triage: new)  

printf: format-string risk if arg is attacker-controlled. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

Evidence — `samples/sample-vista-applicability/bin/busybox` @ `format_event` `0x4011ed`:

```asm
call 0x4010a0  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 21. [LOW] Review call to printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-vista-applicability/usr/sbin/document-agent`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `9b83cbf0d102dbf8` (triage: new)  

printf: format-string risk if arg is attacker-controlled. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

Evidence — `samples/sample-vista-applicability/usr/sbin/document-agent` @ `format_event` `0x4011ed`:

```asm
call 0x4010a0  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 22. [LOW] Review call to printf() in format_event

- **Class:** format_string  
- **Confidence:** 80%  
- **Component:** `samples/sample-vista-applicability/usr/bin/curl`  
- **Rule:** `unsafe-api`  
- **Finding ID:** `f62ca60f2736224f` (triage: new)  

printf: format-string risk if arg is attacker-controlled. This rule identifies API use; it does not establish argument bounds, format control, runtime reachability or exploitability.

Evidence — `samples/sample-vista-applicability/usr/bin/curl` @ `format_event` `0x4011ed`:

```asm
call 0x4010a0  <printf>
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 23. [LOW] busybox 1.38.0: CVE-2026-38755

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

### 24. [LOW] Debug/verbose mode enabled in config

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

### 25. [LOW] UPnP enabled in config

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

### 26. [INFO] Startup/service script: S20management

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
