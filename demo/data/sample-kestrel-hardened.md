> Recorded engine heuristics over project-authored fixtures. Component banners and applet names are synthetic; third-party software and CVE implementations are not bundled. A version match is not proof of applicability or exploitability.

# Firmware analysis report: samples/sample-kestrel-hardened

*Generated 2026-12-31T11:46:20.189306+00:00 by defile 2.8.0+defile.2*

## Executive summary

- Binaries analyzed: **3**
- Findings: **7** (critical 0, high 2, medium 1, low 0)
- Known CVEs correlated: CVE-2026-157324

## Binaries

| Path | Arch | Bits | Endian | NX | Canary | RELRO | PIE | Stripped |
|------|------|------|--------|----|--------|-------|-----|----------|
| `samples/sample-kestrel-hardened/bin/busybox` | mips | 32 | little | yes | **no** | none | yes | **no** |
| `samples/sample-kestrel-hardened/usr/sbin/lighttpd` | mips | 32 | little | yes | **no** | none | yes | **no** |
| `samples/sample-kestrel-hardened/usr/sbin/route-agent` | mips | 32 | little | yes | **no** | none | yes | **no** |

## Findings

### 1. [HIGH] passwd: standalone binary shadows busybox applet

- **Class:** suspected_backdoor  
- **Confidence:** 65%  
- **Component:** `/etc/passwd`  
- **Rule:** `non-busybox-command`  
- **Finding ID:** `a4271624cd5aaf78` (triage: new)  

/etc/passwd is a standalone file implementing 'passwd', a command busybox (present in this firmware) conventionally provides via symlink. This deviates from the expected pattern for a security-sensitive command and may indicate a planted replacement (backdoor) rather than a legitimate separately-built utility.

Evidence — `samples/sample-kestrel-hardened/etc/passwd` @ `(module)`:

**Remediation:** Verify /etc/passwd's provenance and behavior; if unintended, remove it and restore the busybox symlink.

### 2. [HIGH] dropbear: standalone binary shadows busybox applet

- **Class:** suspected_backdoor  
- **Confidence:** 65%  
- **Component:** `/etc/config/dropbear`  
- **Rule:** `non-busybox-command`  
- **Finding ID:** `24f3cc7cf07920aa` (triage: new)  

/etc/config/dropbear is a standalone file implementing 'dropbear', a command busybox (present in this firmware) conventionally provides via symlink. This deviates from the expected pattern for a security-sensitive command and may indicate a planted replacement (backdoor) rather than a legitimate separately-built utility.

Evidence — `samples/sample-kestrel-hardened/etc/config/dropbear` @ `(module)`:

**Remediation:** Verify /etc/config/dropbear's provenance and behavior; if unintended, remove it and restore the busybox symlink.

### 3. [MEDIUM] busybox 1.37.1: CVE-2026-157324

- **Class:** known_cve  
- **Confidence:** 70%  
- **Component:** `busybox@1.37.1`  
- **Rule:** `known-cve`  
- **Finding ID:** `0e14d9adbd50f0ee` (triage: new)  
- **CVE:** CVE-2026-157324  

CGI proxy-environment injection in BusyBox httpd; review whether CGI invokes outbound HTTP clients.

Evidence — `samples/sample-kestrel-hardened/bin/busybox` @ `(module)`:

```asm
BusyBox v1.37.1
```

**Remediation:** Upgrade busybox to a fixed release.

### 4. [INFO] Startup/service script: S20management

- **Class:** init_script  
- **Confidence:** 60%  
- **Component:** `/etc/init.d/S20management`  
- **Rule:** `fs-hardening`  
- **Finding ID:** `a148983203849605` (triage: new)  

/etc/init.d/S20management runs at boot/service start; review the services it launches as part of the attack surface.

Evidence — `samples/sample-kestrel-hardened/etc/init.d/S20management` @ `(module)`:

```asm
-rwxr-xr-x
```

**Remediation:** Disable unnecessary services.

### 5. [INFO] Imports unsafe function printf()

- **Class:** format_string  
- **Confidence:** 40%  
- **Component:** `samples/sample-kestrel-hardened/bin/busybox`  
- **Rule:** `unsafe-api:import`  
- **Finding ID:** `953ca508dbea1c38` (triage: new)  

printf is imported (format-string risk if arg is attacker-controlled); call sites not resolved on this arch.

Evidence — `samples/sample-kestrel-hardened/bin/busybox` @ `(module)`:

```asm
imports printf
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 6. [INFO] Imports unsafe function printf()

- **Class:** format_string  
- **Confidence:** 40%  
- **Component:** `samples/sample-kestrel-hardened/usr/sbin/lighttpd`  
- **Rule:** `unsafe-api:import`  
- **Finding ID:** `779218e07f187832` (triage: new)  

printf is imported (format-string risk if arg is attacker-controlled); call sites not resolved on this arch.

Evidence — `samples/sample-kestrel-hardened/usr/sbin/lighttpd` @ `(module)`:

```asm
imports printf
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 7. [INFO] Imports unsafe function printf()

- **Class:** format_string  
- **Confidence:** 40%  
- **Component:** `samples/sample-kestrel-hardened/usr/sbin/route-agent`  
- **Rule:** `unsafe-api:import`  
- **Finding ID:** `0ccf30d22b9b7c55` (triage: new)  

printf is imported (format-string risk if arg is attacker-controlled); call sites not resolved on this arch.

Evidence — `samples/sample-kestrel-hardened/usr/sbin/route-agent` @ `(module)`:

```asm
imports printf
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.
