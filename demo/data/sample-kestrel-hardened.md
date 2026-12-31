> Recorded engine heuristics over project-authored fixtures. Component banners and applet names are synthetic; third-party software and CVE implementations are not bundled. A version match is not proof of applicability or exploitability.

# Firmware analysis report: samples/sample-kestrel-hardened

*Generated 2026-12-31T13:20:58.649362+00:00 by defile 2.8.0+defile.3*

## Executive summary

- Binaries analyzed: **3**
- Findings: **5** (critical 0, high 0, medium 1, low 0)
- Known CVEs correlated: CVE-2026-157324

## Binaries

| Path | Arch | Bits | Endian | NX | Canary | RELRO | PIE | Stripped |
|------|------|------|--------|----|--------|-------|-----|----------|
| `samples/sample-kestrel-hardened/bin/busybox` | mips | 32 | little | yes | **no** | none | **no** | **no** |
| `samples/sample-kestrel-hardened/usr/sbin/lighttpd` | mips | 32 | little | yes | **no** | none | **no** | **no** |
| `samples/sample-kestrel-hardened/usr/sbin/route-agent` | mips | 32 | little | yes | **no** | none | **no** | **no** |

## Findings

### 1. [MEDIUM] busybox 1.37.1: CVE-2026-157324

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

### 2. [INFO] Startup/service script: S20management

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

### 3. [INFO] Imported API requires review: printf()

- **Class:** format_string  
- **Confidence:** 40%  
- **Component:** `samples/sample-kestrel-hardened/bin/busybox`  
- **Rule:** `unsafe-api:import`  
- **Finding ID:** `d89a3608c0dfb454` (triage: new)  

printf is imported (format-string risk if arg is attacker-controlled). No call-site evidence was resolved for this import; presence does not prove execution or a vulnerability.

Evidence — `samples/sample-kestrel-hardened/bin/busybox` @ `(module)`:

```asm
imports printf
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 4. [INFO] Imported API requires review: printf()

- **Class:** format_string  
- **Confidence:** 40%  
- **Component:** `samples/sample-kestrel-hardened/usr/sbin/lighttpd`  
- **Rule:** `unsafe-api:import`  
- **Finding ID:** `35889767f77a06c0` (triage: new)  

printf is imported (format-string risk if arg is attacker-controlled). No call-site evidence was resolved for this import; presence does not prove execution or a vulnerability.

Evidence — `samples/sample-kestrel-hardened/usr/sbin/lighttpd` @ `(module)`:

```asm
imports printf
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.

### 5. [INFO] Imported API requires review: printf()

- **Class:** format_string  
- **Confidence:** 40%  
- **Component:** `samples/sample-kestrel-hardened/usr/sbin/route-agent`  
- **Rule:** `unsafe-api:import`  
- **Finding ID:** `06247a6f325d39ae` (triage: new)  

printf is imported (format-string risk if arg is attacker-controlled). No call-site evidence was resolved for this import; presence does not prove execution or a vulnerability.

Evidence — `samples/sample-kestrel-hardened/usr/sbin/route-agent` @ `(module)`:

```asm
imports printf
```

**Remediation:** Pass a constant format string; never let untrusted data be the format argument.
