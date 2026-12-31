"""Low-priority inventory review for alternate BusyBox command providers.

Mixed BusyBox and standalone utility installations are legitimate. This rule
locates alternate providers of known applet names in bin/sbin directories; it
does not establish a backdoor, tampering or even that an applet was compiled in.
Configuration files and ordinary separate SSH implementations are excluded.

Symlink targets are inspected as text, never resolved against the analysis host.
The public function name is retained for compatibility with existing callers.
"""

from __future__ import annotations

import os
import stat

from ..loader import is_elf
from ..inventory.busybox_audit import REFERENCE_APPLETS
from ..model import Finding, Evidence, Severity

RULE = "non-busybox-command"

# Command names conventionally provided as busybox symlinks in embedded
# Linux rootfs, split out by how sensitive it'd be for something else to
# silently take over the name. Not exhaustive -- busybox ships ~400 applets --
# just the common, security-relevant subset likely to appear in IoT firmware.
_HIGH_RISK_APPLETS = {
    "login", "sh", "ash", "telnetd", "ftpd", "httpd",
    "passwd", "su", "adduser", "inetd",
}
_APPLETS = _HIGH_RISK_APPLETS | {
    "ls", "cat", "ps", "mount", "umount", "ifconfig", "route", "ping",
    "cp", "mv", "rm", "mkdir", "rmdir", "chmod", "chown", "grep", "sed",
    "awk", "find", "tar", "gzip", "gunzip", "wget", "nc", "netstat",
    "ip", "iptables", "kill", "killall", "top", "vi", "ed",
    "start-stop-daemon", "syslogd", "klogd", "udhcpc", "udhcpd", "hwclock",
    "insmod", "rmmod", "modprobe", "reboot", "poweroff", "halt", "init",
    "crond", "date", "df", "du", "free", "sleep", "sync", "echo",
    "printf", "head", "tail", "sort", "uniq", "wc", "xargs", "which",
}


def scan_backdoors(target: str, max_entries: int = 200000) -> list[Finding]:
    """FR-VUL: flag standalone binaries shadowing conventionally-busybox
    command names, when busybox is present in `target`."""
    if os.path.isfile(target):
        return []  # applies to an extracted tree, same as fs hardening

    has_busybox = False
    candidates: list[str] = []
    n = 0
    for root, _dirs, files in os.walk(target):
        for f in files:
            if n >= max_entries:
                break
            n += 1
            path = os.path.join(root, f)
            # /etc/passwd and /etc/config/dropbear are configuration evidence,
            # not executable command providers. Restrict this inventory heuristic
            # to command directories and names BusyBox can actually provide.
            if os.path.basename(root) not in ("bin", "sbin"):
                continue
            if f == "busybox":
                try:
                    if not stat.S_ISLNK(os.lstat(path).st_mode) and is_elf(path):
                        has_busybox = True
                except OSError:
                    pass
            elif f in _APPLETS and f in REFERENCE_APPLETS:
                candidates.append(path)
        if n >= max_entries:
            break

    if not has_busybox:
        return []  # nothing to compare against; avoid noise on non-busybox rootfs

    out: list[Finding] = []
    for path in candidates:
        try:
            st = os.lstat(path)
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode):
            try:
                link_target = os.readlink(path)
            except OSError:
                continue
            if os.path.basename(link_target) != "busybox":
                out.append(_mk(path, target, symlink_target=link_target))
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        if not is_elf(path):
            # Executable scripts can also be alternate command providers. A
            # non-executable text file or an empty placeholder cannot.
            if not st.st_mode & 0o111:
                continue
            try:
                with open(path, "rb") as stream:
                    if not stream.read(2) == b"#!":
                        continue
            except OSError:
                continue
        out.append(_mk(path, target, symlink_target=None))
    return out


def _mk(path: str, target: str, symlink_target: str | None) -> Finding:
    base = os.path.basename(path)
    rel = "/" + os.path.relpath(path, target)
    high_risk = base in _HIGH_RISK_APPLETS

    if symlink_target is not None:
        sev, conf = Severity.LOW, 0.35
        title = f"{base}: alternate command-provider link"
        desc = (f"{rel} is a symlink to '{symlink_target}', not busybox, even though "
                "busybox is present and conventionally provides this command. Could be "
                "an intentional alternate provider, or worth reviewing.")
    else:
        elf = is_elf(path)
        sev = Severity.LOW
        conf = 0.35
        title = f"{base}: standalone command provider requires review"
        desc = (f"{rel} is a standalone {'ELF binary' if elf else 'file'} implementing "
                f"'{base}', a command busybox (present in this firmware) conventionally "
                "provides via symlink. This deviates from the expected pattern"
                + (" for a security-sensitive command" if high_risk else "")
                + ". Mixed BusyBox/standalone installations are legitimate; this "
                  "inventory difference alone is not evidence of a backdoor.")

    f = Finding(
        id="",
        title=title,
        vuln_class="command_provider_review",
        severity=sev,
        confidence=conf,
        component=rel,
        rule=RULE,
        description=desc,
        remediation=(f"Verify {rel}'s provenance and behavior; if unintended, remove it "
                     "and restore the busybox symlink."),
        evidence=[Evidence(binary=path)],
    )
    f.id = f.fingerprint()
    return f
