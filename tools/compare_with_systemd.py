#!/usr/bin/env python3
"""Weaken a hardened unit one step at a time; compare unit-ratchet with the systemd score.

Needs a Linux host with `systemd-analyze security --offline` (systemd 250+).
"""
import re
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import unit_ratchet as ur  # noqa: E402

BASE = {
    "ExecStart": "/usr/bin/true", "User": "app", "UMask": "0077",
    "NoNewPrivileges": "yes", "PrivateDevices": "yes", "PrivateNetwork": "yes",
    "PrivateTmp": "yes", "PrivateUsers": "yes", "PrivateIPC": "yes", "ProtectClock": "yes",
    "ProtectControlGroups": "yes", "ProtectHome": "yes", "ProtectHostname": "yes",
    "ProtectKernelLogs": "yes", "ProtectKernelModules": "yes", "ProtectKernelTunables": "yes",
    "ProtectProc": "invisible", "ProcSubset": "pid", "ProtectSystem": "strict",
    "LockPersonality": "yes", "MemoryDenyWriteExecute": "yes", "RestrictRealtime": "yes",
    "RestrictSUIDSGID": "yes", "RestrictNamespaces": "yes", "RemoveIPC": "yes",
    "CapabilityBoundingSet": "", "SystemCallFilter": "@system-service",
    "SystemCallArchitectures": "native", "RestrictAddressFamilies": "AF_UNIX",
    "ReadWritePaths": "/var/lib/app", "InaccessiblePaths": "/etc/shadow",
    "NoExecPaths": "/var/lib/app", "ReadOnlyPaths": "/srv",
}
EDITS = [
    {"ReadWritePaths": "/"}, {"ExecStart": "+/usr/bin/true"}, {"BindPaths": "/etc"},
    {"SystemCallFilter": "@system-service bpf"}, {"CapabilityBoundingSet": "CAP_SYS_ADMIN"},
    {"SupplementaryGroups": "disk"}, {"RestrictAddressFamilies": "AF_UNIX AF_PACKET"},
    {"ProtectSystem": "full"},
]
KEEP = {"ExecStart", "ReadWritePaths"}  # removing these does not weaken anything


def text(unit):
    return "[Service]\n" + "".join(f"{k}={v}\n" for k, v in unit.items())


def score(unit):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp, "app.service")
        path.write_text(text(unit))
        out = subprocess.run(["systemd-analyze", "security", "--offline=true", "--no-pager", str(path)],
                             capture_output=True, text=True).stdout
    return float(re.search(r"app\.service: ([\d.]+)", out).group(1))


def main():
    cases = [(f"remove {k}", {x: v for x, v in BASE.items() if x != k}) for k in BASE if k not in KEEP]
    cases += [("set " + "".join(f"{k}={v}" for k, v in e.items()), {**BASE, **e}) for e in EDITS]
    start, old = score(BASE), ur.parse_unit([text(BASE)])
    caught, silent = 0, []
    for name, unit in cases:
        verdicts = {c.verdict for c in ur.compare_units("app", old, ur.parse_unit([text(unit)]))}
        caught += verdicts == {ur.WEAKER}
        if score(unit) <= start:
            silent.append(name)
    print(f"baseline exposure score      {start}")
    print(f"weakening edits              {len(cases)}")
    print(f"reported by unit-ratchet     {caught}")
    print(f"headline score did not move  {len(silent)}")
    for name in silent:
        print(f"  - {name}")


if __name__ == "__main__":
    main()
