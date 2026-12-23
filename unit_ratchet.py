#!/usr/bin/env python3
"""unit-ratchet: fail a build when a systemd unit's sandbox gets weaker.

Compares two versions of a unit (or two trees of units, drop-ins included) and
classifies every security-relevant change as weaker, stronger or needs-review.
Standard library only; never contacts systemd, so it runs on any OS.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

__version__ = "0.1.0"

WEAKER, STRONGER, REVIEW, EQUAL = "weaker", "stronger", "review", "equal"

TRUE = {"1", "yes", "y", "true", "t", "on"}
FALSE = {"0", "no", "n", "false", "f", "off"}

# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------


def parse_unit(texts):
    """Return the ordered [Service] assignments of a unit plus its drop-ins."""
    items = []
    for text in texts:
        section, pending = None, ""
        for raw in text.splitlines():
            stripped = raw.strip()
            # Comments are skipped even in the middle of a continued line.
            if stripped[:1] in ("#", ";"):
                continue
            if not stripped and not pending:
                continue
            line = pending + stripped
            if line.endswith("\\"):
                pending = line[:-1] + " "
                continue
            pending = ""
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1]
            elif section == "Service" and "=" in line:
                key, value = line.split("=", 1)
                items.append((key.strip(), value.strip()))
    return items


def load(path):
    """Map unit name -> assignments for a .service file or a directory tree."""
    path = Path(path)
    if path.is_file():
        return {path.name: parse_unit([_read(path)] + _dropins(path))}
    if not path.is_dir():
        raise FileNotFoundError(f"no such file or directory: {path}")
    return {
        str(f.relative_to(path)): parse_unit([_read(f)] + _dropins(f))
        for f in sorted(path.rglob("*.service"))
        if f.is_file()
    }


def _read(path):
    return path.read_text(encoding="utf-8", errors="replace")


def _dropins(unit):
    folder = unit.with_name(unit.name + ".d")
    return [_read(c) for c in sorted(folder.glob("*.conf"))] if folder.is_dir() else []


# --------------------------------------------------------------------------
# Value models. Each compare() answers: is `new` weaker than `old`?
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Access:
    """What a filter still allows: a finite allow-list or everything-but.

    `minus` on an allow-list holds later "~" removals. Tokens such as
    @system-service are opaque, so a verdict is given only when it holds
    whatever the group expands to; otherwise the change needs review.
    """

    allow: bool
    plus: frozenset = frozenset()
    minus: frozenset = frozenset()
    mixed: bool = False  # items re-added after a removal: order matters

    def within(self, other):
        """True/False when provable, None when it depends on group contents."""
        if self == other:
            return True
        if self.mixed or other.mixed:
            return None
        if self.allow and other.allow:
            if self.plus <= other.plus and self.minus >= other.minus:
                return True
        elif not self.allow and not other.allow:
            if self.minus >= other.minus:
                return True
        elif self.allow:
            if not other.minus:
                return True
            if not _opaque(self.plus | other.minus):
                return not ((self.plus - self.minus) & other.minus)
        else:
            return False  # "everything but X" never fits in a finite list
        return None if _opaque(self.plus | self.minus | other.plus | other.minus) else False


def _opaque(tokens):
    return any(t.startswith("@") for t in tokens)


ALL = Access(allow=False)
NOTHING = Access(allow=True)


def compare_access(old, new):
    if old == new:
        return EQUAL
    tighter, looser = new.within(old), old.within(new)
    if tighter and not looser:
        return STRONGER
    if looser and not tighter:
        return WEAKER
    return REVIEW


def access(values, unset, empty, bare_tilde=ALL, strip_errno=False):
    """Fold repeated assignments the way systemd does."""
    state = None
    for value in values:
        if value == "":
            state = empty
            continue
        invert = value.startswith("~")
        tokens = value[1:].split() if invert else value.split()
        if strip_errno:
            tokens = [t.split(":", 1)[0] for t in tokens]
        tokens = frozenset(tokens)
        if invert and not tokens:
            state = bare_tilde
        elif state is None or state == empty:
            # The first assignment decides allow-list or deny-list.
            state = Access(False, minus=tokens) if invert else Access(True, plus=tokens)
        elif state.allow and invert:
            state = Access(True, state.plus, state.minus | tokens, state.mixed)
        elif state.allow:
            state = Access(True, state.plus | tokens, state.minus,
                           state.mixed or bool(state.minus))
        elif invert:
            state = Access(False, frozenset(), state.minus | tokens, state.mixed)
        elif _opaque(tokens | state.minus):
            state = Access(False, state.plus | tokens, state.minus, True)
        else:
            state = Access(False, frozenset(), state.minus - tokens)
    return unset if state is None else state


def last(values, default=None):
    """Last assignment wins; an empty assignment restores the default."""
    return values[-1] if values and values[-1] != "" else default


def as_bool(value):
    low = value.lower()
    return True if low in TRUE else False if low in FALSE else None


def ranked(*levels):
    """Order values from weakest to strongest. Unknown values need review."""
    table = {v: i for i, group in enumerate(levels) for v in group}

    def compare(old, new):
        a, b = table.get(_norm(old)), table.get(_norm(new))
        if _norm(old) == _norm(new):
            return EQUAL
        if a is None or b is None:
            return REVIEW
        return EQUAL if a == b else STRONGER if b > a else WEAKER

    return compare


def _norm(value):
    flag = as_bool(value)
    return value.lower() if flag is None else "yes" if flag else "no"


ON_OFF = ranked(("no",), ("yes",))

# directive: (default, comparator, why it matters)
SCALARS = {
    "NoNewPrivileges": ("no", ON_OFF, "setuid binaries can raise privileges"),
    "PrivateDevices": ("no", ON_OFF, "physical devices are reachable"),
    "PrivateNetwork": ("no", ON_OFF, "the host network is reachable"),
    "PrivateIPC": ("no", ON_OFF, "host System V IPC is reachable"),
    "PrivateMounts": ("no", ON_OFF, "mounts propagate to the host"),
    "ProtectClock": ("no", ON_OFF, "the system clock can be changed"),
    "ProtectKernelLogs": ("no", ON_OFF, "the kernel log can be read"),
    "ProtectKernelModules": ("no", ON_OFF, "kernel modules can be loaded"),
    "ProtectKernelTunables": ("no", ON_OFF, "/proc and /sys tunables are writable"),
    "LockPersonality": ("no", ON_OFF, "legacy execution domains are reachable"),
    "MemoryDenyWriteExecute": ("no", ON_OFF, "writable and executable memory is allowed"),
    "RestrictRealtime": ("no", ON_OFF, "realtime scheduling can starve the host"),
    "RestrictSUIDSGID": ("no", ON_OFF, "setuid files can be created"),
    "RemoveIPC": ("no", ON_OFF, "IPC objects outlive the service"),
    "DynamicUser": ("no", ON_OFF, "the service no longer gets a throwaway user"),
    "PrivateTmp": ("no", ranked(("no",), ("yes",), ("disconnected",)),
                   "/tmp is shared with other processes"),
    "PrivateUsers": ("no", ON_OFF, "host user IDs are visible"),
    "ProtectHostname": ("no", ON_OFF, "the hostname can be changed"),
    "ProtectControlGroups": ("no", ranked(("no",), ("yes",), ("strict",)),
                             "the cgroup tree is writable"),
    "ProtectSystem": ("no", ranked(("no",), ("yes",), ("full",), ("strict",)),
                      "more of the OS is writable"),
    # tmpfs hides content, read-only exposes it: both sit between no and yes.
    "ProtectHome": ("no", ranked(("no",), ("read-only",), ("tmpfs",), ("yes",)),
                    "home directories are more exposed"),
    "ProtectProc": ("default", ranked(("default",), ("noaccess",), ("invisible",)),
                    "other users' processes are visible"),
    "ProcSubset": ("all", ranked(("all",), ("pid",)), "non-process /proc files are visible"),
    "DevicePolicy": ("auto", ranked(("auto",), ("closed",), ("strict",)),
                     "more device nodes are allowed"),
}

# directive: (state when unset, state after "Directive=", strip errno, why)
FILTERS = {
    "CapabilityBoundingSet": (ALL, NOTHING, False, "more capabilities are available"),
    "AmbientCapabilities": (NOTHING, NOTHING, False, "capabilities are granted at start"),
    "SystemCallFilter": (ALL, ALL, True, "more system calls are allowed"),
    "SystemCallArchitectures": (ALL, ALL, False, "more syscall ABIs are allowed"),
    "RestrictAddressFamilies": (ALL, ALL, False, "more socket families are allowed"),
    "RestrictFileSystems": (ALL, ALL, False, "more filesystem types are allowed"),
}

GRANTS = {  # a longer list means more access
    "ReadWritePaths": "more paths are writable",
    "BindPaths": "more host paths are mounted writable",
    "DeviceAllow": "more devices are allowed",
    "SupplementaryGroups": "the service joins more groups",
    "ExecPaths": "more paths are executable",
}
DENIALS = {  # a shorter list means more access
    "ReadOnlyPaths": "paths are no longer read-only",
    "InaccessiblePaths": "paths are no longer hidden",
    "NoExecPaths": "paths are executable again",
}

EXEC_KEYS = ("ExecCondition", "ExecStartPre", "ExecStart", "ExecStartPost",
             "ExecReload", "ExecStop", "ExecStopPost")

# systemd.exec(5): DynamicUser=yes switches these on whatever the unit says.
DYNAMIC_USER_FORCES = {"NoNewPrivileges": "yes", "RestrictSUIDSGID": "yes", "RemoveIPC": "yes"}
DYNAMIC_USER_FLOOR = {"ProtectSystem": "strict", "ProtectHome": "read-only", "PrivateTmp": "yes"}

MOUNT_SANDBOX = ("PrivateTmp", "PrivateDevices", "ProtectSystem", "ProtectHome",
                 "ProtectKernelTunables", "ProtectControlGroups")


@dataclass
class Change:
    unit: str
    directive: str
    verdict: str
    old: str
    new: str
    why: str


# --------------------------------------------------------------------------
# Comparison
# --------------------------------------------------------------------------


def _values(items, key):
    return [v for k, v in items if k == key]


def _list(items, key):
    out = []
    for value in _values(items, key):
        # Lists accumulate until an empty assignment resets them.
        out = [] if value == "" else out + ([value] if key == "DeviceAllow" else value.split())
    return frozenset(out)


PATH_LISTS = {"ReadWritePaths", "ExecPaths", "ReadOnlyPaths", "InaccessiblePaths", "NoExecPaths"}


def _uncovered(entries, by, paths):
    """Entries of one list that the other does not cover; "/" covers "/etc"."""
    if not paths:
        return entries - by
    roots = [r.lstrip("-+").rstrip("/") + "/" for r in by]
    return {e for e in entries
            if not any((e.lstrip("-+").rstrip("/") + "/").startswith(r) for r in roots)}


def _scalar(items, key, default):
    value = last(_values(items, key), default)
    if as_bool(last(_values(items, "DynamicUser"), "no")):
        if key in DYNAMIC_USER_FORCES:
            return DYNAMIC_USER_FORCES[key]
        floor = DYNAMIC_USER_FLOOR.get(key)
        if floor and SCALARS[key][1](floor, value) == WEAKER:
            return floor
    # PrivateDevices=yes sets DevicePolicy=closed; any mount sandbox implies PrivateMounts=.
    if key == "DevicePolicy" and value == "auto" and _on(items, "PrivateDevices"):
        return "closed"
    if key == "PrivateMounts" and any(_on(items, k) for k in MOUNT_SANDBOX):
        return "yes"
    return value


def _on(items, key):
    return _norm(_scalar(items, key, "no")) != "no"


def _is_root(items):
    if as_bool(last(_values(items, "DynamicUser"), "no")):
        return False
    return last(_values(items, "User"), "root") in ("root", "0")


def _privileged_exec(items):
    """Commands whose '+' or '!' prefix runs them outside (part of) the sandbox."""
    found = {}
    for key in EXEC_KEYS:
        commands = []
        for value in _values(items, key):
            commands = [] if value == "" else commands + [value]
        for command in commands:
            prefix = re.match(r"[@\-:+!|]*", command).group()
            level = 2 if "+" in prefix else 1 if "!" in prefix else 0
            if level:
                found[(key, command[len(prefix):])] = level
    return found


def _namespaces(items):
    """RestrictNamespaces= is a boolean or a list of the types still allowed."""
    state = ALL
    for value in _values(items, "RestrictNamespaces"):
        flag = as_bool(value) if value else False
        if flag is not None:
            state = NOTHING if flag else ALL
        else:
            state = access([value], ALL, ALL)
    return state


def _umask(items):
    value = last(_values(items, "UMask"), "0022")
    try:
        return int(value, 8)
    except ValueError:
        return None


def compare_units(unit, old, new):
    changes = []

    def add(directive, verdict, before, after, why):
        if verdict == EQUAL:
            return
        note = {WEAKER: why, STRONGER: "restriction tightened"}.get(
            verdict, "cannot be ordered safely; a person should look")
        changes.append(Change(unit, directive, verdict, before, after, note))

    for key, (default, compare, why) in SCALARS.items():
        if key in ("DevicePolicy", "PrivateMounts") and not _values(old, key) + _values(new, key):
            continue  # only implied by another directive, which is reported itself
        a, b = _scalar(old, key, default), _scalar(new, key, default)
        add(key, compare(a, b), a, b, why)

    for key, (unset, empty, errno, why) in FILTERS.items():
        va, vb = _values(old, key), _values(new, key)
        a = access(va, unset, empty, strip_errno=errno)
        b = access(vb, unset, empty, strip_errno=errno)
        add(key, compare_access(a, b), _show(va), _show(vb), why)

    add("RestrictNamespaces", compare_access(_namespaces(old), _namespaces(new)),
        _show(_values(old, "RestrictNamespaces")), _show(_values(new, "RestrictNamespaces")),
        "more namespace types can be created")

    for table, grows_is_weaker in ((GRANTS, True), (DENIALS, False)):
        for key, why in table.items():
            a, b = _list(old, key), _list(new, key)
            gained = _uncovered(b, a, key in PATH_LISTS)
            lost = _uncovered(a, b, key in PATH_LISTS)
            if gained and lost:
                verdict = REVIEW
            elif gained or lost:
                verdict = WEAKER if bool(gained) == grows_is_weaker else STRONGER
            else:
                continue
            add(key, verdict, _show(sorted(a)), _show(sorted(b)), why)

    a, b = _is_root(old), _is_root(new)
    if a != b:
        add("User", WEAKER if b else STRONGER, "root" if a else "unprivileged",
            "root" if b else "unprivileged", "the service now runs as root")

    a, b = _umask(old), _umask(new)
    if a != b:
        if a is None or b is None:
            verdict = REVIEW
        else:
            verdict = WEAKER if a & b == b else STRONGER if a & b == a else REVIEW
        add("UMask", verdict, _show(_values(old, "UMask")), _show(_values(new, "UMask")),
            "new files get wider permissions")

    a, b = _privileged_exec(old), _privileged_exec(new)
    for (key, command) in sorted(set(a) | set(b)):
        x, y = a.get((key, command), 0), b.get((key, command), 0)
        if x != y:
            label = ("sandboxed", "'!' prefix", "'+' prefix")
            add(key, WEAKER if y > x else STRONGER, f"{label[x]}: {command}",
                f"{label[y]}: {command}", "this command skips sandbox settings")
    return changes


def _show(values):
    if not values:
        return "(unset)"
    return " | ".join(v if v else "(empty)" for v in values)


def compare_trees(old, new):
    changes = []
    if len(old) == len(new) == 1:  # two files may be named differently
        (name, a), (_, b) = *old.items(), *new.items()
        return compare_units(name, a, b)
    for name in sorted(set(old) & set(new)):
        changes += compare_units(name, old[name], new[name])
    return changes


# --------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------


def render(changes):
    if not changes:
        return "No sandbox changes."
    mark = {WEAKER: "WEAKER  ", STRONGER: "STRONGER", REVIEW: "REVIEW  "}
    order = {WEAKER: 0, REVIEW: 1, STRONGER: 2}
    lines, unit = [], None
    for c in sorted(changes, key=lambda c: (c.unit, order[c.verdict], c.directive)):
        if c.unit != unit:
            unit = c.unit
            lines.append(unit)
        lines.append(f"  {mark[c.verdict]} {c.directive}: {c.old} -> {c.new}")
        lines.append(f"           {c.why}")
    count = {v: sum(c.verdict == v for c in changes) for v in order}
    lines.append(f"\n{count[WEAKER]} weaker, {count[REVIEW]} to review, {count[STRONGER]} stronger")
    return "\n".join(lines)


def main(argv=None):
    p = argparse.ArgumentParser(prog="unit-ratchet", description=__doc__.splitlines()[0])
    p.add_argument("old", help="baseline .service file or directory")
    p.add_argument("new", help="candidate .service file or directory")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--strict", action="store_true", help="also fail on changes that need review")
    p.add_argument("--allow", action="append", default=[], metavar="UNIT:DIRECTIVE",
                   help="accept one known change (repeatable)")
    p.add_argument("--version", action="version", version=__version__)
    args = p.parse_args(argv)
    try:
        old, new = load(args.old), load(args.new)
    except OSError as exc:
        print(f"unit-ratchet: {exc}", file=sys.stderr)
        return 2
    if not old or not new:
        print("unit-ratchet: no .service files found", file=sys.stderr)
        return 2
    changes = [c for c in compare_trees(old, new) if f"{c.unit}:{c.directive}" not in args.allow]
    print(json.dumps([asdict(c) for c in changes], indent=2) if args.json else render(changes))
    failing = {WEAKER, REVIEW} if args.strict else {WEAKER}
    return 1 if any(c.verdict in failing for c in changes) else 0


if __name__ == "__main__":
    sys.exit(main())
