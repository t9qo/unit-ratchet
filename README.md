# unit-ratchet

Fail a build when a change makes a systemd service's sandbox weaker.

`systemd-analyze security` scores one unit at a time. A score is a good way to start hardening, but it is a poor alarm for later changes: these two edits leave the score of a hardened unit exactly where it was.

```ini
ReadWritePaths=/          # was /var/lib/app
ExecStart=+/usr/bin/app   # '+' runs the command with full privileges
```

`unit-ratchet` compares two versions of a unit and names every directive that got weaker.

```console
$ python unit_ratchet.py examples/before examples/after
app.service
  WEAKER   ExecStartPre: sandboxed: /usr/bin/app-migrate -> '+' prefix: /usr/bin/app-migrate
           this command skips sandbox settings
  WEAKER   ReadWritePaths: /var/lib/app -> /
           more paths are writable
  STRONGER ProtectKernelLogs: no -> yes
           restriction tightened

2 weaker, 0 to review, 1 stronger
```

## Use

Python 3.10 or newer, no dependencies. It reads files and never contacts systemd, so it also runs on macOS and in containers.

```bash
python unit_ratchet.py old.service new.service
python unit_ratchet.py baseline/ candidate/                  # trees, with *.service.d/*.conf drop-ins
python unit_ratchet.py old/ new/ --allow app.service:User    # accept one known change
python unit_ratchet.py old/ new/ --strict --json
```

Exit codes: `0` nothing weaker, `1` something weaker (with `--strict`, also anything to review), `2` bad input.

In a pull request, compare with the target branch:

```bash
git worktree add /tmp/base origin/main
python unit_ratchet.py /tmp/base/deploy/systemd deploy/systemd
```

## How it decides

- Repeated assignments, empty resets, `~` deny-lists and drop-ins are folded the way systemd folds them.
- Settings implied by `DynamicUser=` and `PrivateDevices=` are taken into account.
- Path lists understand containment, so `/` covers `/var/lib/app`.
- Syscall groups such as `@system-service` are not expanded, because their contents change between systemd versions. When a verdict would depend on them, the result is `REVIEW` instead of a guess.

## Check against systemd

`tools/compare_with_systemd.py` takes a hardened unit, applies 39 weakening edits one at a time and scores each version with the real `systemd-analyze`. On systemd 255:

| | |
|---|---|
| Weakening edits | 39 |
| Reported by unit-ratchet | 39 |
| Headline score did not move | 16 |

Read this with care. The edits were chosen to exercise this tool, and some of the 16 did move a detail row and only disappeared in rounding. It shows that the score is not a regression test, which it does not claim to be. Run both.

## Limits

- Covers `[Service]` sandbox settings in `.service` files, not AppArmor, SELinux or socket units.
- Template instances, specifiers such as `%i` and global `service.d` drop-ins are not resolved.
- `EnvironmentFile=`, credentials and the service's own code are out of scope.
- New units are not reported, because they have no baseline.

References: [docs/RESEARCH.md](docs/RESEARCH.md). License: MIT.

## Tests

```bash
python -m unittest discover -s tests
```
