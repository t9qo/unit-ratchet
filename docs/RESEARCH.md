# Background

| Source | Used for |
|---|---|
| `systemd.exec(5)`, `systemd.service(5)` | Meaning of each directive, list and reset rules, implied settings, `ExecStart=` prefixes |
| `systemd-analyze(1)` | What the exposure score measures, the `--offline` and `--threshold` options |
| [Debian wiki: Service Sandboxing](https://wiki.debian.org/ServiceSandboxing) | Packaging practice, and the reminder that sandboxing protects the rest of the system rather than the service itself |
| [systemd-devel, August 2022](https://lists.freedesktop.org/archives/systemd-devel/2022-August/048153.html) | A user report of the same unit scoring differently on different systemd versions, a reason not to compare raw scores across hosts |

## Model

Filters are modelled as either a finite allow-list or "everything except these". A new filter is stronger only if everything it allows was already allowed, and weaker only if the reverse holds. If neither can be proven without knowing what a group contains, the verdict is `REVIEW`.

The tests check that reversing any change reverses its verdict.
