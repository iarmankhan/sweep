# Migrating from Mole

Sweep is a standalone implementation. It does not execute Mole, its shell library or its Go helpers. The command parser, scanners, dashboard, menu, Mach-O reader and cleanup policies are written in Blood. C adapters expose operating-system APIs. A built binary needs no Blood installation. The existing safety checks call system Git for worktrees and lsof for open files. The optional macOS maintenance actions call system utilities.

The current comparison target is [Mole at e1180cc](https://github.com/tw93/Mole/tree/e1180cc9e61de3461f4179e51d8da640848784bc). Run scripts in preview mode before switching. The two tools differ in cleanup policy and output. Only `uninstall --permanent` offers irreversible deletion. No command empties Trash. All service changes require confirmation.

## Try it without replacing anything

After building from source, run these commands from the checkout. The parentheses keep the PATH change local to this example. In an extracted package use `$PWD/compat` in place of `$PWD/.blood/compat`. Both names are symlinks to the same executable.

```sh
(
  export PATH="$PWD/.blood/compat:$PATH"
  command mo --version
  command mo purge --paths --json
  command mo purge -n --debug
  command mole analyse --json "$PWD"
)
```

## Changes on main since RC 5

- With no purge configuration, Sweep also checks for project markers in top-level home folders and their immediate children. Discovery stops at six levels under each project root. Extra inferred roots are excluded from unattended `--yes` runs. Explicit `scan` still uses Sweep’s original traversal.
- `clean -n` recognizes more developer, desktop and browser caches. Review-only paths remain in place. `uninstall -n --with-data` separates shared containers, ByHost preferences and name-only matches from verified bundle data.
- Xcode DeviceSupport retention and embedded helper data appear in previews. Sweep checks container metadata for UUID-named directories. Shared and inferred matches stay review-only.
- Purge recognizes Cargo and SwiftPM cache tags. When a SwiftPM build contains checkouts or repositories, Sweep lists individual build outputs for review and keeps the dependencies.
- Status reports allocated Trash bytes and marks incomplete measurements with `trash_approx`. It reads proxy configuration without fetching PAC files. Redact proxy endpoints before sharing diagnostics.
- `status --json` shows up to three interfaces. History counts a routed tunnel once even when its carrier is also visible. **Redact hostnames, interface names and IPv4 addresses before sharing status output.**

## Command map

| Invocation | What Sweep does | Differences to check |
| --- | --- | --- |
| `mo` | Opens a red interactive menu with arrows, Enter, number shortcuts and Vim keys. Prints help on pipes. | The five main actions match Mole’s order. T opens Touch ID, M shows commands and V prints the version. Interactive terminals receive OSC 7501 state changes. Each action exits after it finishes. |
| `mo clean -n` | Lists user, browser and developer caches. An interactive run can quarantine eligible entries after confirmation. Active editors and configured developer homes are protected. | Some browser caches and old saved states are review-only. Saved state can contain unsaved work. No full system cleanup or Trash emptying. |
| `mo clean --external PATH` | Previews a local external volume under /Volumes. After confirmation, eligible metadata or .TemporaryItems can move to quarantine on the same volume. Mole format 2 settings control Finder metadata. | Requires a verified external disk and stable volume UUID for moves. Quarantine retains the space. Restore after a rename has been simulated. Physical-drive recovery is unverified. |
| `mo purge -n` | Searches standard project and agent worktree locations, or custom paths. Supports `--debug`, `--include-empty` and `--json`. | Project markers are required. Some artifact rules and automatic project discovery differ. An explicit root uses Sweep's original scan behavior including empty candidates. |
| `mo purge --yes` | Attempts reversible quarantine of supported inactive artifacts. Recent or unverified entries fail closed. | Does not free disk space. Files and folders must be at least seven days old. Simple LaunchAgents with a single system program are allowed. Complex jobs, links, binary plists and unreadable entries block unattended runs. Partial success is possible. Check stderr, exit status and receipts. |
| `mo purge --paths`, `mo clean --whitelist` | Prints configuration. A terminal also offers an editor. | Saves only to ~/.config/sweep. Use -n or --json to avoid the editor. |
| `mo analyze`, `mo analyse` | Local storage overview with no argument, or interactive drill-down for a supplied path. MO_ANALYZE_PATH takes precedence. `--json` produces one record per path. | Explicit JSON paths report allocated bytes capped at logical size and count hard-linked content once. Sweep’s original bytes field and the overview use logical sizes. Explicit JSON scans count fully shared APFS clones once when the filesystem reports their identity. Partially shared extents can overlap. Overview scans local home and library trees and macOS Applications, with a 15-second and one-million-entry budget. Nested insights overlap parent totals. No deletion from the browser. Output includes original Sweep fields alongside entries, totals, timing and scan state. |
| `mo status` | Live terminal dashboard, automatic JSON on pipes, `--watch --interval 200ms` and `--ndjson`. | The score uses available health signals. Per-core CPU, swap, memory pressure, battery and GPU readings depend on the host. RC 5 aggregates network activity. See above for per-interface reporting on main. SMART and CPU temperature are missing. Disk throughput uses macOS storage-driver counters and stays unavailable when the device set changes. Some upstream sensors and fields are absent. |
| `mo uninstall --list` | Lists applications, with a JSON array on pipes. `-n` previews name matches. Interactive macOS selection can send one eligible user-owned bundle directly under Applications to Trash. | Reads XML and binary bundle metadata and local cask links. Preview associated files with `-n --with-data`. Review exact bundle-ID matches individually. Eligible cache and log entries start selected. Use --with-data to preselect personal files or --keep-data to exclude them. Ambiguous owners, managed apps and privileged removals are restricted. See the permanent option below. |
| `mo installer -n` | Scans local folders including Desktop, Documents, Mail and Telegram downloads. Recognizes ISO files and checks the first 50 ZIP names for installers without unpacking. | ZIP64 and indexes over 8 MiB are unsupported. Only regular installers directly under Downloads, Library/Downloads, Public or the Homebrew download cache are eligible for Trash. |
| `mo slim -n` | Inspects universal Mach-O binaries and estimates Intel slice bytes. | Without -n, select a user-owned Developer ID app on Apple silicon. Sweep thins a private clone, checks signatures and Gatekeeper, then exchanges the app with its clone. The original stays in Trash. No re-signing. Failed staging may leave a copy in Trash. Successful replacement of a real signed app has not been verified. |
| `mo optimize -n`, `mo optimise -n` | Reviews cache resets, Finder caches and settings, malformed preference files, overdue maintenance, Spotlight and LaunchAgents. Set MOLE_ENABLE_DISK_VERIFY=1 for disk verification. Each action needs confirmation. | Limited catalog. Reads whitelist_optimize and whitelist_checks. DNS refresh requires existing privileges and no active point-to-point interfaces. Privileged maintenance uses noninteractive sudo only after confirmation. |
| `mo touchid status` | Looks for a pam_tid rule. Enable and disable accept `-n` for preview. | Interactive administrator execution can enable or disable the standard local rule. Custom and legacy policies require manual review. No hardware enrollment check. Verification uses isolated policies only. |
| `mo history --json --limit 10` | Reads current and rotated Mole session and deletion logs. | Skips unsafe files and logs over 16 MiB. Falls back to a receipt array when no logs are available. Use `--receipts` for the array explicitly. |
| `mo completion bash` | Prints completion definitions for bash, zsh or fish. | Omit the shell to request installation after confirmation. Use `completion -n` to preview. Existing Mole hooks are detected and left unchanged. Linked startup files and shared settings are refused. |
| `mo update -n`, `mo remove -n` | Previews Homebrew management. Omit -n to confirm an upgrade or uninstall from a verified Sweep keg. | Standalone archives and nightly builds are unmanaged. |

## Permanent uninstall

`mo uninstall --permanent` applies only to a direct, user-owned bundle under ~/Applications. It requires a terminal and a second confirmation containing the bundle ID. It keeps associated data and rejects --with-data. Leave the flag off for normal Trash recovery.

The permanent path records the tree before confirmation and moves only that bundle into a fresh private staging directory inside Trash. Links, unsafe permissions, different filesystems, deep trees and more than 32,768 entries are refused. If validation fails after staging, recover the app from the printed directory. **Deletion cannot be undone.** An interruption or I/O failure during deletion may leave a partially deleted app.

## Configuration and recovery

For a default clean scan, `--debug` or `MO_DEBUG=1` appends an inventory summary to `~/Library/Logs/mole/mole_debug_session.log`, including during a dry run. The file is capped at 1 MiB. The summary records user ID, architecture, time and counts without listing scanned filenames. Existing links and shared or group-readable files are refused.

A private regular `~/.config/mole/purge_paths` may contain local paths under HOME, one per line. Absolute paths and `~/` are accepted. Use non-overlapping roots. Avoid cloud-backed or mounted folders. A missing file selects defaults. Empty or malformed files, symlinks, unsupported roots and unsafe permissions stop the scan. Sweep never executes configuration as shell code.

Cleanup and quarantine read protection paths from `~/.config/mole/whitelist`. Terminal wildcards and home shortcuts are supported. Other patterns block cleanup. Local protection rules supplement imported rules. Local purge roots override imported roots until cleared. The inventory may show protected items. Set `MOLE_DRY_RUN=1` or use `-n` to preview. A preview never overrides a safety refusal.

Use `sweep history --receipts` and then `sweep restore RECEIPT --apply` to restore quarantined items. For an external move, keep the printed receipt path. If the mount name changes, use the new path, for example `sweep restore "/Volumes/New Name/.sweep-quarantine/TICKET" --apply`. Sweep checks the volume UUID and file identities before restoring. App and installer moves go straight to Finder Trash, where they can be recovered manually.

## Evidence

[The upstream test runner](../scripts/verify-mole.sh) extracts unchanged CLI tests from the pinned Git commit, replaces the launcher with Sweep and gives its analyzer and status entry points the command names they need. The Linux x86-64 run for [dc9b428](https://github.com/iarmankhan/sweep/commit/dc9b428a8cca412cadea2b170c249e0dfa67b2a3) passed 96 selected cases across six suites (31 CLI, 28 history, 4 cleanup, 5 purge, 23 completion and 5 installer). Selection depends on macOS, Zsh and timeout availability. Many other tests exercise Mole’s internal Bash functions. The separate reference workflow tests Mole itself.

The macOS job builds Mole’s Go analyzer from the same commit. Both executables receive a directory with a nested large file, symbolic links and APFS clones, a missing path and a valid target after the error. The comparison covers paths, entry types, counts, sizes, scan state, large files and exit code. It excludes timing and enumeration order. Explicit JSON scans report links without following them. Sweep emits extra fields and returns a nonzero exit code for incomplete scans.

[Raw Linux x86-64 measurements for aea38e4](../benchmarks/rc5-linux-x86_64.csv) include CLI startup and output collection. Every sample checks candidate paths on generated fixtures. Medians in milliseconds for 11 measured rounds after warmup are shown below.

| Projects | Files per artifact | Sweep purge -n --json | Sweep scan | Mole discovery via find |
| ---: | ---: | ---: | ---: | ---: |
| 3 | 10 | 0.730 | 0.777 | 109.755 |
| 60 | 10 | 1.760 | 2.000 | 582.213 |
| 3 | 2,000 | 7.396 | 7.718 | 111.479 |

Mole timings include starting Bash, sourcing the scanner and running `scan_purge_targets` with the find backend. Sweep and Mole have different discovery policies outside these fixtures. This measures a shared operation on Linux. It does not establish a general macOS speedup or equivalent end-to-end cleanup.
