# Migrating from Mole

Sweep is a standalone implementation. It does not execute Mole, its shell library or its Go helpers. The command parser, scanners, dashboard, menu, Mach-O reader and cleanup policies are written in Blood. C adapters expose operating-system APIs. A built binary needs no Blood installation. The existing safety checks call system Git for worktrees and lsof for open files. The optional macOS maintenance actions call system utilities.

The current comparison target is [Mole at e1180cc](https://github.com/tw93/Mole/tree/e1180cc9e61de3461f4179e51d8da640848784bc). Run scripts in preview mode before switching. The two tools differ in cleanup policy and output. No cleanup here permanently deletes files, empties Trash or bypasses a confirmation to alter system services.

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

## Command map

| Invocation | What Sweep does | Differences to check |
| --- | --- | --- |
| `mo` | Opens a red interactive menu with arrows, Enter, number shortcuts and Vim keys. Prints help on pipes. | Menu actions open previews. The menu exits after the selection. |
| `mo clean -n` | Lists user caches, browser data caches and developer caches. An interactive run without `-n` can quarantine one eligible directory by number after confirmation. | On main, saved state at least 30 days old with no known owner appears separately under `review_only`. It can contain unsaved work. No full system cleanup, Trash emptying or automatic deletion. |
| `mo clean --external PATH` | On main, previews temporary files on a mounted local volume directly under /Volumes. Mole format 2 settings control Finder metadata. | Read-only. Cannot distinguish a locally mounted internal disk from an external disk. |
| `mo purge -n` | Searches standard project and agent worktree locations, or custom paths. Supports `--debug`, `--include-empty` and `--json`. | Project markers are required. Some artifact rules and automatic project discovery differ. An explicit root uses Sweep's original scan behavior including empty candidates. |
| `mo purge --yes` | Attempts reversible quarantine of supported inactive artifacts. Recent or unverified entries fail closed. | Does not free disk space. Files and folders must be at least seven days old. A LaunchAgents directory blocks unattended runs. Partial success is possible. Check stderr, exit status and receipts. |
| `mo purge --paths`, `mo clean --whitelist` | Prints configuration. A terminal also offers an editor. | Saves only to ~/.config/sweep. Use -n or --json to avoid the editor. |
| `mo analyze`, `mo analyse` | Interactive drill-down from the current directory or a supplied path. `--json` produces one record per path. | Logical byte counts. No whole-machine overview or deletion from the browser. Output includes original Sweep fields alongside entries, totals, timing and scan state. |
| `mo status` | Live terminal dashboard, automatic JSON on pipes, `--watch --interval 200ms` and `--ndjson`. | Sweep computes its own score from CPU, memory and disk headroom. It aggregates network activity. Darwin disk I/O is unavailable. Some upstream sensors and fields are absent. |
| `mo uninstall --list` | Lists applications, with a JSON array on pipes. `-n` previews name matches. Interactive macOS selection can send one eligible user-owned bundle directly under Applications to Trash. | Reads XML and binary bundle metadata and local cask links. Preview associated files with `-n --with-data`. App data stays in place. No privileged removal. |
| `mo installer -n` | Finds installer files in local download and package locations. Interactive macOS selection supports a regular file directly under Downloads. | No archive-content detection or bulk removal. Only Finder Trash handoff. |
| `mo slim -n` | Inspects universal Mach-O binaries and estimates Intel slice bytes. | Preview only. No binary rewriting, signature verification or re-signing. |
| `mo optimize -n`, `mo optimise -n` | Reviews cache resets and Finder settings for network and USB drives. Set MOLE_ENABLE_DISK_VERIFY=1 for disk verification. Each action needs confirmation. | Limited catalog. Reads whitelist_optimize and whitelist_checks. DNS refresh requires existing privileges and no active point-to-point interfaces. |
| `mo touchid status` | Looks for a pam_tid rule. Enable and disable accept `-n` for preview. | No PAM edits or biometric hardware checks. |
| `mo history --json --limit 10` | Reads current and rotated Mole session and deletion logs. | Skips unsafe files and logs over 16 MiB. Falls back to a receipt array when no logs are available. Use `--receipts` for the array explicitly. |
| `mo completion bash` | Prints completion definitions for bash, zsh or fish. | Load the output in the shell. Sweep never edits startup files. |
| `mo update -n`, `mo remove -n` | Explains Homebrew management. | No self-update, nightly installer, or self-removal. |

## Configuration and recovery

A private regular `~/.config/mole/purge_paths` may contain local paths under HOME, one per line. Absolute paths and `~/` are accepted. Use non-overlapping roots. Avoid cloud-backed or mounted folders. A missing file selects defaults. Empty or malformed files, symlinks, unsupported roots and unsafe permissions stop the scan. Sweep never executes configuration as shell code.

Cleanup and quarantine read protection paths from `~/.config/mole/whitelist`. Terminal wildcards and home shortcuts are supported. Other patterns block cleanup. Local protection rules supplement imported rules. Local purge roots override imported roots until cleared. The inventory may show protected items. Set `MOLE_DRY_RUN=1` or use `-n` to preview. A preview never overrides a safety refusal.

Use `sweep history --receipts` and then `sweep restore RECEIPT --apply` to restore quarantined items. App and installer moves go straight to Finder Trash, where they can be recovered manually.

## Evidence

[The upstream test runner](../scripts/verify-mole.sh) extracts unchanged CLI tests from the pinned Git commit, replaces the launcher with Sweep and gives its analyzer and status entry points the command names they need. The selected 23 of 80 CLI cases cover dispatch, diagnostics, JSONL analysis and live metrics. Another 28 of 47 history cases check imported logs, rotation, rendering and option handling. This is partial coverage. The separate reference workflow tests Mole itself.

[Raw Linux x86-64 measurements](../benchmarks/cli-linux.csv) include CLI startup and output collection. Every sample checks candidate paths on generated fixtures. Medians in milliseconds for 11 measured rounds after warmup are shown below.

| Projects | Files per artifact | Sweep purge -n --json | Sweep scan | Mole discovery via find |
| ---: | ---: | ---: | ---: | ---: |
| 3 | 10 | 0.918 | 0.812 | 119.897 |
| 60 | 10 | 2.482 | 2.303 | 487.745 |
| 3 | 2,000 | 8.612 | 8.768 | 119.453 |

Mole timings include starting Bash, sourcing the scanner and running `scan_purge_targets` with the find backend. Sweep and Mole have different discovery policies outside these fixtures. This measures a shared operation on Linux. It does not establish a general macOS speedup or equivalent end-to-end cleanup.
