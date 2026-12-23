# Sweep

Find build artifacts, explore large directories, and move individual caches aside with a way back. Sweep is an independent, open-source CLI inspired by [Mole](https://github.com/tw93/Mole). Written in Blood with C adapters for operating-system calls.

![Sweep terminal menu](docs/menu.png)

> **Breaking change in RC 18 and later**
> `mo purge --yes` and `mole purge --yes` permanently delete eligible build artifacts. Preview first with `mo purge -n`. Since RC 25, terminal input requires selection and confirmation even with `--yes`. Scripts with nonterminal input still run unattended. For a recoverable move, use `sweep purge --yes`. [Review the safeguards](docs/compatibility.md#permanent-project-removal) before upgrading scripts.

[Development compatibility and test results](docs/compatibility.md#evidence) include 135 unchanged Mole cases on Apple silicon for RC 27 and 140 on Linux for the newer development build. See [remaining migration differences](docs/compatibility.md#where-scripts-still-differ) before switching an existing job.

## Project discovery and analysis on Apple silicon

Sweep RC 27 analyzed 6,000 generated files in **10.152 ms** on a hosted Apple silicon runner with macOS 26.7.3. Mole’s native Go analyzer took **16.693 ms** on the same input. These are medians over 11 rounds after warmup. Each fixture has one artifact per project. The benchmark checks paths, counts and sizes before accepting a timing.

| Projects | Files per artifact | Sweep `analyze --json` | Sweep without batching | Mole native Go analyzer |
| ---: | ---: | ---: | ---: | ---: |
| 3 | 10 | 4.511 ms | 5.512 ms | 17.366 ms |
| 60 | 10 | 7.526 ms | 8.783 ms | 18.973 ms |
| 3 | 2,000 | 10.152 ms | 21.569 ms | 16.693 ms |

The unbatched column runs the same Sweep executable with `SWEEP_ANALYZE_BULK=0`. It isolates the effect of reading nested metadata in batches. In an [earlier RC 12 run on a different Mac](benchmarks/rc12-macos-arm64.csv), Mole won the 6,000-file case at 26.474 ms against Sweep’s 29.057 ms.

| Projects | Files per artifact | Sweep `purge -n --json` | Mole Bash scanner with `find` |
| ---: | ---: | ---: | ---: |
| 3 | 10 | 5.450 ms | 497.530 ms |
| 60 | 10 | 8.775 ms | 3,908.948 ms |
| 3 | 2,000 | 15.879 ms | 489.634 ms |

[RC 27 Mac samples](benchmarks/rc27-samples-macos-arm64.csv) · [Deletion history](benchmarks/rc27-history-macos-arm64.csv) · [Rotated operations](benchmarks/rc27-operations-macos-arm64.csv) · [Benchmark script](benchmark.py) · [Tested revision](https://github.com/iarmankhan/sweep/commit/1e354ba543cc7232041359a6d5633d0d4c50bb1b)

This comparison includes process startup and path discovery on generated projects. It does not measure deleting files, interactive use or a full Mac cleanup. Discovery rules differ outside these fixtures.

## Looking up recent deletions on Linux

This test runs both CLIs with `history --json --limit 20` against generated deletion logs and empty session logs. It checks the newest 20 paths independently and compares the entire parsed JSON response in every round. These are RC 27 Linux x86-64 medians over 11 measured rounds after warmup, alternating command order.

| Log rows | Sweep | Mole |
| ---: | ---: | ---: |
| 100 | 0.891 ms | 30.709 ms |
| 75,000 | 0.912 ms | 30.756 ms |
| 310,000 | 0.898 ms | 30.691 ms |

[Raw history samples](benchmarks/rc27-history-linux-x86_64.csv) · [Benchmark script](benchmark.py)

## Reading a session across rotated logs

One cleanup starts in `operations.log.old` and ends in `operations.log`. Both commands must return the same JSON session, start and end times, and action counts. In the larger fixture the rotated file alone exceeds 16 MiB. These are RC 27 medians on Linux x86-64 over 11 rounds after warmup, alternating command order.

| Actions | Sweep | Mole |
| ---: | ---: | ---: |
| 100 | 0.934 ms | 27.250 ms |
| 75,000 | 35.678 ms | 152.078 ms |

[Raw operations samples](benchmarks/rc27-operations-linux-x86_64.csv) · [Benchmark script](benchmark.py)

## Trying the Mole command interface

[Download the 0.3.0 RC 27 prerelease](https://github.com/iarmankhan/sweep/releases/tag/v0.3.0-rc.27) for Apple silicon or Linux. It includes `mo` and `mole` entry points, a Blood-themed menu, live status, multi-path JSON Lines analysis and reversible project cleanup. It runs without a Mole installation. Homebrew v0.2.0 predates these changes.

[Check which scripts still behave differently](docs/compatibility.md#where-scripts-still-differ) before switching. RC 27 passed 135 selected unchanged Mole CLI tests on Apple silicon and [136 on each Linux runner](https://github.com/iarmankhan/sweep/actions/runs/51426642352). The separate Mac check used disposable fixtures and compared JSON results with Mole’s native analyzer on a shared fixture. Review the [command map](docs/compatibility.md#command-map) before using it. Cleanup behavior and some JSON formats differ.

```sh
scripts/build-release.sh
.blood/compat/mo
.blood/compat/mo status --json
.blood/compat/mo purge -n
```

## Install

On Apple silicon with macOS 15+, or Linux x86-64/ARM64, use Homebrew.

```sh
brew install iarmankhan/tap/sweep
sweep scan "$PWD"
```

For a fresh installation of the development build, Homebrew can compile the current main branch. This downloads a checksum-pinned Blood compiler during the build. The optional aliases live outside the normal bin directory, so an existing Mole install keeps its command names.

```sh
brew install --HEAD iarmankhan/tap/sweep
"$(brew --prefix iarmankhan/tap/sweep)/libexec/compat/mo" purge -n
```

Download a matching archive from [Releases](https://github.com/iarmankhan/sweep/releases) and verify its SHA-256 before extracting. Linux builds target Ubuntu 24.04 or compatible glibc. Apple silicon requires macOS 15+. Only platforms with a verified release artifact are listed in the release assets.

To build from source, install [Blood](https://blood-lang.org/) 0.0.19 and a C compiler, then run `scripts/build-release.sh`. Install `git` and `lsof` for the cleanup checks. Run cleanup as your own user. Changing Touch ID policy requires administrator access. Some optional maintenance actions require existing sudo authorization.

## Try a reversible cleanup without touching your projects

[Watch the 16-second demo](https://github.com/iarmankhan/sweep/releases/download/v0.2.0/sweep-recovery.mp4) or run `python3 scripts/demo.py` from this checkout. The script creates a temporary Git repository and a sparse sample file, previews and applies quarantine, then restores the directory and checks the file identity. It uses a temporary HOME. The video replays the output with simulated typing and abbreviates the receipt path as `$receipt`.

## Development builds

**RC 19 changes interactive cleanup.** Only `mo clean` and `mole clean` offer to permanently delete eligible home Trash entries. Type `review` to inspect the paths and `empty N` with the displayed count to delete them. Press Enter to skip. Preview, piped runs and `sweep clean` leave Trash alone.

The [RC 25 development build](https://github.com/iarmankhan/sweep/commit/f52e8c8b88d86dddd5b26aebbc36757d9436c2b3) previews older coding-agent versions and JetBrains settings, recognizes relative Caskroom links and reads past malformed deletion records. Local Linux passed 29 Blood tests, 10 Python suites and 136 selected upstream cases. [Both hosted Linux jobs](https://github.com/iarmankhan/sweep/actions/runs/51411652032) passed 133 upstream cases each. See the [coverage table and limitations](docs/compatibility.md#evidence) before switching scripts.

[Changes since RC 7](docs/compatibility.md#changes-after-rc-15) include installer selection, analyzer Trash moves, multi-volume status, additional cleanup and uninstall previews, and dashboard diagnostics. The [Linux development samples](benchmarks/rc20-samples-linux-x86_64.csv) measure project discovery and analysis. The Apple silicon numbers above are from RC 25.

Since RC 12, `mo clean -n` and `mole clean -n` save an absolute-path preview report under `~/.config/mole` and a summary in Mole’s operations log. Use `sweep clean -n` for terminal output alone or see [how to disable the reports](docs/compatibility.md#changes-after-rc-10).

## New in RC 7

RC 7 adds multi-select in the analyzer and uninstaller, process rankings, SMART readings, maintenance diagnostics and additional project cleanup rules. [See the migration guide](docs/compatibility.md#changes-since-rc-6) for the new controls, logging and JSON changes.

**`sweep purge --yes` keeps a recoverable copy. Adding `--permanent` deletes eligible build outputs. The `mo` and `mole` aliases default to permanent removal with `--yes` starting in RC 18.** [Read the restrictions](docs/compatibility.md#permanent-project-removal) before running unattended.

## Find the space

```sh
./sweep status
./sweep analyze "$PWD"
./sweep browse "$PWD"
./sweep scan "$PWD" --json
./sweep clean --dry-run
./sweep large "$HOME/Downloads" 250
./sweep installer "$HOME/Downloads"
./sweep apps /Applications
```

| Command | What it shows |
| --- | --- |
| status [PATH] | Live CPU, memory, disk, network and battery readings, proxy configuration and Trash size |
| analyze [ROOT] | Local storage overview or immediate children ranked by recursive size |
| browse ROOT | Use arrows or numbers, / to filter, t for large files, b to go back and q to quit |
| scan ROOT or purge ROOT | Outermost project artifacts with supporting markers |
| clean [HOME] | Known developer caches under a home directory, including Xcode DerivedData, Playwright, pip, npm and Homebrew |
| large ROOT [MiB] | Individual files at or above the threshold, default 100 MiB |
| installer ROOT | DMG, PKG, MPKG, XIP, DEB, RPM and AppImage packages |
| apps ROOT | Outermost macOS app bundles by size |

Use `-n` for previews. Interactive clean, purge, installer and uninstall commands can offer a move after confirmation. On macOS, `uninstall --permanent` irreversibly deletes only an eligible bundle directly under `~/Applications` after a second confirmation. It keeps associated data by default. With `--permanent --with-data`, review and toggle exact bundle-ID matches first. After typed confirmation, Sweep moves selected data to Trash and permanently removes only the bundle. This differs from Mole, which applies permanent deletion to selected data too. LaunchAgents stay in place in this mode. With nonterminal input, `sweep purge --yes` requests unattended quarantine. Add `--json` for structured output except in the interactive browser. Use physical paths such as `pwd -P`. Except for macOS system aliases /var, /tmp and /etc, symlinks in the supplied path are refused and symlink entries are skipped. Directory depth is limited to 128 and names must be UTF-8. An incomplete scan exits 1. Invalid arguments exit nonzero. Scans can cross mounts and touch cloud-backed paths, so prefer a specific local project tree. Hard links, sparse files and APFS clones can make logical size very different from recoverable space.

## Move one item and restore it

Review the exact path and stop any build using it. For example, from a Next.js project you can preview the move.

```sh
./sweep quarantine "$(pwd -P)/.next"
```

Repeat with `--apply` to move it to a private directory under `$HOME/.sweep-quarantine`. The command prints a receipt path. List active receipts with `./sweep history --receipts` or `./sweep history --receipts --json`. Set `receipt` to the absolute path for the item you want to recover.

```sh
./sweep restore "$receipt"
./sweep restore "$receipt" --apply
```

Restore refuses to overwrite a replacement directory. On macOS, `./sweep trash "$receipt"` previews a handoff to the user's existing private Trash. Add `--apply` to move it there. After handoff use Finder to recover the item manually. This handoff never empties Trash. Moving items on the same volume does **not** release disk space. On Linux, Finder Trash handoff is unavailable.

### Safeguards and limits

- Only selected names from the original project rules and exact [cache paths](inventory.blood) are eligible. The project list is `node_modules`, `target`, `.venv`, `venv`, `.next`, `.nuxt`, `.turbo`, `.parcel-cache`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `.zig-cache`, `zig-out`, `.svelte-kit`, `.astro` and `.output` with `nitro.json`. Explicit quarantine cannot move app bundles, installers, arbitrary large files or whole projects. Interactive macOS app and installer selection uses a separate guarded Trash path.
- Moves require absolute paths, checked ownership and permissions, same-volume atomic rename without replacement, and checks for tracked files, open handles, nested Git metadata, project manifests and deployment keys. Ineligible moves fail closed.
- The checks cannot prove a directory is disposable. Git and lsof only see what their environment permits. Local edits in ignored files, processes that reopen files, and changes deep in a tree during the scan can go undetected. Keep a backup. Receipt checks detect selected changes and do not authenticate against someone controlling your account.
- See the [command map](docs/compatibility.md) for rule differences, the seven-day unattended guard, platform restrictions and preview-only actions.

## Project discovery rules

| Directory | Evidence required |
| --- | --- |
| node_modules | package.json plus matching lockfile and npm, pnpm or Yarn installation metadata |
| target | Cargo.toml or pom.xml |
| .next, .nuxt, .turbo, .parcel-cache, .output, .expo, .angular, .svelte-kit, .astro, dist | package.json |
| .pytest_cache, .mypy_cache, .ruff_cache, .tox, .nox, __pycache__ | pyproject.toml or requirements.txt |
| venv, .venv | pyvenv.cfg inside the environment |
| build, .gradle, .cxx | Gradle build file |
| .build, .dart_tool, .terragrunt-cache | Corresponding Swift, Dart or Terragrunt manifest |
| .zig-cache, zig-out | build.zig |
| Pods | Podfile and Podfile.lock |
| vendor | composer.json, composer.lock and autoload.php |

Discovery skips Git metadata and excludes candidates containing nested Git metadata, deployment keypair filenames or selected root project manifests. Discovery alone does not check the Git index, recent activity, running processes or local changes. Never pipe these results into a removal command.

## Reproduce the checks

```sh
blood check && blood lint && blood test
scripts/build-release.sh
python3 verify.py
python3 verify_quarantine.py
python3 verify_apps.py
python3 verify_history.py
python3 verify_clean.py
python3 verify_external.py
python3 verify_slim.py
python3 verify_maintenance.py
python3 verify_status.py
cc scripts/verify-touchid.c -o .blood/verify-touchid && .blood/verify-touchid
# The orphan fixture expects no system applications on the test host.
if [ "$(uname)" = Linux ]; then python3 verify_orphans.py; fi
git clone https://github.com/tw93/Mole.git reference
git -C reference checkout --detach e1180cc9e61de3461f4179e51d8da640848784bc
scripts/verify-mole.sh reference  # requires bats-core
python3 benchmark.py --mole reference > samples.csv
python3 benchmark.py --mole reference --history > history.csv
python3 benchmark.py --mole reference --operations > operations.csv
# On macOS with the Go toolchain requested by reference/go.mod
if [ "$(uname)" = Darwin ]; then
  cc -Wall -Wextra -Werror scripts/verify-editor.c -o .blood/verify-editor && .blood/verify-editor
  cc -Wall -Wextra -Werror scripts/verify-spotlight.c -framework CoreFoundation -framework CoreServices -o .blood/verify-spotlight && .blood/verify-spotlight
  (cd reference && go build -mod=readonly -o ../.blood/analyze-go ./cmd/analyze)
  python3 verify.py .blood/analyze-go
  python3 benchmark.py --mole reference --analyzer .blood/analyze-go > comparison.csv
fi
```

The integration checks use temporary projects and compare file contents and metadata before and after scanning. The benchmark checks the exact candidate paths against the upstream shell function on each run. It independently checks all three Sweep modes against known byte counts. Omit `--mole reference` to benchmark Sweep alone.

The [reference workflow](.github/workflows/reference.yml) runs the five upstream purge test files on a disposable macOS runner. These test the original shell functions, including deletion and menu behavior outside Sweep's scope. They do not measure Sweep compatibility.

## Timings on generated projects

See [the development build measurements](docs/compatibility.md#evidence) for the new command interface. The tables below describe the earlier v0.2.0 release.

[Raw samples](benchmarks/linux.csv) on Linux x86-64, Intel Core i9-9900K. Medians in milliseconds over 11 fresh processes after one warm-up, rotating command order. Each project contains one .next, target or .pytest_cache directory filled with 2 KiB files.

| Projects | Files per artifact | Sweep scan | Sweep analyze | Mole discovery via find |
| ---: | ---: | ---: | ---: | ---: |
| 3 | 10 | 5.662 ms | 5.800 ms | 37.547 ms |
| 60 | 10 | 8.897 ms | 10.702 ms | 41.609 ms |
| 3 | 2,000 | 11.685 ms | 30.232 ms | 38.266 ms |

[macOS 15 raw samples](benchmarks/macos.csv) from [the same checks on GitHub Actions](https://github.com/iarmankhan/sweep/actions/runs/51302990324), also in milliseconds.

| Projects | Files per artifact | Sweep scan | Sweep analyze | Mole discovery via find |
| ---: | ---: | ---: | ---: | ---: |
| 3 | 10 | 5.662 ms | 5.800 ms | 37.547 ms |
| 60 | 10 | 8.897 ms | 10.702 ms | 41.609 ms |
| 3 | 2,000 | 11.685 ms | 30.232 ms | 38.266 ms |

Mole timings include starting Bash, sourcing the module and running `scan_purge_targets` with `MO_USE_FIND=1`. Sweep includes startup and JSON output. These fixtures exercise shared discovery rules only. Mole supports many more rules. The measurements do not establish general performance on real developer trees, full purge parity or any comparison to Mole’s interactive analyzer.

## License

GPL-3.0. The reference for the discovery rules is [Mole's project scanner](https://github.com/tw93/Mole/blob/e1180cc9e61de3461f4179e51d8da640848784bc/lib/clean/project.sh) by Tw93 and contributors.
