# Migrating from Mole

Sweep is a standalone implementation. It does not execute Mole, its shell library or its Go helpers. The command parser, scanners, dashboard, menu, Mach-O reader and cleanup policies are written in Blood. C adapters expose operating-system APIs. A built binary needs no Blood installation. The existing safety checks call system Git for worktrees and lsof for open files. The optional macOS maintenance actions call system utilities.

The current comparison target is [Mole at e1180cc](https://github.com/tw93/Mole/tree/e1180cc9e61de3461f4179e51d8da640848784bc). Run scripts in preview mode before switching. The two tools differ in cleanup policy and output. **Starting in RC 18, `mo purge --yes` and `mole purge --yes` permanently delete eligible project outputs.** Use `sweep purge --yes` for reversible quarantine. Permanent app removal still requires `--permanent`. Since RC 19, interactive `mo clean` and `mole clean` can permanently remove reviewed home Trash entries after two typed prompts. All service changes require confirmation.

## Where scripts still differ

The aliases accept Mole command names. Before switching an existing job, check which side effects it expects. The following differences remain in the development build.

| Workflow | What to check before switching |
| --- | --- |
| Developer cleanup | Agent versions require a separate Trash confirmation. Both tools preview Homebrew autoremove and leave removal to the user. Docker pruning requires a supported local Desktop socket. Simulator removal requires individually verified device IDs. |
| App removal | Homebrew removal requires one app, matching installed JSON and a matching receipt. A single verified quit action can qualify. For a single unmanaged app, Sweep can separately review a stopped GUI LaunchAgent. Running jobs stay in place. With `--permanent --with-data`, only the bundle is permanently deleted. Selected data goes to Trash. |
| Analyze and status | Local volumes are sized on entry. Press `q` during an interactive scan to cancel. A slow filesystem call can delay cancellation. Trash actions cover selected file types and locations. APFS purgeable space is an estimate on the startup disk. |
| System maintenance | Sweep requires separate confirmations. Gatekeeper history is read-only. Touch ID supports a standard local rule and a narrow migration from the main sudo policy. Other legacy or custom stacks require manual review. |
| Installation and updates | A nightly requires a verified package for the exact current main commit. A missing standalone alias can be repaired in an intact compatibility directory. Existing Mole completion hooks, Sweep configuration and rollback copies can survive removal. |

The [command map](#command-map) covers accepted arguments and defaults. The [test coverage table](#evidence) separates upstream cases from local integration checks.

## Latest development changes

- On Tahoe, Sweep recognizes the distinct `launchctl` messages for missing services in the user and GUI domains. After a confirmed unload it checks both domains again before moving the app. A new registration or an unexpected response stops the move.
- Touch ID status recognizes the standard module at `/usr/lib/pam/pam_tid.so` and an include followed by a separate comment. Sweep still requires manual review for changes to those custom policies.

- History sorts sessions with a missing start time by their end time. A blank end timestamp still closes the session, so later actions start a new one.
- Bash completes directories after `clean --external` and shell names after `completion --`. Fish offers more help, debug and short options. Existing completion blocks are preserved. Run `sweep completion bash` or `sweep completion fish` to print the updated definitions for manual refresh.
- Touch ID previews show the target file for a standard change and report when no change is needed. With a non-root test policy specified by `MOLE_PAM_SUDO_FILE`, either `MOLE_TEST_MODE=1` or `MOLE_TEST_NO_AUTH=1` enables read-only fixture inspection. The companion defaults to `sudo_local` beside the test policy. Privileged commands still reject test settings.

- Sweep now checks the Homebrew receipt’s `source.version`, the installed cask JSON and the application link before and after confirmation. A single quit action may name the selected bundle if Launch Services confirms unique ownership. Sweep never passes `--zap`. Ruby definitions, hook scripts, multiple apps, conflicting artifacts, and missing or ambiguous metadata require manual review. This also means some older receipts that RC 27 accepted now require manual review.

- For one unmanaged app directly under `~/Applications`, `uninstall --with-data` can offer to unload a registered but stopped GUI LaunchAgent before moving the app and plist to Trash. The job must have zero active instances, the expected plist and executable, and no competing user-domain registration. The prompt requires separate consent. An ownership change or an unverified unload stops the move. If interrupted after unloading, restore moved items and sign in again to reload the job. Running services, permanent deletion and batch uninstall remain excluded.
- Cleanup now recognizes Notion partition caches, Zed npm caches, CodeBuddy CN and shared CodeBuddy extension caches. Process and lock checks also apply when restoring Postman partition caches.
- `mo clean` and `mole clean` send terminal progress on stderr even when stdout is redirected. Version output checks whether a Homebrew opt alias and its target belong to the same prefix.

- During default project discovery, `mo purge` and `mole purge` skip whitelisted outputs before counting bytes. Direct `sweep purge` still shows them for review. All three commands refuse moves inside compiled model caches and protect candidates containing them.
- Version output recognizes the Mole Homebrew libexec layout for both stable and HEAD installations. Package changes still require a verified Sweep installation.
- Update checks retry temporary HTTP failures up to three attempts per endpoint. Missing releases, rate limits and certificate errors end the check immediately.

- Uninstall previews identify embedded login helpers and matching user LaunchAgent filenames. An embedded helper does not establish registration or running state. Sweep leaves these matches in place.
- Selected PyInstaller binary caches can move to quarantine on macOS. Quit PyInstaller, Python and PyPy before moving or restoring them. The process check uses executable names and can block unrelated Python jobs. Hook and configuration directories stay in place.
- The status dashboard ignores pasted shortcuts and modified keys. Use `q` or Escape to exit.

- RC 28 development builds list 19 Mole task IDs and names in `optimize --whitelist -n`. The catalog marks exclusions by task name. A listed task may have limited execution support. Imported rules stay in place.
- Purge discovery recognizes standalone tox and nox configurations under existing project roots. Newly discovered environments are review-only, including in unattended scripts.
- Status JSON omits unavailable process readings and preserves measured zeros. Hardware sizes use Mole’s binary rounding.

- The menu refreshes the local update notice while idle. It keeps the highlighted command and checks the offer again when you press U.
- Status watch intervals accept compound Go durations such as `1m30s` and `20ms20000us`. CPU alert windows require whole milliseconds. Actual sampling speed depends on the probes.
- Installer scans read up to 64 MiB of ZIP directory metadata in 512 KiB windows. Sweep still checks only the first 50 names for an installer and validates the remaining directory before accepting a match.

- The interactive analyzer marks recognized build directories and shows coarse last-access ages from 90 days onward when space permits. The labels do not change removal eligibility.
- On macOS, reviewed browser caches for Ardia, Dia, BrowserOS and Dew can move to quarantine. Sweep checks for activity and profile locks before moving or restoring them. Accounts, offline storage and browser settings remain excluded.
- Cleanup previews include the Opam download cache, Prisma, OpenCode, pre-commit and Oh My Zsh cache entries. These are review-only. Shell completions remain excluded.

- While the interactive analyzer shows `Scanning…`, press `q` or `Q` to stop the scan and exit the analyzer. Sweep checks for input periodically during traversal. A cancelled scan discards the partial results. JSON and redirected scans keep their existing behavior.
- For one unmanaged app directly under `~/Applications`, `uninstall --with-data` can offer a separate Trash confirmation for an inactive `~/Library/LaunchAgents/<bundle-id>.plist`. Its label must match the unique bundle ID and its only program must be the app’s executable without arguments. Sweep checks that the job is absent from both the user and GUI launchd domains and rechecks after moving the app. In RC 27, loaded jobs, unverified plists and LaunchAgents in batch or permanent removals stay in place.
- `uninstall --permanent --with-data` now offers [reversible data cleanup before permanent bundle removal](#permanent-uninstall).
- Preview a legacy Touch ID change with `mo touchid enable -n` or `mo touchid disable -n`. The first two active rules in the main sudo policy must be a single `auth sufficient pam_tid.so` and an `auth include sudo_local` in either order. The password fallback `auth required pam_opendirectory.so` must follow, with at most one standard smart-card rule in between. Sweep rejects additional authentication rules and inline comments. After typed administrator confirmation, Sweep updates the local policy if needed, then removes the main Touch ID rule. Enabling keeps Touch ID in the local policy. Disabling turns it off in both. The two file updates can complete separately. If interrupted, inspect both policies before retrying.
- For standalone packages, `update --nightly -n` previews a channel switch offline. Without `-n`, Sweep checks that the main branch and a matching lightweight nightly tag name the same commit, then requires a published prerelease with a matching platform and SHA-256 digest. It verifies the executable version before exchange. A missing build is an error, even with `--force`. A regular update from a nightly requests a stable release.
- Nightly publication is opt-in. Run the Verify workflow on main with the nightly option. The workflow stamps the source commit into all three builds and publishes only after all three verification jobs pass and main still points to that commit. There is no scheduled publication.
- After an upgrade, Sweep can repair a dangling Homebrew `bin/sweep` symlink from a removed Sweep keg. It checks the current receipt and target first and leaves unrelated launchers alone.
- Simulator folders can show searchable names and runtime versions in the analyzer. The underlying filesystem paths still use device IDs.

- The analyzer can move individual PDFs and common raster images to Trash from supported folders after review. Executable files remain protected.
- The compatibility aliases diagnose a write refusal when both existing user cache and log folders deny access. The upstream runner now also checks one writable folder and Maven repository preservation.
- Interactive macOS cleanup can move old Claude Code, Claude Desktop, Cursor Agent and Copilot CLI versions to Trash. The active launcher or SDK and the newest inactive version are retained by default. Change the inactive count with `MOLE_AI_AGENTS_KEEP`. Review the destination and confirm each move. Redirected and JSON output cannot approve it.
- Sweep can move eligible Xcode DeviceSupport logs to Trash. Simulator cleanup requires a separate typed confirmation for up to 128 unavailable, shut-down devices. It permanently removes their app data. Sweep checks device identity and availability again before invoking the selected Xcode tools. State can change between that check and removal. Runtime suggestions are read-only.
- Standalone `update` can restore missing `compat/mo` and `compat/mole` links before a release check. Run it again after repair. Sweep never overwrites an existing entry.
- After removal, Sweep can remove a single exact completion block between other shell settings. It leaves edited or duplicated blocks alone. Avoid concurrent profile edits. If two versions conflict after replacement, inspect both paths in the diagnostic.

## RC 27 development changes

- In a macOS terminal, default `clean` can run `brew cleanup --prune=30` and prune local Docker Desktop cache and dangling images. Each requires separate approval. Both actions are permanent. Docker uses Engine API v1.47, skips remote endpoints and limits builder cleanup to cache unused for seven days. It does not remove volumes or containers.
- Select a single eligible Homebrew app to review `brew uninstall --cask TOKEN`. Check the token before typing the confirmation. Homebrew controls the removal. Sweep does not use `--zap`, offer rollback, or fall back to deleting the bundle. Mixed batches, `--permanent` and `--with-data` are unsupported for casks.
- The interactive analyzer lists eligible local disks under /Volumes. Enter opens a read-only scan. Status shows estimated purgeable space separately from immediate free space on supported APFS startup volumes.
- Old Xcode DeviceSupport versions and supported symbol caches can move to quarantine. Sweep rechecks retention and active developer tools before moving them.

## RC 26 changes

- Open completed, nonempty analyzer insights from the overview. These shortcuts are read-only and do not add to the total. Old Downloads estimates content older than 90 days and opens the full Downloads folder.
- The interactive purge picker shows approximate age and recent activity. These labels do not change selection or deletion checks.
- Slim checks resource signatures in enclosing bundles before counting Intel slices. macOS can inspect XML and binary resource dictionaries. Linux skips sealed entries.

## RC 25 changes

- On macOS, interactive `clean` can move a user-owned file older than seven days to private Trash after a separate confirmation. This covers direct `.cache`, `.tmp` and `.log` files in `/Library/Caches` and direct `.ips` and `.crash` files in `/Library/Logs/DiagnosticReports`. The user must already have permission to move it. Root-owned files, nested files and other system logs stay review-only. Restore by moving the file back to the original path printed during confirmation. No space is freed until Trash is emptied.
- The analyzer opens the local Library folder from Home. Refreshing Top Files preserves the current filter and sort order and clears stale selections.
- Status reports up to eight accelerators and distinguishes a missing utilization reading from zero load. The dashboard and watch mode check fan RPM in the background every 30 seconds. Set `SWEEP_FAN=0` to skip this or `SWEEP_FAN=1` to include a bounded profiler check in one-shot status. Missing RPM reports as zero.
- After removal, a separate prompt lets you remove a matching Sweep completion block at the end of a shell profile. Backups are retained. Avoid editing the profile concurrently because another writer could race the final truncation.
- On macOS, `clean` can quarantine eight Antigravity browser cache folders after checking for Gemini, Antigravity, browser processes and profile locks. Gemini history, sign-ins, offline data and service-worker storage stay in place.
- The app inventory rejects invalid Homebrew cask tokens, resolves relative Caskroom links and previews additional preference files for apps with spaces in their names. JetBrains app previews include matching IDE data directories when a unique product selector is available.
- Preview older Claude, Cursor and Copilot versions. The active launcher target and the newest inactive version are kept by default. Set `MOLE_AI_AGENTS_KEEP` to change the inactive count. These entries are review-only.

The [first RC 25 development build](https://github.com/iarmankhan/sweep/commit/c71703e51100c09a1e7958b185a718acd2b57058) passed 28 Blood tests, five native harnesses, 128 selected upstream cases and the Go analyzer comparison on Apple silicon. The isolated run excluded live status and PAM checks. It validated 308 timing samples, some under concurrent load. The [released RC 25](https://github.com/iarmankhan/sweep/releases/tag/v0.3.0-rc.25) used separate benchmark runs.

## RC 24 changes

[RC 24](https://github.com/iarmankhan/sweep/releases/tag/v0.3.0-rc.24) passed 25 Blood tests, 134 selected upstream tests, nine Python suites, four native harnesses and a Go analyzer comparison on Apple silicon using disposable fixtures. Hosted Linux passed 133 upstream tests per architecture. The release includes 792 timing samples across three platforms. These checks cover a subset of Mole. Privileged live changes, replacement of real signed apps and recovery on physical external drives remain unverified.


- Standalone updates announce their check and retry transient network failures up to twice. Every attempt starts with a fresh response. A failed digest check stops the update.
- The main menu ignores bracketed pastes. Project cleanup checks running processes for paths in command arguments and checks working directories for selected project types. A relative argument outside the project can still evade detection.
- `slim` accepts several applications in one review. The apps are processed in sequence. A later failure stops the batch and leaves earlier changes in place. Check Trash for originals and staged copies.
- `clean --external` limits Finder metadata to 500 files and skips development, Trash and backup directories. Only known physical transports qualify.
- Project cleanup excludes agent skills, chat history and other private state. Agent worktrees remain searchable. Additional eligible outputs include Zig's `.zig-cache` and `zig-out`, `.astro`, `.svelte-kit` and Nuxt's `.output` with `nitro.json`. Check the expanded set before running unattended aliases.
- The app picker adds sorting by last use when Spotlight provides dates. Sweep limits the lookup budget to 250 ms across all apps. Missing dates show as Unknown.
- On tall terminals the dashboard graphs 16 network samples. Status also recognizes active macOS tunnel interfaces when no explicit proxy is configured.
- The Touch ID menu offers a preview or instructions. Run the explicit administrator command for a change. Sweep accepts standard local policies with mode 0444 or 0644 and installs the updated policy with mode 0444, matching Mole.
- On macOS, `clean` can quarantine Postman partition caches, NuGet download caches, Arduino staging downloads, Dart analysis data and Docker Buildx cache files after checking for active owners. Installed packages, credentials, offline Postman data and Docker contexts stay in place. The allowlist also covers Composer, RubyGems specs, pytest, Parcel and Android caches.

## RC 23 development changes

- In the uninstall picker, press `/` to filter, `S` to sort by name or size and `O` to reverse order. A filtered selection keeps earlier marks. Review all selected apps before confirming.
- The standalone menu shows `U` after an explicit update check finds a newer compatible release. Opening the menu stays offline.
- On macOS, `optimize -n` reviews orphan Spotlight rules. The interactive command checks application ownership and preferences again after you type `prune rules`. Avoid editing Spotlight settings concurrently because another writer can still race the final write.
- History pruning requires a separate confirmation and keeps sensitive backups as described below. A forced exit can leave a partial backup in the private backup directory.
- Project discovery reads Lean Lake manifests for additional dependency build directories. These extra entries are review-only. Pasting text into the analyzer or app picker filters results without triggering shortcuts when the terminal supports bracketed paste.

## RC 22 development changes

- Standalone packages support verified upgrades. A moved install, alias directory or staging directory stops the exchange. Only the executable changes. The update checks the first 100 GitHub releases.
- Clean can quarantine 13 named cache folders for Discord, Legcord, Vesktop, Slack, Obsidian and legacy Teams when the app is closed and the profile is unlocked. Snapshot hints report counts only. No snapshots are deleted. Network mounts suppress Time Machine queries.
- Status JSON adds Bluetooth device information from local HID metadata on macOS. Set `SWEEP_SKIP_BLUETOOTH=1` to disable collection or `SWEEP_BLUETOOTH=full` to request system_profiler details. Device names may be private.
- The analyzer clears marks on filter and view changes. Back from an explicit analysis root returns to the storage overview.
- With `SWEEP_NETWORK_PROBE=1`, optimize can offer a routing and ARP table reset following a failed DNS lookup. **This may disconnect the Mac.** It requires a direct route, no detected VPN or SSH session, cached administrator access and the exact confirmation `reset network`. Skip it during remote work. Timeouts never authorize a reset.
- Fixed local installer and analyzer moves when macOS returns no value for an ordinary file's iCloud status. A detected iCloud item stays protected. Other sync providers may propagate changes on Desktop or in Documents.

## RC 21 development changes

- In the dashboard, press `c` to cycle the busiest two, four, eight or all cores. Lowercase `k` toggles the mascot. The dashboard reads Mole preferences and saves changes separately in `~/.config/sweep/status_prefs`.
- Human-readable clean output samples up to three project outputs under a time budget. These estimates never enter the cleanup list. Review system diagnostics, old power logs, memory reports and abandoned wallpaper downloads without deleting them.
- Scheduled maintenance checks `MOLE_PERIODIC_LOG` when supplied and skips execution in test mode.
- For a verified standalone package, `remove -n` lists the executable and both aliases. Interactive removal requires explicit confirmation. Documentation, history, settings, unrelated files and quarantine receipts stay in place.

## RC 20 development changes

- Explicit analysis resolves paths lexically before opening them. Direct npm and tnpm cache scans include nested sizes without suggesting individual dependency files. Sweep refuses symlink traversal.
- Installer scans recognize single-disk ZIP64 archives without extracting them. The 50-name matching limit and 8 MiB directory limit still apply.
- On macOS, status samples the highest active display refresh rate. Unknown and variable modes may leave this value blank.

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

## Changes after RC 16

- `analyze` now shows Old Downloads (90d+) and OrbStack Data in the overview. The old-downloads estimate includes allocated directory blocks, so it can exceed the sum of logical file lengths. These hints never add to the total or become deletion targets.
- Default installer discovery rechecks file identity before displaying results. If a location fails or a candidate changes during discovery, the list is withheld. The default 30-second budget can be set with `MOLE_TIMEOUT_DISK_VERIFY_SEC`. A timeout exits with status 124. Sweep checks between filesystem calls, so a blocked call can delay that exit.

## Changes after RC 15

- Optimization checks now honor path rules in `whitelist_optimize` and the older `whitelist_checks` file, including after confirmation. A legacy `system_maintenance` opt-out still protects DNS refresh. The editor accepts both task names and paths.
- History opens the current and rotated logs together before reading. If both names lead to the same file, Sweep refuses to double-count it. Run `python3 benchmark.py --mole reference --operations` to compare complete JSON sessions across rotations.

## Changes after RC 14

- `status --watch --proc-cpu-threshold 100 --proc-cpu-window 5m` reports sustained CPU use in `process_alerts`. Use `--proc-cpu-alerts=false` to disable alerts. A stale sample shows the last known alerts until a fresh reading arrives. The tracker uses PID, parent PID and short name to avoid collecting command arguments. Durations must resolve to whole milliseconds.
- `clean -n` lists top-level Trash entries for review. A protected path inside Trash suppresses this scan, as in Mole. Sweep skips links and mounted filesystems and omits deleted filenames from the saved report. RC 15 only offered preview.
- History now reads operation logs larger than 16 MiB, including sessions split across a rotation.

## Changes after RC 13

- Text previews with `clean -n` show up to three stale third-party login items. Sweep checks simple LaunchAgent jobs for missing or non-executable app programs. It skips linked targets and unfamiliar plist formats. These warnings never contribute to cleanup totals or selections.
- On macOS, `analyze --json PATH` requests nested file metadata in batches. Use `--debug` to check whether the scan decoded a file directly. Set `SWEEP_ANALYZE_BULK=0` to compare with individual file lookups. The benchmark runs both paths against the same directory when you supply the native Mole analyzer.

## Changes after RC 12

With the `mo` or `mole` alias, `purge --paths` opens the active settings file in `EDITOR` or `VISUAL` when configured, even without a terminal. Use `-n` or `--json` to print paths without opening an editor. The first edit creates a private template in `~/.config/mole/purge_paths` if no file exists. A nonempty local Sweep configuration takes precedence. The external editor receives the actual file path after ownership and link checks. Use only a trusted editor. It controls the save, so changes remain on disk even if validation fails. Quoted arguments are supported. Shell expansions and pipelines are not evaluated.

The `sweep` command retains its built-in terminal editor and only writes Sweep settings. An empty imported template selects default preview paths, but moves require explicitly configured roots or removal of the template.

## Changes after RC 11

- Interactive `clean` and `purge` use the installer selection controls. Press Space to mark a row, A for all eligible rows, I to invert, Enter to review and Q to exit. You can still enter comma-separated numbers. Each move requires separate confirmation. For `purge`, use / to search, N for the next match, [ and ] to jump between project directories, and X to deselect outputs in the current directory. Configured protections mark affected outputs as review-only.
- `--version` includes the architecture, kernel, free disk space, shell and install source. On macOS it also reports the OS version and System Integrity Protection status when available. A development keg shows its Homebrew HEAD commit.
- Homebrew can build the main branch with `brew install --HEAD iarmankhan/tap/sweep`. The two compatibility links live in `libexec/compat`. As in Mole, `update --nightly` on a Homebrew installation prints guidance and exits without switching channels.

## Changes after RC 10

Text previews through `mo clean -n` or `mole clean -n` save a private report to `~/.config/mole/clean-list.txt` and append a path-free `clean-dry-run` count to Mole’s operations log. This also applies when `MOLE_DRY_RUN=1` enables preview mode. The report contains absolute filenames. Review-only paths are comments. The summary counts eligible directories and their logical bytes. Quarantine retains the space.

Sweep replaces only its own private report. If an existing report belongs to Mole, cannot be written safely or is linked, Sweep leaves it alone and warns that the terminal preview is current. The report is limited to 1 MiB. A comment indicates an incomplete review scan or omitted review rows. Use `SWEEP_NO_PREVIEW_FILE=1` to skip the file and `MO_NO_OPLOG=1` to skip the count. Neither report is written for JSON output or for `sweep clean -n`. Debug logging is separate.

## Changes after RC 9

- `clean -n` lists individual files in recognized third-party sandbox caches and group caches for review. It checks read access before opening containers and skips Apple owners except for the App Store cache, compiled model caches, database families, cookies and links. The scan stops at one second, 50,000 entries or 5,000 matches. Review-only files may be active and do not count toward eligible space.
- `uninstall -n --with-data` can show additional plug-ins, Services, Quick Look extensions, frameworks, updater caches and diagnostic reports. Product names and helper executable names are weaker evidence than bundle IDs. Sweep keeps these matches review-only.
- The status dashboard shows the most urgent detected issue. It attributes high CPU or memory to a process only with a complete current sample.

On Linux x86-64, 12 Blood tests and 112 selected upstream CLI tests passed alongside the integration checks. [132 timing samples](../benchmarks/rc10-linux-x86_64.csv) cover three generated project layouts. These results do not establish macOS performance or full command compatibility.

## Changes after RC 8

- In the macOS analyzer, mark up to 20 files in one supported folder and press Delete to review a Trash move. Only eligible regular non-executable installers, archives and media qualify. Sweep checks for activity, links, protections and identity changes. The move requires typed confirmation. Preview mode disables browser actions.
- Clean and external drive inventories now count files within candidates. Cache discovery includes Sonar and selected browser caches used by coding tools. Browser profiles, cookies and login state stay outside those selections.
- Homebrew installs accept `update -f` and `update --force`. Standalone nightly installers are unavailable.
- The Linux verification run covers 112 selected unchanged Mole tests, including unreadable settings and broken symlinks. The macOS benchmark now compares analyzer output with the native Mole analyzer before timing both programs.

## Changes after RC 7

- `installer -n` shows allocated space for a selection. Use Space to mark a row, A for all eligible files and I to invert. The default scanner treats iCloud Downloads as metadata-only and skips evicted files. Shared folders and document locations are review-only. A permission-denied optional folder can be omitted. Explicit scans still report permission errors.
- `clean` can quarantine additional individual caches for PDM, Poetry, pyenv, rbenv, Kubernetes, Expo, Android builds, Turbo and Vite. Check the exact paths in [the cache allowlist](../inventory.blood). The Kubernetes HTTP and discovery directories are separate from sign-in plugin state.
- `status` can show up to three local volumes. The requested disk stays first. Additional volumes use cached filesystem counts, which can differ from Finder's treatment of purgeable space. SMART checks share a one-second budget. Redact device and mount names before sharing output.
- `optimize` can prune Notification Center records older than 30 days and CoreDuet Knowledge records older than 90 days after you type `prune COUNT` at a separate prompt for each database. Sweep requires an idle local SQLite file, a verified schema, exclusive access and a byte-for-byte backup under `~/.sweep-history-backups/`. These private copies contain sensitive history and can increase disk usage. Review them manually. Sweep leaves download history, active journals, databases above 128 MiB and unverified schemas alone.
- **Permission repair can change permissions throughout your home folder.** The option requires a verified local login home, a detected ownership or write-access issue, no configured path protections, an interactive typed confirmation and cached administrator authorization. Sweep rechecks the affected directory identities before calling diskutil. Only simulated dispatch has been tested. Disable it with `disk_permissions_repair` in the optimization whitelist.
- Successful local moves, Trash handoffs, app removals and restores write one path-free history entry per item. `MO_NO_OPLOG=1` suppresses these records. Quarantine receipts are still required for recovery. Quarantine and restore use Mole's `other` counter, so they do not count as permanent deletions.

## Changes since RC 6

- `mo analyze PATH` supports arrows, PgUp/PgDn, j/k, Enter, b, / to filter, s to switch sort order, . to toggle dotfiles, t for large files and r to rescan. Space marks entries. On macOS, o opens, f reveals in Finder, p previews the current file and c copies visible marked paths. Review the confirmation before pressing y. Opening an app can run it.
- `mo status` shows process rankings, zombie counts and SMART when available. Process names and IDs may be sensitive. Arguments are omitted. Darwin samples CPU by thread and marks incomplete rankings on the dashboard. Linux reports lifetime CPU usage.
- `mo clean -n` can show system caches, logs and diagnostic reports on macOS. These matches stay review-only. `mo purge -n` recognizes more generated outputs and checks Node install records for edits. An inferred build signature alone cannot authorize a move.
- `mo uninstall` supports multiple selections. Each bundle and associated path must still pass its own checks. Earlier moves can succeed before a later refusal.
- `mo history --json` returns an object with sessions and deletions even before the first run. Scripts reading the former fallback array should request `mo history --receipts --json`.
- `mo optimize -n` reports memory and disk pressure, CPU activity, permission issues, network and login-item checks, Spotlight and SQLite candidates. Some checks require the actual macOS login home. The legacy login-item list excludes modern background helpers. Set `SWEEP_NETWORK_PROBE=1` to opt into an example.com DNS lookup. A suspected VPN disables the probe.
- Optimize records counts in a private `~/Library/Logs/sweep/operations.log`, including for previews labeled `optimize-dry-run`. Set `MO_NO_OPLOG=1` to suppress operation logging. A preview performs no maintenance actions.
- Confirmed optimization can move old orphaned saved states to Trash. These can contain unsaved work. Database compaction runs in place after separate confirmation, for eligible Safari and Messages databases up to 100 MiB. Close Mail, Safari and Messages first. Sweep skips active journals, unsafe schema layouts and changed files. Mail data stays protected.

## Changes in RC 6

- With no purge configuration, Sweep also checks for project markers in top-level home folders and their immediate children. Discovery stops at six levels under each project root. Extra inferred roots are excluded from unattended `--yes` runs. Explicit `scan` still uses Sweep’s original traversal.
- `clean -n` recognizes more developer, desktop and browser caches. Review-only paths remain in place. `uninstall -n --with-data` separates shared containers, ByHost preferences and name-only matches from verified bundle data.
- Xcode DeviceSupport retention and embedded helper data appear in previews. Sweep checks container metadata for UUID-named directories. Shared and inferred matches stay review-only.
- Purge lists Lean workspaces’ `.lake/build` directories for review. Beyond the normal scan depth, a local `lake-manifest.json` can identify up to 256 package builds in `.lake/packages`. These rows cannot be selected for automatic removal.
- Purge recognizes Cargo and SwiftPM cache tags. When a SwiftPM build contains checkouts or repositories, Sweep lists individual build outputs for review and keeps the dependencies.
- Status reports allocated Trash bytes and marks incomplete measurements with `trash_approx`. It reads proxy configuration without fetching PAC files. Redact proxy endpoints before sharing diagnostics.
- `status --json` shows up to three interfaces. History counts a routed tunnel once even when its carrier is also visible. **Redact hostnames, interface names and IPv4 addresses before sharing status output.**

## Command map

| Invocation | What Sweep does | Differences to check |
| --- | --- | --- |
| `mo` | Opens a red interactive menu with arrows, Enter, number shortcuts and Vim keys. Prints help on pipes. | The five main actions match Mole’s order. T opens Touch ID, M shows commands, V prints the version and U opens a cached standalone update offer when available. Interactive terminals receive OSC 7501 state changes. Each action exits after it finishes. |
| `mo clean -n` | Lists user, browser and developer caches. An interactive run can quarantine eligible entries after confirmation. Active editors and configured developer homes are protected. | Some browser caches and old saved states are review-only. Saved state can contain unsaved work. No full system cleanup. Only the interactive aliases offer home Trash removal. Type `review`, check the paths, then type `empty N` with the displayed count. Hidden entries, links, staging tickets and protected model caches are excluded. Lists over 256 entries are skipped. |
| `mo clean --external PATH` | Previews a local external volume under /Volumes. After confirmation, eligible metadata or .TemporaryItems can move to quarantine on the same volume. Mole format 2 settings control Finder metadata. Scans list up to 500 `.DS_Store` files. Set `MOLE_TIMEOUT_HINT_SCAN_SEC` to a positive integer to shorten the shared 15-second scan when Finder files are enabled. Text previews through the aliases save the same private list as `mo clean -n`. | Requires a recognized physical bus. Network, virtual and unrecognized transports are refused. Moves also need a stable volume UUID. Quarantine retains the space. Restore after a rename has been simulated. Physical-drive recovery is unverified. |
| `mo purge -n` | Searches standard project and agent worktree locations, or custom paths. Supports `--debug`, `--include-empty` and `--json`. | Project markers are required. Some artifact rules and automatic project discovery differ. An explicit root uses Sweep's original scan behavior including empty candidates. |
| `mo purge --yes`, `mole purge --yes` | Permanently removes eligible Git-ignored outputs from RC 18 onward. RC 17 and older quarantine them. | Use `sweep purge --yes` to keep recoverable copies. Files and folders must be at least seven days old. Simple LaunchAgents with a single system program are allowed. Complex jobs, links, unrecognized plists and unreadable entries block unattended runs. Partial success is possible. Check stderr, exit status and receipts. |
| `mo purge --paths`, `mo clean --whitelist` | Prints configuration. A terminal also offers an editor. | Sweep’s built-in editor saves under ~/.config/sweep. Alias-based purge editing can change the active Mole file. Use -n or --json to avoid the editor. |
| `mo analyze`, `mo analyse` | Local storage overview with no argument, or interactive drill-down for a supplied path. MO_ANALYZE_PATH takes precedence. Press `q` to cancel an interactive scan. `--json` produces one record per path. | Explicit JSON paths report allocated bytes capped at logical size and count hard-linked content once. Sweep’s original bytes field and the overview use logical sizes. Explicit JSON scans count fully shared APFS clones once when the filesystem reports their identity. Partially shared extents can overlap. Overview scans local home and library trees and macOS Applications, with a 15-second and one-million-entry budget. Nested insights overlap parent totals. On macOS, eligible installers, archives and media can move to Trash from Downloads, Desktop, Documents, Public, Library/Downloads or one plain non-project folder under Downloads. Open the parent folder to review a file. Synced changes can propagate to other devices. Output includes original Sweep fields alongside entries, totals, timing and scan state. |
| `mo status` | Live terminal dashboard, automatic JSON on pipes, `--watch --interval 200ms` and `--ndjson`. | The score uses available health signals. Per-core CPU, swap, memory pressure, battery and GPU readings depend on the host. RC 5 aggregates network activity. RC 6 reports per-interface rates. SMART can be unavailable. CPU temperature is not measured. Disk throughput uses macOS storage-driver counters. When the device set changes, JSON returns zero rates and the dashboard reports unavailable. Some upstream sensors and fields are absent. |
| `mo uninstall --list` | Lists applications, with a JSON array on pipes. `-n` previews name matches. Interactive macOS selection can send multiple eligible user-owned bundles to Trash. | Reads XML and binary bundle metadata and local cask links. Detected casks show a Homebrew command for review. Matching receipt and installed cask metadata allow a separate typed confirmation for eligible single-app casks. Sweep refuses direct bundle removal to avoid orphaning the receipt. Preview associated files with `-n --with-data`. Review exact bundle-ID matches individually. Eligible cache and log entries start selected. Use `--with-data` to preselect eligible personal files and separately review an eligible inactive LaunchAgent for one app. Use `--keep-data` to exclude personal files. Ambiguous owners, managed apps and privileged removals are restricted. See the permanent option below. |
| `mo installer -n` | Scans local folders including Desktop, Documents, Mail and Telegram downloads. Recognizes ISO files and checks the first 50 ZIP names for installers without unpacking. | Legacy non-UTF-8 member names can identify a review-only archive. Supports single-disk ZIP64 with a fixed end record. Sweep scans ZIP indexes up to 64 MiB in 512 KiB chunks and checks the full index before listing a match. Trash supports regular local files in Downloads, Desktop, Documents, Library/Downloads, Public, Telegram Desktop and the Homebrew download cache. One level under Downloads is allowed for plain folders without project markers. Shared, iCloud and Mail paths stay review-only. |
| `mo slim -n` | Inspects universal Mach-O binaries and estimates Intel slice bytes. | Without -n, select one or more user-owned Developer ID apps on Apple silicon. Sweep thins a private clone, checks signatures and Gatekeeper, then exchanges the app with its clone. The original stays in Trash. No re-signing. Failed staging may leave a copy in Trash. Successful replacement of a real signed app has not been verified. |
| `mo optimize -n`, `mo optimise -n` | Reviews cache resets, Finder caches and settings, malformed preference files, overdue maintenance, Spotlight and LaunchAgents. Set MOLE_ENABLE_DISK_VERIFY=1 for disk verification. Each action needs confirmation. | Limited catalog. Reads whitelist_optimize and whitelist_checks. DNS refresh requires existing privileges and no active managed VPN and a verified direct enN default route. Third-party split tunnels can escape detection. Set `MOLE_ASSUME_VPN_ACTIVE=1` to block the refresh. After confirmation it flushes directory caches, rechecks protections and the service label, then asks launchd to reload the system DNS responder. Sweep reports partial completion if the reload fails and never signals processes by name. Privileged maintenance uses noninteractive sudo only after confirmation. |
| `mo touchid status` | Looks for a pam_tid rule. Enable and disable accept `-n` for preview. | An administrator can confirm a standard local change or migrate one legacy main rule with a verified local include and password fallback. Other configurations require manual review. No hardware enrollment check. Verification uses isolated policies only. |
| `mo history --json --limit 10` | Reads current and rotated Mole session and deletion logs. | Reads backward across malformed deletion rows and rotation until the requested count is reached. Limits deletion records to 16 MiB each and 64 MiB retained. Skips unsafe files. Streams operation logs across rotation, with a 16 MiB record limit and a 64 MiB budget for session metadata. A limit error stops the report to avoid misleading counts. Empty logs yield empty sessions and deletions. Use `--receipts` for the array explicitly. |
| `mo completion bash` | Prints completion definitions for bash, zsh or fish. | Omit the shell to request installation after confirmation. Use `completion -n` to preview. Existing Mole hooks are detected and left unchanged. Linked startup files and shared settings are refused. |
| `mo update -n`, `mo remove -n` | Previews Homebrew management. Omit -n to confirm an upgrade or uninstall from a verified Sweep keg. Failed commands show up to 4 KiB of each output stream. | Standalone removal is supported for intact archive and versioned install layouts. Standalone updates use the newest compatible stable release or, for RC builds, a newer RC or stable release. The updater checks the GitHub asset digest, verifies the candidate version and verifies the macOS signature before exchanging the executable in place. The original directory name and PATH are preserved. The previous binary remains in a private folder for rollback. Use `--force` to reinstall the current release. Requires system curl, shasum and tar. Nightly updates require a published build for the current main commit. |

## Permanent project removal

Starting in RC 25, `purge --yes` asks you to select and confirm each eligible output when standard input is a terminal. Standard output must use the same terminal. With non-interactive input, `--yes` authorizes unattended cleanup. Both modes use the same restricted roots and inactivity checks.

**In RC 18 and later, `mo purge --yes` and `mole purge --yes` are irreversible.** The equivalent command under the Sweep name is `sweep purge --yes --permanent`. Without the last option, `sweep purge --yes` retains a recoverable copy. Permanent purge works only with default or configured roots under HOME. It rejects explicit paths and JSON. Start with `mo purge -n` to inspect candidates. Previewing a path does not guarantee that it will pass the final checks.

Only inactive, Git-ignored and untracked outputs are eligible. Sweep rechecks the project, installed dependencies, configured protections, LaunchAgents and open files. It records file identities and stages each tree under a private directory in the existing same-volume `~/.Trash`. Links, shared files, unsafe permissions, oversized manifests and changes during staging can prevent removal. If interrupted, inspect the printed staging location. Some files may already have been deleted. Logical size does not predict physical space reclaimed on APFS.

## Permanent uninstall

`mo uninstall --permanent` applies to one eligible, user-owned bundle directly under `~/Applications` in an interactive macOS terminal. It keeps associated data by default. Omit `--permanent` to send the bundle to Trash instead.

With `--permanent --with-data`, review the exact bundle-ID matches and enter a data number to toggle an item. LaunchAgents stay in place. Confirm the selection, then type `DELETE <bundle-id>` using the ID shown. Cancelling either prompt leaves everything in place. Sweep rechecks ownership, protections and the bundle before moving selected data to Trash. **Mole can permanently delete selected data. Sweep permanently deletes only the bundle.** If the uninstall stops after a data move, recover the moved items from Trash.

The permanent path records the tree before confirmation and moves only that bundle into a fresh private staging directory inside Trash. Links, unsafe permissions, different filesystems, deep trees and more than 32,768 entries are refused. If validation fails after staging, recover the app from the printed directory. **Deletion cannot be undone.** An interruption or I/O failure during deletion may leave a partially deleted app.

## Configuration and recovery

For a default clean scan, `--debug` or `MO_DEBUG=1` appends an inventory summary to `~/Library/Logs/mole/mole_debug_session.log`, including during a dry run. The file is capped at 1 MiB. The summary records user ID, architecture, time and counts without listing scanned filenames. Existing links and shared or group-readable files are refused.

A private regular `~/.config/mole/purge_paths` may contain local paths under HOME, one per line. Absolute paths and `~/` are accepted. Use non-overlapping roots. Avoid cloud-backed or mounted folders. A missing file selects defaults. For read-only previews an empty or comment-only imported file selects defaults without discovering new roots. Repeated paths and trailing slashes are normalized in previews. Changes require strict configuration. Malformed files, symlinks, unsupported roots and unsafe permissions stop the scan. Sweep never executes configuration as shell code.

Cleanup and quarantine read protection paths from `~/.config/mole/whitelist`. Terminal wildcards and home shortcuts are supported. The imported Mole preset `~/Library/Caches/ms-playwright*` protects the browser installation and allows MCP cache previews. Sweep-local wildcards and all mutation checks keep the original prefix protection. The legacy iOS and newer cross-platform DeviceSupport symbol-cache presets protect recognized DeviceSupport directories in previews and the whole Xcode tree during changes. Other patterns block cleanup. Local protection rules supplement imported rules. Local purge roots override imported roots until cleared. The inventory may show protected items. Set `MOLE_DRY_RUN=1` or use `-n` to preview. A preview never overrides a safety refusal.

Use `sweep history --receipts` and then `sweep restore RECEIPT --apply` to restore quarantined items. For an external move, keep the printed receipt path. If the mount name changes, use the new path, for example `sweep restore "/Volumes/New Name/.sweep-quarantine/TICKET" --apply`. Sweep checks the volume UUID and file identities before restoring. App and installer moves go straight to Finder Trash, where they can be recovered manually.

## Evidence

[Development revision 75fc2a1](https://github.com/iarmankhan/sweep/commit/75fc2a118469b650e4460e6ce6dac94d7ec84358) passed all 42 Blood tests and 22 simulated LaunchAgent cases on Linux and Apple silicon. Linux passed 141 selected upstream cases, ten integration suites and four C harnesses. Three benchmark runs recorded 242 samples.

In a disconnected macOS 26.6.2 clone, a synthetic app had a stopped GUI LaunchAgent and no user-domain registration. After separate confirmation, Sweep unloaded the job and moved both the bundle and its plist to Trash. The executable and plist matched their original bytes. Both launchd lookups returned 113 after removal. The same build passed the Touch ID policy checks described below. Running services, unrelated apps and biometric authentication were outside this test.

[Development revision 8f1717a](https://github.com/iarmankhan/sweep/commit/8f1717a942f51463702da7f9049933f7947ee31a) passed 137 selected upstream CLI cases on Apple silicon and 138 on each Linux architecture in [the hosted verification run](https://github.com/iarmankhan/sweep/actions/runs/51567557912). A separate disconnected macOS 26.6.2 guest confirmed that a dry run left the sudo policy unchanged. Enabling and disabling Touch ID updated only `sudo_local`, retained root ownership and mode 0444, and left guest sudo functional. Disabling comments out the rule. The VM does not verify biometric authentication. A root-owned marker created during isolation testing was absent in a fresh clone.

[Development revision 209b99d](https://github.com/iarmankhan/sweep/commit/209b99d69f69d4600c2b73cb96a99067c5adbcf1) passed 42 Blood tests on Linux x86-64 and Apple silicon. Linux passed 141 selected unchanged upstream CLI cases, ten integration suites, four C harnesses and 21 simulated LaunchAgent cases. Three benchmark runs recorded 242 samples. Apple silicon passed strict signature verification, the staged LaunchAgent and cache fixtures, and the same two upstream Homebrew version tests as Mole in isolation. The 28 cask confirmation scenarios used synthetic Homebrew and Launch Services. These checks do not establish live service or package removal behavior.

[Development revision 3c844ac](https://github.com/iarmankhan/sweep/commit/3c844acf826bf956106a584aa995e34e483981c4) passed 41 Blood tests on Linux and Apple silicon. Linux passed 140 selected unchanged Mole CLI cases, ten integration suites, four C harnesses and 12 LaunchAgent scenarios. Three benchmark runs recorded 242 samples. The macOS release build passed strict signature verification. A separate staged Mac build with simulated processes and disabled platform probes passed clean inventory, readable and unreadable purge exclusions, compiled model protection and the upstream Homebrew version case.

[RC 27 release packages](https://github.com/iarmankhan/sweep/releases/tag/v0.3.0-rc.27) and their 792 timing samples came from [one hosted run](https://github.com/iarmankhan/sweep/actions/runs/51426642352). It passed 135 selected unchanged Mole CLI cases on macOS 26.7.3 arm64 and 136 on each Linux architecture. The macOS 27.2.1 results below come from a separate isolated run.

[RC 28 development revision f2e82dd](https://github.com/iarmankhan/sweep/commit/f2e82dd91fd8b60709526e18bf8a9959ecc395a3) passed all 40 Blood tests on Linux and Apple silicon. The Mac build passed strict signature verification, the optimization whitelist check and the revised Touch ID harness under the original failure conditions. The purge fixture used simulated process and open-file checks. Linux passed 139 unchanged Mole cases, ten integration suites, four C harnesses, the separate LaunchAgent fixture and 242 benchmark samples. Both hosted Linux architectures passed.

[RC 27 revision 1e354ba](https://github.com/iarmankhan/sweep/commit/1e354ba543cc7232041359a6d5633d0d4c50bb1b) passed 39 Blood tests on Linux and Apple silicon. On macOS 27.2.1 the release executable passed 131 unchanged upstream cases, the Go analyzer comparison, history and external volume fixtures. All six C harnesses passed after correcting the temporary directory group for the Touch ID fixture. Sandbox restrictions blocked general, clean, maintenance, slim and app integration checks on that executable. A separate build with simulated process and open-file APIs passed those checks and the quarantine, LaunchAgent, DeviceSupport, analyzer Trash and installer checks. Local Linux passed 139 unchanged cases and each hosted Linux architecture passed 136. Timings came from the release executables. Live Mac telemetry, privilege changes and real applications were excluded.

An earlier Mac run at [4569714](https://github.com/iarmankhan/sweep/commit/456971406a820bd979d0a7b8b8f07826860ab7db) initially refused a synthetic purge when it could not verify inactivity. The unchanged suite passed on retry. The cause was not isolated. The safety check remains enabled.

[Development revision 0d3f625](https://github.com/iarmankhan/sweep/commit/0d3f62579abfcde1398ae23349e6b9e4d9360b18) passed 35 Blood tests on both platforms. Apple silicon passed six native harnesses, eight isolated Python suites, 131 unchanged Mole cases and the Go analyzer comparison. Linux x86-64 passed four native harnesses, ten Python suites and 139 unchanged Mole cases. The benchmark runs collected 308 Mac and 242 Linux samples. Both hosted Linux architectures passed. A separate Mac build with synthetic processes verified DeviceSupport retention and recovery from a clean archive. The test script in this revision needed a clean checkout because it also matched a generated directory. Live device deletion, PAM changes and privileged operations were excluded.

[RC 27 development revision ac9009a](https://github.com/iarmankhan/sweep/commit/ac9009a5e297e17be796295575df802e8a7b9cc8) passed 33 Blood tests, 136 selected unchanged Mole cases, ten integration suites and four C harnesses on Linux x86-64. The three benchmark runs produced 242 timing samples. Both Linux CI architectures passed. On Apple silicon running macOS 27.2.1 the same revision passed all 33 Blood tests, six native harnesses, eight isolated suites, 128 unchanged upstream cases and the pinned Go analyzer comparison. The Mac produced 308 benchmark samples. An additional DeviceSupport test outside those suites was inconclusive. Separate disposable simulations exercised Homebrew, Docker and volume changes. These checks do not establish live macOS service behavior.

[RC 26 development revision ed23dee](https://github.com/iarmankhan/sweep/commit/ed23dee1389aac15c282775932d44e06423719dc) passed 29 Blood tests on both Apple silicon and Linux. macOS 27.2.1 passed five native harnesses, eight isolated Python suites, 128 unchanged upstream cases and the Go analyzer comparison. All 308 Mac timing samples validated. The fixtures covered nested XML and binary code seals, purge ages and analyzer navigation. Live PAM, hardware, status collection, signed app replacement and privileged operations were excluded. The SQLite safeguard skipped compaction. Local Linux passed 136 upstream cases, ten integration suites and 242 timing samples. [Both Linux jobs](https://github.com/iarmankhan/sweep/actions/runs/51414815578) passed.

[Released RC 25](https://github.com/iarmankhan/sweep/commit/f2823511bd6672fe1f03ddd8c3fe7fa105451281) passed 29 Blood tests, 128 unchanged upstream cases, eight isolated Python suites, five native harnesses and the Go analyzer comparison on Apple silicon. The same revision passed 136 upstream cases locally on Linux and 133 on each hosted Linux architecture. The published archives and 792 timing samples came from those Mac and hosted Linux builds. Live Mac status, PAM, real app changes and physical media were excluded. The SQLite safeguard skipped compaction.

On Apple silicon running macOS 27.2.1, [f52e8c8](https://github.com/iarmankhan/sweep/commit/f52e8c8b88d86dddd5b26aebbc36757d9436c2b3) passed 29 Blood tests, five native harnesses, eight isolated Python suites, 128 unchanged upstream cases and the Go analyzer comparison. All 308 benchmark samples validated. The isolated run omitted live status and PAM checks. The ownership check skipped SQLite compaction. Missing offline dependencies prevented building the full upstream status package. Four synthetic CPU cases ran against the extracted calculation functions.

[RC 23](https://github.com/iarmankhan/sweep/commit/eb46941b194cdbed2e69ba51ba993b0dd079373e) passed 21 Blood tests and 130 selected Mole tests on Apple silicon. The app picker test filled the pseudo-terminal buffer while waiting for exit. Draining the buffer fixed the test with the same executable. Native Spotlight filtering and SQLite retention ran against disposable data. Neither test edited a live setting or database.

[RC 18](https://github.com/iarmankhan/sweep/commit/fa8871d0174aaeeae78091c5fc6201127e1fc47d) passed 13 Blood tests and 130 selected unchanged upstream CLI tests on Apple silicon running macOS 27.2.1. Both compatibility aliases permanently removed eligible disposable outputs. A direct Sweep invocation quarantined the same fixture and restored it from a receipt, including when a wrapper supplied `mo` as its process name. Interactive SQLite maintenance skipped the write when application activity was uncertain. A separate disposable probe passed compaction, integrity and unsafe-schema checks.

RC 17 passed 130 selected unchanged Mole CLI tests, 13 Blood tests, nine integration suites and the native Go analyzer comparison on Apple silicon running macOS 27.2.1. The application activity check prevented interactive SQLite compaction. A separate disposable fixture shrank from 139,264 to 8,192 bytes, retained the expected row and passed the integrity check. The [RC 17 release](https://github.com/iarmankhan/sweep/releases/tag/v0.3.0-rc.17) includes all 308 timings from that Mac.

[RC 12 verification](https://github.com/iarmankhan/sweep/actions/runs/51381595339) passed 113 selected upstream CLI tests on hosted Apple silicon and 114 on each Linux runner. Local Linux passed 117 with an isolated /tmp. The integrated macOS database write was skipped by the application activity check. [Release assets](https://github.com/iarmankhan/sweep/releases/tag/v0.3.0-rc.12) include 627 timing samples. The native Go analyzer was faster on the 6,000-file case. No full-machine cleanup speedup is implied.

[The upstream test runner](../scripts/verify-mole.sh) extracts unchanged CLI tests from Mole e1180cc and replaces the launcher with Sweep. The table shows Linux results for [RC 25 development commit f52e8c8](https://github.com/iarmankhan/sweep/commit/f52e8c8b88d86dddd5b26aebbc36757d9436c2b3). Both hosted Linux architectures ran the same cases. Local Linux ran three more with bubblewrap isolating /tmp.

| Pinned Mole suite | Cases declared | Hosted Linux | Local Linux x86-64 |
| --- | ---: | ---: | ---: |
| CLI | 80 | 33 | 36 |
| History | 47 | 36 | 36 |
| Cleanup core | 91 | 12 | 12 |
| Purge | 153 | 5 | 5 |
| Completion | 33 | 23 | 23 |
| Installer | 31 | 5 | 5 |
| Slim | 41 | 2 | 2 |
| Purge guards | 62 | 1 | 1 |
| Purge paths | 23 | 4 | 4 |
| Purge editor | 9 | 9 | 9 |
| Whitelist | 73 | 2 | 2 |
| Optimize summary | 5 | 1 | 1 |
| Total across these twelve suites | 648 | 133 | 136 |

These counts describe selected executable tests. The pinned checkout contains 3,592 Bats cases in 90 files. Many source Bash functions directly or exercise the upstream installer. Others need privileged or machine-specific fixtures. Passing the selected cases cannot establish a percentage of feature parity. No live system cleanup, PAM modification or physical external drive recovery was performed.

The macOS job builds Mole’s Go analyzer from the same commit. Both executables receive a directory with a nested large file, symbolic links and APFS clones, a missing path and a valid target after the error. The comparison covers paths, entry types, counts, sizes, scan state, large files and exit code. It excludes timing and enumeration order. Explicit JSON scans report links without following them. Sweep emits extra fields and returns a nonzero exit code for incomplete scans.

[Raw Linux x86-64 measurements for 87d6377](../benchmarks/rc7-linux-x86_64.csv) include CLI startup and output collection. Every sample checks candidate paths on generated fixtures. Medians in milliseconds for 11 measured rounds after warmup are shown below.

| Projects | Files per artifact | Sweep purge -n --json | Sweep scan | Mole discovery via find |
| ---: | ---: | ---: | ---: | ---: |
| 3 | 10 | 1.040 | 0.981 | 127.979 |
| 60 | 10 | 3.436 | 3.063 | 873.141 |
| 3 | 2,000 | 11.350 | 11.233 | 134.454 |

Mole timings include starting Bash, sourcing the scanner and running `scan_purge_targets` with the find backend. Sweep and Mole have different discovery policies outside these fixtures. This measures a shared operation on Linux. It does not establish a general macOS speedup or equivalent end-to-end cleanup.
