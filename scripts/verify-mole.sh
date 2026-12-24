#!/usr/bin/env bash
# Run unchanged, non-destructive Mole CLI tests with Sweep as the executable.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
reference=$(cd "${1:?pass the path to a Mole checkout}" && pwd -P)
revision=e1180cc9e61de3461f4179e51d8da640848784bc
test "$(git -C "$reference" rev-parse HEAD)" = "$revision"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git -C "$reference" archive "$revision" tests/cli.bats tests/installer.bats tests/purge.bats tests/clean_core.bats tests/completion.bats tests/zsh_completion_pty.py tests/history.bats tests/helpers tests/purge_guards.bats tests/purge_config_paths.bats tests/purge_editor.bats tests/manage_whitelist.bats tests/slim.bats tests/optimize_summary.bats lib | tar -xf - -C "$work"
mkdir "$work/bin"
cp ./sweep "$work/mole"
ln -s mole "$work/mo"
for command in status analyze optimize touchid completion installer clean slim; do
    printf '#!/bin/sh\nexec "$(dirname "$0")/../mole" %s "$@"\n' "$command" > "$work/bin/$command.sh"
    chmod +x "$work/bin/$command.sh"
done
export MOLE_TEST_ANALYZE_BIN="$work/bin/analyze.sh" MOLE_TEST_STATUS_BIN="$work/bin/status.sh"
unset OPERATIONS_LOG_FILE MOLE_DELETE_LOG MOLE_DELETE_MODE EDITOR VISUAL
# Only run contract tests with temporary fixture paths. In particular do not
# scan the host's /tmp, modify system services or invoke admin commands.
filter='^(mole invoked through a (cross-directory|Homebrew-style)|mo clean --debug |mo clean without debug |touchid status reflects|touchid enable --dry-run|touchid menu cancels|mo clean --help includes external|mo uninstall --help directs|mo clean --external accepts|mole --help |mole still answers version and help probes|mole --version recognizes only a same-prefix Homebrew opt alias$|mole --version names the commit of a Homebrew HEAD build$|mole --version does not hang|mole refuses a deleted cwd|mole unknown command |every subcommand sends|every command answers |mole (check|doctor) is not |mole optimize --check |optimize accepts -n |mole uninstall --whitelist |mo analyze --json with multiple paths|mo status --(json|watch) )'
if [[ $(uname -s) == Darwin ]]; then filter="$filter|^touchid status reports current configuration"; fi
bats --formatter tap --filter "$filter" "$work/tests/cli.bats"

# The remaining analyzer tests hard-code /tmp. Give Sweep only a read-only
# fixture at that path, or skip these tests where isolation isn't available.
if [[ $(uname -s) == Linux ]] && command -v bwrap >/dev/null; then
    mkdir "$work/isolated-tmp"
    printf 'sample\n' > "$work/isolated-tmp/item"
    cat > "$work/bin/isolated-analyze" <<'SH'
#!/bin/sh
root=$(dirname "$0")/..
exec bwrap --ro-bind /usr /usr --ro-bind /lib /lib --ro-bind-try /lib64 /lib64 \
    --ro-bind "$root/isolated-tmp" /tmp --ro-bind "$root/mole" /mole \
    --chdir /tmp -- /mole analyze "$@"
SH
    chmod +x "$work/bin/isolated-analyze"
    if bwrap --ro-bind /usr /usr --ro-bind /lib /lib --ro-bind-try /lib64 /lib64 -- /usr/bin/true 2>/dev/null; then
        MOLE_TEST_ANALYZE_BIN="$work/bin/isolated-analyze" bats --formatter tap \
            --filter '^mo analyze --json (outputs valid|entries contain|path reflects)' "$work/tests/cli.bats"
    else
        echo 'Skipping /tmp analyzer cases because bubblewrap cannot create a private mount namespace.' >&2
    fi
fi

# Select only history tests that invoke the CLI on isolated fixture logs.
# The writer fixtures exercise Sweep as a reader of real Mole log records.
# The backslash test creates and removes files inside Bats' temporary HOME.
history_filter='^(operation log writers keep control characters|audit logs keep backslash names|ending a session with logging disabled|dry-run sessions are named|operation history keeps overlapping|new child invocations own|condensed operation runs|uninstall help and rejected flags|mo history (text|summarizes|--json|preserves|keeps|reads each|retains|attributes|orders|still|closes|adds rows|JSON repairs|--limit|handles empty|tolerates|marks|load time|early dispatch keeps|does not create logs|rejects)|rotated legacy session times)'
bats --formatter tap --filter "$history_filter" "$work/tests/history.bats"

# The Maven fixture also asserts against Mole's own JVM helper after
# checking that the compatibility executable preserves the fixture JAR.
bats --formatter tap --filter '^(mo clean refuses a shell that may not write|mo clean carries on when only one checked folder refuses|mo clean protects Maven repository by default|MOLE_DRY_RUN enables the complete clean preview|mo clean --dry-run (reports stale login item|reports user cache|writes no probe|keeps the terminal|does not export duplicate|keeps container totals|never previews a live)|mo clean protects mediaanalysisd|mo clean rejects removed cleanup selection flags|mo clean honors whitelist entries)' "$work/tests/clean_core.bats"

bats --formatter tap --filter '^(slim\.sh rejects unknown options|mo slim is routed and listed in help)' "$work/tests/slim.bats"
bats --formatter tap --filter '^(clean, purge and optimize refuse|whitelist entrypoints refuse)' "$work/tests/manage_whitelist.bats"
bats --formatter tap --filter '^(purge paths preserves a single custom path|purge paths preserves custom paths when|purge refuses unreadable custom paths|purge refuses a config path)' "$work/tests/purge_config_paths.bats"
bats --formatter tap "$work/tests/purge_editor.bats"
bats --formatter tap --filter '^mo purge run from inside a project' "$work/tests/purge_guards.bats"

purge_filter='^mo purge(: shows in help text| --help includes| -h shows)'
if command -v timeout >/dev/null || command -v gtimeout >/dev/null; then
    purge_filter="$purge_filter|^mo purge: accepts --(dry-run|include-empty) flag"
fi
bats --formatter tap --filter "$purge_filter" "$work/tests/purge.bats"

shell_filter='^(completion (--help shows usage|bash |zsh |fish (generates|includes|completes|confirmation)|accepts its shell operand|confirmation cancels|--dry-run previews|script handles invalid|subcommand supports|auto-install does not mistake)|bash analyze completion)'
if [[ -x /bin/zsh ]]; then
    # Hosted Linux runners have shared site functions. Use only the bundled
    # system functions so the unchanged PTY test can run with compaudit on.
    if [[ $(uname -s) == Linux ]]; then
        functions=/usr/share/zsh/functions
        if [[ ! -d "$functions" ]]; then
            functions="/usr/share/zsh/$(/bin/zsh -f -c 'print -r -- "$ZSH_VERSION"')/functions"
        fi
        cp -RL "$functions" "$work/functions"
        chmod -R go-w "$work/functions"
        FPATH=$(find "$work/functions" -type d | paste -sd: -)
        export FPATH
        /bin/zsh -f -c 'autoload -Uz compaudit; compaudit'
    fi
    shell_filter="$shell_filter|^zsh analyze completion"
fi
bats --formatter tap --filter "$shell_filter" "$work/tests/completion.bats"

bats --formatter tap --filter '^installer(\.sh (rejects unknown|accepts --dry-run)| dry-run without a terminal| without a terminal)' "$work/tests/installer.bats"
bats --formatter tap --filter '^optimize dry-run summary reports outcomes' "$work/tests/optimize_summary.bats"
