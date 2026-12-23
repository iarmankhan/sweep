#!/usr/bin/env bash
# Run unchanged, non-destructive Mole CLI tests with Sweep as the executable.
set -euo pipefail
cd "$(dirname "$0")/.."
reference=$(cd "${1:?pass the path to a Mole checkout}" && pwd -P)
revision=e1180cc9e61de3461f4179e51d8da640848784bc
test "$(git -C "$reference" rev-parse HEAD)" = "$revision"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git -C "$reference" archive "$revision" tests/cli.bats tests/installer.bats tests/purge.bats tests/clean_core.bats tests/completion.bats tests/zsh_completion_pty.py tests/history.bats tests/helpers | tar -xf - -C "$work"
mkdir "$work/bin"
cp ./sweep "$work/mole"
ln -s mole "$work/mo"
for command in status analyze optimize touchid completion installer clean; do
    printf '#!/bin/sh\nexec "$(dirname "$0")/../mole" %s "$@"\n' "$command" > "$work/bin/$command.sh"
    chmod +x "$work/bin/$command.sh"
done
export MOLE_TEST_ANALYZE_BIN="$work/bin/analyze.sh" MOLE_TEST_STATUS_BIN="$work/bin/status.sh"
unset OPERATIONS_LOG_FILE MOLE_DELETE_LOG
# Only run contract tests with temporary fixture paths. In particular do not
# scan the host's /tmp, modify system services or invoke admin commands.
filter='^(mo clean --debug |mo clean without debug |touchid status reflects|touchid enable --dry-run|touchid menu cancels|mo clean --help includes external|mo uninstall --help directs|mo clean --external accepts|mole --help |mole still answers version and help probes|mole --version does not hang|mole refuses a deleted cwd|mole unknown command |every subcommand sends|every command answers |mole (check|doctor) is not |mole optimize --check |optimize accepts -n |mole uninstall --whitelist |mo analyze --json with multiple paths|mo status --(json|watch) )'
if [[ $(uname -s) == Darwin ]]; then filter="$filter|^touchid status reports current configuration"; fi
bats --formatter tap --filter "$filter" "$work/tests/cli.bats"

# Select only history tests that invoke the CLI on isolated fixture logs.
# Other tests source Mole's Bash internals or invoke its log writers.
history_filter='^(mo history (text|summarizes|--json|preserves|keeps|reads each|retains|attributes|orders|still|closes|adds rows|JSON repairs|--limit|handles empty|tolerates|marks|load time|early dispatch keeps|does not create logs|rejects)|rotated legacy session times)'
bats --formatter tap --filter "$history_filter" "$work/tests/history.bats"

bats --formatter tap --filter '^(MOLE_DRY_RUN enables the complete clean preview|mo clean --dry-run (reports user cache|writes no probe)|mo clean rejects removed cleanup selection flags)' "$work/tests/clean_core.bats"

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
        cp -RL /usr/share/zsh/functions "$work/functions"
        chmod -R go-w "$work/functions"
        FPATH=$(find "$work/functions" -type d | paste -sd: -)
        export FPATH
        /bin/zsh -f -c 'autoload -Uz compaudit; compaudit'
    fi
    shell_filter="$shell_filter|^zsh analyze completion"
fi
bats --formatter tap --filter "$shell_filter" "$work/tests/completion.bats"

bats --formatter tap --filter '^installer(\.sh (rejects unknown|accepts --dry-run)| dry-run without a terminal| without a terminal)' "$work/tests/installer.bats"
