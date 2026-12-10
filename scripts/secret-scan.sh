#!/usr/bin/env bash
# secret-scan.sh - scan for secrets and real Google Cloud identifiers, in
# what you are about to commit and in the full git history.
#
# Usage: scripts/secret-scan.sh [--staged | --history | --all] [--fetch]
#
#   --staged   changes staged for the next commit
#   --history  every file version on every ref, against the baseline of
#              values already public (.github/sensitive-data-history-baseline.json)
#   --all      both (default; this is what the pre-commit hook runs)
#   --fetch    first fetch all branches and GitHub pull-request refs, so the
#              history scan also covers commits only reachable from PRs
#
# Two scanners run in each mode: scripts/scan_sensitive_data.py (secrets
# and GCP project / org / folder IDs) and gitleaks (secrets). gitleaks is
# taken from $GITLEAKS, then PATH; on Linux x86-64 a pinned, checksum-
# verified copy is downloaded into ~/.cache otherwise. Elsewhere it is
# skipped with a warning unless SECRET_SCAN_REQUIRE_GITLEAKS=true.
#
# Install as a pre-commit hook: make install-hooks
# Skip once (CI still scans): git commit --no-verify

set -euo pipefail

ROOT="$(git rev-parse --show-toplevel)"
cd "$ROOT"

GITLEAKS_VERSION="8.30.1"
GITLEAKS_SHA256="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"
PYTHON="${PYTHON:-python3}"

mode="all"
fetch=false
for arg in "$@"; do
    case "$arg" in
        --staged) mode="staged" ;;
        --history) mode="history" ;;
        --all) mode="all" ;;
        --fetch) fetch=true ;;
        -h|--help) sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "secret-scan: unknown argument '$arg' (see --help)" >&2; exit 2 ;;
    esac
done

find_gitleaks() {
    if [ -n "${GITLEAKS:-}" ]; then
        echo "$GITLEAKS"
        return 0
    fi
    if command -v gitleaks >/dev/null 2>&1; then
        command -v gitleaks
        return 0
    fi
    local cache="${XDG_CACHE_HOME:-$HOME/.cache}/gcp-mitre-attack/gitleaks-${GITLEAKS_VERSION}"
    if [ -x "${cache}/gitleaks" ]; then
        echo "${cache}/gitleaks"
        return 0
    fi
    if [ "$(uname -s)-$(uname -m)" != "Linux-x86_64" ] || ! command -v curl >/dev/null 2>&1; then
        return 1
    fi
    local archive="gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" tmp
    tmp="$(mktemp -d)"
    echo "secret-scan: downloading gitleaks ${GITLEAKS_VERSION} into ${cache}" >&2
    if curl -sSfL -o "${tmp}/${archive}" \
            "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/${archive}" &&
        (cd "$tmp" && echo "${GITLEAKS_SHA256}  ${archive}" | sha256sum --check --strict --quiet) &&
        tar -xzf "${tmp}/${archive}" -C "$tmp" gitleaks; then
        mkdir -p "$cache"
        install -m 0755 "${tmp}/gitleaks" "${cache}/gitleaks"
        rm -rf "$tmp"
        echo "${cache}/gitleaks"
        return 0
    fi
    rm -rf "$tmp"
    return 1
}

failed=0
run() {
    local label="$1"
    shift
    echo "== ${label}"
    if ! "$@"; then
        failed=1
    fi
}

GITLEAKS_BIN=""
if ! GITLEAKS_BIN="$(find_gitleaks)"; then
    GITLEAKS_BIN=""
    if [ "${SECRET_SCAN_REQUIRE_GITLEAKS:-false}" = "true" ]; then
        echo "secret-scan: gitleaks not found (set GITLEAKS or install it)" >&2
        exit 1
    fi
    echo "secret-scan: WARNING gitleaks not found; running the GCP identifier scanner only" >&2
    echo "             (install: https://github.com/gitleaks/gitleaks#installing)" >&2
fi
GITLEAKS_ARGS=(--config .gitleaks.toml --redact --no-banner --exit-code 1 --log-level warn)

if [ "$fetch" = true ]; then
    echo "== fetching all branches and pull-request refs"
    git fetch --quiet origin --prune '+refs/heads/*:refs/remotes/origin/*' \
        '+refs/pull/*:refs/remotes/origin/pr/*'
fi

if [ "$mode" = "staged" ] || [ "$mode" = "all" ]; then
    run "staged changes: secrets and GCP identifiers" "$PYTHON" scripts/scan_sensitive_data.py --staged
    if [ -n "$GITLEAKS_BIN" ]; then
        run "staged changes: gitleaks" "$GITLEAKS_BIN" git --pre-commit --staged "${GITLEAKS_ARGS[@]}"
    fi
fi

if [ "$mode" = "history" ] || [ "$mode" = "all" ]; then
    run "git history: secrets and GCP identifiers" "$PYTHON" scripts/scan_sensitive_data.py --history
    if [ -n "$GITLEAKS_BIN" ]; then
        run "git history: gitleaks" "$GITLEAKS_BIN" git --log-opts=--all "${GITLEAKS_ARGS[@]}"
    fi
fi

if [ "$failed" -ne 0 ]; then
    echo "secret-scan: FAILED. Rotate any real secret before anything else." >&2
    exit 1
fi
echo "secret-scan: passed"
