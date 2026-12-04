#!/usr/bin/env bash
# Offline tests for scripts/install.sh. curl is replaced by a stub, and HOME and INSTALL_DIR are temporary.
# The installer is always piped into bash, as its own usage line tells users to run it.
set -u

HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
FAILED=0

mkdir -p "$WORK/stub" "$WORK/fixtures"
cat > "$WORK/stub/curl" << 'EOF'
#!/usr/bin/env bash
out=""
url=""
while [ $# -gt 0 ]; do
    case "$1" in
        -o) out="$2"; shift ;;
        http*) url="$1" ;;
    esac
    shift
done
case "$url" in
    */releases/latest)
        [ -n "${STUB_API_FAILS:-}" ] && exit 22
        echo '  "tag_name": "v9.9.9",' ;;
    *)
        name="${url##*/}"
        [ -f "$STUB_FIXTURES/$name" ] || exit 22
        cp "$STUB_FIXTURES/$name" "$out" ;;
esac
EOF
chmod +x "$WORK/stub/curl"

# One archive and checksum per target and binary, each holding a script of the same name as the archive.
for target in linux-x86_64 linux-x86_64-musl linux-aarch64 linux-aarch64-musl macos-x86_64 macos-aarch64; do
    for stem in "auth-framework-$target" "auth-framework-admin-$target"; do
        printf '#!/bin/sh\necho stub 9.9.9\n' > "$WORK/fixtures/$stem"
        chmod +x "$WORK/fixtures/$stem"
        (cd "$WORK/fixtures" && tar czf "$stem.tar.gz" "$stem")
        (cd "$WORK/fixtures" && { sha256sum "$stem.tar.gz" 2>/dev/null || shasum -a 256 "$stem.tar.gz"; } > "$stem.tar.gz.sha256")
    done
done

# run_installer <case name> [VAR=value ...]: sets RC and OUT.
run_installer() {
    local name=$1
    shift
    mkdir -p "$WORK/$name/home" "$WORK/$name/bin"
    OUT=$(env HOME="$WORK/$name/home" INSTALL_DIR="$WORK/$name/bin" PATH="$WORK/stub:$PATH" \
        STUB_FIXTURES="$WORK/fixtures" "$@" bash -c 'cat "$0" | bash' "$HERE/install.sh" 2>&1)
    RC=$?
}

check() {
    local what=$1
    shift
    if "$@"; then
        echo "ok   $what"
    else
        echo "FAIL $what"
        FAILED=1
    fi
}

says() { [[ "$OUT" == *"$1"* ]]; }

run_installer fresh
check "piped install exits 0 (rc=$RC)" [ "$RC" -eq 0 ]
check "piped install reaches the closing instructions" says "Installation Complete"
check "server binary installed" [ -x "$WORK/fresh/bin/auth-framework" ]
check "sample config written when none exists" [ -f "$WORK/fresh/home/.config/authframework/config.toml" ]

mkdir -p "$WORK/again/home/.config/authframework"
echo 'secret_key = "operator-value"' > "$WORK/again/home/.config/authframework/config.toml"
run_installer again
check "re-install exits 0 (rc=$RC)" [ "$RC" -eq 0 ]
check "re-install keeps the existing config" \
    [ "$(cat "$WORK/again/home/.config/authframework/config.toml")" = 'secret_key = "operator-value"' ]

mkdir -p "$WORK/isdir/home/.config/authframework/config.toml"
run_installer isdir
check "config path that is not a file fails the install (rc=$RC)" [ "$RC" -ne 0 ]
check "config path that is not a file says why" says "not a regular file"
check "no temporary config left behind"     [ -z "$(find "$WORK/fresh/home/.config/authframework" -name 'config.toml.*')" ]
check "curl calls carry a total timeout"     [ -z "$(grep -E '(^|[ (!])curl -s' "$HERE/install.sh" | grep -v -e '--max-time' -e '^#')" ]

run_installer noapi STUB_API_FAILS=1
check "failed version lookup exits non-zero (rc=$RC)" [ "$RC" -ne 0 ]
check "failed version lookup says why" says "Failed to get latest version"

exit "$FAILED"
