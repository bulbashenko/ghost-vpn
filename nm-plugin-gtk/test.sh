#!/bin/sh
# Runs ghost-auth-dialog against a real, throwaway keyring.
set -eu
export LC_ALL=C.UTF-8
cd "$(dirname "$0")"
if [ -z "${IN_SESSION:-}" ]; then
    HOME=$(mktemp -d) IN_SESSION=1 exec dbus-run-session -- sh "$PWD/test.sh"
fi
printf x | gnome-keyring-daemon --unlock --components=secrets >/dev/null

run() { printf 'DATA_KEY=a\nDATA_VAL=b\n\n%bDONE\n\nQUIT\n\n' "$1" | ./ghost-auth-dialog -u test-uuid -n 'Мой VPN' -s ghost; }
check() { [ "$2" = "$(printf 'private-key\n%s' "$1")" ] || { echo "FAIL: $3: $2"; exit 1; }; }

if run "" >/dev/null; then echo "FAIL: answered without a key"; exit 1; fi
printf from-keyring | secret-tool store --label=test connection-uuid test-uuid setting-name vpn setting-key private-key
check from-keyring "$(run '')" keyring
check from-nm "$(run 'SECRET_KEY=private-key\nSECRET_VAL=from-nm\n\n')" stdin
echo ok
