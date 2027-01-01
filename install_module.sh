#!/bin/sh
# Install a module on the Pineapple, or remove it.
#   ./install_module.sh [--remove] [module name]      (default: WifiSessions)
set -eu
HOST="${PINEAPPLE_HOST:-root@172.16.42.1}"
cd "$(dirname "$0")/module"
REMOVE=no; [ "${1:-}" = "--remove" ] && { REMOVE=yes; shift; }
NAME="${1:-WifiSessions}"
case "$NAME" in *[!A-Za-z0-9]*|"") echo "the module name is not valid" >&2; exit 1;; esac
[ -f "$NAME/module.info" ] || { echo "module/$NAME does not exist" >&2; exit 1; }
run() { ssh -o HostKeyAlgorithms=+ssh-rsa -o ConnectTimeout=10 ${PINEAPPLE_SSH_OPTS:-} "$HOST" "$1"; }

# Stop the background program of this module, then remove the old version.
CLEAN="set -e
M=/pineapple/modules
for P in \$(pgrep -f '$NAME/scripts/' || true); do
    # This shell also matches the search, so stop only Python programs.
    case \"\$(tr '\\0' ' ' < /proc/\$P/cmdline 2>/dev/null)\" in
        /usr/bin/python\ */$NAME/scripts/*) kill \$P ;;
    esac
done
touch \$M/.write-test && rm \$M/.write-test
rm -rf \$M/$NAME"

if [ "$REMOVE" = yes ]; then
    run "$CLEAN; echo 'removed $NAME'" </dev/null
else
    COPYFILE_DISABLE=1 tar cf - "$NAME" | run "$CLEAN
tar xf - -C \$M
chown -R root:root \$M/$NAME
echo 'installed $NAME'"
fi
