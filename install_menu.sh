#!/bin/sh
# Add branches to the Modules menu of the dashboard.
#   ./install_menu.sh                          install the menu with branches
#   ./install_menu.sh --remove                 restore the menu of the firmware
#   ./install_menu.sh list                     show the branch of each module
#   ./install_menu.sh set MODULE "Audit/Web"   put a module in a branch
#   ./install_menu.sh unset MODULE             put a module at the top level
set -eu
HOST="${PINEAPPLE_HOST:-root@172.16.42.1}"
SCRIPT="$(dirname "$0")/menu/menu_patch.py"
ACTION="${1:-install}"; MODULE="${2:-}"; BRANCH="${3:-}"
case "$ACTION" in
    install|list) ARGS="$ACTION" ;;
    --remove) ARGS=remove ;;
    set|unset)
        case "$MODULE" in *[!A-Za-z0-9_-]*|"") echo "the module name is not valid" >&2; exit 1;; esac
        ARGS="$ACTION '$MODULE'"
        if [ "$ACTION" = set ]; then
            case "$BRANCH" in *[!A-Za-z0-9\ /_.\&-]*|"") echo "the branch name is not valid" >&2; exit 1;; esac
            ARGS="$ARGS '$BRANCH'"
        fi ;;
    *) sed -n '2,7s/^# //p' "$0" >&2; exit 1 ;;
esac
ssh -o HostKeyAlgorithms=+ssh-rsa -o ConnectTimeout=10 ${PINEAPPLE_SSH_OPTS:-} "$HOST" "python - $ARGS" < "$SCRIPT"
echo "done: $ACTION"
