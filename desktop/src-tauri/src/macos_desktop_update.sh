# Embedded by the desktop. Atomically replaces the installed .app bundle from
# a SHA-256-verified DMG and restarts the Mac service if it was running.
# Arguments:
#   1: dmg_path
#   2: target_app
#   3: expected_version
#   4: service_state (running|stopped|none)
#   5: reviewed_pid
#   6: scratch_dir
set -eu

dmg_path=$1
target_app=$2
expected_version=$3
service_state=$4
reviewed_pid=$5
scratch_dir=$6

job=system/com.neosco.launcher
target_parent=$(/usr/bin/dirname "$target_app")
mount_dir=$(/usr/bin/mktemp -d "$scratch_dir/mount.XXXXXX")
stage_parent=$(/usr/bin/mktemp -d "$target_parent/.neosco-update.XXXXXX")
mounted=0
stopped_service=0
swapped=0
backup_app="$stage_parent/Previous.app"
staged_app="$stage_parent/Neosco Launcher.app"

current_pid() {
    info=$(/bin/launchctl print "$job") || return 1
    printf '%s\n' "$info" | /usr/bin/awk '
        !path && /^\tpath = / { path = substr($0, 9) }
        !pid && /^\tpid = / { pid = $3 }
        !state && /^\tstate = / { state = substr($0, 10) }
        END {
            if (path != "/Library/LaunchDaemons/com.neosco.launcher.plist") exit 1
            if (state == "running" && pid > 0) print pid
            else if ((state == "not running" || state == "waiting" || state == "exited") && !pid) print 0
            else exit 1
        }'
}

cleanup() {
    if [ "$mounted" = 1 ]; then
        /usr/bin/hdiutil detach "$mount_dir" -force >/dev/null 2>&1 || true
    fi
    /bin/rm -rf "$mount_dir" "$stage_parent" >/dev/null 2>&1 || true
}
trap cleanup EXIT

case "$service_state" in
    running)
        [ -n "$reviewed_pid" ] && [ "$reviewed_pid" != 0 ] || exit 1
        ;;
    stopped|none) ;;
    *) exit 1 ;;
esac

[ -f "$dmg_path" ] || exit 1
[ -d "$target_app" ] || exit 1

/usr/bin/hdiutil attach "$dmg_path" -nobrowse -readonly -mountpoint "$mount_dir" >/dev/null
mounted=1

source_app="$mount_dir/Neosco Launcher.app"
[ -x "$source_app/Contents/MacOS/neosco-launcher-desktop" ] || exit 1
[ -x "$source_app/Contents/Resources/neosco-launcher" ] || exit 1

reported=$("$source_app/Contents/Resources/neosco-launcher" version)
case "$reported" in
    "neosco-launcher $expected_version"|"neosco-launcher $expected_version+"*) ;;
    *) exit 1 ;;
esac

/usr/bin/ditto "$source_app" "$staged_app"
/usr/bin/xattr -dr com.apple.quarantine "$staged_app" >/dev/null 2>&1 || true
/usr/bin/codesign --verify --strict --deep "$staged_app"

/usr/bin/hdiutil detach "$mount_dir" -force >/dev/null 2>&1 || true
mounted=0

if [ "$service_state" = running ]; then
    pid=$(current_pid)
    [ "$pid" = "$reviewed_pid" ] || exit 1
    /bin/launchctl kill SIGTERM "$job"
    stopped_service=1
    attempt=0
    while [ "$attempt" -lt 75 ]; do
        /bin/sleep 0.2
        if next=$(current_pid); then
            [ "$next" != 0 ] || break
            [ "$next" = "$pid" ] || exit 1
        fi
        attempt=$((attempt + 1))
    done
    [ "$attempt" -lt 75 ] || exit 1
fi

/bin/mv "$target_app" "$backup_app"
if ! /bin/mv "$staged_app" "$target_app"; then
    /bin/mv "$backup_app" "$target_app" || true
    if [ "$stopped_service" = 1 ]; then
        /bin/launchctl kickstart "$job" >/dev/null 2>&1 || true
    fi
    exit 1
fi
swapped=1

if [ "$service_state" = running ]; then
    if ! /bin/launchctl kickstart "$job"; then
        if [ "$swapped" = 1 ] && [ -d "$backup_app" ]; then
            /bin/rm -rf "$target_app"
            /bin/mv "$backup_app" "$target_app" || true
            /bin/launchctl kickstart "$job" >/dev/null 2>&1 || true
        fi
        exit 1
    fi
fi
