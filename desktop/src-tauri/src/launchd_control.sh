# Embedded by the desktop. Arguments are a fixed action and the reviewed PID.
set -eu
job=system/com.neosco.launcher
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
pid=$(current_pid)
[ "$pid" = "$2" ] || exit 1
case "$1" in
    start) [ "$pid" = 0 ] || exit 1 ;;
    restart|stop)
        [ "$pid" != 0 ] || exit 1
        /bin/launchctl kill SIGTERM "$job"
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
        [ "$1" != stop ] || exit 0
        ;;
    *) exit 1 ;;
esac
/bin/launchctl kickstart "$job"
