#!/bin/bash
# This script runs as the user. Only fixed system/installed commands use sudo.
set -euo pipefail
guard_bin=/Library/PrivilegedHelperTools/surge-guard
public_state_dir="/Library/Application Support/SurgeGuard"
route_bin=/sbin/route
label=io.github.surge-guard
action=${1:---help}
# lockf is absent on some supported macOS releases; use system Perl native flock.
recovery_lock_program='
use strict;
use warnings;
$ENV{PATH} = "/usr/bin:/bin:/usr/sbin:/sbin";
die "Native flock unavailable\n" unless $Config::Config{d_flock} eq "define";
clock_gettime(CLOCK_MONOTONIC);
my $public_dir;
if (@ARGV) {
    if (@ARGV == 1 && $ARGV[0] eq "--check") { exit 0; }
    die "Invalid recovery arguments\n" unless @ARGV == 2 && $ARGV[0] eq "--public-state-dir";
    die "Invalid public state directory\n" unless $ARGV[1] =~ m{\A(/[A-Za-z0-9._/ +-]+)\z} && $1 !~ m{(?:^|/)\.\.(?:/|$)};
    $public_dir = $1;
}
die "Root required\n" unless $> == 0;
my @info = lstat("/private/var/db/surge-guard");
die "Unsafe recovery directory\n" unless @info && S_ISDIR($info[2]) && $info[4] == 0 && ($info[2] & 022) == 0;
my @locks;
for my $path ("/private/var/db/surge-guard/management.lock", "/private/var/db/surge-guard/lock") {
    sysopen(my $lock, $path, O_CREAT | O_RDWR | O_NOFOLLOW | O_NONBLOCK, 0600) or die "Cannot open recovery lock: $!\n";
    my @info = stat($lock);
    die "Unsafe recovery lock\n" unless @info && S_ISREG($info[2]) && $info[4] == 0 && ($info[2] & 077) == 0;
    my $deadline = clock_gettime(CLOCK_MONOTONIC) + 20;
    until (flock($lock, LOCK_EX | LOCK_NB)) {
        die "Cannot acquire recovery lock: $!\n" unless $!{EAGAIN} || $!{EWOULDBLOCK};
        die "Timed out waiting for recovery lock\n" if clock_gettime(CLOCK_MONOTONIC) >= $deadline;
        sleep(0.05);
    }
    push @locks, $lock;
}
my $service = qx(/bin/launchctl print system/io.github.surge-guard 2>&1);
die "Guard service absence not confirmed under lock; refusing to clear rules\n"
    unless $? == (113 << 8) && $service =~ /Could not find service/;
system("/sbin/pfctl", "-a", "io.github.surge-guard", "-F", "rules") == 0 or die "Cannot clear guard rules\n";
my $rules = qx(/sbin/pfctl -a io.github.surge-guard -sr);
die "Guard anchor empty state not verified\n" unless $? == 0 && $rules !~ /\S/;
if (defined $public_dir) {
    my @pub = lstat($public_dir);
    if (@pub && S_ISDIR($pub[2]) && $pub[4] == $> && ($pub[2] & 022) == 0 && -x "/usr/sbin/sysctl") {
        my $boot = qx(/usr/sbin/sysctl -n kern.bootsessionuuid 2>/dev/null);
        chomp($boot) if defined $boot;
        if ($? == 0 && defined($boot) && $boot =~ m{\A([A-Za-z0-9-]{8,128})\z}) {
            my $boot_id = $1;
            my $status_path = "$public_dir/status.json";
            my @st = lstat($status_path);
            if (@st && S_ISREG($st[2]) && $st[4] == $>) {
                unlink($status_path);
            }
            my $marker_path = "$public_dir/unlocked.json";
            my @mk = lstat($marker_path);
            if (!@mk || (S_ISREG($mk[2]) && $mk[4] == $>)) {
                my $tmp = sprintf("%s/.unlocked.json.tmp.%d.%d", $public_dir, $$, int(rand(1000000000)));
                if (sysopen(my $fh, $tmp, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW, 0644)) {
                    if (chmod(0644, $fh) && print({$fh} "{\"boot_id\":\"$boot_id\"}\n") && close($fh)) {
                        rename($tmp, $marker_path) or unlink($tmp);
                    } else {
                        close($fh);
                        unlink($tmp);
                    }
                }
            }
        }
    }
}
'
recovery_lock() {
    /usr/bin/perl -T -MConfig -MFcntl=:flock,:DEFAULT,:mode -MTime::HiRes=clock_gettime,CLOCK_MONOTONIC,sleep -e "$recovery_lock_program" -- "$@"
}
check_recovery() {
    local tool
    for tool in /usr/bin/perl /usr/bin/logger /bin/launchctl /bin/kill /bin/sleep /sbin/pfctl /usr/bin/awk /usr/bin/sudo; do
        [ -x "$tool" ] || { printf 'Missing recovery tool: %s; no service was stopped.\n' "$tool" >&2; return 1; }
    done
    recovery_lock --check || { printf '%s\n' 'Recovery flock preflight failed; no service was stopped.' >&2; return 1; }
}
if [ "$#" -gt 1 ]; then printf '%s\n' 'Expected one action.' >&2; exit 2; fi
case "$action" in
    --help) printf '%s\n' 'Actions: check-recovery, restart, start, unlock, backup, rollback, restore-policy, os-update-begin, os-update-end, logs, follow-logs, audit-logs, audit-requests, diagnose, diagnose-watch, doctor, open-surge, gate-update-pause, gate-update-resume, gate-start, gate-stop'; exit 0 ;;
    check-recovery) check_recovery; printf '%s\n' 'Recovery tools and native flock available; no service or PF changes.'; exit 0 ;;
    restart|start|unlock|backup|rollback|restore-policy|os-update-begin|os-update-end|logs|follow-logs|audit-logs|audit-requests|diagnose|diagnose-watch|doctor|open-surge|gate-update-pause|gate-update-resume|gate-start|gate-stop) ;;
    *) printf '%s\n' 'Unknown recovery action.' >&2; exit 2 ;;
esac
if [ "$(id -u)" -eq 0 ]; then printf '%s\n' 'Run this menu action as your normal user.' >&2; exit 1; fi
if [ "$action" = unlock ]; then check_recovery; fi
if [ "$action" = open-surge ]; then exec /usr/bin/open -a Surge; fi
case "$action" in
    diagnose|diagnose-watch)
        renderer="$HOME/Library/Application Support/SurgeGuard/bin/surge-guard-ui"
        if [ ! -x "$renderer" ]; then printf '%s\n' 'Reinstall the user menu renderer for diagnostics.' >&2; exit 1; fi
        printf '%s\n' '只读诊断：认证仅用于读取私有系统日志；不修改 PF、DNS 或服务。报告含本机地址和域名，请勿公开。'
        if ! sudo -v; then printf '%s\n' '私有系统日志认证未完成，继续收集可读取的证据并标明缺口。'; fi
        if [ "$action" = diagnose-watch ]; then exec "$renderer" diagnose --watch-seconds 120; fi
        exec "$renderer" diagnose ;;
esac
case "$action" in
    gate-update-pause|gate-update-resume|gate-start|gate-stop)
        gate_bin="$HOME/Library/Application Support/SurgeGuard/bin/surge-gate"
        if [ ! -x "$gate_bin" ]; then printf '%s\n' 'SurgeGate is not installed.' >&2; exit 1; fi
        case "$action" in
            gate-update-pause) printf '%s\n' '准备升级 Surge：等待 Gate 确认暂停自动重开、身份修复与应用恢复。PF 保护继续保留。' ;;
            gate-update-resume) printf '%s\n' '请确认官方升级已完成或取消，再恢复自动操作；此操作不修复或终止更新器。' ;;
        esac
        "$gate_bin" "${action#gate-}"
        case "$action" in
            gate-update-pause) printf '%s\n' 'Gate 已确认暂停。现在可通过 Surge 官方入口升级；完成或取消后点击「升级结束并恢复 Surge」。' ;;
            gate-update-resume) printf '%s\n' 'Gate 已确认恢复自动操作。请查看菜单中的身份、增强模式及 PF 验证结果；确认恢复不等于已恢复联网。' ;;
        esac
        exit 0 ;;
esac

launchctl_top_level() {
    local field=$1
    /usr/bin/awk -v field="$field" '
    function trim(s) { sub(/^[[:space:]]+/, "", s); sub(/[[:space:]]+$/, "", s); return s }
    BEGIN { started = 0; has_outer = 0; closed_outer = 0; depth = 0; state_count = 0; pid_count = 0; failed = 0 }
    {
        line = trim($0)
        if (line == "") next
        if (closed_outer) { failed = 1; exit 1 }
        if (!started) {
            started = 1
            if (line ~ /^[^=[:space:]].*[[:space:]]=[[:space:]]*[{]$/) {
                has_outer = 1
                depth = 1
                next
            }
        }
        if (line == "}") {
            if (depth <= 0) { failed = 1; exit 1 }
            depth--
            if (has_outer && depth == 0) closed_outer = 1
            next
        }
        target = has_outer ? 1 : 0
        if (depth == target) {
            if (line ~ /^state =/) {
                state_count++
                val = line
                sub(/^state =[[:space:]]*/, "", val)
                state = val
            } else if (line ~ /^pid =/) {
                pid_count++
                val = line
                sub(/^pid =[[:space:]]*/, "", val)
                pid = val
            }
        }
        if (line ~ /[[:space:]](=|=>)[[:space:]]*[{]$/ || line == "{") depth++
    }
    END {
        if (failed || !started || depth != 0 || (has_outer && !closed_outer) || state_count != 1 || state == "" || pid_count > 1) exit 1
        print (field == "pid" ? pid : state)
    }'
}

service_snapshot() {
    local service_text query_status pid service_state
    if service_text=$(sudo -n /bin/launchctl print "system/$label" 2>&1); then
        service_state=$(printf '%s\n' "$service_text" | launchctl_top_level state) || {
            printf '%s\n' 'Cannot confirm the guard service state; refusing recovery.' >&2
            return 1
        }
        pid=$(printf '%s\n' "$service_text" | launchctl_top_level pid) || {
            printf '%s\n' 'Cannot confirm the guard service PID; refusing recovery.' >&2
            return 1
        }
        case "$pid" in
            '')
                if [ "$service_state" = running ]; then
                    printf '%s\n' 'Cannot confirm the running guard PID; refusing recovery.' >&2
                    return 1
                fi ;;
            *[!0-9]*|0|1) printf '%s\n' 'Invalid guard PID; refusing recovery.' >&2; return 1 ;;
        esac
        if [ -n "$pid" ] && ! /usr/bin/awk -v pid="$pid" 'BEGIN {exit !(pid > 1 && pid <= 2147483647)}'; then
            printf '%s\n' 'Guard PID is outside the native range; refusing recovery.' >&2
            return 1
        fi
        printf 'loaded %s\n' "$pid"
    else
        query_status=$?
        if [ "$query_status" -eq 113 ] && [[ "$service_text" = *'Could not find service'* ]]; then printf 'absent \n'; return 0; fi
        printf 'Cannot inspect guard service (status %s); refusing recovery: %s\n' "$query_status" "$service_text" >&2
        return 1
    fi
}
service_pid() {
    local snapshot
    snapshot=$(service_snapshot) || return 1
    printf '%s\n' "${snapshot#* }"
}
wait_exit() {
    old_pid=$1
    [ -n "$old_pid" ] || return 0
    attempts=0
    while sudo -n /bin/kill -0 "$old_pid" 2>/dev/null; do
        attempts=$((attempts + 1))
        if [ "$attempts" -ge 20 ]; then
            printf '%s\n' 'Previous guard did not exit within 20s. Refusing to clear rules while it can reapply them.' >&2
            return 1
        fi
        /bin/sleep 1
    done
}

modern=0
case "$action" in
    unlock|logs|follow-logs|audit-logs|audit-requests) ;; # Independent actions must never invoke a broken/hung guard binary.
    *)
        help_text=$("$guard_bin" --help 2>/dev/null || true)
        case "$help_text" in *restore-policy*) modern=1 ;; esac
        case "$action" in
            os-update-begin|os-update-end)
                case "$help_text" in *os-update-begin*) ;; *)
                    printf '%s\n' 'Upgrade Guard and Gate before using system update maintenance.' >&2; exit 1 ;;
                esac ;;
            backup|rollback|restore-policy)
                if [ "$modern" -ne 1 ]; then
                    printf '%s\n' 'The installed legacy guard has no trusted backup/rollback commands. Upgrade only after this recovery menu is present.' >&2
                    exit 1
                fi ;;
        esac ;;
esac
printf 'surge-guard · %s\n' "$action"
case "$action" in
    os-update-begin) printf '%s\n' 'WARNING: this suspends SurgeGuard protection for ALL applications across reboots. Other applications may connect directly. Finish/cancel macOS updating, then explicitly use End maintenance to restore protection.' ;;
    os-update-end) printf '%s\n' 'Use after macOS updating has completed or been cancelled. Restores the original protection; networking may block until Surge and policy checks pass.' ;;
    restart|start) printf '%s\n' 'Connections may briefly reset. Protection remains armed. Waiting for the actual result; do not click repeatedly.' ;;
    unlock) printf '%s\n' 'WARNING: this explicitly removes surge-guard protection until Start guard or next boot. An existing system-update maintenance request persists across reboot and needs End maintenance. Other PF anchors remain unchanged.' ;;
    rollback) printf '%s\n' 'Restores the previous binary, service and policy. An older version may have fewer protection checks. Connections may reset.' ;;
    restore-policy) printf '%s\n' 'Restores the policy saved before the last change. Its allowed routes may differ.' ;;
esac
sudo -v
if [ "$action" = logs ] || [ "$action" = follow-logs ] || [ "$action" = audit-logs ] || [ "$action" = audit-requests ]; then
    renderer="$HOME/Library/Application Support/SurgeGuard/bin/surge-guard-ui"
    if [ ! -x "$renderer" ]; then printf '%s\n' 'Reinstall the user menu renderer to format logs.' >&2; exit 1; fi
    tail_args=(-n 200)
    if [ "$action" = follow-logs ]; then tail_args+=(-F); fi
    log_path=/private/var/db/surge-guard/events.log
    if [ "$action" = audit-logs ]; then log_path=/private/var/db/surge-guard/packet-audit/events.log; fi
    if [ "$action" = audit-requests ]; then log_path=/private/var/db/surge-guard/packet-audit/requests.log; fi
    # Only the fixed tail command is privileged; the formatter stays unprivileged.
    sudo /usr/bin/tail "${tail_args[@]}" "$log_path" | "$renderer" format-logs
    exit 0
fi
if [ "$action" = unlock ]; then
    # Independent of the guard executable, policy, renderer and network.
    snapshot=$(service_snapshot)
    old_pid=${snapshot#* }
    if [[ "$snapshot" = 'loaded '* ]]; then
        sudo -n /bin/launchctl bootout "system/$label"
    fi
    wait_exit "$old_pid"
    snapshot=$(service_snapshot)
    if [[ "$snapshot" != 'absent ' ]]; then
        printf '%s\n' 'Guard service is still loaded; refusing to clear rules.' >&2
        exit 1
    fi
    sudo -n /usr/bin/perl -T -MConfig -MFcntl=:flock,:DEFAULT,:mode -MTime::HiRes=clock_gettime,CLOCK_MONOTONIC,sleep -e "$recovery_lock_program" -- --public-state-dir "$public_state_dir"
    /usr/bin/logger -t surge-guard 'SurgeGuard manual_unlock: independent recovery verified the service absent and own anchor empty; protection off at verification; Start/End maintenance restores protection. Cached status is not live PF verification.'
    printf '%s\n' 'Verified: guard service stopped and its anchor empty. Protection is OFF. Use End maintenance if a system-update request exists; otherwise use Start guard to re-arm.'
    if [ -x "$route_bin" ]; then
        vif_lockdown_warn=0
        for spec in \
            "v4|1.0.0.0/8|255.0.0.0" "v4|2.0.0.0/7|254.0.0.0" "v4|4.0.0.0/6|252.0.0.0" \
            "v4|8.0.0.0/5|248.0.0.0" "v4|16.0.0.0/4|240.0.0.0" "v4|32.0.0.0/3|224.0.0.0" \
            "v4|64.0.0.0/2|192.0.0.0" "v4|0.0.0.0/1|128.0.0.0" "v4|128.0.0.0/1|128.0.0.0" \
            "v6|::/1|8000::" "v6|8000::/1|8000::"; do
            IFS='|' read -r family target mask <<< "$spec"
            if [ "$family" = v4 ]; then
                route_out=$("$route_bin" -n get -net "$target" 2>/dev/null || true)
            else
                route_out=$("$route_bin" -n get -inet6 -net "$target" 2>/dev/null || true)
            fi
            expected_mask="mask: $mask"
            case "${route_out}"$'\n' in
                *'interface: lo0'$'\n'*)
                    case "${route_out}"$'\n' in
                        *"$expected_mask"$'\n'*)
                            case "$route_out" in
                                *REJECT*) vif_lockdown_warn=1; break ;;
                            esac ;;
                    esac ;;
            esac
        done
        if [ "$vif_lockdown_warn" -eq 1 ]; then
            printf '%s\n' 'WARNING: Surge VIF Lockdown kernel reject routes (lo0/REJECT) remain active in the routing table and will keep blocking traffic until Surge Enhanced Mode recovers, you choose Release / 解除 in Surge menu bar, or you restart this Mac.'
        fi
    fi
    exit 0
fi
if [ "$modern" -eq 1 ]; then exec sudo "$guard_bin" "$action"; fi

# Legacy support lets recovery be installed BEFORE upgrading the root daemon.
case "$action" in
    doctor) exec sudo "$guard_bin" status ;;
    start) sudo "$guard_bin" start ;;
    restart)
        old_pid=$(service_pid)
        if [ -n "$old_pid" ]; then
            sudo -n /bin/launchctl kill SIGTERM "system/$label"
        else
            sudo "$guard_bin" start
        fi ;;
esac
attempts=0
while [ "$attempts" -lt 20 ]; do
    new_pid=$(service_pid)
    if [ -n "$new_pid" ] && [ "$new_pid" != "${old_pid:-}" ]; then
        rules=$(sudo -n /sbin/pfctl -a "$label" -sr)
        if "$guard_bin" check >/dev/null 2>&1 && [ -z "$rules" ]; then
            printf 'Legacy service recovered: pid=%s, readiness passed, guard anchor empty. Routing checks are not supported by this version.\n' "$new_pid"
            sudo "$guard_bin" status
            exit 0
        fi
    fi
    attempts=$((attempts + 1))
    /bin/sleep 1
done
printf '%s\n' 'Recovery did not reach ALLOWED within 20s. Inspect logs/diagnostics; use Emergency remove block if connectivity is urgently needed.' >&2
exit 1
