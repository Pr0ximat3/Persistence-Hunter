#!/usr/bin/env bash
#
# triage_macos.sh - read-only macOS DFIR triage: network activity, open ports,
# and persistence-mechanism audit. Uses native macOS tools only (lsof, netstat,
# launchctl, plutil, osascript, sqlite3, codesign) - no third-party dependencies.
#
# Strictly read-only. SIP- and TCC-protected paths/commands fail with a
# permission error rather than hanging the script - every call is wrapped so
# one failure never aborts the run. System Events automation (used for Login
# Items) is time-boxed so an un-granted TCC prompt can't stall the script.

set -u
SCRIPT_START=$(date +%s)
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
HOSTNAME_STR=$(scutil --get ComputerName 2>/dev/null || hostname 2>/dev/null || echo unknown)
OUTDIR="$(pwd)"
LOGFILE="$OUTDIR/triage_macos_${TIMESTAMP}.log"
JSONFILE="$OUTDIR/triage_macos_${TIMESTAMP}.json"

exec > >(tee -a "$LOGFILE") 2>&1

# ---------------------------------------------------------------------------
section() {
    echo ""
    echo "================================================================================"
    echo " $1"
    echo "================================================================================"
}
warn() { echo "  [!] $1"; }
have() { command -v "$1" >/dev/null 2>&1; }
print_lines() { [ "$#" -gt 0 ] && printf '  %s\n' "$@"; return 0; }

json_escape() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="$(printf '%s' "$s" | tr '\n' '\036')"
    s="${s//$'\036'/\\n}"
    s="${s//$'\t'/\\t}"
    printf '%s' "$s"
}
json_array_field() {
    local name="$1"; shift
    printf '"%s": [' "$(json_escape "$name")"
    local first=1
    for item in "$@"; do
        [ $first -eq 0 ] && printf ','
        printf '"%s"' "$(json_escape "$item")"
        first=0
    done
    printf ']'
}
declare -a JSON_SECTIONS=()
add_json_section() { local name="$1"; shift; JSON_SECTIONS+=("$(json_array_field "$name" "$@")"); }

# Best-effort timeout wrapper - uses `timeout` if present (rare on stock macOS),
# otherwise a manual background+poll loop. Needed because osascript/System
# Events can block on an un-granted Automation permission prompt.
run_with_timeout() {
    local secs="$1"; shift
    if have timeout; then
        timeout "$secs" "$@" 2>/dev/null
        return
    fi
    local tmp pid waited=0
    tmp=$(mktemp 2>/dev/null) || tmp="/tmp/triage_macos_rwt_$$.tmp"
    ( "$@" >"$tmp" 2>/dev/null ) &
    pid=$!
    while kill -0 "$pid" 2>/dev/null && [ "$waited" -lt "$secs" ]; do
        sleep 1
        waited=$((waited + 1))
    done
    kill -9 "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
    cat "$tmp" 2>/dev/null
    rm -f "$tmp"
}

# ---------------------------------------------------------------------------
# Root/sudo check (warn only)
# ---------------------------------------------------------------------------
if [ "$(id -u)" -ne 0 ]; then
    echo "WARNING: Not running with sudo/root. Results will be incomplete:"
    echo "  - Other users' crontabs and ~/.ssh/authorized_keys may be unreadable"
    echo "  - Some lsof/kextstat output for other users' processes may be hidden"
    echo "  - System Integrity Protection (SIP) and TCC may silently block some reads regardless of privilege"
    echo "  Re-run with sudo for more complete results."
fi

# ---------------------------------------------------------------------------
# Helpers: private-IP test, reverse DNS with timeout, code-signing lookup
# ---------------------------------------------------------------------------
is_private_ip() {
    local ip="$1"
    case "$ip" in
        ""|"*"|"0.0.0.0"|"::"|"127."*|"::1") return 0 ;;
        "10."*) return 0 ;;
        "192.168."*) return 0 ;;
        "169.254."*) return 0 ;;
        "fe80:"*|"fc"*|"fd"*) return 0 ;;
        172.1[6-9].*|172.2[0-9].*|172.3[0-1].*) return 0 ;;
    esac
    return 1
}

resolve_host() {
    local ip="$1"
    if is_private_ip "$ip"; then return; fi
    local result=""
    if have dscacheutil; then
        result=$(run_with_timeout 2 dscacheutil -q host -a ip_address "$ip" | awk -F': ' '/^name:/{print $2; exit}')
    fi
    if [ -z "$result" ] && have host; then
        result=$(run_with_timeout 2 host "$ip" | awk '/pointer/{print $NF; exit}' | sed 's/\.$//')
    fi
    printf '%s' "$result"
}

codesign_status() {
    local path="$1"
    if [ -z "$path" ] || [ ! -e "$path" ]; then printf 'FileNotFound'; return; fi
    if ! have codesign; then printf 'Unknown'; return; fi
    local out
    out=$(codesign -dv "$path" 2>&1)
    if grep -qi "code object is not signed" <<<"$out"; then
        printf 'Unsigned'
    elif grep -qi "invalid signature" <<<"$out"; then
        printf 'Invalid'
    else
        local authority
        authority=$(grep -m1 "^Authority=" <<<"$out" | cut -d= -f2-)
        printf 'Signed(%s)' "${authority:-unknown authority}"
    fi
}

exe_path_for_pid() {
    local pid="$1"
    lsof -p "$pid" -a -d txt 2>/dev/null | awk '$4=="txt"{print $NF; exit}'
}

# ===========================================================================
# 1. Network connections & open ports
# ===========================================================================
section "1. Network Connections & Open Ports"

declare -a LISTEN_LINES=()
declare -a ESTAB_LINES=()

if have lsof; then
    while IFS= read -r line; do
        case "$line" in COMMAND*|"") continue ;; esac
        cmd=$(awk '{print $1}' <<<"$line")
        pid=$(awk '{print $2}' <<<"$line")
        user=$(awk '{print $3}' <<<"$line")
        nf=$(awk '{print NF}' <<<"$line")
        last=$(awk -v n="$nf" '{print $n}' <<<"$line")
        if [[ "$last" == \(*\) ]]; then
            state=$(tr -d '()' <<<"$last")
            addr=$(awk -v n="$nf" '{print $(n-1)}' <<<"$line")
        else
            state="OPEN"
            addr="$last"
        fi
        local_part="${addr%%->*}"
        if [ "$local_part" != "$addr" ]; then
            remote_part="${addr#*->}"
        else
            remote_part=""
        fi
        local_addr="${local_part%:*}"
        local_port="${local_part##*:}"

        ppid=$(ps -o ppid= -p "$pid" 2>/dev/null | tr -d ' ')
        exepath=$(exe_path_for_pid "$pid")
        sig=$(codesign_status "$exepath")

        summary="cmd=$cmd pid=$pid ppid=${ppid:-?} user=$user local=$local_addr:$local_port state=$state exe=${exepath:-unknown} codesign=$sig"

        if [ -n "$remote_part" ] && [ "$state" = "ESTABLISHED" ]; then
            remote_addr="${remote_part%:*}"
            remote_port="${remote_part##*:}"
            hostname_rev=$(resolve_host "$remote_addr")
            summary="$summary remote=$remote_addr:$remote_port"
            [ -n "$hostname_rev" ] && summary="$summary remote_hostname=$hostname_rev"
            ESTAB_LINES+=("$summary")
        else
            LISTEN_LINES+=("$summary")
        fi
    done < <(lsof -i -n -P 2>/dev/null)
else
    warn "lsof not available"
fi

echo "Listening/open sockets: ${#LISTEN_LINES[@]}"
print_lines "${LISTEN_LINES[@]}"
echo ""
echo "Established (external) connections: ${#ESTAB_LINES[@]}"
for l in "${ESTAB_LINES[@]}"; do
    case "$l" in *"remote=10."*|*"remote=192.168."*|*"remote=127."*) continue ;; esac
    echo "  $l"
done

if have netstat; then
    echo ""
    echo "-- Raw netstat -anv (supplementary, unparsed) --"
    netstat -anv 2>/dev/null | head -60
fi

add_json_section "ListeningPorts" "${LISTEN_LINES[@]}"
add_json_section "EstablishedConnections" "${ESTAB_LINES[@]}"

# ===========================================================================
# 2. LaunchAgents & LaunchDaemons
# ===========================================================================
section "2. LaunchAgents & LaunchDaemons"
declare -a LAUNCHD_LINES=()

collect_plist_dir() {
    local dir="$1" nonapple_only="$2"
    [ -d "$dir" ] || return
    while IFS= read -r plist; do
        local label
        label=$(plutil -extract Label raw -o - "$plist" 2>/dev/null)
        if [ "$nonapple_only" = "1" ] && [[ "$label" == com.apple.* ]]; then
            continue
        fi
        local progargs runatload keepalive
        progargs=$(plutil -extract ProgramArguments json -o - "$plist" 2>/dev/null | tr -d '\n')
        [ -z "$progargs" ] && progargs=$(plutil -extract Program raw -o - "$plist" 2>/dev/null)
        runatload=$(plutil -extract RunAtLoad raw -o - "$plist" 2>/dev/null)
        keepalive=$(plutil -extract KeepAlive raw -o - "$plist" 2>/dev/null)
        LAUNCHD_LINES+=("file=$plist label=${label:-none} RunAtLoad=${runatload:-n/a} KeepAlive=${keepalive:-n/a} args=${progargs:-n/a}")
    done < <(find "$dir" -maxdepth 1 -name "*.plist" -type f 2>/dev/null)
}

collect_plist_dir "/Library/LaunchAgents" 0
collect_plist_dir "/Library/LaunchDaemons" 0
collect_plist_dir "/System/Library/LaunchAgents" 1
collect_plist_dir "/System/Library/LaunchDaemons" 1
for userhome in /Users/*; do
    [ -d "$userhome/Library/LaunchAgents" ] || continue
    collect_plist_dir "$userhome/Library/LaunchAgents" 0
done

echo "Found ${#LAUNCHD_LINES[@]} LaunchAgent/LaunchDaemon entries (System plists filtered to non-Apple labels only)"
print_lines "${LAUNCHD_LINES[@]}"
add_json_section "LaunchAgentsAndDaemons" "${LAUNCHD_LINES[@]}"

# ===========================================================================
# 3. Login Items & Background Task Management
# ===========================================================================
section "3. Login Items & Background Task Management"
declare -a LOGINITEM_LINES=()

if have sfltool; then
    while IFS= read -r line; do
        [ -n "$line" ] && LOGINITEM_LINES+=("BTM: $line")
    done < <(run_with_timeout 5 sfltool dumpbtm 2>/dev/null)
else
    warn "sfltool not available (pre-Ventura system, or restricted) - skipping BTM dump"
fi

if have osascript; then
    li_out=$(run_with_timeout 5 osascript -e 'tell application "System Events" to get the name of every login item' 2>/dev/null)
    if [ -n "$li_out" ]; then
        IFS=',' read -ra items <<<"$li_out"
        for it in "${items[@]}"; do
            LOGINITEM_LINES+=("Login Item (System Events): $(echo "$it" | sed 's/^ *//;s/ *$//')")
        done
    else
        warn "osascript returned nothing for login items (Automation permission may not be granted, or none exist)"
    fi
fi

echo "Found ${#LOGINITEM_LINES[@]} login-item/BTM entries"
print_lines "${LOGINITEM_LINES[@]}"
add_json_section "LoginItemsAndBTM" "${LOGINITEM_LINES[@]}"

# ===========================================================================
# 4. Cron, Periodic, & At jobs
# ===========================================================================
section "4. Cron, Periodic, & At Jobs"
declare -a CRON_LINES=()

for userhome in /var/root /Users/*; do
    user=$(basename "$userhome")
    [ "$user" = "root" ] && user="root"
    crontab_out=$(crontab -l -u "$user" 2>/dev/null)
    if [ -n "$crontab_out" ]; then
        while IFS= read -r line; do
            [[ "$line" =~ ^[[:space:]]*# ]] && continue
            [[ -z "${line// }" ]] && continue
            CRON_LINES+=("crontab ($user): $line")
        done <<<"$crontab_out"
    fi
done

for dir in /etc/periodic/daily /etc/periodic/weekly /etc/periodic/monthly; do
    [ -d "$dir" ] || continue
    while IFS= read -r f; do CRON_LINES+=("periodic ($dir): $f"); done < <(find "$dir" -maxdepth 1 -type f 2>/dev/null)
done

if [ -d /usr/lib/cron/tabs ]; then
    while IFS= read -r f; do CRON_LINES+=("cron tab file: $f"); done < <(find /usr/lib/cron/tabs -maxdepth 1 -type f 2>/dev/null)
fi

if have atq; then
    at_out=$(atq 2>/dev/null)
    [ -n "$at_out" ] && while IFS= read -r line; do CRON_LINES+=("at job: $line"); done <<<"$at_out"
fi

echo "Found ${#CRON_LINES[@]} cron/periodic/at entries"
print_lines "${CRON_LINES[@]}"
add_json_section "CronPeriodicAt" "${CRON_LINES[@]}"

# ===========================================================================
# 5. Shell & environment configs
# ===========================================================================
section "5. Shell & Environment Configs"
declare -a PROFILE_LINES=()

for f in /etc/zshrc /etc/bashrc /etc/profile; do
    [ -f "$f" ] || continue
    PROFILE_LINES+=("$f: $(grep -vE '^[[:space:]]*#|^[[:space:]]*$' "$f" 2>/dev/null | tr '\n' ';')")
done

for userhome in /var/root /Users/*; do
    [ -d "$userhome" ] || continue
    for rc in .zshrc .zprofile .bashrc .bash_profile; do
        f="$userhome/$rc"
        [ -f "$f" ] || continue
        PROFILE_LINES+=("$f: $(grep -vE '^[[:space:]]*#|^[[:space:]]*$' "$f" 2>/dev/null | tr '\n' ';')")
    done
done

echo "Found ${#PROFILE_LINES[@]} profile files with content"
print_lines "${PROFILE_LINES[@]}"
add_json_section "ShellProfiles" "${PROFILE_LINES[@]}"

# ===========================================================================
# 6. System extensions, kernel extensions, & auth plugins
# ===========================================================================
section "6. System/Kernel Extensions & Authorization Plugins"
declare -a EXT_LINES=()

if have kextstat; then
    while IFS= read -r line; do
        case "$line" in Index*|"") continue ;; esac
        [[ "$line" == *com.apple.* ]] && continue
        EXT_LINES+=("kext: $line")
    done < <(kextstat 2>/dev/null)
elif have kmutil; then
    while IFS= read -r line; do
        [[ "$line" == *com.apple.* ]] && continue
        EXT_LINES+=("kext (kmutil): $line")
    done < <(kmutil showloaded 2>/dev/null)
else
    warn "kextstat/kmutil not available"
fi

if have systemextensionsctl; then
    while IFS= read -r line; do
        EXT_LINES+=("sysext: $line")
    done < <(systemextensionsctl list 2>/dev/null)
fi

if [ -d /Library/Security/SecurityAgentPlugins ]; then
    while IFS= read -r f; do EXT_LINES+=("SecurityAgentPlugin: $f"); done < <(find /Library/Security/SecurityAgentPlugins -maxdepth 1 2>/dev/null)
fi

echo "Found ${#EXT_LINES[@]} extension/plugin entries (Apple-labeled kexts filtered out)"
print_lines "${EXT_LINES[@]}"
add_json_section "SystemAndKernelExtensions" "${EXT_LINES[@]}"

# ===========================================================================
# 7. Emond, Folder Actions, & SSH
# ===========================================================================
section "7. Emond, Folder Actions, & SSH"
declare -a EMONDSSH_LINES=()

if [ -d /etc/emond.d/rules ]; then
    while IFS= read -r f; do EMONDSSH_LINES+=("emond rule: $f"); done < <(find /etc/emond.d/rules -maxdepth 1 -type f 2>/dev/null)
fi

for userhome in /var/root /Users/*; do
    fadir="$userhome/Library/Scripts/Folder Action Scripts"
    [ -d "$fadir" ] || continue
    while IFS= read -r f; do EMONDSSH_LINES+=("Folder Action script: $f"); done < <(find "$fadir" -maxdepth 1 -type f 2>/dev/null)
done

for userhome in /var/root /Users/*; do
    akfile="$userhome/.ssh/authorized_keys"
    [ -f "$akfile" ] || continue
    while IFS= read -r line; do
        [[ "$line" =~ ^[[:space:]]*# ]] && continue
        [[ -z "${line// }" ]] && continue
        keytype=$(awk '{print $1}' <<<"$line")
        comment=$(awk '{print $NF}' <<<"$line")
        EMONDSSH_LINES+=("authorized_keys ($userhome): type=$keytype comment=$comment")
    done < "$akfile" 2>/dev/null
done

echo "Found ${#EMONDSSH_LINES[@]} emond/folder-action/ssh entries"
print_lines "${EMONDSSH_LINES[@]}"
add_json_section "EmondFolderActionsSsh" "${EMONDSSH_LINES[@]}"

# ===========================================================================
# Export JSON
# ===========================================================================
section "Exporting Report"
{
    printf '{\n'
    printf '"scanTime": "%s",\n' "$(date -Iseconds 2>/dev/null || date)"
    printf '"hostname": "%s",\n' "$(json_escape "$HOSTNAME_STR")"
    printf '"isRoot": %s' "$([ "$(id -u)" -eq 0 ] && echo true || echo false)"
    for section_json in "${JSON_SECTIONS[@]}"; do
        printf ',\n%s' "$section_json"
    done
    printf '\n}\n'
} > "$JSONFILE"

echo "JSON report: $JSONFILE"
echo "Log file:    $LOGFILE"

ELAPSED=$(( $(date +%s) - SCRIPT_START ))
echo ""
echo "Triage complete in ${ELAPSED}s."
