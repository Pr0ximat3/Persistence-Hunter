#!/usr/bin/env bash
#
# triage_linux.sh - read-only Linux DFIR triage: network activity, open ports,
# and persistence-mechanism audit. Uses only utilities standard on Ubuntu/
# Debian/RHEL (ss/netstat, ps, awk, grep, find, systemctl, getent, timeout).
#
# Strictly read-only. Every lookup is wrapped so a missing file/command/
# permission just gets noted and skipped - the script never aborts on one.

set -u
SCRIPT_START=$(date +%s)
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
HOSTNAME_STR=$(hostname 2>/dev/null || echo unknown)
OUTDIR="$(pwd)"
LOGFILE="$OUTDIR/triage_linux_${TIMESTAMP}.log"
JSONFILE="$OUTDIR/triage_linux_${TIMESTAMP}.json"

exec > >(tee -a "$LOGFILE") 2>&1

# ---------------------------------------------------------------------------
section() {
    echo ""
    echo "================================================================================"
    echo " $1"
    echo "================================================================================"
}
warn() { echo "  [!] $1"; }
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

# Emits: "name": ["esc1","esc2",...]   (no trailing comma/newline)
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
add_json_section() {
    # add_json_section "Name" line1 line2 ...
    local name="$1"; shift
    JSON_SECTIONS+=("$(json_array_field "$name" "$@")")
}

# ---------------------------------------------------------------------------
# Root check (warn only)
# ---------------------------------------------------------------------------
if [ "$(id -u)" -ne 0 ]; then
    echo "WARNING: Not running as root. Results will be incomplete:"
    echo "  - Other users' crontabs, SSH keys, and home-directory configs may be unreadable"
    echo "  - Some /proc/<pid> details (cmdline/exe) for other users' processes may be hidden"
    echo "  Re-run with sudo for complete results."
fi

have() { command -v "$1" >/dev/null 2>&1; }

# ---------------------------------------------------------------------------
# Helpers: private-IP test, reverse DNS with timeout, /proc process lookup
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
    if have getent && have timeout; then
        result=$(timeout 1 getent hosts "$ip" 2>/dev/null | awk '{print $2; exit}')
    elif have host && have timeout; then
        result=$(timeout 1 host "$ip" 2>/dev/null | awk '/pointer/{print $NF; exit}' | sed 's/\.$//')
    fi
    printf '%s' "$result"
}

proc_info() {
    # prints: user|exe_path|deleted_flag|cmdline   for a given pid
    local pid="$1"
    local user="" exe="" deleted="false" cmdline=""
    if [ -r "/proc/$pid" ]; then
        user=$(stat -c '%U' "/proc/$pid" 2>/dev/null)
        exe=$(readlink "/proc/$pid/exe" 2>/dev/null)
        if [[ "$exe" == *" (deleted)" ]]; then
            deleted="true"
            exe="${exe% (deleted)}"
        fi
        if [ -r "/proc/$pid/cmdline" ]; then
            cmdline=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null)
        fi
    fi
    printf '%s|%s|%s|%s' "${user:-unknown}" "${exe:-unknown}" "$deleted" "${cmdline:-unknown}"
}

# ===========================================================================
# 1. Network connections & open ports
# ===========================================================================
section "1. Network Connections & Open Ports"

declare -a LISTEN_LINES=()
declare -a ESTAB_LINES=()

if have ss; then
    SS_OUT=$(ss -tunap 2>/dev/null)
elif have netstat; then
    SS_OUT=$(netstat -tunap 2>/dev/null)
    warn "ss not found, fell back to netstat (output format may differ slightly)"
else
    SS_OUT=""
    warn "Neither ss nor netstat available - skipping network connection enumeration"
fi

if [ -n "${SS_OUT:-}" ]; then
    while IFS= read -r line; do
        case "$line" in
            Netid*|Proto*|"") continue ;;
        esac
        proto=$(awk '{print $1}' <<<"$line")
        state=$(awk '{print $2}' <<<"$line")
        local_field=$(awk '{print $5}' <<<"$line")
        peer_field=$(awk '{print $6}' <<<"$line")
        pid=$(grep -oP 'pid=\K[0-9]+' <<<"$line" | head -1)
        [ -z "$pid" ] && pid="-"

        local_addr="${local_field%:*}"
        local_port="${local_field##*:}"
        peer_addr="${peer_field%:*}"
        peer_port="${peer_field##*:}"

        if [ "$pid" != "-" ]; then
            IFS='|' read -r p_user p_exe p_deleted p_cmd <<<"$(proc_info "$pid")"
        else
            p_user="-"; p_exe="-"; p_deleted="false"; p_cmd="-"
        fi
        deleted_tag=""
        [ "$p_deleted" = "true" ] && deleted_tag=" [DELETED BINARY]"

        summary="proto=$proto state=$state local=$local_addr:$local_port peer=$peer_addr:$peer_port pid=$pid user=$p_user exe=${p_exe}${deleted_tag} cmd=$p_cmd"

        if [ "$state" = "LISTEN" ] || { [ "$proto" = "udp" ] && [ "$state" = "UNCONN" ]; }; then
            LISTEN_LINES+=("$summary")
        elif [ "$state" = "ESTAB" ]; then
            hostname_rev=$(resolve_host "$peer_addr")
            [ -n "$hostname_rev" ] && summary="$summary remote_hostname=$hostname_rev"
            ESTAB_LINES+=("$summary")
        fi
    done <<<"$SS_OUT"
fi

echo "Listening/open sockets: ${#LISTEN_LINES[@]}"
print_lines "${LISTEN_LINES[@]}"
echo ""
echo "Established (external) connections: ${#ESTAB_LINES[@]}"
for l in "${ESTAB_LINES[@]}"; do
    case "$l" in *"peer=10."*|*"peer=192.168."*|*"peer=127."*|*"peer=::1"*) continue ;; esac
    echo "  $l"
done

add_json_section "ListeningPorts" "${LISTEN_LINES[@]}"
add_json_section "EstablishedConnections" "${ESTAB_LINES[@]}"

# ===========================================================================
# 2. Cron & At jobs
# ===========================================================================
section "2. Cron & At Jobs"
declare -a CRON_LINES=()

for f in /etc/crontab /etc/cron.d/*; do
    [ -f "$f" ] || continue
    while IFS= read -r line; do
        [[ "$line" =~ ^[[:space:]]*# ]] && continue
        [[ -z "${line// }" ]] && continue
        CRON_LINES+=("$f: $line")
    done < "$f" 2>/dev/null
done

for dir in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
    [ -d "$dir" ] || continue
    while IFS= read -r f; do
        CRON_LINES+=("$dir entry: $f")
    done < <(find "$dir" -maxdepth 1 -type f 2>/dev/null)
done

if [ -d /var/spool/cron ]; then
    while IFS= read -r f; do
        user=$(basename "$f")
        while IFS= read -r line; do
            [[ "$line" =~ ^[[:space:]]*# ]] && continue
            [[ -z "${line// }" ]] && continue
            CRON_LINES+=("user crontab ($user): $line")
        done < "$f" 2>/dev/null
    done < <(find /var/spool/cron -maxdepth 2 -type f 2>/dev/null)
elif [ -d /var/spool/cron/crontabs ]; then
    while IFS= read -r f; do
        user=$(basename "$f")
        while IFS= read -r line; do
            [[ "$line" =~ ^[[:space:]]*# ]] && continue
            [[ -z "${line// }" ]] && continue
            CRON_LINES+=("user crontab ($user): $line")
        done < "$f" 2>/dev/null
    done < <(find /var/spool/cron/crontabs -maxdepth 1 -type f 2>/dev/null)
fi

if have atq; then
    AT_OUT=$(atq 2>/dev/null)
    [ -n "$AT_OUT" ] && while IFS= read -r line; do CRON_LINES+=("at job: $line"); done <<<"$AT_OUT"
fi

echo "Found ${#CRON_LINES[@]} cron/at entries"
print_lines "${CRON_LINES[@]}"
add_json_section "CronAndAtJobs" "${CRON_LINES[@]}"

# ===========================================================================
# 3. Systemd units & timers
# ===========================================================================
section "3. Systemd Units & Timers (enabled)"
declare -a SYSTEMD_LINES=()

if have systemctl; then
    while IFS= read -r unit; do
        [ -z "$unit" ] && continue
        unitfile=$(systemctl show -p FragmentPath --value "$unit" 2>/dev/null)
        execstart=$(systemctl show -p ExecStart --value "$unit" 2>/dev/null)
        SYSTEMD_LINES+=("$unit file=$unitfile exec=$execstart")
    done < <(systemctl list-unit-files --type=service --state=enabled --no-legend 2>/dev/null | awk '{print $1}')

    while IFS= read -r unit; do
        [ -z "$unit" ] && continue
        unitfile=$(systemctl show -p FragmentPath --value "$unit" 2>/dev/null)
        SYSTEMD_LINES+=("timer: $unit file=$unitfile")
    done < <(systemctl list-unit-files --type=timer --state=enabled --no-legend 2>/dev/null | awk '{print $1}')
else
    warn "systemctl not available - skipping systemd unit audit"
fi

for userhome in /root /home/*; do
    userunits="$userhome/.config/systemd/user"
    [ -d "$userunits" ] || continue
    while IFS= read -r f; do
        SYSTEMD_LINES+=("user unit ($userhome): $f")
    done < <(find "$userunits" -maxdepth 1 -name "*.service" -o -name "*.timer" 2>/dev/null)
done

echo "Found ${#SYSTEMD_LINES[@]} enabled systemd units/timers"
print_lines "${SYSTEMD_LINES[@]}"
add_json_section "SystemdUnits" "${SYSTEMD_LINES[@]}"

# ===========================================================================
# 4. Init scripts & rc.local
# ===========================================================================
section "4. Init Scripts & rc.local"
declare -a INIT_LINES=()

[ -f /etc/rc.local ] && INIT_LINES+=("$(printf 'rc.local: %s' "$(grep -v '^[[:space:]]*#' /etc/rc.local 2>/dev/null | tr '\n' ';')")")
if [ -d /etc/init.d ]; then
    while IFS= read -r f; do INIT_LINES+=("init.d: $f"); done < <(find /etc/init.d -maxdepth 1 -type f 2>/dev/null)
fi
[ -f /etc/inittab ] && INIT_LINES+=("$(printf 'inittab: %s' "$(grep -v '^[[:space:]]*#' /etc/inittab 2>/dev/null | tr '\n' ';')")")

echo "Found ${#INIT_LINES[@]} init-script entries"
print_lines "${INIT_LINES[@]}"
add_json_section "InitScripts" "${INIT_LINES[@]}"

# ===========================================================================
# 5. Shell & environment profiles
# ===========================================================================
section "5. Shell & Environment Profiles"
declare -a PROFILE_LINES=()

for f in /etc/profile /etc/profile.d/* /etc/bash.bashrc; do
    [ -f "$f" ] || continue
    PROFILE_LINES+=("$f: $(grep -vE '^[[:space:]]*#|^[[:space:]]*$' "$f" 2>/dev/null | tr '\n' ';')")
done

for userhome in /root /home/*; do
    [ -d "$userhome" ] || continue
    for rc in .bashrc .bash_profile .zshrc .profile; do
        f="$userhome/$rc"
        [ -f "$f" ] || continue
        PROFILE_LINES+=("$f: $(grep -vE '^[[:space:]]*#|^[[:space:]]*$' "$f" 2>/dev/null | tr '\n' ';')")
    done
done

echo "Found ${#PROFILE_LINES[@]} profile files with content"
print_lines "${PROFILE_LINES[@]}"
add_json_section "ShellProfiles" "${PROFILE_LINES[@]}"

# ===========================================================================
# 6. Dynamic linker & kernel modules
# ===========================================================================
section "6. Dynamic Linker Hijacks & Kernel Modules"
declare -a LINKER_LINES=()

[ -f /etc/ld.so.preload ] && LINKER_LINES+=("ld.so.preload: $(cat /etc/ld.so.preload 2>/dev/null | tr '\n' ';')")
[ -n "${LD_PRELOAD:-}" ] && LINKER_LINES+=("LD_PRELOAD env var set: $LD_PRELOAD")
[ -f /etc/modules ] && LINKER_LINES+=("/etc/modules: $(grep -vE '^[[:space:]]*#|^[[:space:]]*$' /etc/modules 2>/dev/null | tr '\n' ';')")

if have lsmod; then
    while IFS= read -r modline; do
        modname=$(awk '{print $1}' <<<"$modline")
        [ "$modname" = "Module" ] && continue
        [ -z "$modname" ] && continue
        signer="unknown"
        if have modinfo; then
            signer=$(modinfo -F signer "$modname" 2>/dev/null)
            [ -z "$signer" ] && signer="UNSIGNED"
        fi
        LINKER_LINES+=("module=$modname signer=$signer")
    done < <(lsmod 2>/dev/null)
fi

echo "Found ${#LINKER_LINES[@]} linker/module entries"
print_lines "${LINKER_LINES[@]}"
add_json_section "LinkerAndKernelModules" "${LINKER_LINES[@]}"

# ===========================================================================
# 7. SSH & PAM
# ===========================================================================
section "7. SSH & PAM"
declare -a SSHPAM_LINES=()

for userhome in /root /home/*; do
    [ -d "$userhome" ] || continue
    akfile="$userhome/.ssh/authorized_keys"
    [ -f "$akfile" ] || continue
    while IFS= read -r line; do
        [[ "$line" =~ ^[[:space:]]*# ]] && continue
        [[ -z "${line// }" ]] && continue
        keytype=$(awk '{print $1}' <<<"$line")
        comment=$(awk '{print $NF}' <<<"$line")
        SSHPAM_LINES+=("authorized_keys ($userhome): type=$keytype comment=$comment")
    done < "$akfile" 2>/dev/null
done

if [ -f /etc/ssh/sshd_config ]; then
    while IFS= read -r line; do
        SSHPAM_LINES+=("sshd_config: $line")
    done < <(grep -iE '^[[:space:]]*(AuthorizedKeysCommand|ForceCommand)' /etc/ssh/sshd_config 2>/dev/null)
fi

if [ -d /etc/pam.d ]; then
    COMMON_PAM_MODULES='pam_unix|pam_env|pam_deny|pam_permit|pam_securetty|pam_nologin|pam_limits|pam_mail|pam_motd|pam_lastlog|pam_systemd|pam_loginuid|pam_keyinit|pam_succeed_if|pam_selinux|pam_sepermit|pam_faillock|pam_tally2|pam_cracklib|pam_pwquality|pam_umask|pam_namespace|pam_access|pam_group|pam_putenv|pam_xauth|pam_gnome_keyring|pam_u2f|pam_sss|pam_ldap|pam_krb5'
    while IFS= read -r f; do
        while IFS= read -r line; do
            SSHPAM_LINES+=("pam.d unusual module ($f): $line")
        done < <(grep -E '\.so' "$f" 2>/dev/null | grep -vE "$COMMON_PAM_MODULES")
    done < <(find /etc/pam.d -maxdepth 1 -type f 2>/dev/null)
fi

echo "Found ${#SSHPAM_LINES[@]} SSH/PAM entries"
print_lines "${SSHPAM_LINES[@]}"
add_json_section "SshAndPam" "${SSHPAM_LINES[@]}"

# ===========================================================================
# 8. Motd & udev rules
# ===========================================================================
section "8. MOTD Scripts & Udev Rules"
declare -a MOTDUDEV_LINES=()

if [ -d /etc/update-motd.d ]; then
    while IFS= read -r f; do
        [ -x "$f" ] && MOTDUDEV_LINES+=("motd script (executable): $f")
    done < <(find /etc/update-motd.d -maxdepth 1 -type f 2>/dev/null)
fi

if [ -d /etc/udev/rules.d ]; then
    while IFS= read -r f; do
        MOTDUDEV_LINES+=("udev rule: $f")
    done < <(find /etc/udev/rules.d -maxdepth 1 -type f 2>/dev/null)
fi

echo "Found ${#MOTDUDEV_LINES[@]} motd/udev entries"
print_lines "${MOTDUDEV_LINES[@]}"
add_json_section "MotdAndUdev" "${MOTDUDEV_LINES[@]}"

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
