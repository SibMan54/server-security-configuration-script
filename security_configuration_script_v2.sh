#!/usr/bin/env bash
# Server Security Configuration Script
# Version: 2.0.0-dev.1
# Development branch: dev-2.0
# Initial scaffold: menu, environment checks, logging, read-only audit.

set -Eeuo pipefail

SCRIPT_VERSION="2.0.0-dev.1"
LOG_DIR="/var/log/server-security-script"
LOG_FILE="${LOG_DIR}/security-script.log"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; CYAN='\033[0;36m'; GRAY='\033[0;90m'; NC='\033[0m'

info()    { printf '%b' "${BLUE}[INFO]${NC} %s\n" "$*"; }
success() { printf '%b' "${GREEN}[OK]${NC} %s\n" "$*"; }
warning() { printf '%b' "${YELLOW}[WARNING]${NC} %s\n" "$*"; }
error()   { printf '%b' "${RED}[ERROR]${NC} %s\n" "$*" >&2; }
separator(){ printf '%b' "${GRAY}%s${NC}\n" "------------------------------------------------------------"; }

log_action() {
    [[ -d "$LOG_DIR" ]] || return 0
    printf '[%s] %s\n' "$(date '+%F %T')" "$*" >> "$LOG_FILE"
}

on_error() {
    local code=$? line=${1:-?}
    trap - ERR
    error "Команда завершилась с ошибкой (код ${code}, строка ${line})."
    log_action "ERROR code=${code} line=${line}"
    return "$code"
}
on_interrupt() {
    printf '\\n'
    warning "Получен сигнал прерывания. Выход без дальнейших изменений."
    log_action "Interrupted by user"
    exit 130
}

pause_menu() {
    printf '\n'
    read -r -p 'Нажмите Enter для возврата в меню...' _ || true
}

confirm() {
    local prompt=${1:-Продолжить?}
    local answer
    read -r -p "$prompt [y/N]: " answer || return 1
    [[ "$answer" =~ ^([Yy]|[Yy][Ee][Ss])$ ]]
}

check_root() {
    if (( EUID != 0 )); then
        error "Запустите скрипт от root (например: sudo bash script.sh)."
        exit 1
    fi
}

check_os() {
    [[ -r /etc/os-release ]] || { error "Файл /etc/os-release недоступен."; exit 1; }
    # shellcheck disable=SC1091
    source /etc/os-release
    OS_NAME=${NAME:-Linux}
    OS_VERSION=${VERSION_ID:-unknown}
    OS_ID=${ID:-unknown}
    if [[ "$OS_ID" != ubuntu ]]; then
        warning "Скрипт ориентирован на Ubuntu. Обнаружено: ${OS_NAME} ${OS_VERSION}."
        confirm "Продолжить на неподтверждённой ОС?" || exit 0
    fi
}

initialize() {
    install -d -m 700 "$LOG_DIR"
    touch "$LOG_FILE"
    chmod 600 "$LOG_FILE"
    log_action "Started v${SCRIPT_VERSION}"
}

show_header() {
    clear || true
    printf '%b' "\n${CYAN}╔══════════════════════════════════════════════════════════╗\n"
    printf "║       SERVER SECURITY CONFIGURATION SCRIPT             ║\n"
    printf "║                    VERSION 2.0                      ║\n"
    printf '%b' "╚══════════════════════════════════════════════════════════╝${NC}\n\n"
    printf '%b' "\033[1;37mOS:${NC} %s %s\n" "$OS_NAME" "$OS_VERSION"
    printf "Version: %s\n\n" "$SCRIPT_VERSION"
    separator
}

# Audit result counters: audit is read-only; no remediation occurs here.
# Audit framework: structured results, strictly read-only.
AUDIT_OK=0; AUDIT_WARN=0; AUDIT_FAIL=0; AUDIT_INFO=0
AUDIT_ROWS=()

audit_reset() {
    AUDIT_OK=0; AUDIT_WARN=0; AUDIT_FAIL=0; AUDIT_INFO=0
    AUDIT_ROWS=()
}
audit_add() {
    local level="$1" label="$2" details="$3"
    case "$level" in
        OK) ((AUDIT_OK+=1)) ;;
        WARN) ((AUDIT_WARN+=1)) ;;
        FAIL) ((AUDIT_FAIL+=1)) ;;
        INFO) ((AUDIT_INFO+=1)) ;;
        *) level="INFO"; ((AUDIT_INFO+=1)) ;;
    esac
    AUDIT_ROWS+=("$level|$label|$details")
}
status_ok()   { audit_add OK "$1" "$2"; }
status_warn()  { audit_add WARN "$1" "$2"; }
status_fail()  { audit_add FAIL "$1" "$2"; }
status_info()  { audit_add INFO "$1" "$2"; }
audit_print() {
    local row level label details
    printf "\\n%-7s %-30s %s\\n" "STATUS" "CHECK" "DETAILS"
    separator
    for row in "${AUDIT_ROWS[@]}"; do
        IFS='|' read -r level label details <<< "$row"
        case "$level" in
            OK) printf '%b' "${GREEN}%-7s${NC} %-30s %s\\n" "$level" "$label" "$details" ;;
            WARN) printf '%b' "${YELLOW}%-7s${NC} %-30s %s\\n" "$level" "$label" "$details" ;;
            FAIL) printf '%b' "${RED}%-7s${NC} %-30s %s\\n" "$level" "$label" "$details" ;;
            *) printf '%b' "${BLUE}%-7s${NC} %-30s %s\\n" "$level" "$label" "$details" ;;
        esac
    done
    separator
    printf '%b' "Summary: ${GREEN}%d OK${NC} | ${YELLOW}%d warnings${NC} | ${RED}%d errors${NC} | %d info\\n" "$AUDIT_OK" "$AUDIT_WARN" "$AUDIT_FAIL" "$AUDIT_INFO"
}

service_name_ssh() {
    if systemctl cat ssh.service >/dev/null 2>&1; then printf 'ssh'; return 0; fi
    if systemctl cat sshd.service >/dev/null 2>&1; then printf 'sshd'; return 0; fi
    return 1
}

audit_ssh() {
    local unit sshd_output ports root_login password_auth pubkey_auth listen_info
    if ! unit=$(service_name_ssh); then
        audit_add FAIL "SSH server" "OpenSSH server service unit not found"
        return
    fi
    if systemctl is-active --quiet "$unit"; then audit_add OK "SSH service" "Active ($unit)"; else audit_add WARN "SSH service" "Inactive ($unit)"; fi
    if systemctl is-enabled --quiet "$unit"; then audit_add OK "SSH boot startup" "Enabled"; else audit_add WARN "SSH boot startup" "Not enabled"; fi
    if ! command -v sshd >/dev/null 2>&1; then audit_add WARN "SSH configuration" "sshd binary unavailable"; return; fi
    if ! sshd_output=$(sshd -T 2>/dev/null); then audit_add FAIL "SSH configuration" "sshd -T failed; configuration needs investigation"; return; fi
    audit_add OK "SSH config validation" "sshd -T completed successfully"
    ports=$(awk '$1=="port" {print $2}' <<< "$sshd_output" | sort -nu | paste -sd " " -)
    audit_add INFO "Configured SSH port(s)" "${ports:-not reported}"
    root_login=$(awk '$1=="permitrootlogin" {print $2}' <<< "$sshd_output" | tail -n1)
    password_auth=$(awk '$1=="passwordauthentication" {print $2}' <<< "$sshd_output" | tail -n1)
    pubkey_auth=$(awk '$1=="pubkeyauthentication" {print $2}' <<< "$sshd_output" | tail -n1)
    if [[ "$root_login" == no ]]; then
        audit_add OK "Root SSH login" "Disabled"
    else
        audit_add WARN "Root SSH login" "${root_login:-unknown}"
    fi
    if [[ "$password_auth" == no ]]; then
        audit_add OK "SSH password auth" "Disabled"
    else
        audit_add WARN "SSH password auth" "${password_auth:-unknown}"
    fi
    if [[ "$pubkey_auth" == yes ]]; then
        audit_add OK "SSH public-key auth" "Enabled"
    else
        audit_add WARN "SSH public-key auth" "${pubkey_auth:-unknown}"
    fi
    if command -v ss >/dev/null 2>&1; then
        listen_info=$(ss -ltnH 2>/dev/null | awk '{print $4}' | paste -sd, -)
        audit_add INFO "TCP listening endpoints" "${listen_info:-No TCP listeners detected}"
        local p
        for p in $ports; do
            if ss -ltnH 2>/dev/null | awk '{print $4}' | grep -Eq "(^|:)${p}$"; then
                audit_add OK "Port ${p} listener" "TCP socket found"
            else
                audit_add WARN "Port ${p} listener" "No matching TCP listener detected (socket activation or service state may affect this)"
            fi
        done
    else
        audit_add INFO "TCP listeners" "ss command not available"
    fi
    audit_ssh_keys
}

audit_ssh_keys() {
    local sshd_output key_paths path expanded user uid home file_count=0 key_count=0
    if ! command -v sshd >/dev/null 2>&1 || ! sshd_output=$(sshd -T 2>/dev/null); then
        audit_add INFO "Authorized keys" "Skipped; effective SSH config unavailable"
        return
    fi
    key_paths=$(awk '$1=="authorizedkeysfile" {$1=""; sub(/^ /,""); print}' <<< "$sshd_output" | tail -n1)
    [[ -z "$key_paths" ]] && key_paths=".ssh/authorized_keys"
    # Enumerate accounts including root (UID 0). AuthorizedKeysFile paths are expanded
    # according to sshd's common %h/%u/%U tokens. Key content is never displayed.
    while IFS=: read -r user _ uid _ _ home _; do
        [[ -n "$home" && "$home" != "/" && -d "$home" ]] || continue
        for path in $key_paths; do
            expanded="$path"
            expanded=${expanded//%h/$home}
            expanded=${expanded//%u/$user}
            expanded=${expanded//%U/$uid}
            [[ "$expanded" == /* ]] || expanded="$home/$expanded"
            [[ -f "$expanded" ]] || continue
            if [[ -s "$expanded" ]]; then
                local count
                count=$(grep -Ec '(^|[[:space:]])(ssh-(rsa|ed25519|dss)|ecdsa-sha2-|sk-ssh-|sk-ecdsa-)' "$expanded" 2>/dev/null || true)
                audit_add INFO "Authorized keys: $user" "$expanded ($count key-like line(s); contents not shown)"
                ((file_count+=1))
                ((key_count+=count))
            else
                audit_add WARN "Authorized keys: $user" "$expanded exists but is empty"
            fi
        done
    done < <(getent passwd)
    if (( file_count > 0 )); then
        audit_add OK "Authorized keys files" "Found $file_count file(s); approximately $key_count key entries detected (root included)"
    else
        audit_add WARN "Authorized keys files" "No populated authorized_keys files detected (root included)"
    fi
}

audit_ssh_host_keys() {
    local keyfile pubfile fingerprint found=0
    if [[ ! -d /etc/ssh ]]; then audit_add WARN "SSH host keys" "/etc/ssh directory missing"; return; fi
    shopt -s nullglob
    for keyfile in /etc/ssh/ssh_host_*_key; do
        [[ "$keyfile" == *.pub ]] && continue
        pubfile="${keyfile}.pub"
        if [[ -f "$keyfile" && -f "$pubfile" ]]; then
            if fingerprint=$(ssh-keygen -lf "$pubfile" 2>/dev/null); then
                audit_add OK "Host key: ${keyfile##*/}" "$(awk '{print $2}' <<< "$fingerprint")"
                ((found+=1))
            else
                audit_add WARN "Host key: ${keyfile##*/}" "Public key exists but fingerprint could not be read"
            fi
            if [[ "$(stat -c '%a' "$keyfile" 2>/dev/null)" =~ ^[0-7]+$ ]] && (( 10#$(stat -c '%a' "$keyfile") > 600 )); then
                audit_add WARN "Host key permissions" "${keyfile##*/}: mode should be restrictive (actual $(stat -c '%a' "$keyfile"))"
            fi
        elif [[ -f "$keyfile" ]]; then
            audit_add WARN "Host key: ${keyfile##*/}" "Private key present; matching public key file missing"
        fi
    done
    shopt -u nullglob
    if (( found > 0 )); then
        audit_add OK "SSH host keys" "${found} public fingerprints readable"
    else
        audit_add WARN "SSH host keys" "No usable host key pairs found"
    fi
}

ssh_audit_screen() {
    show_header
    printf '%b' "${CYAN}SSH SECURITY AUDIT (READ-ONLY)${NC}\\n\\n"
    audit_reset
    audit_ssh
    audit_ssh_host_keys
    audit_print
    log_action "SSH-only audit complete: ok=$AUDIT_OK warn=$AUDIT_WARN fail=$AUDIT_FAIL info=$AUDIT_INFO"
    pause_menu
}

ssh_show_effective_config() {
    show_header
    printf '%b' "${CYAN}EFFECTIVE SSH CONFIGURATION${NC}\\n\\n"
    if ! command -v sshd >/dev/null 2>&1; then
        warning "sshd command not found."
    elif ! sshd -T 2>/dev/null; then
        error "Could not read effective sshd configuration. Review the config before proceeding."
    else
        local effective
        effective=$(sshd -T 2>/dev/null) || effective=""
        if [[ -n "$effective" ]]; then
            printf "%s\\n" "$effective" | grep -E '^(port |permitrootlogin |passwordauthentication |pubkeyauthentication |maxauthtries |logingracetime |allowtcpforwarding |x11forwarding |clientaliveinterval |clientalivecountmax )' || true
        fi
    fi
    pause_menu
}

ssh_keys_audit_screen() {
    show_header
    printf '%b' "${CYAN}SSH AUTHORIZED KEYS (READ-ONLY)${NC}\\n\\n"
    audit_reset
    audit_ssh_keys
    audit_print
    pause_menu
}

ssh_hostkeys_screen() {
    show_header
    printf '%b' "${CYAN}SSH SERVER HOST KEYS (READ-ONLY)${NC}\\n\\n"
    audit_reset
    audit_ssh_host_keys
    audit_print
    pause_menu
}

SSH_BACKUP_DIR="/var/backups/server-security-script/ssh"

ssh_preflight_screen() {
    show_header
    printf '%b' "${CYAN}SSH CONFIGURATION PREFLIGHT (READ-ONLY) ${NC}\\n\\n"
    local sshd_bin unit port_output ufw_state config_main
    config_main="/etc/ssh/sshd_config"
    sshd_bin=$(command -v sshd || true)
    if [[ -z "$sshd_bin" ]]; then
        status_warn "OpenSSH server binary" "sshd is not installed or not in PATH"
    else
        status_ok "OpenSSH server binary" "$sshd_bin"
        if sshd -t 2>/dev/null; then status_ok "SSH config syntax" "sshd -t passed"; else status_fail "SSH config syntax" "sshd -t failed; do not modify config until fixed"; fi
    fi
    if unit=$(service_name_ssh); then
        if systemctl is-active --quiet "$unit"; then status_ok "SSH service" "$unit is active"; else status_warn "SSH service" "$unit is not active"; fi
    else
        status_warn "SSH service unit" "Could not find ssh/sshd unit"
    fi
    if command -v sshd >/dev/null 2>&1 && port_output=$(sshd -T 2>/dev/null); then
        port_output=$(awk '$1=="port" {print $2}' <<< "$port_output" | sort -nu | paste -sd, -)
        status_info "Effective SSH ports" "${port_output:-not determined}"
    fi
    if systemctl is-active --quiet ssh.socket 2>/dev/null; then
        status_info "Socket activation" "ssh.socket is active; socket unit may control listening port"
    elif systemctl is-enabled --quiet ssh.socket 2>/dev/null; then
        status_info "Socket activation" "ssh.socket is enabled"
    else
        status_info "Socket activation" "No active/enabled ssh.socket detected"
    fi
    if command -v ss >/dev/null 2>&1; then
        local listeners
        listeners=$(ss -ltnH 2>/dev/null | awk '{print $4}' | paste -sd, -)
        status_info "Listening TCP endpoints" "${listeners:-none found}"
    fi
    if command -v ufw >/dev/null 2>&1; then
        ufw_state=$(ufw status 2>/dev/null | head -n1 || true)
        status_info "UFW status" "${ufw_state:-unknown}"
    else
        status_info "UFW status" "UFW not installed"
    fi
    if [[ -f "$config_main" ]]; then
        status_ok "Main config" "$config_main"
        local includes
        includes=$(grep -nE '^[[:space:]]*Include[[:space:]]+' "$config_main" 2>/dev/null || true)
        if [[ -n "$includes" ]]; then
            status_info "Include directives" "$includes"
        else
            status_info "Include directives" "No Include lines in main file"
        fi
    else
        status_fail "Main config" "$config_main not found"
    fi
    printf "\\n"
    pause_menu
}

ssh_backup_configs() {
    show_header
    printf '%b' "${CYAN}SSH CONFIGURATION BACKUP${NC}\\n\\n"
    local timestamp archive
    if [[ ! -f /etc/ssh/sshd_config ]]; then
        error "Main SSH configuration file not found; backup cancelled."
        pause_menu
        return
    fi
    if ! command -v tar >/dev/null 2>&1; then
        error "tar is required to create a backup."
        pause_menu
        return
    fi
    install -d -m 700 "$SSH_BACKUP_DIR" || { error "Cannot create backup directory"; pause_menu; return; }
    timestamp=$(date '+%Y%m%d-%H%M%S')
    archive="$SSH_BACKUP_DIR/ssh-config-${timestamp}.tar.gz"
    # Archive the main config and the optional drop-in directory, without SSH host keys.
    local -a archive_paths=(sshd_config)
    [[ -d /etc/ssh/sshd_config.d ]] && archive_paths+=(sshd_config.d)
    if tar -czf "$archive" -C /etc/ssh "${archive_paths[@]}"; then
        chmod 600 "$archive"
        success "SSH configuration backup created: $archive"
        log_action "SSH config backup: $archive"
    else
        rm -f "$archive"
        error "Backup failed; incomplete archive removed."
    fi
    pause_menu
}

# Ask OpenSSH itself for the effective configuration. sshd expands Include files
# and evaluates Match blocks; the optional connection context selects a Match context.
# The helper is read-only and accepts an injectable sshd binary for isolated tests.
ssh_config_effective_dump() {
    local config="${1:-/etc/ssh/sshd_config}" sshd_bin="${2:-sshd}"
    local user="${3:-}" host="${4:-}" addr="${5:-}"
    local -a args=(-T -f "$config")

    [[ -f "$config" && ! -L "$config" ]] || return 1
    if [[ "$sshd_bin" == */* ]]; then
        [[ -x "$sshd_bin" ]] || return 1
    else
        command -v "$sshd_bin" >/dev/null 2>&1 || return 1
    fi

    if [[ -n "$user" || -n "$host" || -n "$addr" ]]; then
        [[ -n "$user" && -n "$host" && -n "$addr" ]] || return 2
        [[ "$user" =~ ^[A-Za-z0-9._$-]+$ ]] || return 2
        [[ "$host" =~ ^[A-Za-z0-9._:-]+$ ]] || return 2
        [[ "$addr" =~ ^[A-Fa-f0-9:.%]+$ ]] || return 2
        args+=(-C "user=$user,host=$host,addr=$addr")
    fi

    "$sshd_bin" "${args[@]}"
}

# Read-only source-map for sshd_config and its Include tree.
# This reports parse order and local Match scope; it does NOT decide effective values.
# OpenSSH remains authoritative for effective settings via ssh_config_effective_dump().
_ssh_config_tree_walk() {
    local file="$1" base_dir="$2"
    local canonical line line_number=0 trimmed key rest pattern resolved match
    local include_index found status=0
    local -a tokens=() matches=()

    if [[ -L "$file" || ! -f "$file" ]]; then
        SSH_CONFIG_TREE_ERRORS+=("Not a regular non-symlink config file: $file")
        return 1
    fi
    canonical=$(readlink -f -- "$file" 2>/dev/null) || {
        SSH_CONFIG_TREE_ERRORS+=("Unable to resolve config path: $file")
        return 1
    }
    if [[ -n "${SSH_CONFIG_TREE_ACTIVE[$canonical]:-}" ]]; then
        SSH_CONFIG_TREE_ERRORS+=("Include cycle detected at: $canonical")
        return 1
    fi

    SSH_CONFIG_TREE_ACTIVE["$canonical"]=1
    SSH_CONFIG_TREE_RECORDS+=("FILE"$'\t'"$canonical")

    while IFS= read -r line || [[ -n "$line" ]]; do
        ((line_number+=1))
        trimmed="${line#"${line%%[![:space:]]*}"}"
        [[ -z "$trimmed" || "$trimmed" == \#* ]] && continue
        trimmed="${trimmed%%#*}"
        trimmed="${trimmed%"${trimmed##*[![:space:]]}"}"
        [[ -z "$trimmed" ]] && continue
        read -r -a tokens <<< "$trimmed"
        ((${#tokens[@]} > 0)) || continue
        key="${tokens[0],,}"
        rest="${trimmed#"${tokens[0]}"}"
        rest="${rest#"${rest%%[![:space:]]*}"}"

        case "$key" in
            match)
                SSH_CONFIG_TREE_SCOPE="MATCH:${rest:-<missing criteria>}"
                ((SSH_CONFIG_TREE_ORDER+=1))
                SSH_CONFIG_TREE_RECORDS+=("MATCH"$'\t'"$SSH_CONFIG_TREE_ORDER"$'\t'"$canonical"$'\t'"$line_number"$'\t'"$SSH_CONFIG_TREE_SCOPE")
                ;;
            include)
                ((SSH_CONFIG_TREE_ORDER+=1))
                SSH_CONFIG_TREE_RECORDS+=("INCLUDE"$'\t'"$SSH_CONFIG_TREE_ORDER"$'\t'"$canonical"$'\t'"$line_number"$'\t'"$SSH_CONFIG_TREE_SCOPE"$'\t'"$rest")
                if [[ "$rest" == *\"* || "$rest" == *\\* ]]; then
                    SSH_CONFIG_TREE_ERRORS+=("Quoted or escaped Include pattern is not supported by source-map parser: $canonical:$line_number")
                    status=1
                    continue
                fi
                for ((include_index=1; include_index<${#tokens[@]}; include_index++)); do
                    pattern="${tokens[$include_index]}"
                    if [[ "$pattern" == /* ]]; then resolved="$pattern"; else resolved="$base_dir/$pattern"; fi
                    matches=()
                    while IFS= read -r match; do
                        [[ -n "$match" ]] && matches+=("$match")
                    done < <(compgen -G "$resolved" | LC_ALL=C sort)
                    found=0
                    for match in "${matches[@]}"; do
                        found=1
                        if [[ -L "$match" ]]; then
                            SSH_CONFIG_TREE_ERRORS+=("Symlinked Include target refused: $match (from $canonical:$line_number)")
                            status=1
                            continue
                        fi
                        if ! _ssh_config_tree_walk "$match" "$base_dir" "$SSH_CONFIG_TREE_SCOPE"; then status=1; fi
                    done
                    if (( found == 0 )); then
                        SSH_CONFIG_TREE_ERRORS+=("Include pattern matched no files: $pattern (from $canonical:$line_number)")
                        status=1
                    fi
                done
                ;;
            *)
                ((SSH_CONFIG_TREE_ORDER+=1))
                SSH_CONFIG_TREE_RECORDS+=("DIRECTIVE"$'\t'"$SSH_CONFIG_TREE_ORDER"$'\t'"$canonical"$'\t'"$line_number"$'\t'"$SSH_CONFIG_TREE_SCOPE"$'\t'"${tokens[0]}"$'\t'"$rest")
                ;;
        esac
    done < "$canonical"

    unset 'SSH_CONFIG_TREE_ACTIVE[$canonical]'
    return "$status"
}

ssh_config_tree_analyze() {
    local config="${1:-/etc/ssh/sshd_config}"
    local base_dir="${2:-/etc/ssh}" status=0 record err

    [[ -d "$base_dir" && ! -L "$base_dir" ]] || return 1
    [[ -f "$config" && ! -L "$config" ]] || return 1

    declare -gA SSH_CONFIG_TREE_ACTIVE=()
    SSH_CONFIG_TREE_RECORDS=()
    SSH_CONFIG_TREE_ERRORS=()
    SSH_CONFIG_TREE_ORDER=0

    SSH_CONFIG_TREE_SCOPE="GLOBAL"
    if ! _ssh_config_tree_walk "$config" "$base_dir"; then status=1; fi
    for record in "${SSH_CONFIG_TREE_RECORDS[@]}"; do printf '%s\n' "$record"; done
    for err in "${SSH_CONFIG_TREE_ERRORS[@]}"; do printf 'SSH config tree warning: %s\n' "$err" >&2; done
    return "$status"
}

# Report source candidates separately from OpenSSH's effective value.
ssh_config_directive_report() {
    local config="$1" base_dir="$2" key="$3" sshd_bin="${4:-sshd}"
    local user="${5:-}" host="${6:-}" addr="${7:-}" tmp effective effective_value

    [[ "$key" =~ ^[A-Za-z][A-Za-z0-9]*$ ]] || return 2
    tmp=$(mktemp) || return 1
    if ! ssh_config_tree_analyze "$config" "$base_dir" > "$tmp"; then
        rm -f -- "$tmp"
        return 2
    fi

    if [[ -n "$user" || -n "$host" || -n "$addr" ]]; then
        effective=$(ssh_config_effective_dump "$config" "$sshd_bin" "$user" "$host" "$addr") || {
            rm -f -- "$tmp"
            return 1
        }
    else
        effective=$(ssh_config_effective_dump "$config" "$sshd_bin") || {
            rm -f -- "$tmp"
            return 1
        }
    fi

    printf 'REPORT\t%s\n' "$key"
    awk -F '\t' -v key="$key" '
        $1 == "DIRECTIVE" && tolower($6) == tolower(key) {
            printf "SOURCE_CANDIDATE\t%s\t%s\t%s\t%s\t%s\n", $2, $3, $4, $5, $7
            found=1
        }
        END { if (!found) print "SOURCE_CANDIDATE\tNONE" }
    ' "$tmp"
    rm -f -- "$tmp"

    effective_value=$(awk -v key="$key" '
        tolower($1) == tolower(key) {
            $1=""
            sub(/^[[:space:]]+/, "")
            print
            found=1
        }
        END { if (!found) exit 1 }
    ' <<< "$effective") || return 1
    printf 'EFFECTIVE\t%s\n' "$effective_value"
}

# SSH config editor safety helpers. Designed to accept alternate paths for isolated tests.
ssh_config_editor_supported() {
    local config="${1:-/etc/ssh/sshd_config}" dropin_dir="${2:-/etc/ssh/sshd_config.d}"
    local base_dir record record_type
    [[ -f "$config" && ! -L "$config" ]] || return 1
    [[ ! -L "$dropin_dir" ]] || return 1
    if [[ -e "$dropin_dir" && ! -d "$dropin_dir" ]]; then return 1; fi
    base_dir=$(dirname -- "$config") || return 1
    ssh_config_tree_analyze "$config" "$base_dir" >/dev/null 2>&1 || return 1
    for record in "${SSH_CONFIG_TREE_RECORDS[@]}"; do
        IFS=

# Rewrite exactly one active directive in a supplied file, or append it if absent.
# This helper is intentionally path-parameterized so it can be unit-tested in temp dirs.
# Callers must backup the real file and validate the resulting sshd config before reload.
ssh_config_rewrite_directive() {
    local config="$1" key="$2" value="$3" temp count
    [[ -f "$config" && ! -L "$config" ]] || return 1
    [[ "$key" =~ ^[A-Za-z][A-Za-z0-9]*$ ]] || return 1
    [[ "$value" =~ ^[A-Za-z0-9-]+$ ]] || return 1
    count=$(grep -Eic "^[[:space:]]*${key}[[:space:]]+" "$config" || true)
    (( count <= 1 )) || return 2
    temp=$(mktemp "${config}.tmp.XXXXXX") || return 1
    if awk -v key="$key" -v val="$value" '
        BEGIN { found_directive=0 }
        /^[[:space:]]*#/ { print; next }
        {
            if (tolower($1) == tolower(key) && !found_directive) { print key " " val; found_directive=1; next }
            print
        }
        END { if (!found_directive) print key " " val }
    ' "$config" > "$temp" 2>"$temp.awk.err"; then
        rm -f "$temp.awk.err"
        # Preserve ownership, mode, ACLs, xattrs and security labels before replacement.
        if ! cp --attributes-only --preserve=all -- "$config" "$temp"; then
            rm -f -- "$temp" "$temp.awk.err"
            return 1
        fi
        if ! mv -fT -- "$temp" "$config"; then
            rm -f -- "$temp"
            return 1
        fi
        return 0
    fi
    if [[ -s "$temp.awk.err" ]]; then
        cat "$temp.awk.err" >&2
    fi
    rm -f "$temp" "$temp.awk.err"
    return 1
}

# Transaction wrapper for SSH directive edits. A caller-supplied validator (function or command)
# must validate the candidate configuration. On validation failure, restore the exact prior file.
# Return a stable fingerprint for optimistic-concurrency checks.
_ssh_config_file_fingerprint() {
    local file="$1"
    stat -c '%d:%i:%s:%Y:%Z:%a:%u:%g' -- "$file" 2>/dev/null &&
        sha256sum -- "$file" | awk '{print $1}'
}

# Create an isolated candidate beside the source file; stdout contains its path.
# The source is never opened for writing by this helper.
ssh_config_editor_stage() {
    local config="$1" key="$2" value="$3" candidate

    [[ -f "$config" && ! -L "$config" ]] || return 1
    [[ "$key" =~ ^[A-Za-z][A-Za-z0-9]*$ ]] || return 1
    [[ "$value" =~ ^[A-Za-z0-9-]+$ ]] || return 1
    candidate=$(mktemp "${config}.candidate.XXXXXX") || return 1

    if ! cp -a -- "$config" "$candidate"; then
        rm -f -- "$candidate"
        return 1
    fi
    if ! ssh_config_rewrite_directive "$candidate" "$key" "$value"; then
        rm -f -- "$candidate"
        return 1
    fi
    printf '%s\n' "$candidate"
}

# Stage a global override before every Include and existing directive.
# The editor never modifies included vendor/drop-in files.
ssh_config_editor_stage_global_override() {
    local config="$1" key="$2" value="$3" candidate="" rewrite_tmp="" marker marker_count existing_line
    [[ -f "$config" && ! -L "$config" ]] || return 1
    [[ "$key" =~ ^[A-Za-z][A-Za-z0-9]*$ && "$value" =~ ^[A-Za-z0-9-]+$ ]] || return 1
    marker="# Managed by VPS security configuration script: SSH editor"
    marker_count=$(grep -Fxc -- "$marker" "$config" || true)
    (( marker_count <= 1 )) || return 1
    if (( marker_count == 1 )); then
        existing_line=$(awk -v marker="$marker" '$0 == marker { if (getline > 0) print; exit }' "$config")
        [[ "${existing_line%%[[:space:]]*}" =~ ^[A-Za-z][A-Za-z0-9]*$ ]] || return 1
    fi
    candidate=$(mktemp "${config}.candidate.XXXXXX") || return 1
    rewrite_tmp=$(mktemp "${config}.rewrite.XXXXXX") || { rm -f -- "$candidate"; return 1; }
    if ! cp -a -- "$config" "$candidate"; then rm -f -- "$candidate" "$rewrite_tmp"; return 1; fi
    if (( marker_count == 1 )); then
        if ! awk -v marker="$marker" '$0 == marker { if (getline <= 0) exit 2; next } { print }' "$candidate" > "$rewrite_tmp"; then
            rm -f -- "$candidate" "$rewrite_tmp"; return 1
        fi
    else
        if ! cat -- "$candidate" > "$rewrite_tmp"; then rm -f -- "$candidate" "$rewrite_tmp"; return 1; fi
    fi
    if ! { printf '%s\n%s %s\n' "$marker" "$key" "$value"; cat -- "$rewrite_tmp"; } > "${rewrite_tmp}.new"; then
        rm -f -- "$candidate" "$rewrite_tmp" "${rewrite_tmp}.new"; return 1
    fi
    if ! cp --attributes-only --preserve=all -- "$config" "${rewrite_tmp}.new" ||
       ! mv -fT -- "${rewrite_tmp}.new" "$candidate"; then
        rm -f -- "$candidate" "$rewrite_tmp" "${rewrite_tmp}.new"; return 1
    fi
    rm -f -- "$rewrite_tmp"
    printf '%s\n' "$candidate"
}

_ssh_config_tree_fingerprint() {
    local config="$1" base_dir record record_type file metadata digest payload=""
    base_dir=$(dirname -- "$config") || return 1
    ssh_config_tree_analyze "$config" "$base_dir" >/dev/null 2>&1 || return 1
    for record in "${SSH_CONFIG_TREE_RECORDS[@]}"; do
        IFS=$'\t' read -r record_type file <<< "$record"
        [[ "$record_type" == FILE ]] || continue
        [[ -f "$file" && ! -L "$file" ]] || return 1
        metadata=$(stat -c '%a:%u:%g:%s:%Y:%Z' -- "$file") || return 1
        digest=$(sha256sum -- "$file" | awk '{print $1}') || return 1
        payload+="$file"$'\t'"$metadata"$'\t'"$digest"$'\n'
    done
    printf '%s' "$payload" | sha256sum | awk '{print $1}'
}

# Transactional SSH edit:
# 1) lock the target, 2) stage beside it, 3) validate the candidate,
# 4) create a persistent metadata-preserving backup, 5) recheck the source,
# 6) atomically rename the validated candidate over the source.
# The validator receives the candidate path as its only argument.
# Validate a staged candidate with the real OpenSSH daemon parser.
# Optional second argument allows tests to supply an explicit sshd binary.
ssh_config_validate_openssh_candidate() {
    local candidate="$1" sshd_bin="${2:-sshd}"

    [[ -f "$candidate" && ! -L "$candidate" ]] || return 1
    command -v "$sshd_bin" >/dev/null 2>&1 || [[ -x "$sshd_bin" ]] || return 1
    "$sshd_bin" -t -f "$candidate"
}

ssh_config_validate_openssh_setting() {
    local candidate="$1" directive="$2" expected="$3" sshd_bin="${4:-sshd}" connection_spec="${5:-}" effective actual expected_lc

    [[ -f "$candidate" && ! -L "$candidate" ]] || return 1
    [[ "$directive" =~ ^[A-Za-z][A-Za-z0-9]*$ ]] || return 1
    [[ "$expected" =~ ^[A-Za-z0-9._@:/,-]+$ ]] || return 1
    command -v "$sshd_bin" >/dev/null 2>&1 || [[ -x "$sshd_bin" ]] || return 1

    "$sshd_bin" -t -f "$candidate" || return 1
    if [[ -n "$connection_spec" ]]; then
        effective=$("$sshd_bin" -T -f "$candidate" -C "$connection_spec") || return 1
    else
        effective=$("$sshd_bin" -T -f "$candidate") || return 1
    fi

    actual=$(awk -v key="$directive" 'tolower($1) == tolower(key) { $1=""; sub(/^[[:space:]]+/, ""); print; found=1; exit } END { if (!found) exit 1 }' <<< "$effective") || return 1
    expected_lc=$(printf "%s" "$expected" | tr "[:upper:]" "[:lower:]")
    [[ "$(printf "%s" "$actual" | tr "[:upper:]" "[:lower:]")" == "$expected_lc" ]]
}

# Refuse risky SSH changes unless the required access and network safeguards are confirmed.
ssh_config_editor_safety_guard() {
    local candidate="$1" directive="$2" expected="$3" key_confirmed="${4:-no}" admin_confirmed="${5:-no}" firewall_confirmed="${6:-no}" sshd_bin="${7:-sshd}" admin_user="${8:-}"
    local effective pubkey current_port new_port ufw_status socket_state admin_uid admin_groups

    ssh_config_validate_openssh_candidate "$candidate" "$sshd_bin" || return 1
    effective=$("$sshd_bin" -T -f "$candidate") || return 1

    case "${directive,,}:${expected,,}" in
        passwordauthentication:no)
            [[ "$key_confirmed" == yes ]] || return 1
            pubkey=$(awk '$1 == "pubkeyauthentication" { print $2; exit }' <<< "$effective")
            [[ "${pubkey,,}" == yes ]] || return 1
            ;;
        permitrootlogin:no)
            [[ "$admin_confirmed" == yes && -n "$admin_user" ]] || return 1
            admin_uid=$(id -u -- "$admin_user" 2>/dev/null) || return 1
            [[ "$admin_uid" =~ ^[0-9]+$ && "$admin_uid" != 0 ]] || return 1
            admin_groups=$(id -nG -- "$admin_user" 2>/dev/null) || return 1
            grep -Eq "(^|[[:space:]])(sudo|wheel)([[:space:]]|$)" <<< "$admin_groups" || return 1
            ;;
        port:*)
            [[ "$expected" =~ ^[0-9]{1,5}$ ]] || return 1
            new_port=$((10#$expected))
            (( new_port >= 1 && new_port <= 65535 )) || return 1
            current_port=$("$sshd_bin" -T 2>/dev/null | awk '$1 == "port" { print $2; exit }') || current_port=""
            if [[ "$current_port" != "$expected" ]]; then
                command -v systemctl >/dev/null 2>&1 || return 1
                socket_state=$(systemctl show -p ActiveState --value ssh.socket 2>/dev/null) || return 1
                case "$socket_state" in
                    inactive) ;;
                    active) return 1 ;;
                    *) return 1 ;;
                esac
                if command -v ufw >/dev/null 2>&1; then
                    ufw_status=$(ufw status 2>/dev/null | head -n1) || return 1
                    if [[ "$ufw_status" =~ ^Status:[[:space:]]*active$ ]]; then
                        ufw status 2>/dev/null | awk -v port="$expected" 'tolower($1) == port "/tcp" || tolower($1) == port { found=1 } END { exit !found }' || return 1
                    elif [[ "$ufw_status" =~ ^Status:[[:space:]]*inactive$ ]]; then
                        [[ "$firewall_confirmed" == yes ]] || return 1
                    else
                        return 1
                    fi
                else
                    [[ "$firewall_confirmed" == yes ]] || return 1
                fi
            fi
            ;;
    esac

    ssh_config_validate_openssh_setting "$candidate" "$directive" "$expected" "$sshd_bin"
}

ssh_config_editor_transaction() {
    local config="$1" key="$2" value="$3" validator="$4" expected_before="${5:-}" stage_function="${6:-ssh_config_editor_stage}"
    local candidate="" backup="" lock_file="" before="" after="" dir
    local lock_fd

    [[ -f "$config" && ! -L "$config" ]] || return 1
    [[ -n "$validator" ]] || return 1
    command -v "$validator" >/dev/null 2>&1 || declare -F "$validator" >/dev/null 2>&1 || return 1
    command -v "$stage_function" >/dev/null 2>&1 || declare -F "$stage_function" >/dev/null 2>&1 || return 1
    command -v flock >/dev/null 2>&1 || return 1

    # Resolve relative paths and symlinked parent components once; the final file
    # itself must remain a regular, non-symlink file.
    config=$(realpath -e -- "$config") || return 1
    [[ -f "$config" && ! -L "$config" ]] || return 1
    dir=$(dirname -- "$config")
    [[ -d "$dir" && -w "$dir" ]] || return 1
    [[ "$(stat -c '%h' -- "$config" 2>/dev/null)" == 1 ]] || return 1

    lock_file="${config}.lock"
    exec {lock_fd}>"$lock_file" || return 1
    if ! flock -n "$lock_fd"; then
        exec {lock_fd}>&-
        return 1
    fi

    before=$(_ssh_config_file_fingerprint "$config") || {
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }
    if [[ -n "$expected_before" && "$before" != "$expected_before" ]]; then
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi
    candidate=$("$stage_function" "$config" "$key" "$value") || {
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }

    if ! "$validator" "$candidate"; then
        rm -f -- "$candidate"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    after=$(_ssh_config_file_fingerprint "$config") || after=""
    if [[ "$before" != "$after" ]]; then
        rm -f -- "$candidate"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    backup=$(mktemp "${config}.backup.XXXXXX") || {
        rm -f -- "$candidate"
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }
    if ! cp -a -- "$config" "$backup"; then
        rm -f -- "$candidate" "$backup"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    # Detect modifications that happened while the backup was being created.
    after=$(_ssh_config_file_fingerprint "$config") || after=""
    if [[ "$before" != "$after" ]]; then
        rm -f -- "$candidate" "$backup"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    if ! mv -fT -- "$candidate" "$config"; then
        rm -f -- "$candidate" "$backup"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    SSH_CONFIG_LAST_BACKUP="$backup"
    flock -u "$lock_fd"
    exec {lock_fd}>&-
    printf 'SSH configuration backup: %s\n' "$backup" >&2
    return 0
}


ssh_config_editor_pending_validator() {
    local current_tree
    current_tree=$(_ssh_config_tree_fingerprint "$SSH_EDITOR_CONFIG_PATH") || return 1
    [[ "$current_tree" == "$SSH_EDITOR_TREE_FINGERPRINT" ]] || return 1
    ssh_config_editor_safety_guard "$1" "$SSH_EDITOR_PENDING_DIRECTIVE" "$SSH_EDITOR_PENDING_VALUE" \
        "$SSH_EDITOR_KEY_CONFIRMED" "$SSH_EDITOR_ADMIN_CONFIRMED" \
        "$SSH_EDITOR_FIREWALL_CONFIRMED" "$SSH_EDITOR_SSHD_BIN" "$SSH_EDITOR_ADMIN_USER"
}

ssh_config_editor_restore_backup() {
    local config="$1" backup="$2" tmp
    [[ -f "$backup" && ! -L "$backup" && -f "$config" && ! -L "$config" ]] || return 1
    tmp=$(mktemp "${config}.rollback.XXXXXX") || return 1
    if ! cp -a -- "$backup" "$tmp" || ! mv -fT -- "$tmp" "$config"; then
        rm -f -- "$tmp"; return 1
    fi
    sshd -t -f "$config"
}

ssh_editor_interactive() {
    show_header
    printf '%b' "${CYAN}INTERACTIVE SSH CONFIGURATION EDITOR${NC}\n\n"
    local config="/etc/ssh/sshd_config" dropins="/etc/ssh/sshd_config.d"
    local effective directive value current choice candidate before answer
    local key_ok=no admin_ok=no firewall_ok=no admin_user=""
    local socket_state service_name="" rollback_ok=yes diff_status backup

    if (( EUID != 0 )); then error "Run as root to edit SSH configuration."; pause_menu; return; fi
    if ! command -v sshd >/dev/null 2>&1 || ! command -v systemctl >/dev/null 2>&1; then
        error "sshd and systemctl are required."; pause_menu; return
    fi
    if ! ssh_config_editor_supported "$config" "$dropins"; then
        warning "Unsupported Include tree or Match block detected."
        info "Include/drop-in files are supported; Match-based configurations remain read-only. No changes made."; pause_menu; return
    fi
    if ! sshd -t -f "$config"; then error "Current SSH configuration is invalid."; pause_menu; return; fi
    socket_state=$(systemctl show -p ActiveState --value ssh.socket 2>/dev/null) || socket_state=""
    if [[ "$socket_state" != inactive ]]; then
        warning "ssh.socket is active or its state is unknown (${socket_state:-unknown}); editing is blocked."
        pause_menu; return
    fi
    effective=$(sshd -T -f "$config" 2>/dev/null) || { error "Cannot read effective SSH settings."; pause_menu; return; }
    printf "Current effective settings:\n"
    for directive in PermitRootLogin PasswordAuthentication PubkeyAuthentication MaxAuthTries LoginGraceTime Port; do
        current=$(awk -v key="${directive,,}" 'tolower($1)==key {print $2; exit}' <<< "$effective")
        printf "  %-24s %s\n" "$directive" "${current:-unknown}"
    done
    printf "\n1 PermitRootLogin (no/prohibit-password)\n2 PasswordAuthentication (yes/no)\n3 PubkeyAuthentication (yes only)\n4 MaxAuthTries (3/4/5)\n5 LoginGraceTime (30/60)\n6 Port (1-65535)\n0 Cancel\n"
    read -r -p "Choice: " choice || { pause_menu; return; }
    case "$choice" in
        1) directive=PermitRootLogin; read -r -p "Value: " value || return; [[ "$value" == no || "$value" == prohibit-password ]] || { warning "Invalid value."; pause_menu; return; } ;;
        2) directive=PasswordAuthentication; read -r -p "Value (yes/no): " value || return; [[ "$value" == yes || "$value" == no ]] || { warning "Invalid value."; pause_menu; return; } ;;
        3) directive=PubkeyAuthentication; value=yes ;;
        4) directive=MaxAuthTries; read -r -p "Value (3/4/5): " value || return; [[ "$value" == 3 || "$value" == 4 || "$value" == 5 ]] || { warning "Invalid value."; pause_menu; return; } ;;
        5) directive=LoginGraceTime; read -r -p "Seconds (30/60): " value || return; [[ "$value" == 30 || "$value" == 60 ]] || { warning "Invalid value."; pause_menu; return; } ;;
        6)
            directive=Port
            read -r -p "TCP port: " value || return
            if [[ ! "$value" =~ ^[0-9]{1,5}$ ]] || (( 10#$value < 1 || 10#$value > 65535 )); then
                warning "Invalid port."; pause_menu; return
            fi
            value=$((10#$value))
            ;;
        0) return ;;
        *) warning "Invalid selection."; pause_menu; return ;;
    esac
    case "${directive,,}:${value,,}" in
        passwordauthentication:no)
            read -r -p "Verified key login in a separate session? Type YES: " answer || return
            [[ "$answer" == YES ]] || { warning "Not confirmed."; pause_menu; return; }; key_ok=yes ;;
        permitrootlogin:no)
            read -r -p "Existing sudo/wheel administrator username: " admin_user || return
            [[ -n "$admin_user" ]] || { warning "Username required."; pause_menu; return; }
            read -r -p "Confirmed this account can administer the server? Type YES: " answer || return
            [[ "$answer" == YES ]] || { warning "Not confirmed."; pause_menu; return; }; admin_ok=yes ;;
        port:*)
            read -r -p "Confirmed target TCP port is allowed by firewall policy? Type YES: " answer || return
            [[ "$answer" == YES ]] || { warning "Not confirmed."; pause_menu; return; }; firewall_ok=yes ;;
    esac

    before=$(_ssh_config_file_fingerprint "$config") || { error "Cannot fingerprint configuration."; pause_menu; return; }
    SSH_EDITOR_CONFIG_PATH="$config"
    SSH_EDITOR_TREE_FINGERPRINT=$(_ssh_config_tree_fingerprint "$config") || { error "Cannot fingerprint Include tree."; pause_menu; return; }
    candidate=$(ssh_config_editor_stage_global_override "$config" "$directive" "$value") || { error "Cannot stage global override."; pause_menu; return; }
    SSH_EDITOR_PENDING_DIRECTIVE="$directive"
    SSH_EDITOR_PENDING_VALUE="$value"
    SSH_EDITOR_KEY_CONFIRMED="$key_ok"
    SSH_EDITOR_ADMIN_CONFIRMED="$admin_ok"
    SSH_EDITOR_FIREWALL_CONFIRMED="$firewall_ok"
    SSH_EDITOR_SSHD_BIN=sshd
    SSH_EDITOR_ADMIN_USER="$admin_user"
    if ! ssh_config_editor_pending_validator "$candidate"; then
        rm -f -- "$candidate"
        error "Safety or effective-value validation failed; no changes made."; pause_menu; return
    fi
    printf "\nProposed change:\n"
    if diff -u -- "$config" "$candidate"; then :; else
        diff_status=$?
        if (( diff_status > 1 )); then rm -f -- "$candidate"; error "Diff failed."; pause_menu; return; fi
    fi
    rm -f -- "$candidate"
    read -r -p "Type APPLY to back up, commit, and reload SSH: " answer || return
    if [[ "$answer" != APPLY ]]; then info "Cancelled; no changes made."; pause_menu; return; fi
    if [[ "$(_ssh_config_file_fingerprint "$config")" != "$before" ]]; then
        error "Configuration changed after preview; reopen the editor."; pause_menu; return
    fi
    SSH_CONFIG_LAST_BACKUP=""
    if ! ssh_config_editor_transaction "$config" "$directive" "$value" ssh_config_editor_pending_validator "$before" ssh_config_editor_stage_global_override; then
        error "Transaction failed; no change was committed."; pause_menu; return
    fi
    backup="$SSH_CONFIG_LAST_BACKUP"
    if ! sshd -t -f "$config"; then rollback_ok=no; fi
    if [[ "$rollback_ok" == yes ]]; then
        if systemctl show -p LoadState --value ssh.service 2>/dev/null | grep -qx loaded; then service_name=ssh
        elif systemctl show -p LoadState --value sshd.service 2>/dev/null | grep -qx loaded; then service_name=sshd
        else service_name=""; fi
        if [[ -z "$service_name" ]] || ! systemctl reload "$service_name"; then rollback_ok=no; fi
    fi
    if [[ "$rollback_ok" != yes ]]; then
        error "Post-apply validation or reload failed; rolling back."
        if ssh_config_editor_restore_backup "$config" "$backup"; then
            if [[ -n "$service_name" ]]; then systemctl reload "$service_name" || warning "File restored but reload failed; inspect SSH service."; fi
            warning "Original file restored from $backup"
        else
            error "CRITICAL: rollback failed. Restore manually from $backup"
        fi
        pause_menu; return
    fi
    success "SSH setting applied and service reloaded."
    info "Backup: $backup"
    log_action "SSH directive changed: $directive=$value; backup=$backup"
    pause_menu
}

ssh_editor_safe_mode() {
    show_header
    printf '%b' "${CYAN}SSH EDITOR PREFLIGHT (READ-ONLY)${NC}\\n\\n"
    local config="/etc/ssh/sshd_config"
    if [[ ! -f "$config" ]]; then error "Missing $config"; pause_menu; return; fi
    if ! sshd -t 2>/dev/null; then
        error "Current SSH configuration is invalid; fix it before editing."
        pause_menu; return
    fi
    if ! ssh_config_editor_supported "$config" "/etc/ssh/sshd_config.d"; then
        warning "Include/Match/drop-in configuration detected. Editor refuses this layout."
    elif systemctl is-active --quiet ssh.socket 2>/dev/null; then
        warning "Socket activation is active. Editor refuses to proceed."
    else
        success "Config appears eligible for a limited editor (still not enabled for writes)."
    fi
    info "No changes made."
    pause_menu
}

ssh_hardening_profile_preview() {
    show_header
    printf '%b' "${CYAN}SSH HARDENING PROFILE — PREVIEW ONLY${NC}\\n\\n"
    local config="/etc/ssh/sshd_config" effective root_value pass_value pub_value tries grace choice
    if [[ ! -f "$config" ]] || ! command -v sshd >/dev/null 2>&1; then
        error "sshd_config or sshd is missing."
        pause_menu; return
    fi
    if ! sshd -t 2>/dev/null; then
        error "Current config is invalid. No changes will be made."
        pause_menu; return
    fi
    if grep -Eq '^[[:space:]]*(Include|Match)[[:space:]]+' "$config" || { [[ -d /etc/ssh/sshd_config.d ]] && compgen -G '/etc/ssh/sshd_config.d/*.conf' >/dev/null; }; then
        warning "Complex Include/Match/drop-in config detected. Preview only; editor will not write."
    fi
    effective=$(sshd -T 2>/dev/null) || { error "Unable to obtain effective SSH config."; pause_menu; return; }
    root_value=$(awk '$1=="permitrootlogin"{print $2}' <<< "$effective" | tail -n1)
    pass_value=$(awk '$1=="passwordauthentication"{print $2}' <<< "$effective" | tail -n1)
    pub_value=$(awk '$1=="pubkeyauthentication"{print $2}' <<< "$effective" | tail -n1)
    tries=$(awk '$1=="maxauthtries"{print $2}' <<< "$effective" | tail -n1)
    grace=$(awk '$1=="logingracetime"{print $2}' <<< "$effective" | tail -n1)
    printf "Current effective settings:\\n PermitRootLogin: %s\\n PasswordAuthentication: %s\\n PubkeyAuthentication: %s\\n MaxAuthTries: %s\\n LoginGraceTime: %s\\n\\n" "$root_value" "$pass_value" "$pub_value" "$tries" "$grace"
    printf "Choose a preview profile (nothing will be written):\\n"
    printf "1. Recommended: RootLogin no, PasswordAuthentication no, PubkeyAuthentication yes, MaxAuthTries 3, LoginGraceTime 30\\n"
    printf "2. Conservative: RootLogin prohibit-password, PasswordAuthentication yes, PubkeyAuthentication yes, MaxAuthTries 3, LoginGraceTime 30\\n"
    printf "0. Cancel\\n"
    read -r -p "Choice: " choice || { pause_menu; return; }
    case "$choice" in
        1) root_value=no; pass_value=no; pub_value=yes; tries=3; grace=30 ;;
        2) root_value=prohibit-password; pass_value=yes; pub_value=yes; tries=3; grace=30 ;;
        0) return ;;
        *) warning "Invalid choice."; pause_menu; return ;;
    esac
    printf "\\nProposed values (preview):\\n PermitRootLogin %s\\n PasswordAuthentication %s\\n PubkeyAuthentication %s\\n MaxAuthTries %s\\n LoginGraceTime %s\\n\\n" "$root_value" "$pass_value" "$pub_value" "$tries" "$grace"
    warning "Preview only: no file edits, service reload, or firewall changes were made."
    log_action "SSH hardening profile preview selected: $choice (no modifications)"
    pause_menu
}


ssh_configuration_menu() {
    local choice
    while true; do
        show_header
        printf '%b' "${CYAN}SSH MANAGEMENT${NC}\n\n"
        printf "1. Full SSH security audit (read-only)\n"
        printf "2. Show effective SSH settings\n"
        printf "3. Inspect user authorized_keys (root included)\n"
        printf "4. Inspect server Host Keys\n"
        printf "5. Editor preflight (read-only)\n"
        printf "6. Interactive SSH configuration editor\n"
        printf "7. Create SSH configuration backup\n\n"
        separator
        printf "0. Back\n\n"
        read -r -p 'Select an option: ' choice || return
        case "$choice" in
            1) ssh_audit_screen ;;
            2) ssh_show_effective_config ;;
            3) ssh_keys_audit_screen ;;
            4) ssh_hostkeys_screen ;;
            5) ssh_editor_safe_mode ;;
            6) ssh_editor_interactive ;;
            7) ssh_backup_configs ;;
            0) return ;;
            *) warning "Invalid selection."; sleep 1 ;;
        esac
    done
}

audit_firewall() {
    if ! command -v ufw >/dev/null 2>&1; then audit_add WARN "UFW firewall" "Not installed"; return; fi
    local status
    status=$(ufw status 2>/dev/null | head -n1)
    if [[ "$status" == "Status: active" ]]; then
        audit_add OK "UFW firewall" "Active"
        local rules
        rules=$(ufw status 2>/dev/null | sed -n '2,8p' | paste -sd '; ' -)
        audit_add INFO "Firewall rules (sample)" "${rules:-No rules shown}"
    else
        audit_add WARN "UFW firewall" "${status:-Status unavailable}"
    fi
}

audit_fail2ban() {
    if ! command -v fail2ban-client >/dev/null 2>&1; then audit_add WARN "Fail2Ban" "Not installed"; return; fi
    if ! systemctl is-active --quiet fail2ban; then audit_add WARN "Fail2Ban service" "Installed but inactive"; return; fi
    audit_add OK "Fail2Ban service" "Active"
    local jails
    if jails=$(fail2ban-client status 2>/dev/null); then
        jails=$(sed -n 's/.*Jail list:[[:space:]]*//p' <<< "$jails" | tr -d ' ')
        if [[ -n "$jails" ]]; then
            audit_add OK "Fail2Ban jails" "$jails"
        else
            audit_add WARN "Fail2Ban jails" "No jails listed"
        fi
    else
        audit_add WARN "Fail2Ban status" "Could not read jail status"
    fi
}

audit_swap() {
    local total
    total=$(awk '/SwapTotal:/ {print $2}' /proc/meminfo)
    if (( ${total:-0} > 0 )) && swapon --show --noheadings 2>/dev/null | grep -q .; then
        audit_add OK "Swap" "Active; total configured: ${total} KiB"
    else
        audit_add WARN "Swap" "No active swap detected"
    fi
}

audit_updates() {
    if command -v apt-get >/dev/null 2>&1; then
        if [[ -f /var/lib/apt/lists/lock ]]; then audit_add INFO "Package updates" "APT metadata present; update check not run (read-only audit)" 
        else audit_add INFO "Package updates" "APT detected; audit does not refresh package lists"; fi
    else
        audit_add INFO "Package updates" "APT not detected; skipped"
    fi
    if dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q 'install ok installed'; then
        audit_add OK "Automatic security updates" "unattended-upgrades installed"
    else
        audit_add WARN "Automatic security updates" "unattended-upgrades not installed"
    fi
}

audit_sysctl() {
    local key value
    for key in net.ipv4.ip_forward net.ipv4.conf.all.accept_redirects net.ipv4.conf.all.send_redirects net.ipv4.conf.all.rp_filter; do
        if value=$(sysctl -n "$key" 2>/dev/null); then
            audit_add INFO "Sysctl: $key" "$value (value reported; suitability depends on use)"
        else
            audit_add WARN "Sysctl: $key" "Unable to read"
        fi
    done
}

audit_basic() {
    show_header
    printf '%b' "${CYAN}READ-ONLY SYSTEM AUDIT${NC}\\n\\n"
    audit_reset
    audit_add INFO "OS" "${OS_NAME} ${OS_VERSION} (${OS_ID})"
    audit_ssh
    audit_ssh_host_keys
    audit_firewall
    audit_fail2ban
    audit_swap
    audit_updates
    audit_sysctl
    audit_print
    log_action "Audit completed: ok=$AUDIT_OK warn=$AUDIT_WARN fail=$AUDIT_FAIL info=$AUDIT_INFO"
    pause_menu
}

# Feature modules are placeholders until individually designed and implemented.
# Selecting one currently makes no system changes.
module_placeholder() {
    local module_name=$1
    show_header
    info "Module '${module_name}' is not implemented yet. No changes were made."
    log_action "Placeholder selected: ${module_name}"
    pause_menu
}

main_menu() {
    local choice
    while true; do
        show_header
        printf '%b' "\033[1;37mSERVER CONFIGURATION${NC}\n\n"
        printf " 1. System updates\n"
        printf " 2. SSH configuration\n"
        printf " 3. UFW Firewall\n"
        printf " 4. Fail2Ban\n"
        printf " 5. Sysctl hardening\n"
        printf " 6. Swap\n"
        printf " 7. Utilities\n"
        printf " 8. Security auto-updates\n"
        printf " 9. Additional security settings\n\n"
        separator
        printf "10. System audit (read-only)\n"
        printf "11. Apply all recommended settings\n"
        printf "12. Configuration backups\n"
        printf "13. Restore configuration\n\n"
        printf " 0. Exit\n\n"
        read -r -p 'Select an option: ' choice || exit 0
        case "$choice" in
            1) module_placeholder 'System updates' ;;
            2) ssh_configuration_menu ;;
            3) module_placeholder 'UFW Firewall' ;;
            4) module_placeholder 'Fail2Ban' ;;
            5) module_placeholder 'Sysctl' ;;
            6) module_placeholder 'Swap' ;;
            7) module_placeholder 'Utilities' ;;
            8) module_placeholder 'Security auto-updates' ;;
            9) module_placeholder 'Additional security' ;;
            10) audit_basic ;;
            11) module_placeholder 'Apply all' ;;
            12) module_placeholder 'Backup' ;;
            13) module_placeholder 'Restore' ;;
            0) log_action 'Exited'; printf '\n'; success 'Exiting.'; exit 0 ;;
            *) warning 'Invalid selection.'; sleep 1 ;;
        esac
    done
}

# Source-safe guard: tests can load functions without starting the interactive program.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    trap 'on_error $LINENO' ERR
    trap on_interrupt INT TERM
    check_root
    check_os
    initialize
    main_menu
fi
\t' read -r record_type _ <<< "$record"
        [[ "$record_type" != MATCH ]] || return 1
    done
    return 0
}

# Rewrite exactly one active directive in a supplied file, or append it if absent.
# This helper is intentionally path-parameterized so it can be unit-tested in temp dirs.
# Callers must backup the real file and validate the resulting sshd config before reload.
ssh_config_rewrite_directive() {
    local config="$1" key="$2" value="$3" temp count
    [[ -f "$config" && ! -L "$config" ]] || return 1
    [[ "$key" =~ ^[A-Za-z][A-Za-z0-9]*$ ]] || return 1
    [[ "$value" =~ ^[A-Za-z0-9-]+$ ]] || return 1
    count=$(grep -Eic "^[[:space:]]*${key}[[:space:]]+" "$config" || true)
    (( count <= 1 )) || return 2
    temp=$(mktemp "${config}.tmp.XXXXXX") || return 1
    if awk -v key="$key" -v val="$value" '
        BEGIN { found_directive=0 }
        /^[[:space:]]*#/ { print; next }
        {
            if (tolower($1) == tolower(key) && !found_directive) { print key " " val; found_directive=1; next }
            print
        }
        END { if (!found_directive) print key " " val }
    ' "$config" > "$temp" 2>"$temp.awk.err"; then
        rm -f "$temp.awk.err"
        # Preserve ownership, mode, ACLs, xattrs and security labels before replacement.
        if ! cp --attributes-only --preserve=all -- "$config" "$temp"; then
            rm -f -- "$temp" "$temp.awk.err"
            return 1
        fi
        if ! mv -fT -- "$temp" "$config"; then
            rm -f -- "$temp"
            return 1
        fi
        return 0
    fi
    if [[ -s "$temp.awk.err" ]]; then
        cat "$temp.awk.err" >&2
    fi
    rm -f "$temp" "$temp.awk.err"
    return 1
}

# Transaction wrapper for SSH directive edits. A caller-supplied validator (function or command)
# must validate the candidate configuration. On validation failure, restore the exact prior file.
# Return a stable fingerprint for optimistic-concurrency checks.
_ssh_config_file_fingerprint() {
    local file="$1"
    stat -c '%d:%i:%s:%Y:%Z:%a:%u:%g' -- "$file" 2>/dev/null &&
        sha256sum -- "$file" | awk '{print $1}'
}

# Create an isolated candidate beside the source file; stdout contains its path.
# The source is never opened for writing by this helper.
ssh_config_editor_stage() {
    local config="$1" key="$2" value="$3" candidate

    [[ -f "$config" && ! -L "$config" ]] || return 1
    [[ "$key" =~ ^[A-Za-z][A-Za-z0-9]*$ ]] || return 1
    [[ "$value" =~ ^[A-Za-z0-9-]+$ ]] || return 1
    candidate=$(mktemp "${config}.candidate.XXXXXX") || return 1

    if ! cp -a -- "$config" "$candidate"; then
        rm -f -- "$candidate"
        return 1
    fi
    if ! ssh_config_rewrite_directive "$candidate" "$key" "$value"; then
        rm -f -- "$candidate"
        return 1
    fi
    printf '%s\n' "$candidate"
}

# Transactional SSH edit:
# 1) lock the target, 2) stage beside it, 3) validate the candidate,
# 4) create a persistent metadata-preserving backup, 5) recheck the source,
# 6) atomically rename the validated candidate over the source.
# The validator receives the candidate path as its only argument.
# Validate a staged candidate with the real OpenSSH daemon parser.
# Optional second argument allows tests to supply an explicit sshd binary.
ssh_config_validate_openssh_candidate() {
    local candidate="$1" sshd_bin="${2:-sshd}"

    [[ -f "$candidate" && ! -L "$candidate" ]] || return 1
    command -v "$sshd_bin" >/dev/null 2>&1 || [[ -x "$sshd_bin" ]] || return 1
    "$sshd_bin" -t -f "$candidate"
}

ssh_config_validate_openssh_setting() {
    local candidate="$1" directive="$2" expected="$3" sshd_bin="${4:-sshd}" connection_spec="${5:-}" effective actual expected_lc

    [[ -f "$candidate" && ! -L "$candidate" ]] || return 1
    [[ "$directive" =~ ^[A-Za-z][A-Za-z0-9]*$ ]] || return 1
    [[ "$expected" =~ ^[A-Za-z0-9._@:/,-]+$ ]] || return 1
    command -v "$sshd_bin" >/dev/null 2>&1 || [[ -x "$sshd_bin" ]] || return 1

    "$sshd_bin" -t -f "$candidate" || return 1
    if [[ -n "$connection_spec" ]]; then
        effective=$("$sshd_bin" -T -f "$candidate" -C "$connection_spec") || return 1
    else
        effective=$("$sshd_bin" -T -f "$candidate") || return 1
    fi

    actual=$(awk -v key="$directive" 'tolower($1) == tolower(key) { $1=""; sub(/^[[:space:]]+/, ""); print; found=1; exit } END { if (!found) exit 1 }' <<< "$effective") || return 1
    expected_lc=$(printf "%s" "$expected" | tr "[:upper:]" "[:lower:]")
    [[ "$(printf "%s" "$actual" | tr "[:upper:]" "[:lower:]")" == "$expected_lc" ]]
}

# Refuse risky SSH changes unless the required access and network safeguards are confirmed.
ssh_config_editor_safety_guard() {
    local candidate="$1" directive="$2" expected="$3" key_confirmed="${4:-no}" admin_confirmed="${5:-no}" firewall_confirmed="${6:-no}" sshd_bin="${7:-sshd}" admin_user="${8:-}"
    local effective pubkey current_port new_port ufw_status socket_state admin_uid admin_groups

    ssh_config_validate_openssh_candidate "$candidate" "$sshd_bin" || return 1
    effective=$("$sshd_bin" -T -f "$candidate") || return 1

    case "${directive,,}:${expected,,}" in
        passwordauthentication:no)
            [[ "$key_confirmed" == yes ]] || return 1
            pubkey=$(awk '$1 == "pubkeyauthentication" { print $2; exit }' <<< "$effective")
            [[ "${pubkey,,}" == yes ]] || return 1
            ;;
        permitrootlogin:no)
            [[ "$admin_confirmed" == yes && -n "$admin_user" ]] || return 1
            admin_uid=$(id -u -- "$admin_user" 2>/dev/null) || return 1
            [[ "$admin_uid" =~ ^[0-9]+$ && "$admin_uid" != 0 ]] || return 1
            admin_groups=$(id -nG -- "$admin_user" 2>/dev/null) || return 1
            grep -Eq "(^|[[:space:]])(sudo|wheel)([[:space:]]|$)" <<< "$admin_groups" || return 1
            ;;
        port:*)
            [[ "$expected" =~ ^[0-9]{1,5}$ ]] || return 1
            new_port=$((10#$expected))
            (( new_port >= 1 && new_port <= 65535 )) || return 1
            current_port=$("$sshd_bin" -T 2>/dev/null | awk '$1 == "port" { print $2; exit }') || current_port=""
            if [[ "$current_port" != "$expected" ]]; then
                command -v systemctl >/dev/null 2>&1 || return 1
                socket_state=$(systemctl show -p ActiveState --value ssh.socket 2>/dev/null) || return 1
                case "$socket_state" in
                    inactive) ;;
                    active) return 1 ;;
                    *) return 1 ;;
                esac
                if command -v ufw >/dev/null 2>&1; then
                    ufw_status=$(ufw status 2>/dev/null | head -n1) || return 1
                    if [[ "$ufw_status" =~ ^Status:[[:space:]]*active$ ]]; then
                        ufw status 2>/dev/null | awk -v port="$expected" 'tolower($1) == port "/tcp" || tolower($1) == port { found=1 } END { exit !found }' || return 1
                    elif [[ "$ufw_status" =~ ^Status:[[:space:]]*inactive$ ]]; then
                        [[ "$firewall_confirmed" == yes ]] || return 1
                    else
                        return 1
                    fi
                else
                    [[ "$firewall_confirmed" == yes ]] || return 1
                fi
            fi
            ;;
    esac

    ssh_config_validate_openssh_setting "$candidate" "$directive" "$expected" "$sshd_bin"
}

ssh_config_editor_transaction() {
    local config="$1" key="$2" value="$3" validator="$4" expected_before="${5:-}"
    local candidate="" backup="" lock_file="" before="" after="" dir
    local lock_fd

    [[ -f "$config" && ! -L "$config" ]] || return 1
    [[ -n "$validator" ]] || return 1
    command -v "$validator" >/dev/null 2>&1 || declare -F "$validator" >/dev/null 2>&1 || return 1
    command -v flock >/dev/null 2>&1 || return 1

    # Resolve relative paths and symlinked parent components once; the final file
    # itself must remain a regular, non-symlink file.
    config=$(realpath -e -- "$config") || return 1
    [[ -f "$config" && ! -L "$config" ]] || return 1
    dir=$(dirname -- "$config")
    [[ -d "$dir" && -w "$dir" ]] || return 1
    [[ "$(stat -c '%h' -- "$config" 2>/dev/null)" == 1 ]] || return 1

    lock_file="${config}.lock"
    exec {lock_fd}>"$lock_file" || return 1
    if ! flock -n "$lock_fd"; then
        exec {lock_fd}>&-
        return 1
    fi

    before=$(_ssh_config_file_fingerprint "$config") || {
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }
    if [[ -n "$expected_before" && "$before" != "$expected_before" ]]; then
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi
    candidate=$(ssh_config_editor_stage "$config" "$key" "$value") || {
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }

    if ! "$validator" "$candidate"; then
        rm -f -- "$candidate"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    after=$(_ssh_config_file_fingerprint "$config") || after=""
    if [[ "$before" != "$after" ]]; then
        rm -f -- "$candidate"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    backup=$(mktemp "${config}.backup.XXXXXX") || {
        rm -f -- "$candidate"
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }
    if ! cp -a -- "$config" "$backup"; then
        rm -f -- "$candidate" "$backup"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    # Detect modifications that happened while the backup was being created.
    after=$(_ssh_config_file_fingerprint "$config") || after=""
    if [[ "$before" != "$after" ]]; then
        rm -f -- "$candidate" "$backup"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    if ! mv -fT -- "$candidate" "$config"; then
        rm -f -- "$candidate" "$backup"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    SSH_CONFIG_LAST_BACKUP="$backup"
    flock -u "$lock_fd"
    exec {lock_fd}>&-
    printf 'SSH configuration backup: %s\n' "$backup" >&2
    return 0
}


ssh_config_editor_pending_validator() {
    ssh_config_editor_safety_guard "$1" "$SSH_EDITOR_PENDING_DIRECTIVE" "$SSH_EDITOR_PENDING_VALUE" \
        "$SSH_EDITOR_KEY_CONFIRMED" "$SSH_EDITOR_ADMIN_CONFIRMED" \
        "$SSH_EDITOR_FIREWALL_CONFIRMED" "$SSH_EDITOR_SSHD_BIN" "$SSH_EDITOR_ADMIN_USER"
}

ssh_config_editor_restore_backup() {
    local config="$1" backup="$2" tmp
    [[ -f "$backup" && ! -L "$backup" && -f "$config" && ! -L "$config" ]] || return 1
    tmp=$(mktemp "${config}.rollback.XXXXXX") || return 1
    if ! cp -a -- "$backup" "$tmp" || ! mv -fT -- "$tmp" "$config"; then
        rm -f -- "$tmp"; return 1
    fi
    sshd -t -f "$config"
}

ssh_editor_interactive() {
    show_header
    printf '%b' "${CYAN}INTERACTIVE SSH CONFIGURATION EDITOR${NC}\n\n"
    local config="/etc/ssh/sshd_config" dropins="/etc/ssh/sshd_config.d"
    local effective directive value current choice candidate before answer
    local key_ok=no admin_ok=no firewall_ok=no admin_user=""
    local socket_state service_name="" rollback_ok=yes diff_status backup

    if (( EUID != 0 )); then error "Run as root to edit SSH configuration."; pause_menu; return; fi
    if ! command -v sshd >/dev/null 2>&1 || ! command -v systemctl >/dev/null 2>&1; then
        error "sshd and systemctl are required."; pause_menu; return
    fi
    if ! ssh_config_editor_supported "$config" "$dropins"; then
        warning "Include, Match, or drop-in files detected. This editor supports only a simple global configuration."
        info "No changes made; complex layouts remain read-only."; pause_menu; return
    fi
    if ! sshd -t -f "$config"; then error "Current SSH configuration is invalid."; pause_menu; return; fi
    socket_state=$(systemctl show -p ActiveState --value ssh.socket 2>/dev/null) || socket_state=""
    if [[ "$socket_state" != inactive ]]; then
        warning "ssh.socket is active or its state is unknown (${socket_state:-unknown}); editing is blocked."
        pause_menu; return
    fi
    effective=$(sshd -T -f "$config" 2>/dev/null) || { error "Cannot read effective SSH settings."; pause_menu; return; }
    printf "Current effective settings:\n"
    for directive in PermitRootLogin PasswordAuthentication PubkeyAuthentication MaxAuthTries LoginGraceTime Port; do
        current=$(awk -v key="${directive,,}" 'tolower($1)==key {print $2; exit}' <<< "$effective")
        printf "  %-24s %s\n" "$directive" "${current:-unknown}"
    done
    printf "\n1 PermitRootLogin (no/prohibit-password)\n2 PasswordAuthentication (yes/no)\n3 PubkeyAuthentication (yes only)\n4 MaxAuthTries (3/4/5)\n5 LoginGraceTime (30/60)\n6 Port (1-65535)\n0 Cancel\n"
    read -r -p "Choice: " choice || { pause_menu; return; }
    case "$choice" in
        1) directive=PermitRootLogin; read -r -p "Value: " value || return; [[ "$value" == no || "$value" == prohibit-password ]] || { warning "Invalid value."; pause_menu; return; } ;;
        2) directive=PasswordAuthentication; read -r -p "Value (yes/no): " value || return; [[ "$value" == yes || "$value" == no ]] || { warning "Invalid value."; pause_menu; return; } ;;
        3) directive=PubkeyAuthentication; value=yes ;;
        4) directive=MaxAuthTries; read -r -p "Value (3/4/5): " value || return; [[ "$value" == 3 || "$value" == 4 || "$value" == 5 ]] || { warning "Invalid value."; pause_menu; return; } ;;
        5) directive=LoginGraceTime; read -r -p "Seconds (30/60): " value || return; [[ "$value" == 30 || "$value" == 60 ]] || { warning "Invalid value."; pause_menu; return; } ;;
        6)
            directive=Port
            read -r -p "TCP port: " value || return
            if [[ ! "$value" =~ ^[0-9]{1,5}$ ]] || (( 10#$value < 1 || 10#$value > 65535 )); then
                warning "Invalid port."; pause_menu; return
            fi
            value=$((10#$value))
            ;;
        0) return ;;
        *) warning "Invalid selection."; pause_menu; return ;;
    esac
    case "${directive,,}:${value,,}" in
        passwordauthentication:no)
            read -r -p "Verified key login in a separate session? Type YES: " answer || return
            [[ "$answer" == YES ]] || { warning "Not confirmed."; pause_menu; return; }; key_ok=yes ;;
        permitrootlogin:no)
            read -r -p "Existing sudo/wheel administrator username: " admin_user || return
            [[ -n "$admin_user" ]] || { warning "Username required."; pause_menu; return; }
            read -r -p "Confirmed this account can administer the server? Type YES: " answer || return
            [[ "$answer" == YES ]] || { warning "Not confirmed."; pause_menu; return; }; admin_ok=yes ;;
        port:*)
            read -r -p "Confirmed target TCP port is allowed by firewall policy? Type YES: " answer || return
            [[ "$answer" == YES ]] || { warning "Not confirmed."; pause_menu; return; }; firewall_ok=yes ;;
    esac

    before=$(_ssh_config_file_fingerprint "$config") || { error "Cannot fingerprint configuration."; pause_menu; return; }
    candidate=$(ssh_config_editor_stage "$config" "$directive" "$value") || { error "Cannot stage change."; pause_menu; return; }
    SSH_EDITOR_PENDING_DIRECTIVE="$directive"
    SSH_EDITOR_PENDING_VALUE="$value"
    SSH_EDITOR_KEY_CONFIRMED="$key_ok"
    SSH_EDITOR_ADMIN_CONFIRMED="$admin_ok"
    SSH_EDITOR_FIREWALL_CONFIRMED="$firewall_ok"
    SSH_EDITOR_SSHD_BIN=sshd
    SSH_EDITOR_ADMIN_USER="$admin_user"
    if ! ssh_config_editor_pending_validator "$candidate"; then
        rm -f -- "$candidate"
        error "Safety or effective-value validation failed; no changes made."; pause_menu; return
    fi
    printf "\nProposed change:\n"
    if diff -u -- "$config" "$candidate"; then :; else
        diff_status=$?
        if (( diff_status > 1 )); then rm -f -- "$candidate"; error "Diff failed."; pause_menu; return; fi
    fi
    rm -f -- "$candidate"
    read -r -p "Type APPLY to back up, commit, and reload SSH: " answer || return
    if [[ "$answer" != APPLY ]]; then info "Cancelled; no changes made."; pause_menu; return; fi
    if [[ "$(_ssh_config_file_fingerprint "$config")" != "$before" ]]; then
        error "Configuration changed after preview; reopen the editor."; pause_menu; return
    fi
    SSH_CONFIG_LAST_BACKUP=""
    if ! ssh_config_editor_transaction "$config" "$directive" "$value" ssh_config_editor_pending_validator "$before"; then
        error "Transaction failed; no change was committed."; pause_menu; return
    fi
    backup="$SSH_CONFIG_LAST_BACKUP"
    if ! sshd -t -f "$config"; then rollback_ok=no; fi
    if [[ "$rollback_ok" == yes ]]; then
        if systemctl show -p LoadState --value ssh.service 2>/dev/null | grep -qx loaded; then service_name=ssh
        elif systemctl show -p LoadState --value sshd.service 2>/dev/null | grep -qx loaded; then service_name=sshd
        else service_name=""; fi
        if [[ -z "$service_name" ]] || ! systemctl reload "$service_name"; then rollback_ok=no; fi
    fi
    if [[ "$rollback_ok" != yes ]]; then
        error "Post-apply validation or reload failed; rolling back."
        if ssh_config_editor_restore_backup "$config" "$backup"; then
            if [[ -n "$service_name" ]]; then systemctl reload "$service_name" || warning "File restored but reload failed; inspect SSH service."; fi
            warning "Original file restored from $backup"
        else
            error "CRITICAL: rollback failed. Restore manually from $backup"
        fi
        pause_menu; return
    fi
    success "SSH setting applied and service reloaded."
    info "Backup: $backup"
    log_action "SSH directive changed: $directive=$value; backup=$backup"
    pause_menu
}

ssh_editor_safe_mode() {
    show_header
    printf '%b' "${CYAN}SSH EDITOR PREFLIGHT (READ-ONLY)${NC}\\n\\n"
    local config="/etc/ssh/sshd_config"
    if [[ ! -f "$config" ]]; then error "Missing $config"; pause_menu; return; fi
    if ! sshd -t 2>/dev/null; then
        error "Current SSH configuration is invalid; fix it before editing."
        pause_menu; return
    fi
    if ! ssh_config_editor_supported "$config" "/etc/ssh/sshd_config.d"; then
        warning "Include/Match/drop-in configuration detected. Editor refuses this layout."
    elif systemctl is-active --quiet ssh.socket 2>/dev/null; then
        warning "Socket activation is active. Editor refuses to proceed."
    else
        success "Config appears eligible for a limited editor (still not enabled for writes)."
    fi
    info "No changes made."
    pause_menu
}

ssh_hardening_profile_preview() {
    show_header
    printf '%b' "${CYAN}SSH HARDENING PROFILE — PREVIEW ONLY${NC}\\n\\n"
    local config="/etc/ssh/sshd_config" effective root_value pass_value pub_value tries grace choice
    if [[ ! -f "$config" ]] || ! command -v sshd >/dev/null 2>&1; then
        error "sshd_config or sshd is missing."
        pause_menu; return
    fi
    if ! sshd -t 2>/dev/null; then
        error "Current config is invalid. No changes will be made."
        pause_menu; return
    fi
    if grep -Eq '^[[:space:]]*(Include|Match)[[:space:]]+' "$config" || { [[ -d /etc/ssh/sshd_config.d ]] && compgen -G '/etc/ssh/sshd_config.d/*.conf' >/dev/null; }; then
        warning "Complex Include/Match/drop-in config detected. Preview only; editor will not write."
    fi
    effective=$(sshd -T 2>/dev/null) || { error "Unable to obtain effective SSH config."; pause_menu; return; }
    root_value=$(awk '$1=="permitrootlogin"{print $2}' <<< "$effective" | tail -n1)
    pass_value=$(awk '$1=="passwordauthentication"{print $2}' <<< "$effective" | tail -n1)
    pub_value=$(awk '$1=="pubkeyauthentication"{print $2}' <<< "$effective" | tail -n1)
    tries=$(awk '$1=="maxauthtries"{print $2}' <<< "$effective" | tail -n1)
    grace=$(awk '$1=="logingracetime"{print $2}' <<< "$effective" | tail -n1)
    printf "Current effective settings:\\n PermitRootLogin: %s\\n PasswordAuthentication: %s\\n PubkeyAuthentication: %s\\n MaxAuthTries: %s\\n LoginGraceTime: %s\\n\\n" "$root_value" "$pass_value" "$pub_value" "$tries" "$grace"
    printf "Choose a preview profile (nothing will be written):\\n"
    printf "1. Recommended: RootLogin no, PasswordAuthentication no, PubkeyAuthentication yes, MaxAuthTries 3, LoginGraceTime 30\\n"
    printf "2. Conservative: RootLogin prohibit-password, PasswordAuthentication yes, PubkeyAuthentication yes, MaxAuthTries 3, LoginGraceTime 30\\n"
    printf "0. Cancel\\n"
    read -r -p "Choice: " choice || { pause_menu; return; }
    case "$choice" in
        1) root_value=no; pass_value=no; pub_value=yes; tries=3; grace=30 ;;
        2) root_value=prohibit-password; pass_value=yes; pub_value=yes; tries=3; grace=30 ;;
        0) return ;;
        *) warning "Invalid choice."; pause_menu; return ;;
    esac
    printf "\\nProposed values (preview):\\n PermitRootLogin %s\\n PasswordAuthentication %s\\n PubkeyAuthentication %s\\n MaxAuthTries %s\\n LoginGraceTime %s\\n\\n" "$root_value" "$pass_value" "$pub_value" "$tries" "$grace"
    warning "Preview only: no file edits, service reload, or firewall changes were made."
    log_action "SSH hardening profile preview selected: $choice (no modifications)"
    pause_menu
}


ssh_configuration_menu() {
    local choice
    while true; do
        show_header
        printf '%b' "${CYAN}SSH MANAGEMENT${NC}\n\n"
        printf "1. Full SSH security audit (read-only)\n"
        printf "2. Show effective SSH settings\n"
        printf "3. Inspect user authorized_keys (root included)\n"
        printf "4. Inspect server Host Keys\n"
        printf "5. Editor preflight (read-only)\n"
        printf "6. Interactive SSH configuration editor\n"
        printf "7. Create SSH configuration backup\n\n"
        separator
        printf "0. Back\n\n"
        read -r -p 'Select an option: ' choice || return
        case "$choice" in
            1) ssh_audit_screen ;;
            2) ssh_show_effective_config ;;
            3) ssh_keys_audit_screen ;;
            4) ssh_hostkeys_screen ;;
            5) ssh_editor_safe_mode ;;
            6) ssh_editor_interactive ;;
            7) ssh_backup_configs ;;
            0) return ;;
            *) warning "Invalid selection."; sleep 1 ;;
        esac
    done
}

audit_firewall() {
    if ! command -v ufw >/dev/null 2>&1; then audit_add WARN "UFW firewall" "Not installed"; return; fi
    local status
    status=$(ufw status 2>/dev/null | head -n1)
    if [[ "$status" == "Status: active" ]]; then
        audit_add OK "UFW firewall" "Active"
        local rules
        rules=$(ufw status 2>/dev/null | sed -n '2,8p' | paste -sd '; ' -)
        audit_add INFO "Firewall rules (sample)" "${rules:-No rules shown}"
    else
        audit_add WARN "UFW firewall" "${status:-Status unavailable}"
    fi
}

audit_fail2ban() {
    if ! command -v fail2ban-client >/dev/null 2>&1; then audit_add WARN "Fail2Ban" "Not installed"; return; fi
    if ! systemctl is-active --quiet fail2ban; then audit_add WARN "Fail2Ban service" "Installed but inactive"; return; fi
    audit_add OK "Fail2Ban service" "Active"
    local jails
    if jails=$(fail2ban-client status 2>/dev/null); then
        jails=$(sed -n 's/.*Jail list:[[:space:]]*//p' <<< "$jails" | tr -d ' ')
        if [[ -n "$jails" ]]; then
            audit_add OK "Fail2Ban jails" "$jails"
        else
            audit_add WARN "Fail2Ban jails" "No jails listed"
        fi
    else
        audit_add WARN "Fail2Ban status" "Could not read jail status"
    fi
}

audit_swap() {
    local total
    total=$(awk '/SwapTotal:/ {print $2}' /proc/meminfo)
    if (( ${total:-0} > 0 )) && swapon --show --noheadings 2>/dev/null | grep -q .; then
        audit_add OK "Swap" "Active; total configured: ${total} KiB"
    else
        audit_add WARN "Swap" "No active swap detected"
    fi
}

audit_updates() {
    if command -v apt-get >/dev/null 2>&1; then
        if [[ -f /var/lib/apt/lists/lock ]]; then audit_add INFO "Package updates" "APT metadata present; update check not run (read-only audit)" 
        else audit_add INFO "Package updates" "APT detected; audit does not refresh package lists"; fi
    else
        audit_add INFO "Package updates" "APT not detected; skipped"
    fi
    if dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q 'install ok installed'; then
        audit_add OK "Automatic security updates" "unattended-upgrades installed"
    else
        audit_add WARN "Automatic security updates" "unattended-upgrades not installed"
    fi
}

audit_sysctl() {
    local key value
    for key in net.ipv4.ip_forward net.ipv4.conf.all.accept_redirects net.ipv4.conf.all.send_redirects net.ipv4.conf.all.rp_filter; do
        if value=$(sysctl -n "$key" 2>/dev/null); then
            audit_add INFO "Sysctl: $key" "$value (value reported; suitability depends on use)"
        else
            audit_add WARN "Sysctl: $key" "Unable to read"
        fi
    done
}

audit_basic() {
    show_header
    printf '%b' "${CYAN}READ-ONLY SYSTEM AUDIT${NC}\\n\\n"
    audit_reset
    audit_add INFO "OS" "${OS_NAME} ${OS_VERSION} (${OS_ID})"
    audit_ssh
    audit_ssh_host_keys
    audit_firewall
    audit_fail2ban
    audit_swap
    audit_updates
    audit_sysctl
    audit_print
    log_action "Audit completed: ok=$AUDIT_OK warn=$AUDIT_WARN fail=$AUDIT_FAIL info=$AUDIT_INFO"
    pause_menu
}

# Feature modules are placeholders until individually designed and implemented.
# Selecting one currently makes no system changes.
module_placeholder() {
    local module_name=$1
    show_header
    info "Module '${module_name}' is not implemented yet. No changes were made."
    log_action "Placeholder selected: ${module_name}"
    pause_menu
}

main_menu() {
    local choice
    while true; do
        show_header
        printf '%b' "\033[1;37mSERVER CONFIGURATION${NC}\n\n"
        printf " 1. System updates\n"
        printf " 2. SSH configuration\n"
        printf " 3. UFW Firewall\n"
        printf " 4. Fail2Ban\n"
        printf " 5. Sysctl hardening\n"
        printf " 6. Swap\n"
        printf " 7. Utilities\n"
        printf " 8. Security auto-updates\n"
        printf " 9. Additional security settings\n\n"
        separator
        printf "10. System audit (read-only)\n"
        printf "11. Apply all recommended settings\n"
        printf "12. Configuration backups\n"
        printf "13. Restore configuration\n\n"
        printf " 0. Exit\n\n"
        read -r -p 'Select an option: ' choice || exit 0
        case "$choice" in
            1) module_placeholder 'System updates' ;;
            2) ssh_configuration_menu ;;
            3) module_placeholder 'UFW Firewall' ;;
            4) module_placeholder 'Fail2Ban' ;;
            5) module_placeholder 'Sysctl' ;;
            6) module_placeholder 'Swap' ;;
            7) module_placeholder 'Utilities' ;;
            8) module_placeholder 'Security auto-updates' ;;
            9) module_placeholder 'Additional security' ;;
            10) audit_basic ;;
            11) module_placeholder 'Apply all' ;;
            12) module_placeholder 'Backup' ;;
            13) module_placeholder 'Restore' ;;
            0) log_action 'Exited'; printf '\n'; success 'Exiting.'; exit 0 ;;
            *) warning 'Invalid selection.'; sleep 1 ;;
        esac
    done
}

# Source-safe guard: tests can load functions without starting the interactive program.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    trap 'on_error $LINENO' ERR
    trap on_interrupt INT TERM
    check_root
    check_os
    initialize
    main_menu
fi
\t' read -r record_type file <<< "$record"
        [[ "$record_type" == FILE ]] || continue
        [[ -f "$file" && ! -L "$file" ]] || return 1
        metadata=$(stat -c '%a:%u:%g:%s:%Y:%Z' -- "$file") || return 1
        digest=$(sha256sum -- "$file" | awk '{print $1}') || return 1
        payload+="$file"# 1) lock the target, 2) stage beside it, 3) validate the candidate,
# 4) create a persistent metadata-preserving backup, 5) recheck the source,
# 6) atomically rename the validated candidate over the source.
# The validator receives the candidate path as its only argument.
# Validate a staged candidate with the real OpenSSH daemon parser.
# Optional second argument allows tests to supply an explicit sshd binary.
ssh_config_validate_openssh_candidate() {
    local candidate="$1" sshd_bin="${2:-sshd}"

    [[ -f "$candidate" && ! -L "$candidate" ]] || return 1
    command -v "$sshd_bin" >/dev/null 2>&1 || [[ -x "$sshd_bin" ]] || return 1
    "$sshd_bin" -t -f "$candidate"
}

ssh_config_validate_openssh_setting() {
    local candidate="$1" directive="$2" expected="$3" sshd_bin="${4:-sshd}" connection_spec="${5:-}" effective actual expected_lc

    [[ -f "$candidate" && ! -L "$candidate" ]] || return 1
    [[ "$directive" =~ ^[A-Za-z][A-Za-z0-9]*$ ]] || return 1
    [[ "$expected" =~ ^[A-Za-z0-9._@:/,-]+$ ]] || return 1
    command -v "$sshd_bin" >/dev/null 2>&1 || [[ -x "$sshd_bin" ]] || return 1

    "$sshd_bin" -t -f "$candidate" || return 1
    if [[ -n "$connection_spec" ]]; then
        effective=$("$sshd_bin" -T -f "$candidate" -C "$connection_spec") || return 1
    else
        effective=$("$sshd_bin" -T -f "$candidate") || return 1
    fi

    actual=$(awk -v key="$directive" 'tolower($1) == tolower(key) { $1=""; sub(/^[[:space:]]+/, ""); print; found=1; exit } END { if (!found) exit 1 }' <<< "$effective") || return 1
    expected_lc=$(printf "%s" "$expected" | tr "[:upper:]" "[:lower:]")
    [[ "$(printf "%s" "$actual" | tr "[:upper:]" "[:lower:]")" == "$expected_lc" ]]
}

# Refuse risky SSH changes unless the required access and network safeguards are confirmed.
ssh_config_editor_safety_guard() {
    local candidate="$1" directive="$2" expected="$3" key_confirmed="${4:-no}" admin_confirmed="${5:-no}" firewall_confirmed="${6:-no}" sshd_bin="${7:-sshd}" admin_user="${8:-}"
    local effective pubkey current_port new_port ufw_status socket_state admin_uid admin_groups

    ssh_config_validate_openssh_candidate "$candidate" "$sshd_bin" || return 1
    effective=$("$sshd_bin" -T -f "$candidate") || return 1

    case "${directive,,}:${expected,,}" in
        passwordauthentication:no)
            [[ "$key_confirmed" == yes ]] || return 1
            pubkey=$(awk '$1 == "pubkeyauthentication" { print $2; exit }' <<< "$effective")
            [[ "${pubkey,,}" == yes ]] || return 1
            ;;
        permitrootlogin:no)
            [[ "$admin_confirmed" == yes && -n "$admin_user" ]] || return 1
            admin_uid=$(id -u -- "$admin_user" 2>/dev/null) || return 1
            [[ "$admin_uid" =~ ^[0-9]+$ && "$admin_uid" != 0 ]] || return 1
            admin_groups=$(id -nG -- "$admin_user" 2>/dev/null) || return 1
            grep -Eq "(^|[[:space:]])(sudo|wheel)([[:space:]]|$)" <<< "$admin_groups" || return 1
            ;;
        port:*)
            [[ "$expected" =~ ^[0-9]{1,5}$ ]] || return 1
            new_port=$((10#$expected))
            (( new_port >= 1 && new_port <= 65535 )) || return 1
            current_port=$("$sshd_bin" -T 2>/dev/null | awk '$1 == "port" { print $2; exit }') || current_port=""
            if [[ "$current_port" != "$expected" ]]; then
                command -v systemctl >/dev/null 2>&1 || return 1
                socket_state=$(systemctl show -p ActiveState --value ssh.socket 2>/dev/null) || return 1
                case "$socket_state" in
                    inactive) ;;
                    active) return 1 ;;
                    *) return 1 ;;
                esac
                if command -v ufw >/dev/null 2>&1; then
                    ufw_status=$(ufw status 2>/dev/null | head -n1) || return 1
                    if [[ "$ufw_status" =~ ^Status:[[:space:]]*active$ ]]; then
                        ufw status 2>/dev/null | awk -v port="$expected" 'tolower($1) == port "/tcp" || tolower($1) == port { found=1 } END { exit !found }' || return 1
                    elif [[ "$ufw_status" =~ ^Status:[[:space:]]*inactive$ ]]; then
                        [[ "$firewall_confirmed" == yes ]] || return 1
                    else
                        return 1
                    fi
                else
                    [[ "$firewall_confirmed" == yes ]] || return 1
                fi
            fi
            ;;
    esac

    ssh_config_validate_openssh_setting "$candidate" "$directive" "$expected" "$sshd_bin"
}

ssh_config_editor_transaction() {
    local config="$1" key="$2" value="$3" validator="$4" expected_before="${5:-}"
    local candidate="" backup="" lock_file="" before="" after="" dir
    local lock_fd

    [[ -f "$config" && ! -L "$config" ]] || return 1
    [[ -n "$validator" ]] || return 1
    command -v "$validator" >/dev/null 2>&1 || declare -F "$validator" >/dev/null 2>&1 || return 1
    command -v flock >/dev/null 2>&1 || return 1

    # Resolve relative paths and symlinked parent components once; the final file
    # itself must remain a regular, non-symlink file.
    config=$(realpath -e -- "$config") || return 1
    [[ -f "$config" && ! -L "$config" ]] || return 1
    dir=$(dirname -- "$config")
    [[ -d "$dir" && -w "$dir" ]] || return 1
    [[ "$(stat -c '%h' -- "$config" 2>/dev/null)" == 1 ]] || return 1

    lock_file="${config}.lock"
    exec {lock_fd}>"$lock_file" || return 1
    if ! flock -n "$lock_fd"; then
        exec {lock_fd}>&-
        return 1
    fi

    before=$(_ssh_config_file_fingerprint "$config") || {
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }
    if [[ -n "$expected_before" && "$before" != "$expected_before" ]]; then
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi
    candidate=$(ssh_config_editor_stage "$config" "$key" "$value") || {
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }

    if ! "$validator" "$candidate"; then
        rm -f -- "$candidate"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    after=$(_ssh_config_file_fingerprint "$config") || after=""
    if [[ "$before" != "$after" ]]; then
        rm -f -- "$candidate"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    backup=$(mktemp "${config}.backup.XXXXXX") || {
        rm -f -- "$candidate"
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }
    if ! cp -a -- "$config" "$backup"; then
        rm -f -- "$candidate" "$backup"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    # Detect modifications that happened while the backup was being created.
    after=$(_ssh_config_file_fingerprint "$config") || after=""
    if [[ "$before" != "$after" ]]; then
        rm -f -- "$candidate" "$backup"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    if ! mv -fT -- "$candidate" "$config"; then
        rm -f -- "$candidate" "$backup"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    SSH_CONFIG_LAST_BACKUP="$backup"
    flock -u "$lock_fd"
    exec {lock_fd}>&-
    printf 'SSH configuration backup: %s\n' "$backup" >&2
    return 0
}


ssh_config_editor_pending_validator() {
    ssh_config_editor_safety_guard "$1" "$SSH_EDITOR_PENDING_DIRECTIVE" "$SSH_EDITOR_PENDING_VALUE" \
        "$SSH_EDITOR_KEY_CONFIRMED" "$SSH_EDITOR_ADMIN_CONFIRMED" \
        "$SSH_EDITOR_FIREWALL_CONFIRMED" "$SSH_EDITOR_SSHD_BIN" "$SSH_EDITOR_ADMIN_USER"
}

ssh_config_editor_restore_backup() {
    local config="$1" backup="$2" tmp
    [[ -f "$backup" && ! -L "$backup" && -f "$config" && ! -L "$config" ]] || return 1
    tmp=$(mktemp "${config}.rollback.XXXXXX") || return 1
    if ! cp -a -- "$backup" "$tmp" || ! mv -fT -- "$tmp" "$config"; then
        rm -f -- "$tmp"; return 1
    fi
    sshd -t -f "$config"
}

ssh_editor_interactive() {
    show_header
    printf '%b' "${CYAN}INTERACTIVE SSH CONFIGURATION EDITOR${NC}\n\n"
    local config="/etc/ssh/sshd_config" dropins="/etc/ssh/sshd_config.d"
    local effective directive value current choice candidate before answer
    local key_ok=no admin_ok=no firewall_ok=no admin_user=""
    local socket_state service_name="" rollback_ok=yes diff_status backup

    if (( EUID != 0 )); then error "Run as root to edit SSH configuration."; pause_menu; return; fi
    if ! command -v sshd >/dev/null 2>&1 || ! command -v systemctl >/dev/null 2>&1; then
        error "sshd and systemctl are required."; pause_menu; return
    fi
    if ! ssh_config_editor_supported "$config" "$dropins"; then
        warning "Include, Match, or drop-in files detected. This editor supports only a simple global configuration."
        info "No changes made; complex layouts remain read-only."; pause_menu; return
    fi
    if ! sshd -t -f "$config"; then error "Current SSH configuration is invalid."; pause_menu; return; fi
    socket_state=$(systemctl show -p ActiveState --value ssh.socket 2>/dev/null) || socket_state=""
    if [[ "$socket_state" != inactive ]]; then
        warning "ssh.socket is active or its state is unknown (${socket_state:-unknown}); editing is blocked."
        pause_menu; return
    fi
    effective=$(sshd -T -f "$config" 2>/dev/null) || { error "Cannot read effective SSH settings."; pause_menu; return; }
    printf "Current effective settings:\n"
    for directive in PermitRootLogin PasswordAuthentication PubkeyAuthentication MaxAuthTries LoginGraceTime Port; do
        current=$(awk -v key="${directive,,}" 'tolower($1)==key {print $2; exit}' <<< "$effective")
        printf "  %-24s %s\n" "$directive" "${current:-unknown}"
    done
    printf "\n1 PermitRootLogin (no/prohibit-password)\n2 PasswordAuthentication (yes/no)\n3 PubkeyAuthentication (yes only)\n4 MaxAuthTries (3/4/5)\n5 LoginGraceTime (30/60)\n6 Port (1-65535)\n0 Cancel\n"
    read -r -p "Choice: " choice || { pause_menu; return; }
    case "$choice" in
        1) directive=PermitRootLogin; read -r -p "Value: " value || return; [[ "$value" == no || "$value" == prohibit-password ]] || { warning "Invalid value."; pause_menu; return; } ;;
        2) directive=PasswordAuthentication; read -r -p "Value (yes/no): " value || return; [[ "$value" == yes || "$value" == no ]] || { warning "Invalid value."; pause_menu; return; } ;;
        3) directive=PubkeyAuthentication; value=yes ;;
        4) directive=MaxAuthTries; read -r -p "Value (3/4/5): " value || return; [[ "$value" == 3 || "$value" == 4 || "$value" == 5 ]] || { warning "Invalid value."; pause_menu; return; } ;;
        5) directive=LoginGraceTime; read -r -p "Seconds (30/60): " value || return; [[ "$value" == 30 || "$value" == 60 ]] || { warning "Invalid value."; pause_menu; return; } ;;
        6)
            directive=Port
            read -r -p "TCP port: " value || return
            if [[ ! "$value" =~ ^[0-9]{1,5}$ ]] || (( 10#$value < 1 || 10#$value > 65535 )); then
                warning "Invalid port."; pause_menu; return
            fi
            value=$((10#$value))
            ;;
        0) return ;;
        *) warning "Invalid selection."; pause_menu; return ;;
    esac
    case "${directive,,}:${value,,}" in
        passwordauthentication:no)
            read -r -p "Verified key login in a separate session? Type YES: " answer || return
            [[ "$answer" == YES ]] || { warning "Not confirmed."; pause_menu; return; }; key_ok=yes ;;
        permitrootlogin:no)
            read -r -p "Existing sudo/wheel administrator username: " admin_user || return
            [[ -n "$admin_user" ]] || { warning "Username required."; pause_menu; return; }
            read -r -p "Confirmed this account can administer the server? Type YES: " answer || return
            [[ "$answer" == YES ]] || { warning "Not confirmed."; pause_menu; return; }; admin_ok=yes ;;
        port:*)
            read -r -p "Confirmed target TCP port is allowed by firewall policy? Type YES: " answer || return
            [[ "$answer" == YES ]] || { warning "Not confirmed."; pause_menu; return; }; firewall_ok=yes ;;
    esac

    before=$(_ssh_config_file_fingerprint "$config") || { error "Cannot fingerprint configuration."; pause_menu; return; }
    candidate=$(ssh_config_editor_stage "$config" "$directive" "$value") || { error "Cannot stage change."; pause_menu; return; }
    SSH_EDITOR_PENDING_DIRECTIVE="$directive"
    SSH_EDITOR_PENDING_VALUE="$value"
    SSH_EDITOR_KEY_CONFIRMED="$key_ok"
    SSH_EDITOR_ADMIN_CONFIRMED="$admin_ok"
    SSH_EDITOR_FIREWALL_CONFIRMED="$firewall_ok"
    SSH_EDITOR_SSHD_BIN=sshd
    SSH_EDITOR_ADMIN_USER="$admin_user"
    if ! ssh_config_editor_pending_validator "$candidate"; then
        rm -f -- "$candidate"
        error "Safety or effective-value validation failed; no changes made."; pause_menu; return
    fi
    printf "\nProposed change:\n"
    if diff -u -- "$config" "$candidate"; then :; else
        diff_status=$?
        if (( diff_status > 1 )); then rm -f -- "$candidate"; error "Diff failed."; pause_menu; return; fi
    fi
    rm -f -- "$candidate"
    read -r -p "Type APPLY to back up, commit, and reload SSH: " answer || return
    if [[ "$answer" != APPLY ]]; then info "Cancelled; no changes made."; pause_menu; return; fi
    if [[ "$(_ssh_config_file_fingerprint "$config")" != "$before" ]]; then
        error "Configuration changed after preview; reopen the editor."; pause_menu; return
    fi
    SSH_CONFIG_LAST_BACKUP=""
    if ! ssh_config_editor_transaction "$config" "$directive" "$value" ssh_config_editor_pending_validator "$before"; then
        error "Transaction failed; no change was committed."; pause_menu; return
    fi
    backup="$SSH_CONFIG_LAST_BACKUP"
    if ! sshd -t -f "$config"; then rollback_ok=no; fi
    if [[ "$rollback_ok" == yes ]]; then
        if systemctl show -p LoadState --value ssh.service 2>/dev/null | grep -qx loaded; then service_name=ssh
        elif systemctl show -p LoadState --value sshd.service 2>/dev/null | grep -qx loaded; then service_name=sshd
        else service_name=""; fi
        if [[ -z "$service_name" ]] || ! systemctl reload "$service_name"; then rollback_ok=no; fi
    fi
    if [[ "$rollback_ok" != yes ]]; then
        error "Post-apply validation or reload failed; rolling back."
        if ssh_config_editor_restore_backup "$config" "$backup"; then
            if [[ -n "$service_name" ]]; then systemctl reload "$service_name" || warning "File restored but reload failed; inspect SSH service."; fi
            warning "Original file restored from $backup"
        else
            error "CRITICAL: rollback failed. Restore manually from $backup"
        fi
        pause_menu; return
    fi
    success "SSH setting applied and service reloaded."
    info "Backup: $backup"
    log_action "SSH directive changed: $directive=$value; backup=$backup"
    pause_menu
}

ssh_editor_safe_mode() {
    show_header
    printf '%b' "${CYAN}SSH EDITOR PREFLIGHT (READ-ONLY)${NC}\\n\\n"
    local config="/etc/ssh/sshd_config"
    if [[ ! -f "$config" ]]; then error "Missing $config"; pause_menu; return; fi
    if ! sshd -t 2>/dev/null; then
        error "Current SSH configuration is invalid; fix it before editing."
        pause_menu; return
    fi
    if ! ssh_config_editor_supported "$config" "/etc/ssh/sshd_config.d"; then
        warning "Include/Match/drop-in configuration detected. Editor refuses this layout."
    elif systemctl is-active --quiet ssh.socket 2>/dev/null; then
        warning "Socket activation is active. Editor refuses to proceed."
    else
        success "Config appears eligible for a limited editor (still not enabled for writes)."
    fi
    info "No changes made."
    pause_menu
}

ssh_hardening_profile_preview() {
    show_header
    printf '%b' "${CYAN}SSH HARDENING PROFILE — PREVIEW ONLY${NC}\\n\\n"
    local config="/etc/ssh/sshd_config" effective root_value pass_value pub_value tries grace choice
    if [[ ! -f "$config" ]] || ! command -v sshd >/dev/null 2>&1; then
        error "sshd_config or sshd is missing."
        pause_menu; return
    fi
    if ! sshd -t 2>/dev/null; then
        error "Current config is invalid. No changes will be made."
        pause_menu; return
    fi
    if grep -Eq '^[[:space:]]*(Include|Match)[[:space:]]+' "$config" || { [[ -d /etc/ssh/sshd_config.d ]] && compgen -G '/etc/ssh/sshd_config.d/*.conf' >/dev/null; }; then
        warning "Complex Include/Match/drop-in config detected. Preview only; editor will not write."
    fi
    effective=$(sshd -T 2>/dev/null) || { error "Unable to obtain effective SSH config."; pause_menu; return; }
    root_value=$(awk '$1=="permitrootlogin"{print $2}' <<< "$effective" | tail -n1)
    pass_value=$(awk '$1=="passwordauthentication"{print $2}' <<< "$effective" | tail -n1)
    pub_value=$(awk '$1=="pubkeyauthentication"{print $2}' <<< "$effective" | tail -n1)
    tries=$(awk '$1=="maxauthtries"{print $2}' <<< "$effective" | tail -n1)
    grace=$(awk '$1=="logingracetime"{print $2}' <<< "$effective" | tail -n1)
    printf "Current effective settings:\\n PermitRootLogin: %s\\n PasswordAuthentication: %s\\n PubkeyAuthentication: %s\\n MaxAuthTries: %s\\n LoginGraceTime: %s\\n\\n" "$root_value" "$pass_value" "$pub_value" "$tries" "$grace"
    printf "Choose a preview profile (nothing will be written):\\n"
    printf "1. Recommended: RootLogin no, PasswordAuthentication no, PubkeyAuthentication yes, MaxAuthTries 3, LoginGraceTime 30\\n"
    printf "2. Conservative: RootLogin prohibit-password, PasswordAuthentication yes, PubkeyAuthentication yes, MaxAuthTries 3, LoginGraceTime 30\\n"
    printf "0. Cancel\\n"
    read -r -p "Choice: " choice || { pause_menu; return; }
    case "$choice" in
        1) root_value=no; pass_value=no; pub_value=yes; tries=3; grace=30 ;;
        2) root_value=prohibit-password; pass_value=yes; pub_value=yes; tries=3; grace=30 ;;
        0) return ;;
        *) warning "Invalid choice."; pause_menu; return ;;
    esac
    printf "\\nProposed values (preview):\\n PermitRootLogin %s\\n PasswordAuthentication %s\\n PubkeyAuthentication %s\\n MaxAuthTries %s\\n LoginGraceTime %s\\n\\n" "$root_value" "$pass_value" "$pub_value" "$tries" "$grace"
    warning "Preview only: no file edits, service reload, or firewall changes were made."
    log_action "SSH hardening profile preview selected: $choice (no modifications)"
    pause_menu
}


ssh_configuration_menu() {
    local choice
    while true; do
        show_header
        printf '%b' "${CYAN}SSH MANAGEMENT${NC}\n\n"
        printf "1. Full SSH security audit (read-only)\n"
        printf "2. Show effective SSH settings\n"
        printf "3. Inspect user authorized_keys (root included)\n"
        printf "4. Inspect server Host Keys\n"
        printf "5. Editor preflight (read-only)\n"
        printf "6. Interactive SSH configuration editor\n"
        printf "7. Create SSH configuration backup\n\n"
        separator
        printf "0. Back\n\n"
        read -r -p 'Select an option: ' choice || return
        case "$choice" in
            1) ssh_audit_screen ;;
            2) ssh_show_effective_config ;;
            3) ssh_keys_audit_screen ;;
            4) ssh_hostkeys_screen ;;
            5) ssh_editor_safe_mode ;;
            6) ssh_editor_interactive ;;
            7) ssh_backup_configs ;;
            0) return ;;
            *) warning "Invalid selection."; sleep 1 ;;
        esac
    done
}

audit_firewall() {
    if ! command -v ufw >/dev/null 2>&1; then audit_add WARN "UFW firewall" "Not installed"; return; fi
    local status
    status=$(ufw status 2>/dev/null | head -n1)
    if [[ "$status" == "Status: active" ]]; then
        audit_add OK "UFW firewall" "Active"
        local rules
        rules=$(ufw status 2>/dev/null | sed -n '2,8p' | paste -sd '; ' -)
        audit_add INFO "Firewall rules (sample)" "${rules:-No rules shown}"
    else
        audit_add WARN "UFW firewall" "${status:-Status unavailable}"
    fi
}

audit_fail2ban() {
    if ! command -v fail2ban-client >/dev/null 2>&1; then audit_add WARN "Fail2Ban" "Not installed"; return; fi
    if ! systemctl is-active --quiet fail2ban; then audit_add WARN "Fail2Ban service" "Installed but inactive"; return; fi
    audit_add OK "Fail2Ban service" "Active"
    local jails
    if jails=$(fail2ban-client status 2>/dev/null); then
        jails=$(sed -n 's/.*Jail list:[[:space:]]*//p' <<< "$jails" | tr -d ' ')
        if [[ -n "$jails" ]]; then
            audit_add OK "Fail2Ban jails" "$jails"
        else
            audit_add WARN "Fail2Ban jails" "No jails listed"
        fi
    else
        audit_add WARN "Fail2Ban status" "Could not read jail status"
    fi
}

audit_swap() {
    local total
    total=$(awk '/SwapTotal:/ {print $2}' /proc/meminfo)
    if (( ${total:-0} > 0 )) && swapon --show --noheadings 2>/dev/null | grep -q .; then
        audit_add OK "Swap" "Active; total configured: ${total} KiB"
    else
        audit_add WARN "Swap" "No active swap detected"
    fi
}

audit_updates() {
    if command -v apt-get >/dev/null 2>&1; then
        if [[ -f /var/lib/apt/lists/lock ]]; then audit_add INFO "Package updates" "APT metadata present; update check not run (read-only audit)" 
        else audit_add INFO "Package updates" "APT detected; audit does not refresh package lists"; fi
    else
        audit_add INFO "Package updates" "APT not detected; skipped"
    fi
    if dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q 'install ok installed'; then
        audit_add OK "Automatic security updates" "unattended-upgrades installed"
    else
        audit_add WARN "Automatic security updates" "unattended-upgrades not installed"
    fi
}

audit_sysctl() {
    local key value
    for key in net.ipv4.ip_forward net.ipv4.conf.all.accept_redirects net.ipv4.conf.all.send_redirects net.ipv4.conf.all.rp_filter; do
        if value=$(sysctl -n "$key" 2>/dev/null); then
            audit_add INFO "Sysctl: $key" "$value (value reported; suitability depends on use)"
        else
            audit_add WARN "Sysctl: $key" "Unable to read"
        fi
    done
}

audit_basic() {
    show_header
    printf '%b' "${CYAN}READ-ONLY SYSTEM AUDIT${NC}\\n\\n"
    audit_reset
    audit_add INFO "OS" "${OS_NAME} ${OS_VERSION} (${OS_ID})"
    audit_ssh
    audit_ssh_host_keys
    audit_firewall
    audit_fail2ban
    audit_swap
    audit_updates
    audit_sysctl
    audit_print
    log_action "Audit completed: ok=$AUDIT_OK warn=$AUDIT_WARN fail=$AUDIT_FAIL info=$AUDIT_INFO"
    pause_menu
}

# Feature modules are placeholders until individually designed and implemented.
# Selecting one currently makes no system changes.
module_placeholder() {
    local module_name=$1
    show_header
    info "Module '${module_name}' is not implemented yet. No changes were made."
    log_action "Placeholder selected: ${module_name}"
    pause_menu
}

main_menu() {
    local choice
    while true; do
        show_header
        printf '%b' "\033[1;37mSERVER CONFIGURATION${NC}\n\n"
        printf " 1. System updates\n"
        printf " 2. SSH configuration\n"
        printf " 3. UFW Firewall\n"
        printf " 4. Fail2Ban\n"
        printf " 5. Sysctl hardening\n"
        printf " 6. Swap\n"
        printf " 7. Utilities\n"
        printf " 8. Security auto-updates\n"
        printf " 9. Additional security settings\n\n"
        separator
        printf "10. System audit (read-only)\n"
        printf "11. Apply all recommended settings\n"
        printf "12. Configuration backups\n"
        printf "13. Restore configuration\n\n"
        printf " 0. Exit\n\n"
        read -r -p 'Select an option: ' choice || exit 0
        case "$choice" in
            1) module_placeholder 'System updates' ;;
            2) ssh_configuration_menu ;;
            3) module_placeholder 'UFW Firewall' ;;
            4) module_placeholder 'Fail2Ban' ;;
            5) module_placeholder 'Sysctl' ;;
            6) module_placeholder 'Swap' ;;
            7) module_placeholder 'Utilities' ;;
            8) module_placeholder 'Security auto-updates' ;;
            9) module_placeholder 'Additional security' ;;
            10) audit_basic ;;
            11) module_placeholder 'Apply all' ;;
            12) module_placeholder 'Backup' ;;
            13) module_placeholder 'Restore' ;;
            0) log_action 'Exited'; printf '\n'; success 'Exiting.'; exit 0 ;;
            *) warning 'Invalid selection.'; sleep 1 ;;
        esac
    done
}

# Source-safe guard: tests can load functions without starting the interactive program.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    trap 'on_error $LINENO' ERR
    trap on_interrupt INT TERM
    check_root
    check_os
    initialize
    main_menu
fi
\t' read -r record_type _ <<< "$record"
        [[ "$record_type" != MATCH ]] || return 1
    done
    return 0
}

# Rewrite exactly one active directive in a supplied file, or append it if absent.
# This helper is intentionally path-parameterized so it can be unit-tested in temp dirs.
# Callers must backup the real file and validate the resulting sshd config before reload.
ssh_config_rewrite_directive() {
    local config="$1" key="$2" value="$3" temp count
    [[ -f "$config" && ! -L "$config" ]] || return 1
    [[ "$key" =~ ^[A-Za-z][A-Za-z0-9]*$ ]] || return 1
    [[ "$value" =~ ^[A-Za-z0-9-]+$ ]] || return 1
    count=$(grep -Eic "^[[:space:]]*${key}[[:space:]]+" "$config" || true)
    (( count <= 1 )) || return 2
    temp=$(mktemp "${config}.tmp.XXXXXX") || return 1
    if awk -v key="$key" -v val="$value" '
        BEGIN { found_directive=0 }
        /^[[:space:]]*#/ { print; next }
        {
            if (tolower($1) == tolower(key) && !found_directive) { print key " " val; found_directive=1; next }
            print
        }
        END { if (!found_directive) print key " " val }
    ' "$config" > "$temp" 2>"$temp.awk.err"; then
        rm -f "$temp.awk.err"
        # Preserve ownership, mode, ACLs, xattrs and security labels before replacement.
        if ! cp --attributes-only --preserve=all -- "$config" "$temp"; then
            rm -f -- "$temp" "$temp.awk.err"
            return 1
        fi
        if ! mv -fT -- "$temp" "$config"; then
            rm -f -- "$temp"
            return 1
        fi
        return 0
    fi
    if [[ -s "$temp.awk.err" ]]; then
        cat "$temp.awk.err" >&2
    fi
    rm -f "$temp" "$temp.awk.err"
    return 1
}

# Transaction wrapper for SSH directive edits. A caller-supplied validator (function or command)
# must validate the candidate configuration. On validation failure, restore the exact prior file.
# Return a stable fingerprint for optimistic-concurrency checks.
_ssh_config_file_fingerprint() {
    local file="$1"
    stat -c '%d:%i:%s:%Y:%Z:%a:%u:%g' -- "$file" 2>/dev/null &&
        sha256sum -- "$file" | awk '{print $1}'
}

# Create an isolated candidate beside the source file; stdout contains its path.
# The source is never opened for writing by this helper.
ssh_config_editor_stage() {
    local config="$1" key="$2" value="$3" candidate

    [[ -f "$config" && ! -L "$config" ]] || return 1
    [[ "$key" =~ ^[A-Za-z][A-Za-z0-9]*$ ]] || return 1
    [[ "$value" =~ ^[A-Za-z0-9-]+$ ]] || return 1
    candidate=$(mktemp "${config}.candidate.XXXXXX") || return 1

    if ! cp -a -- "$config" "$candidate"; then
        rm -f -- "$candidate"
        return 1
    fi
    if ! ssh_config_rewrite_directive "$candidate" "$key" "$value"; then
        rm -f -- "$candidate"
        return 1
    fi
    printf '%s\n' "$candidate"
}

# Transactional SSH edit:
# 1) lock the target, 2) stage beside it, 3) validate the candidate,
# 4) create a persistent metadata-preserving backup, 5) recheck the source,
# 6) atomically rename the validated candidate over the source.
# The validator receives the candidate path as its only argument.
# Validate a staged candidate with the real OpenSSH daemon parser.
# Optional second argument allows tests to supply an explicit sshd binary.
ssh_config_validate_openssh_candidate() {
    local candidate="$1" sshd_bin="${2:-sshd}"

    [[ -f "$candidate" && ! -L "$candidate" ]] || return 1
    command -v "$sshd_bin" >/dev/null 2>&1 || [[ -x "$sshd_bin" ]] || return 1
    "$sshd_bin" -t -f "$candidate"
}

ssh_config_validate_openssh_setting() {
    local candidate="$1" directive="$2" expected="$3" sshd_bin="${4:-sshd}" connection_spec="${5:-}" effective actual expected_lc

    [[ -f "$candidate" && ! -L "$candidate" ]] || return 1
    [[ "$directive" =~ ^[A-Za-z][A-Za-z0-9]*$ ]] || return 1
    [[ "$expected" =~ ^[A-Za-z0-9._@:/,-]+$ ]] || return 1
    command -v "$sshd_bin" >/dev/null 2>&1 || [[ -x "$sshd_bin" ]] || return 1

    "$sshd_bin" -t -f "$candidate" || return 1
    if [[ -n "$connection_spec" ]]; then
        effective=$("$sshd_bin" -T -f "$candidate" -C "$connection_spec") || return 1
    else
        effective=$("$sshd_bin" -T -f "$candidate") || return 1
    fi

    actual=$(awk -v key="$directive" 'tolower($1) == tolower(key) { $1=""; sub(/^[[:space:]]+/, ""); print; found=1; exit } END { if (!found) exit 1 }' <<< "$effective") || return 1
    expected_lc=$(printf "%s" "$expected" | tr "[:upper:]" "[:lower:]")
    [[ "$(printf "%s" "$actual" | tr "[:upper:]" "[:lower:]")" == "$expected_lc" ]]
}

# Refuse risky SSH changes unless the required access and network safeguards are confirmed.
ssh_config_editor_safety_guard() {
    local candidate="$1" directive="$2" expected="$3" key_confirmed="${4:-no}" admin_confirmed="${5:-no}" firewall_confirmed="${6:-no}" sshd_bin="${7:-sshd}" admin_user="${8:-}"
    local effective pubkey current_port new_port ufw_status socket_state admin_uid admin_groups

    ssh_config_validate_openssh_candidate "$candidate" "$sshd_bin" || return 1
    effective=$("$sshd_bin" -T -f "$candidate") || return 1

    case "${directive,,}:${expected,,}" in
        passwordauthentication:no)
            [[ "$key_confirmed" == yes ]] || return 1
            pubkey=$(awk '$1 == "pubkeyauthentication" { print $2; exit }' <<< "$effective")
            [[ "${pubkey,,}" == yes ]] || return 1
            ;;
        permitrootlogin:no)
            [[ "$admin_confirmed" == yes && -n "$admin_user" ]] || return 1
            admin_uid=$(id -u -- "$admin_user" 2>/dev/null) || return 1
            [[ "$admin_uid" =~ ^[0-9]+$ && "$admin_uid" != 0 ]] || return 1
            admin_groups=$(id -nG -- "$admin_user" 2>/dev/null) || return 1
            grep -Eq "(^|[[:space:]])(sudo|wheel)([[:space:]]|$)" <<< "$admin_groups" || return 1
            ;;
        port:*)
            [[ "$expected" =~ ^[0-9]{1,5}$ ]] || return 1
            new_port=$((10#$expected))
            (( new_port >= 1 && new_port <= 65535 )) || return 1
            current_port=$("$sshd_bin" -T 2>/dev/null | awk '$1 == "port" { print $2; exit }') || current_port=""
            if [[ "$current_port" != "$expected" ]]; then
                command -v systemctl >/dev/null 2>&1 || return 1
                socket_state=$(systemctl show -p ActiveState --value ssh.socket 2>/dev/null) || return 1
                case "$socket_state" in
                    inactive) ;;
                    active) return 1 ;;
                    *) return 1 ;;
                esac
                if command -v ufw >/dev/null 2>&1; then
                    ufw_status=$(ufw status 2>/dev/null | head -n1) || return 1
                    if [[ "$ufw_status" =~ ^Status:[[:space:]]*active$ ]]; then
                        ufw status 2>/dev/null | awk -v port="$expected" 'tolower($1) == port "/tcp" || tolower($1) == port { found=1 } END { exit !found }' || return 1
                    elif [[ "$ufw_status" =~ ^Status:[[:space:]]*inactive$ ]]; then
                        [[ "$firewall_confirmed" == yes ]] || return 1
                    else
                        return 1
                    fi
                else
                    [[ "$firewall_confirmed" == yes ]] || return 1
                fi
            fi
            ;;
    esac

    ssh_config_validate_openssh_setting "$candidate" "$directive" "$expected" "$sshd_bin"
}

ssh_config_editor_transaction() {
    local config="$1" key="$2" value="$3" validator="$4" expected_before="${5:-}"
    local candidate="" backup="" lock_file="" before="" after="" dir
    local lock_fd

    [[ -f "$config" && ! -L "$config" ]] || return 1
    [[ -n "$validator" ]] || return 1
    command -v "$validator" >/dev/null 2>&1 || declare -F "$validator" >/dev/null 2>&1 || return 1
    command -v flock >/dev/null 2>&1 || return 1

    # Resolve relative paths and symlinked parent components once; the final file
    # itself must remain a regular, non-symlink file.
    config=$(realpath -e -- "$config") || return 1
    [[ -f "$config" && ! -L "$config" ]] || return 1
    dir=$(dirname -- "$config")
    [[ -d "$dir" && -w "$dir" ]] || return 1
    [[ "$(stat -c '%h' -- "$config" 2>/dev/null)" == 1 ]] || return 1

    lock_file="${config}.lock"
    exec {lock_fd}>"$lock_file" || return 1
    if ! flock -n "$lock_fd"; then
        exec {lock_fd}>&-
        return 1
    fi

    before=$(_ssh_config_file_fingerprint "$config") || {
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }
    if [[ -n "$expected_before" && "$before" != "$expected_before" ]]; then
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi
    candidate=$(ssh_config_editor_stage "$config" "$key" "$value") || {
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }

    if ! "$validator" "$candidate"; then
        rm -f -- "$candidate"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    after=$(_ssh_config_file_fingerprint "$config") || after=""
    if [[ "$before" != "$after" ]]; then
        rm -f -- "$candidate"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    backup=$(mktemp "${config}.backup.XXXXXX") || {
        rm -f -- "$candidate"
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }
    if ! cp -a -- "$config" "$backup"; then
        rm -f -- "$candidate" "$backup"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    # Detect modifications that happened while the backup was being created.
    after=$(_ssh_config_file_fingerprint "$config") || after=""
    if [[ "$before" != "$after" ]]; then
        rm -f -- "$candidate" "$backup"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    if ! mv -fT -- "$candidate" "$config"; then
        rm -f -- "$candidate" "$backup"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    SSH_CONFIG_LAST_BACKUP="$backup"
    flock -u "$lock_fd"
    exec {lock_fd}>&-
    printf 'SSH configuration backup: %s\n' "$backup" >&2
    return 0
}


ssh_config_editor_pending_validator() {
    ssh_config_editor_safety_guard "$1" "$SSH_EDITOR_PENDING_DIRECTIVE" "$SSH_EDITOR_PENDING_VALUE" \
        "$SSH_EDITOR_KEY_CONFIRMED" "$SSH_EDITOR_ADMIN_CONFIRMED" \
        "$SSH_EDITOR_FIREWALL_CONFIRMED" "$SSH_EDITOR_SSHD_BIN" "$SSH_EDITOR_ADMIN_USER"
}

ssh_config_editor_restore_backup() {
    local config="$1" backup="$2" tmp
    [[ -f "$backup" && ! -L "$backup" && -f "$config" && ! -L "$config" ]] || return 1
    tmp=$(mktemp "${config}.rollback.XXXXXX") || return 1
    if ! cp -a -- "$backup" "$tmp" || ! mv -fT -- "$tmp" "$config"; then
        rm -f -- "$tmp"; return 1
    fi
    sshd -t -f "$config"
}

ssh_editor_interactive() {
    show_header
    printf '%b' "${CYAN}INTERACTIVE SSH CONFIGURATION EDITOR${NC}\n\n"
    local config="/etc/ssh/sshd_config" dropins="/etc/ssh/sshd_config.d"
    local effective directive value current choice candidate before answer
    local key_ok=no admin_ok=no firewall_ok=no admin_user=""
    local socket_state service_name="" rollback_ok=yes diff_status backup

    if (( EUID != 0 )); then error "Run as root to edit SSH configuration."; pause_menu; return; fi
    if ! command -v sshd >/dev/null 2>&1 || ! command -v systemctl >/dev/null 2>&1; then
        error "sshd and systemctl are required."; pause_menu; return
    fi
    if ! ssh_config_editor_supported "$config" "$dropins"; then
        warning "Include, Match, or drop-in files detected. This editor supports only a simple global configuration."
        info "No changes made; complex layouts remain read-only."; pause_menu; return
    fi
    if ! sshd -t -f "$config"; then error "Current SSH configuration is invalid."; pause_menu; return; fi
    socket_state=$(systemctl show -p ActiveState --value ssh.socket 2>/dev/null) || socket_state=""
    if [[ "$socket_state" != inactive ]]; then
        warning "ssh.socket is active or its state is unknown (${socket_state:-unknown}); editing is blocked."
        pause_menu; return
    fi
    effective=$(sshd -T -f "$config" 2>/dev/null) || { error "Cannot read effective SSH settings."; pause_menu; return; }
    printf "Current effective settings:\n"
    for directive in PermitRootLogin PasswordAuthentication PubkeyAuthentication MaxAuthTries LoginGraceTime Port; do
        current=$(awk -v key="${directive,,}" 'tolower($1)==key {print $2; exit}' <<< "$effective")
        printf "  %-24s %s\n" "$directive" "${current:-unknown}"
    done
    printf "\n1 PermitRootLogin (no/prohibit-password)\n2 PasswordAuthentication (yes/no)\n3 PubkeyAuthentication (yes only)\n4 MaxAuthTries (3/4/5)\n5 LoginGraceTime (30/60)\n6 Port (1-65535)\n0 Cancel\n"
    read -r -p "Choice: " choice || { pause_menu; return; }
    case "$choice" in
        1) directive=PermitRootLogin; read -r -p "Value: " value || return; [[ "$value" == no || "$value" == prohibit-password ]] || { warning "Invalid value."; pause_menu; return; } ;;
        2) directive=PasswordAuthentication; read -r -p "Value (yes/no): " value || return; [[ "$value" == yes || "$value" == no ]] || { warning "Invalid value."; pause_menu; return; } ;;
        3) directive=PubkeyAuthentication; value=yes ;;
        4) directive=MaxAuthTries; read -r -p "Value (3/4/5): " value || return; [[ "$value" == 3 || "$value" == 4 || "$value" == 5 ]] || { warning "Invalid value."; pause_menu; return; } ;;
        5) directive=LoginGraceTime; read -r -p "Seconds (30/60): " value || return; [[ "$value" == 30 || "$value" == 60 ]] || { warning "Invalid value."; pause_menu; return; } ;;
        6)
            directive=Port
            read -r -p "TCP port: " value || return
            if [[ ! "$value" =~ ^[0-9]{1,5}$ ]] || (( 10#$value < 1 || 10#$value > 65535 )); then
                warning "Invalid port."; pause_menu; return
            fi
            value=$((10#$value))
            ;;
        0) return ;;
        *) warning "Invalid selection."; pause_menu; return ;;
    esac
    case "${directive,,}:${value,,}" in
        passwordauthentication:no)
            read -r -p "Verified key login in a separate session? Type YES: " answer || return
            [[ "$answer" == YES ]] || { warning "Not confirmed."; pause_menu; return; }; key_ok=yes ;;
        permitrootlogin:no)
            read -r -p "Existing sudo/wheel administrator username: " admin_user || return
            [[ -n "$admin_user" ]] || { warning "Username required."; pause_menu; return; }
            read -r -p "Confirmed this account can administer the server? Type YES: " answer || return
            [[ "$answer" == YES ]] || { warning "Not confirmed."; pause_menu; return; }; admin_ok=yes ;;
        port:*)
            read -r -p "Confirmed target TCP port is allowed by firewall policy? Type YES: " answer || return
            [[ "$answer" == YES ]] || { warning "Not confirmed."; pause_menu; return; }; firewall_ok=yes ;;
    esac

    before=$(_ssh_config_file_fingerprint "$config") || { error "Cannot fingerprint configuration."; pause_menu; return; }
    candidate=$(ssh_config_editor_stage "$config" "$directive" "$value") || { error "Cannot stage change."; pause_menu; return; }
    SSH_EDITOR_PENDING_DIRECTIVE="$directive"
    SSH_EDITOR_PENDING_VALUE="$value"
    SSH_EDITOR_KEY_CONFIRMED="$key_ok"
    SSH_EDITOR_ADMIN_CONFIRMED="$admin_ok"
    SSH_EDITOR_FIREWALL_CONFIRMED="$firewall_ok"
    SSH_EDITOR_SSHD_BIN=sshd
    SSH_EDITOR_ADMIN_USER="$admin_user"
    if ! ssh_config_editor_pending_validator "$candidate"; then
        rm -f -- "$candidate"
        error "Safety or effective-value validation failed; no changes made."; pause_menu; return
    fi
    printf "\nProposed change:\n"
    if diff -u -- "$config" "$candidate"; then :; else
        diff_status=$?
        if (( diff_status > 1 )); then rm -f -- "$candidate"; error "Diff failed."; pause_menu; return; fi
    fi
    rm -f -- "$candidate"
    read -r -p "Type APPLY to back up, commit, and reload SSH: " answer || return
    if [[ "$answer" != APPLY ]]; then info "Cancelled; no changes made."; pause_menu; return; fi
    if [[ "$(_ssh_config_file_fingerprint "$config")" != "$before" ]]; then
        error "Configuration changed after preview; reopen the editor."; pause_menu; return
    fi
    SSH_CONFIG_LAST_BACKUP=""
    if ! ssh_config_editor_transaction "$config" "$directive" "$value" ssh_config_editor_pending_validator "$before"; then
        error "Transaction failed; no change was committed."; pause_menu; return
    fi
    backup="$SSH_CONFIG_LAST_BACKUP"
    if ! sshd -t -f "$config"; then rollback_ok=no; fi
    if [[ "$rollback_ok" == yes ]]; then
        if systemctl show -p LoadState --value ssh.service 2>/dev/null | grep -qx loaded; then service_name=ssh
        elif systemctl show -p LoadState --value sshd.service 2>/dev/null | grep -qx loaded; then service_name=sshd
        else service_name=""; fi
        if [[ -z "$service_name" ]] || ! systemctl reload "$service_name"; then rollback_ok=no; fi
    fi
    if [[ "$rollback_ok" != yes ]]; then
        error "Post-apply validation or reload failed; rolling back."
        if ssh_config_editor_restore_backup "$config" "$backup"; then
            if [[ -n "$service_name" ]]; then systemctl reload "$service_name" || warning "File restored but reload failed; inspect SSH service."; fi
            warning "Original file restored from $backup"
        else
            error "CRITICAL: rollback failed. Restore manually from $backup"
        fi
        pause_menu; return
    fi
    success "SSH setting applied and service reloaded."
    info "Backup: $backup"
    log_action "SSH directive changed: $directive=$value; backup=$backup"
    pause_menu
}

ssh_editor_safe_mode() {
    show_header
    printf '%b' "${CYAN}SSH EDITOR PREFLIGHT (READ-ONLY)${NC}\\n\\n"
    local config="/etc/ssh/sshd_config"
    if [[ ! -f "$config" ]]; then error "Missing $config"; pause_menu; return; fi
    if ! sshd -t 2>/dev/null; then
        error "Current SSH configuration is invalid; fix it before editing."
        pause_menu; return
    fi
    if ! ssh_config_editor_supported "$config" "/etc/ssh/sshd_config.d"; then
        warning "Include/Match/drop-in configuration detected. Editor refuses this layout."
    elif systemctl is-active --quiet ssh.socket 2>/dev/null; then
        warning "Socket activation is active. Editor refuses to proceed."
    else
        success "Config appears eligible for a limited editor (still not enabled for writes)."
    fi
    info "No changes made."
    pause_menu
}

ssh_hardening_profile_preview() {
    show_header
    printf '%b' "${CYAN}SSH HARDENING PROFILE — PREVIEW ONLY${NC}\\n\\n"
    local config="/etc/ssh/sshd_config" effective root_value pass_value pub_value tries grace choice
    if [[ ! -f "$config" ]] || ! command -v sshd >/dev/null 2>&1; then
        error "sshd_config or sshd is missing."
        pause_menu; return
    fi
    if ! sshd -t 2>/dev/null; then
        error "Current config is invalid. No changes will be made."
        pause_menu; return
    fi
    if grep -Eq '^[[:space:]]*(Include|Match)[[:space:]]+' "$config" || { [[ -d /etc/ssh/sshd_config.d ]] && compgen -G '/etc/ssh/sshd_config.d/*.conf' >/dev/null; }; then
        warning "Complex Include/Match/drop-in config detected. Preview only; editor will not write."
    fi
    effective=$(sshd -T 2>/dev/null) || { error "Unable to obtain effective SSH config."; pause_menu; return; }
    root_value=$(awk '$1=="permitrootlogin"{print $2}' <<< "$effective" | tail -n1)
    pass_value=$(awk '$1=="passwordauthentication"{print $2}' <<< "$effective" | tail -n1)
    pub_value=$(awk '$1=="pubkeyauthentication"{print $2}' <<< "$effective" | tail -n1)
    tries=$(awk '$1=="maxauthtries"{print $2}' <<< "$effective" | tail -n1)
    grace=$(awk '$1=="logingracetime"{print $2}' <<< "$effective" | tail -n1)
    printf "Current effective settings:\\n PermitRootLogin: %s\\n PasswordAuthentication: %s\\n PubkeyAuthentication: %s\\n MaxAuthTries: %s\\n LoginGraceTime: %s\\n\\n" "$root_value" "$pass_value" "$pub_value" "$tries" "$grace"
    printf "Choose a preview profile (nothing will be written):\\n"
    printf "1. Recommended: RootLogin no, PasswordAuthentication no, PubkeyAuthentication yes, MaxAuthTries 3, LoginGraceTime 30\\n"
    printf "2. Conservative: RootLogin prohibit-password, PasswordAuthentication yes, PubkeyAuthentication yes, MaxAuthTries 3, LoginGraceTime 30\\n"
    printf "0. Cancel\\n"
    read -r -p "Choice: " choice || { pause_menu; return; }
    case "$choice" in
        1) root_value=no; pass_value=no; pub_value=yes; tries=3; grace=30 ;;
        2) root_value=prohibit-password; pass_value=yes; pub_value=yes; tries=3; grace=30 ;;
        0) return ;;
        *) warning "Invalid choice."; pause_menu; return ;;
    esac
    printf "\\nProposed values (preview):\\n PermitRootLogin %s\\n PasswordAuthentication %s\\n PubkeyAuthentication %s\\n MaxAuthTries %s\\n LoginGraceTime %s\\n\\n" "$root_value" "$pass_value" "$pub_value" "$tries" "$grace"
    warning "Preview only: no file edits, service reload, or firewall changes were made."
    log_action "SSH hardening profile preview selected: $choice (no modifications)"
    pause_menu
}


ssh_configuration_menu() {
    local choice
    while true; do
        show_header
        printf '%b' "${CYAN}SSH MANAGEMENT${NC}\n\n"
        printf "1. Full SSH security audit (read-only)\n"
        printf "2. Show effective SSH settings\n"
        printf "3. Inspect user authorized_keys (root included)\n"
        printf "4. Inspect server Host Keys\n"
        printf "5. Editor preflight (read-only)\n"
        printf "6. Interactive SSH configuration editor\n"
        printf "7. Create SSH configuration backup\n\n"
        separator
        printf "0. Back\n\n"
        read -r -p 'Select an option: ' choice || return
        case "$choice" in
            1) ssh_audit_screen ;;
            2) ssh_show_effective_config ;;
            3) ssh_keys_audit_screen ;;
            4) ssh_hostkeys_screen ;;
            5) ssh_editor_safe_mode ;;
            6) ssh_editor_interactive ;;
            7) ssh_backup_configs ;;
            0) return ;;
            *) warning "Invalid selection."; sleep 1 ;;
        esac
    done
}

audit_firewall() {
    if ! command -v ufw >/dev/null 2>&1; then audit_add WARN "UFW firewall" "Not installed"; return; fi
    local status
    status=$(ufw status 2>/dev/null | head -n1)
    if [[ "$status" == "Status: active" ]]; then
        audit_add OK "UFW firewall" "Active"
        local rules
        rules=$(ufw status 2>/dev/null | sed -n '2,8p' | paste -sd '; ' -)
        audit_add INFO "Firewall rules (sample)" "${rules:-No rules shown}"
    else
        audit_add WARN "UFW firewall" "${status:-Status unavailable}"
    fi
}

audit_fail2ban() {
    if ! command -v fail2ban-client >/dev/null 2>&1; then audit_add WARN "Fail2Ban" "Not installed"; return; fi
    if ! systemctl is-active --quiet fail2ban; then audit_add WARN "Fail2Ban service" "Installed but inactive"; return; fi
    audit_add OK "Fail2Ban service" "Active"
    local jails
    if jails=$(fail2ban-client status 2>/dev/null); then
        jails=$(sed -n 's/.*Jail list:[[:space:]]*//p' <<< "$jails" | tr -d ' ')
        if [[ -n "$jails" ]]; then
            audit_add OK "Fail2Ban jails" "$jails"
        else
            audit_add WARN "Fail2Ban jails" "No jails listed"
        fi
    else
        audit_add WARN "Fail2Ban status" "Could not read jail status"
    fi
}

audit_swap() {
    local total
    total=$(awk '/SwapTotal:/ {print $2}' /proc/meminfo)
    if (( ${total:-0} > 0 )) && swapon --show --noheadings 2>/dev/null | grep -q .; then
        audit_add OK "Swap" "Active; total configured: ${total} KiB"
    else
        audit_add WARN "Swap" "No active swap detected"
    fi
}

audit_updates() {
    if command -v apt-get >/dev/null 2>&1; then
        if [[ -f /var/lib/apt/lists/lock ]]; then audit_add INFO "Package updates" "APT metadata present; update check not run (read-only audit)" 
        else audit_add INFO "Package updates" "APT detected; audit does not refresh package lists"; fi
    else
        audit_add INFO "Package updates" "APT not detected; skipped"
    fi
    if dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q 'install ok installed'; then
        audit_add OK "Automatic security updates" "unattended-upgrades installed"
    else
        audit_add WARN "Automatic security updates" "unattended-upgrades not installed"
    fi
}

audit_sysctl() {
    local key value
    for key in net.ipv4.ip_forward net.ipv4.conf.all.accept_redirects net.ipv4.conf.all.send_redirects net.ipv4.conf.all.rp_filter; do
        if value=$(sysctl -n "$key" 2>/dev/null); then
            audit_add INFO "Sysctl: $key" "$value (value reported; suitability depends on use)"
        else
            audit_add WARN "Sysctl: $key" "Unable to read"
        fi
    done
}

audit_basic() {
    show_header
    printf '%b' "${CYAN}READ-ONLY SYSTEM AUDIT${NC}\\n\\n"
    audit_reset
    audit_add INFO "OS" "${OS_NAME} ${OS_VERSION} (${OS_ID})"
    audit_ssh
    audit_ssh_host_keys
    audit_firewall
    audit_fail2ban
    audit_swap
    audit_updates
    audit_sysctl
    audit_print
    log_action "Audit completed: ok=$AUDIT_OK warn=$AUDIT_WARN fail=$AUDIT_FAIL info=$AUDIT_INFO"
    pause_menu
}

# Feature modules are placeholders until individually designed and implemented.
# Selecting one currently makes no system changes.
module_placeholder() {
    local module_name=$1
    show_header
    info "Module '${module_name}' is not implemented yet. No changes were made."
    log_action "Placeholder selected: ${module_name}"
    pause_menu
}

main_menu() {
    local choice
    while true; do
        show_header
        printf '%b' "\033[1;37mSERVER CONFIGURATION${NC}\n\n"
        printf " 1. System updates\n"
        printf " 2. SSH configuration\n"
        printf " 3. UFW Firewall\n"
        printf " 4. Fail2Ban\n"
        printf " 5. Sysctl hardening\n"
        printf " 6. Swap\n"
        printf " 7. Utilities\n"
        printf " 8. Security auto-updates\n"
        printf " 9. Additional security settings\n\n"
        separator
        printf "10. System audit (read-only)\n"
        printf "11. Apply all recommended settings\n"
        printf "12. Configuration backups\n"
        printf "13. Restore configuration\n\n"
        printf " 0. Exit\n\n"
        read -r -p 'Select an option: ' choice || exit 0
        case "$choice" in
            1) module_placeholder 'System updates' ;;
            2) ssh_configuration_menu ;;
            3) module_placeholder 'UFW Firewall' ;;
            4) module_placeholder 'Fail2Ban' ;;
            5) module_placeholder 'Sysctl' ;;
            6) module_placeholder 'Swap' ;;
            7) module_placeholder 'Utilities' ;;
            8) module_placeholder 'Security auto-updates' ;;
            9) module_placeholder 'Additional security' ;;
            10) audit_basic ;;
            11) module_placeholder 'Apply all' ;;
            12) module_placeholder 'Backup' ;;
            13) module_placeholder 'Restore' ;;
            0) log_action 'Exited'; printf '\n'; success 'Exiting.'; exit 0 ;;
            *) warning 'Invalid selection.'; sleep 1 ;;
        esac
    done
}

# Source-safe guard: tests can load functions without starting the interactive program.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    trap 'on_error $LINENO' ERR
    trap on_interrupt INT TERM
    check_root
    check_os
    initialize
    main_menu
fi
\t'"$metadata"# 1) lock the target, 2) stage beside it, 3) validate the candidate,
# 4) create a persistent metadata-preserving backup, 5) recheck the source,
# 6) atomically rename the validated candidate over the source.
# The validator receives the candidate path as its only argument.
# Validate a staged candidate with the real OpenSSH daemon parser.
# Optional second argument allows tests to supply an explicit sshd binary.
ssh_config_validate_openssh_candidate() {
    local candidate="$1" sshd_bin="${2:-sshd}"

    [[ -f "$candidate" && ! -L "$candidate" ]] || return 1
    command -v "$sshd_bin" >/dev/null 2>&1 || [[ -x "$sshd_bin" ]] || return 1
    "$sshd_bin" -t -f "$candidate"
}

ssh_config_validate_openssh_setting() {
    local candidate="$1" directive="$2" expected="$3" sshd_bin="${4:-sshd}" connection_spec="${5:-}" effective actual expected_lc

    [[ -f "$candidate" && ! -L "$candidate" ]] || return 1
    [[ "$directive" =~ ^[A-Za-z][A-Za-z0-9]*$ ]] || return 1
    [[ "$expected" =~ ^[A-Za-z0-9._@:/,-]+$ ]] || return 1
    command -v "$sshd_bin" >/dev/null 2>&1 || [[ -x "$sshd_bin" ]] || return 1

    "$sshd_bin" -t -f "$candidate" || return 1
    if [[ -n "$connection_spec" ]]; then
        effective=$("$sshd_bin" -T -f "$candidate" -C "$connection_spec") || return 1
    else
        effective=$("$sshd_bin" -T -f "$candidate") || return 1
    fi

    actual=$(awk -v key="$directive" 'tolower($1) == tolower(key) { $1=""; sub(/^[[:space:]]+/, ""); print; found=1; exit } END { if (!found) exit 1 }' <<< "$effective") || return 1
    expected_lc=$(printf "%s" "$expected" | tr "[:upper:]" "[:lower:]")
    [[ "$(printf "%s" "$actual" | tr "[:upper:]" "[:lower:]")" == "$expected_lc" ]]
}

# Refuse risky SSH changes unless the required access and network safeguards are confirmed.
ssh_config_editor_safety_guard() {
    local candidate="$1" directive="$2" expected="$3" key_confirmed="${4:-no}" admin_confirmed="${5:-no}" firewall_confirmed="${6:-no}" sshd_bin="${7:-sshd}" admin_user="${8:-}"
    local effective pubkey current_port new_port ufw_status socket_state admin_uid admin_groups

    ssh_config_validate_openssh_candidate "$candidate" "$sshd_bin" || return 1
    effective=$("$sshd_bin" -T -f "$candidate") || return 1

    case "${directive,,}:${expected,,}" in
        passwordauthentication:no)
            [[ "$key_confirmed" == yes ]] || return 1
            pubkey=$(awk '$1 == "pubkeyauthentication" { print $2; exit }' <<< "$effective")
            [[ "${pubkey,,}" == yes ]] || return 1
            ;;
        permitrootlogin:no)
            [[ "$admin_confirmed" == yes && -n "$admin_user" ]] || return 1
            admin_uid=$(id -u -- "$admin_user" 2>/dev/null) || return 1
            [[ "$admin_uid" =~ ^[0-9]+$ && "$admin_uid" != 0 ]] || return 1
            admin_groups=$(id -nG -- "$admin_user" 2>/dev/null) || return 1
            grep -Eq "(^|[[:space:]])(sudo|wheel)([[:space:]]|$)" <<< "$admin_groups" || return 1
            ;;
        port:*)
            [[ "$expected" =~ ^[0-9]{1,5}$ ]] || return 1
            new_port=$((10#$expected))
            (( new_port >= 1 && new_port <= 65535 )) || return 1
            current_port=$("$sshd_bin" -T 2>/dev/null | awk '$1 == "port" { print $2; exit }') || current_port=""
            if [[ "$current_port" != "$expected" ]]; then
                command -v systemctl >/dev/null 2>&1 || return 1
                socket_state=$(systemctl show -p ActiveState --value ssh.socket 2>/dev/null) || return 1
                case "$socket_state" in
                    inactive) ;;
                    active) return 1 ;;
                    *) return 1 ;;
                esac
                if command -v ufw >/dev/null 2>&1; then
                    ufw_status=$(ufw status 2>/dev/null | head -n1) || return 1
                    if [[ "$ufw_status" =~ ^Status:[[:space:]]*active$ ]]; then
                        ufw status 2>/dev/null | awk -v port="$expected" 'tolower($1) == port "/tcp" || tolower($1) == port { found=1 } END { exit !found }' || return 1
                    elif [[ "$ufw_status" =~ ^Status:[[:space:]]*inactive$ ]]; then
                        [[ "$firewall_confirmed" == yes ]] || return 1
                    else
                        return 1
                    fi
                else
                    [[ "$firewall_confirmed" == yes ]] || return 1
                fi
            fi
            ;;
    esac

    ssh_config_validate_openssh_setting "$candidate" "$directive" "$expected" "$sshd_bin"
}

ssh_config_editor_transaction() {
    local config="$1" key="$2" value="$3" validator="$4" expected_before="${5:-}"
    local candidate="" backup="" lock_file="" before="" after="" dir
    local lock_fd

    [[ -f "$config" && ! -L "$config" ]] || return 1
    [[ -n "$validator" ]] || return 1
    command -v "$validator" >/dev/null 2>&1 || declare -F "$validator" >/dev/null 2>&1 || return 1
    command -v flock >/dev/null 2>&1 || return 1

    # Resolve relative paths and symlinked parent components once; the final file
    # itself must remain a regular, non-symlink file.
    config=$(realpath -e -- "$config") || return 1
    [[ -f "$config" && ! -L "$config" ]] || return 1
    dir=$(dirname -- "$config")
    [[ -d "$dir" && -w "$dir" ]] || return 1
    [[ "$(stat -c '%h' -- "$config" 2>/dev/null)" == 1 ]] || return 1

    lock_file="${config}.lock"
    exec {lock_fd}>"$lock_file" || return 1
    if ! flock -n "$lock_fd"; then
        exec {lock_fd}>&-
        return 1
    fi

    before=$(_ssh_config_file_fingerprint "$config") || {
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }
    if [[ -n "$expected_before" && "$before" != "$expected_before" ]]; then
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi
    candidate=$(ssh_config_editor_stage "$config" "$key" "$value") || {
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }

    if ! "$validator" "$candidate"; then
        rm -f -- "$candidate"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    after=$(_ssh_config_file_fingerprint "$config") || after=""
    if [[ "$before" != "$after" ]]; then
        rm -f -- "$candidate"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    backup=$(mktemp "${config}.backup.XXXXXX") || {
        rm -f -- "$candidate"
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }
    if ! cp -a -- "$config" "$backup"; then
        rm -f -- "$candidate" "$backup"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    # Detect modifications that happened while the backup was being created.
    after=$(_ssh_config_file_fingerprint "$config") || after=""
    if [[ "$before" != "$after" ]]; then
        rm -f -- "$candidate" "$backup"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    if ! mv -fT -- "$candidate" "$config"; then
        rm -f -- "$candidate" "$backup"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    SSH_CONFIG_LAST_BACKUP="$backup"
    flock -u "$lock_fd"
    exec {lock_fd}>&-
    printf 'SSH configuration backup: %s\n' "$backup" >&2
    return 0
}


ssh_config_editor_pending_validator() {
    ssh_config_editor_safety_guard "$1" "$SSH_EDITOR_PENDING_DIRECTIVE" "$SSH_EDITOR_PENDING_VALUE" \
        "$SSH_EDITOR_KEY_CONFIRMED" "$SSH_EDITOR_ADMIN_CONFIRMED" \
        "$SSH_EDITOR_FIREWALL_CONFIRMED" "$SSH_EDITOR_SSHD_BIN" "$SSH_EDITOR_ADMIN_USER"
}

ssh_config_editor_restore_backup() {
    local config="$1" backup="$2" tmp
    [[ -f "$backup" && ! -L "$backup" && -f "$config" && ! -L "$config" ]] || return 1
    tmp=$(mktemp "${config}.rollback.XXXXXX") || return 1
    if ! cp -a -- "$backup" "$tmp" || ! mv -fT -- "$tmp" "$config"; then
        rm -f -- "$tmp"; return 1
    fi
    sshd -t -f "$config"
}

ssh_editor_interactive() {
    show_header
    printf '%b' "${CYAN}INTERACTIVE SSH CONFIGURATION EDITOR${NC}\n\n"
    local config="/etc/ssh/sshd_config" dropins="/etc/ssh/sshd_config.d"
    local effective directive value current choice candidate before answer
    local key_ok=no admin_ok=no firewall_ok=no admin_user=""
    local socket_state service_name="" rollback_ok=yes diff_status backup

    if (( EUID != 0 )); then error "Run as root to edit SSH configuration."; pause_menu; return; fi
    if ! command -v sshd >/dev/null 2>&1 || ! command -v systemctl >/dev/null 2>&1; then
        error "sshd and systemctl are required."; pause_menu; return
    fi
    if ! ssh_config_editor_supported "$config" "$dropins"; then
        warning "Include, Match, or drop-in files detected. This editor supports only a simple global configuration."
        info "No changes made; complex layouts remain read-only."; pause_menu; return
    fi
    if ! sshd -t -f "$config"; then error "Current SSH configuration is invalid."; pause_menu; return; fi
    socket_state=$(systemctl show -p ActiveState --value ssh.socket 2>/dev/null) || socket_state=""
    if [[ "$socket_state" != inactive ]]; then
        warning "ssh.socket is active or its state is unknown (${socket_state:-unknown}); editing is blocked."
        pause_menu; return
    fi
    effective=$(sshd -T -f "$config" 2>/dev/null) || { error "Cannot read effective SSH settings."; pause_menu; return; }
    printf "Current effective settings:\n"
    for directive in PermitRootLogin PasswordAuthentication PubkeyAuthentication MaxAuthTries LoginGraceTime Port; do
        current=$(awk -v key="${directive,,}" 'tolower($1)==key {print $2; exit}' <<< "$effective")
        printf "  %-24s %s\n" "$directive" "${current:-unknown}"
    done
    printf "\n1 PermitRootLogin (no/prohibit-password)\n2 PasswordAuthentication (yes/no)\n3 PubkeyAuthentication (yes only)\n4 MaxAuthTries (3/4/5)\n5 LoginGraceTime (30/60)\n6 Port (1-65535)\n0 Cancel\n"
    read -r -p "Choice: " choice || { pause_menu; return; }
    case "$choice" in
        1) directive=PermitRootLogin; read -r -p "Value: " value || return; [[ "$value" == no || "$value" == prohibit-password ]] || { warning "Invalid value."; pause_menu; return; } ;;
        2) directive=PasswordAuthentication; read -r -p "Value (yes/no): " value || return; [[ "$value" == yes || "$value" == no ]] || { warning "Invalid value."; pause_menu; return; } ;;
        3) directive=PubkeyAuthentication; value=yes ;;
        4) directive=MaxAuthTries; read -r -p "Value (3/4/5): " value || return; [[ "$value" == 3 || "$value" == 4 || "$value" == 5 ]] || { warning "Invalid value."; pause_menu; return; } ;;
        5) directive=LoginGraceTime; read -r -p "Seconds (30/60): " value || return; [[ "$value" == 30 || "$value" == 60 ]] || { warning "Invalid value."; pause_menu; return; } ;;
        6)
            directive=Port
            read -r -p "TCP port: " value || return
            if [[ ! "$value" =~ ^[0-9]{1,5}$ ]] || (( 10#$value < 1 || 10#$value > 65535 )); then
                warning "Invalid port."; pause_menu; return
            fi
            value=$((10#$value))
            ;;
        0) return ;;
        *) warning "Invalid selection."; pause_menu; return ;;
    esac
    case "${directive,,}:${value,,}" in
        passwordauthentication:no)
            read -r -p "Verified key login in a separate session? Type YES: " answer || return
            [[ "$answer" == YES ]] || { warning "Not confirmed."; pause_menu; return; }; key_ok=yes ;;
        permitrootlogin:no)
            read -r -p "Existing sudo/wheel administrator username: " admin_user || return
            [[ -n "$admin_user" ]] || { warning "Username required."; pause_menu; return; }
            read -r -p "Confirmed this account can administer the server? Type YES: " answer || return
            [[ "$answer" == YES ]] || { warning "Not confirmed."; pause_menu; return; }; admin_ok=yes ;;
        port:*)
            read -r -p "Confirmed target TCP port is allowed by firewall policy? Type YES: " answer || return
            [[ "$answer" == YES ]] || { warning "Not confirmed."; pause_menu; return; }; firewall_ok=yes ;;
    esac

    before=$(_ssh_config_file_fingerprint "$config") || { error "Cannot fingerprint configuration."; pause_menu; return; }
    candidate=$(ssh_config_editor_stage "$config" "$directive" "$value") || { error "Cannot stage change."; pause_menu; return; }
    SSH_EDITOR_PENDING_DIRECTIVE="$directive"
    SSH_EDITOR_PENDING_VALUE="$value"
    SSH_EDITOR_KEY_CONFIRMED="$key_ok"
    SSH_EDITOR_ADMIN_CONFIRMED="$admin_ok"
    SSH_EDITOR_FIREWALL_CONFIRMED="$firewall_ok"
    SSH_EDITOR_SSHD_BIN=sshd
    SSH_EDITOR_ADMIN_USER="$admin_user"
    if ! ssh_config_editor_pending_validator "$candidate"; then
        rm -f -- "$candidate"
        error "Safety or effective-value validation failed; no changes made."; pause_menu; return
    fi
    printf "\nProposed change:\n"
    if diff -u -- "$config" "$candidate"; then :; else
        diff_status=$?
        if (( diff_status > 1 )); then rm -f -- "$candidate"; error "Diff failed."; pause_menu; return; fi
    fi
    rm -f -- "$candidate"
    read -r -p "Type APPLY to back up, commit, and reload SSH: " answer || return
    if [[ "$answer" != APPLY ]]; then info "Cancelled; no changes made."; pause_menu; return; fi
    if [[ "$(_ssh_config_file_fingerprint "$config")" != "$before" ]]; then
        error "Configuration changed after preview; reopen the editor."; pause_menu; return
    fi
    SSH_CONFIG_LAST_BACKUP=""
    if ! ssh_config_editor_transaction "$config" "$directive" "$value" ssh_config_editor_pending_validator "$before"; then
        error "Transaction failed; no change was committed."; pause_menu; return
    fi
    backup="$SSH_CONFIG_LAST_BACKUP"
    if ! sshd -t -f "$config"; then rollback_ok=no; fi
    if [[ "$rollback_ok" == yes ]]; then
        if systemctl show -p LoadState --value ssh.service 2>/dev/null | grep -qx loaded; then service_name=ssh
        elif systemctl show -p LoadState --value sshd.service 2>/dev/null | grep -qx loaded; then service_name=sshd
        else service_name=""; fi
        if [[ -z "$service_name" ]] || ! systemctl reload "$service_name"; then rollback_ok=no; fi
    fi
    if [[ "$rollback_ok" != yes ]]; then
        error "Post-apply validation or reload failed; rolling back."
        if ssh_config_editor_restore_backup "$config" "$backup"; then
            if [[ -n "$service_name" ]]; then systemctl reload "$service_name" || warning "File restored but reload failed; inspect SSH service."; fi
            warning "Original file restored from $backup"
        else
            error "CRITICAL: rollback failed. Restore manually from $backup"
        fi
        pause_menu; return
    fi
    success "SSH setting applied and service reloaded."
    info "Backup: $backup"
    log_action "SSH directive changed: $directive=$value; backup=$backup"
    pause_menu
}

ssh_editor_safe_mode() {
    show_header
    printf '%b' "${CYAN}SSH EDITOR PREFLIGHT (READ-ONLY)${NC}\\n\\n"
    local config="/etc/ssh/sshd_config"
    if [[ ! -f "$config" ]]; then error "Missing $config"; pause_menu; return; fi
    if ! sshd -t 2>/dev/null; then
        error "Current SSH configuration is invalid; fix it before editing."
        pause_menu; return
    fi
    if ! ssh_config_editor_supported "$config" "/etc/ssh/sshd_config.d"; then
        warning "Include/Match/drop-in configuration detected. Editor refuses this layout."
    elif systemctl is-active --quiet ssh.socket 2>/dev/null; then
        warning "Socket activation is active. Editor refuses to proceed."
    else
        success "Config appears eligible for a limited editor (still not enabled for writes)."
    fi
    info "No changes made."
    pause_menu
}

ssh_hardening_profile_preview() {
    show_header
    printf '%b' "${CYAN}SSH HARDENING PROFILE — PREVIEW ONLY${NC}\\n\\n"
    local config="/etc/ssh/sshd_config" effective root_value pass_value pub_value tries grace choice
    if [[ ! -f "$config" ]] || ! command -v sshd >/dev/null 2>&1; then
        error "sshd_config or sshd is missing."
        pause_menu; return
    fi
    if ! sshd -t 2>/dev/null; then
        error "Current config is invalid. No changes will be made."
        pause_menu; return
    fi
    if grep -Eq '^[[:space:]]*(Include|Match)[[:space:]]+' "$config" || { [[ -d /etc/ssh/sshd_config.d ]] && compgen -G '/etc/ssh/sshd_config.d/*.conf' >/dev/null; }; then
        warning "Complex Include/Match/drop-in config detected. Preview only; editor will not write."
    fi
    effective=$(sshd -T 2>/dev/null) || { error "Unable to obtain effective SSH config."; pause_menu; return; }
    root_value=$(awk '$1=="permitrootlogin"{print $2}' <<< "$effective" | tail -n1)
    pass_value=$(awk '$1=="passwordauthentication"{print $2}' <<< "$effective" | tail -n1)
    pub_value=$(awk '$1=="pubkeyauthentication"{print $2}' <<< "$effective" | tail -n1)
    tries=$(awk '$1=="maxauthtries"{print $2}' <<< "$effective" | tail -n1)
    grace=$(awk '$1=="logingracetime"{print $2}' <<< "$effective" | tail -n1)
    printf "Current effective settings:\\n PermitRootLogin: %s\\n PasswordAuthentication: %s\\n PubkeyAuthentication: %s\\n MaxAuthTries: %s\\n LoginGraceTime: %s\\n\\n" "$root_value" "$pass_value" "$pub_value" "$tries" "$grace"
    printf "Choose a preview profile (nothing will be written):\\n"
    printf "1. Recommended: RootLogin no, PasswordAuthentication no, PubkeyAuthentication yes, MaxAuthTries 3, LoginGraceTime 30\\n"
    printf "2. Conservative: RootLogin prohibit-password, PasswordAuthentication yes, PubkeyAuthentication yes, MaxAuthTries 3, LoginGraceTime 30\\n"
    printf "0. Cancel\\n"
    read -r -p "Choice: " choice || { pause_menu; return; }
    case "$choice" in
        1) root_value=no; pass_value=no; pub_value=yes; tries=3; grace=30 ;;
        2) root_value=prohibit-password; pass_value=yes; pub_value=yes; tries=3; grace=30 ;;
        0) return ;;
        *) warning "Invalid choice."; pause_menu; return ;;
    esac
    printf "\\nProposed values (preview):\\n PermitRootLogin %s\\n PasswordAuthentication %s\\n PubkeyAuthentication %s\\n MaxAuthTries %s\\n LoginGraceTime %s\\n\\n" "$root_value" "$pass_value" "$pub_value" "$tries" "$grace"
    warning "Preview only: no file edits, service reload, or firewall changes were made."
    log_action "SSH hardening profile preview selected: $choice (no modifications)"
    pause_menu
}


ssh_configuration_menu() {
    local choice
    while true; do
        show_header
        printf '%b' "${CYAN}SSH MANAGEMENT${NC}\n\n"
        printf "1. Full SSH security audit (read-only)\n"
        printf "2. Show effective SSH settings\n"
        printf "3. Inspect user authorized_keys (root included)\n"
        printf "4. Inspect server Host Keys\n"
        printf "5. Editor preflight (read-only)\n"
        printf "6. Interactive SSH configuration editor\n"
        printf "7. Create SSH configuration backup\n\n"
        separator
        printf "0. Back\n\n"
        read -r -p 'Select an option: ' choice || return
        case "$choice" in
            1) ssh_audit_screen ;;
            2) ssh_show_effective_config ;;
            3) ssh_keys_audit_screen ;;
            4) ssh_hostkeys_screen ;;
            5) ssh_editor_safe_mode ;;
            6) ssh_editor_interactive ;;
            7) ssh_backup_configs ;;
            0) return ;;
            *) warning "Invalid selection."; sleep 1 ;;
        esac
    done
}

audit_firewall() {
    if ! command -v ufw >/dev/null 2>&1; then audit_add WARN "UFW firewall" "Not installed"; return; fi
    local status
    status=$(ufw status 2>/dev/null | head -n1)
    if [[ "$status" == "Status: active" ]]; then
        audit_add OK "UFW firewall" "Active"
        local rules
        rules=$(ufw status 2>/dev/null | sed -n '2,8p' | paste -sd '; ' -)
        audit_add INFO "Firewall rules (sample)" "${rules:-No rules shown}"
    else
        audit_add WARN "UFW firewall" "${status:-Status unavailable}"
    fi
}

audit_fail2ban() {
    if ! command -v fail2ban-client >/dev/null 2>&1; then audit_add WARN "Fail2Ban" "Not installed"; return; fi
    if ! systemctl is-active --quiet fail2ban; then audit_add WARN "Fail2Ban service" "Installed but inactive"; return; fi
    audit_add OK "Fail2Ban service" "Active"
    local jails
    if jails=$(fail2ban-client status 2>/dev/null); then
        jails=$(sed -n 's/.*Jail list:[[:space:]]*//p' <<< "$jails" | tr -d ' ')
        if [[ -n "$jails" ]]; then
            audit_add OK "Fail2Ban jails" "$jails"
        else
            audit_add WARN "Fail2Ban jails" "No jails listed"
        fi
    else
        audit_add WARN "Fail2Ban status" "Could not read jail status"
    fi
}

audit_swap() {
    local total
    total=$(awk '/SwapTotal:/ {print $2}' /proc/meminfo)
    if (( ${total:-0} > 0 )) && swapon --show --noheadings 2>/dev/null | grep -q .; then
        audit_add OK "Swap" "Active; total configured: ${total} KiB"
    else
        audit_add WARN "Swap" "No active swap detected"
    fi
}

audit_updates() {
    if command -v apt-get >/dev/null 2>&1; then
        if [[ -f /var/lib/apt/lists/lock ]]; then audit_add INFO "Package updates" "APT metadata present; update check not run (read-only audit)" 
        else audit_add INFO "Package updates" "APT detected; audit does not refresh package lists"; fi
    else
        audit_add INFO "Package updates" "APT not detected; skipped"
    fi
    if dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q 'install ok installed'; then
        audit_add OK "Automatic security updates" "unattended-upgrades installed"
    else
        audit_add WARN "Automatic security updates" "unattended-upgrades not installed"
    fi
}

audit_sysctl() {
    local key value
    for key in net.ipv4.ip_forward net.ipv4.conf.all.accept_redirects net.ipv4.conf.all.send_redirects net.ipv4.conf.all.rp_filter; do
        if value=$(sysctl -n "$key" 2>/dev/null); then
            audit_add INFO "Sysctl: $key" "$value (value reported; suitability depends on use)"
        else
            audit_add WARN "Sysctl: $key" "Unable to read"
        fi
    done
}

audit_basic() {
    show_header
    printf '%b' "${CYAN}READ-ONLY SYSTEM AUDIT${NC}\\n\\n"
    audit_reset
    audit_add INFO "OS" "${OS_NAME} ${OS_VERSION} (${OS_ID})"
    audit_ssh
    audit_ssh_host_keys
    audit_firewall
    audit_fail2ban
    audit_swap
    audit_updates
    audit_sysctl
    audit_print
    log_action "Audit completed: ok=$AUDIT_OK warn=$AUDIT_WARN fail=$AUDIT_FAIL info=$AUDIT_INFO"
    pause_menu
}

# Feature modules are placeholders until individually designed and implemented.
# Selecting one currently makes no system changes.
module_placeholder() {
    local module_name=$1
    show_header
    info "Module '${module_name}' is not implemented yet. No changes were made."
    log_action "Placeholder selected: ${module_name}"
    pause_menu
}

main_menu() {
    local choice
    while true; do
        show_header
        printf '%b' "\033[1;37mSERVER CONFIGURATION${NC}\n\n"
        printf " 1. System updates\n"
        printf " 2. SSH configuration\n"
        printf " 3. UFW Firewall\n"
        printf " 4. Fail2Ban\n"
        printf " 5. Sysctl hardening\n"
        printf " 6. Swap\n"
        printf " 7. Utilities\n"
        printf " 8. Security auto-updates\n"
        printf " 9. Additional security settings\n\n"
        separator
        printf "10. System audit (read-only)\n"
        printf "11. Apply all recommended settings\n"
        printf "12. Configuration backups\n"
        printf "13. Restore configuration\n\n"
        printf " 0. Exit\n\n"
        read -r -p 'Select an option: ' choice || exit 0
        case "$choice" in
            1) module_placeholder 'System updates' ;;
            2) ssh_configuration_menu ;;
            3) module_placeholder 'UFW Firewall' ;;
            4) module_placeholder 'Fail2Ban' ;;
            5) module_placeholder 'Sysctl' ;;
            6) module_placeholder 'Swap' ;;
            7) module_placeholder 'Utilities' ;;
            8) module_placeholder 'Security auto-updates' ;;
            9) module_placeholder 'Additional security' ;;
            10) audit_basic ;;
            11) module_placeholder 'Apply all' ;;
            12) module_placeholder 'Backup' ;;
            13) module_placeholder 'Restore' ;;
            0) log_action 'Exited'; printf '\n'; success 'Exiting.'; exit 0 ;;
            *) warning 'Invalid selection.'; sleep 1 ;;
        esac
    done
}

# Source-safe guard: tests can load functions without starting the interactive program.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    trap 'on_error $LINENO' ERR
    trap on_interrupt INT TERM
    check_root
    check_os
    initialize
    main_menu
fi
\t' read -r record_type _ <<< "$record"
        [[ "$record_type" != MATCH ]] || return 1
    done
    return 0
}

# Rewrite exactly one active directive in a supplied file, or append it if absent.
# This helper is intentionally path-parameterized so it can be unit-tested in temp dirs.
# Callers must backup the real file and validate the resulting sshd config before reload.
ssh_config_rewrite_directive() {
    local config="$1" key="$2" value="$3" temp count
    [[ -f "$config" && ! -L "$config" ]] || return 1
    [[ "$key" =~ ^[A-Za-z][A-Za-z0-9]*$ ]] || return 1
    [[ "$value" =~ ^[A-Za-z0-9-]+$ ]] || return 1
    count=$(grep -Eic "^[[:space:]]*${key}[[:space:]]+" "$config" || true)
    (( count <= 1 )) || return 2
    temp=$(mktemp "${config}.tmp.XXXXXX") || return 1
    if awk -v key="$key" -v val="$value" '
        BEGIN { found_directive=0 }
        /^[[:space:]]*#/ { print; next }
        {
            if (tolower($1) == tolower(key) && !found_directive) { print key " " val; found_directive=1; next }
            print
        }
        END { if (!found_directive) print key " " val }
    ' "$config" > "$temp" 2>"$temp.awk.err"; then
        rm -f "$temp.awk.err"
        # Preserve ownership, mode, ACLs, xattrs and security labels before replacement.
        if ! cp --attributes-only --preserve=all -- "$config" "$temp"; then
            rm -f -- "$temp" "$temp.awk.err"
            return 1
        fi
        if ! mv -fT -- "$temp" "$config"; then
            rm -f -- "$temp"
            return 1
        fi
        return 0
    fi
    if [[ -s "$temp.awk.err" ]]; then
        cat "$temp.awk.err" >&2
    fi
    rm -f "$temp" "$temp.awk.err"
    return 1
}

# Transaction wrapper for SSH directive edits. A caller-supplied validator (function or command)
# must validate the candidate configuration. On validation failure, restore the exact prior file.
# Return a stable fingerprint for optimistic-concurrency checks.
_ssh_config_file_fingerprint() {
    local file="$1"
    stat -c '%d:%i:%s:%Y:%Z:%a:%u:%g' -- "$file" 2>/dev/null &&
        sha256sum -- "$file" | awk '{print $1}'
}

# Create an isolated candidate beside the source file; stdout contains its path.
# The source is never opened for writing by this helper.
ssh_config_editor_stage() {
    local config="$1" key="$2" value="$3" candidate

    [[ -f "$config" && ! -L "$config" ]] || return 1
    [[ "$key" =~ ^[A-Za-z][A-Za-z0-9]*$ ]] || return 1
    [[ "$value" =~ ^[A-Za-z0-9-]+$ ]] || return 1
    candidate=$(mktemp "${config}.candidate.XXXXXX") || return 1

    if ! cp -a -- "$config" "$candidate"; then
        rm -f -- "$candidate"
        return 1
    fi
    if ! ssh_config_rewrite_directive "$candidate" "$key" "$value"; then
        rm -f -- "$candidate"
        return 1
    fi
    printf '%s\n' "$candidate"
}

# Transactional SSH edit:
# 1) lock the target, 2) stage beside it, 3) validate the candidate,
# 4) create a persistent metadata-preserving backup, 5) recheck the source,
# 6) atomically rename the validated candidate over the source.
# The validator receives the candidate path as its only argument.
# Validate a staged candidate with the real OpenSSH daemon parser.
# Optional second argument allows tests to supply an explicit sshd binary.
ssh_config_validate_openssh_candidate() {
    local candidate="$1" sshd_bin="${2:-sshd}"

    [[ -f "$candidate" && ! -L "$candidate" ]] || return 1
    command -v "$sshd_bin" >/dev/null 2>&1 || [[ -x "$sshd_bin" ]] || return 1
    "$sshd_bin" -t -f "$candidate"
}

ssh_config_validate_openssh_setting() {
    local candidate="$1" directive="$2" expected="$3" sshd_bin="${4:-sshd}" connection_spec="${5:-}" effective actual expected_lc

    [[ -f "$candidate" && ! -L "$candidate" ]] || return 1
    [[ "$directive" =~ ^[A-Za-z][A-Za-z0-9]*$ ]] || return 1
    [[ "$expected" =~ ^[A-Za-z0-9._@:/,-]+$ ]] || return 1
    command -v "$sshd_bin" >/dev/null 2>&1 || [[ -x "$sshd_bin" ]] || return 1

    "$sshd_bin" -t -f "$candidate" || return 1
    if [[ -n "$connection_spec" ]]; then
        effective=$("$sshd_bin" -T -f "$candidate" -C "$connection_spec") || return 1
    else
        effective=$("$sshd_bin" -T -f "$candidate") || return 1
    fi

    actual=$(awk -v key="$directive" 'tolower($1) == tolower(key) { $1=""; sub(/^[[:space:]]+/, ""); print; found=1; exit } END { if (!found) exit 1 }' <<< "$effective") || return 1
    expected_lc=$(printf "%s" "$expected" | tr "[:upper:]" "[:lower:]")
    [[ "$(printf "%s" "$actual" | tr "[:upper:]" "[:lower:]")" == "$expected_lc" ]]
}

# Refuse risky SSH changes unless the required access and network safeguards are confirmed.
ssh_config_editor_safety_guard() {
    local candidate="$1" directive="$2" expected="$3" key_confirmed="${4:-no}" admin_confirmed="${5:-no}" firewall_confirmed="${6:-no}" sshd_bin="${7:-sshd}" admin_user="${8:-}"
    local effective pubkey current_port new_port ufw_status socket_state admin_uid admin_groups

    ssh_config_validate_openssh_candidate "$candidate" "$sshd_bin" || return 1
    effective=$("$sshd_bin" -T -f "$candidate") || return 1

    case "${directive,,}:${expected,,}" in
        passwordauthentication:no)
            [[ "$key_confirmed" == yes ]] || return 1
            pubkey=$(awk '$1 == "pubkeyauthentication" { print $2; exit }' <<< "$effective")
            [[ "${pubkey,,}" == yes ]] || return 1
            ;;
        permitrootlogin:no)
            [[ "$admin_confirmed" == yes && -n "$admin_user" ]] || return 1
            admin_uid=$(id -u -- "$admin_user" 2>/dev/null) || return 1
            [[ "$admin_uid" =~ ^[0-9]+$ && "$admin_uid" != 0 ]] || return 1
            admin_groups=$(id -nG -- "$admin_user" 2>/dev/null) || return 1
            grep -Eq "(^|[[:space:]])(sudo|wheel)([[:space:]]|$)" <<< "$admin_groups" || return 1
            ;;
        port:*)
            [[ "$expected" =~ ^[0-9]{1,5}$ ]] || return 1
            new_port=$((10#$expected))
            (( new_port >= 1 && new_port <= 65535 )) || return 1
            current_port=$("$sshd_bin" -T 2>/dev/null | awk '$1 == "port" { print $2; exit }') || current_port=""
            if [[ "$current_port" != "$expected" ]]; then
                command -v systemctl >/dev/null 2>&1 || return 1
                socket_state=$(systemctl show -p ActiveState --value ssh.socket 2>/dev/null) || return 1
                case "$socket_state" in
                    inactive) ;;
                    active) return 1 ;;
                    *) return 1 ;;
                esac
                if command -v ufw >/dev/null 2>&1; then
                    ufw_status=$(ufw status 2>/dev/null | head -n1) || return 1
                    if [[ "$ufw_status" =~ ^Status:[[:space:]]*active$ ]]; then
                        ufw status 2>/dev/null | awk -v port="$expected" 'tolower($1) == port "/tcp" || tolower($1) == port { found=1 } END { exit !found }' || return 1
                    elif [[ "$ufw_status" =~ ^Status:[[:space:]]*inactive$ ]]; then
                        [[ "$firewall_confirmed" == yes ]] || return 1
                    else
                        return 1
                    fi
                else
                    [[ "$firewall_confirmed" == yes ]] || return 1
                fi
            fi
            ;;
    esac

    ssh_config_validate_openssh_setting "$candidate" "$directive" "$expected" "$sshd_bin"
}

ssh_config_editor_transaction() {
    local config="$1" key="$2" value="$3" validator="$4" expected_before="${5:-}"
    local candidate="" backup="" lock_file="" before="" after="" dir
    local lock_fd

    [[ -f "$config" && ! -L "$config" ]] || return 1
    [[ -n "$validator" ]] || return 1
    command -v "$validator" >/dev/null 2>&1 || declare -F "$validator" >/dev/null 2>&1 || return 1
    command -v flock >/dev/null 2>&1 || return 1

    # Resolve relative paths and symlinked parent components once; the final file
    # itself must remain a regular, non-symlink file.
    config=$(realpath -e -- "$config") || return 1
    [[ -f "$config" && ! -L "$config" ]] || return 1
    dir=$(dirname -- "$config")
    [[ -d "$dir" && -w "$dir" ]] || return 1
    [[ "$(stat -c '%h' -- "$config" 2>/dev/null)" == 1 ]] || return 1

    lock_file="${config}.lock"
    exec {lock_fd}>"$lock_file" || return 1
    if ! flock -n "$lock_fd"; then
        exec {lock_fd}>&-
        return 1
    fi

    before=$(_ssh_config_file_fingerprint "$config") || {
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }
    if [[ -n "$expected_before" && "$before" != "$expected_before" ]]; then
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi
    candidate=$(ssh_config_editor_stage "$config" "$key" "$value") || {
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }

    if ! "$validator" "$candidate"; then
        rm -f -- "$candidate"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    after=$(_ssh_config_file_fingerprint "$config") || after=""
    if [[ "$before" != "$after" ]]; then
        rm -f -- "$candidate"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    backup=$(mktemp "${config}.backup.XXXXXX") || {
        rm -f -- "$candidate"
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }
    if ! cp -a -- "$config" "$backup"; then
        rm -f -- "$candidate" "$backup"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    # Detect modifications that happened while the backup was being created.
    after=$(_ssh_config_file_fingerprint "$config") || after=""
    if [[ "$before" != "$after" ]]; then
        rm -f -- "$candidate" "$backup"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    if ! mv -fT -- "$candidate" "$config"; then
        rm -f -- "$candidate" "$backup"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    SSH_CONFIG_LAST_BACKUP="$backup"
    flock -u "$lock_fd"
    exec {lock_fd}>&-
    printf 'SSH configuration backup: %s\n' "$backup" >&2
    return 0
}


ssh_config_editor_pending_validator() {
    ssh_config_editor_safety_guard "$1" "$SSH_EDITOR_PENDING_DIRECTIVE" "$SSH_EDITOR_PENDING_VALUE" \
        "$SSH_EDITOR_KEY_CONFIRMED" "$SSH_EDITOR_ADMIN_CONFIRMED" \
        "$SSH_EDITOR_FIREWALL_CONFIRMED" "$SSH_EDITOR_SSHD_BIN" "$SSH_EDITOR_ADMIN_USER"
}

ssh_config_editor_restore_backup() {
    local config="$1" backup="$2" tmp
    [[ -f "$backup" && ! -L "$backup" && -f "$config" && ! -L "$config" ]] || return 1
    tmp=$(mktemp "${config}.rollback.XXXXXX") || return 1
    if ! cp -a -- "$backup" "$tmp" || ! mv -fT -- "$tmp" "$config"; then
        rm -f -- "$tmp"; return 1
    fi
    sshd -t -f "$config"
}

ssh_editor_interactive() {
    show_header
    printf '%b' "${CYAN}INTERACTIVE SSH CONFIGURATION EDITOR${NC}\n\n"
    local config="/etc/ssh/sshd_config" dropins="/etc/ssh/sshd_config.d"
    local effective directive value current choice candidate before answer
    local key_ok=no admin_ok=no firewall_ok=no admin_user=""
    local socket_state service_name="" rollback_ok=yes diff_status backup

    if (( EUID != 0 )); then error "Run as root to edit SSH configuration."; pause_menu; return; fi
    if ! command -v sshd >/dev/null 2>&1 || ! command -v systemctl >/dev/null 2>&1; then
        error "sshd and systemctl are required."; pause_menu; return
    fi
    if ! ssh_config_editor_supported "$config" "$dropins"; then
        warning "Include, Match, or drop-in files detected. This editor supports only a simple global configuration."
        info "No changes made; complex layouts remain read-only."; pause_menu; return
    fi
    if ! sshd -t -f "$config"; then error "Current SSH configuration is invalid."; pause_menu; return; fi
    socket_state=$(systemctl show -p ActiveState --value ssh.socket 2>/dev/null) || socket_state=""
    if [[ "$socket_state" != inactive ]]; then
        warning "ssh.socket is active or its state is unknown (${socket_state:-unknown}); editing is blocked."
        pause_menu; return
    fi
    effective=$(sshd -T -f "$config" 2>/dev/null) || { error "Cannot read effective SSH settings."; pause_menu; return; }
    printf "Current effective settings:\n"
    for directive in PermitRootLogin PasswordAuthentication PubkeyAuthentication MaxAuthTries LoginGraceTime Port; do
        current=$(awk -v key="${directive,,}" 'tolower($1)==key {print $2; exit}' <<< "$effective")
        printf "  %-24s %s\n" "$directive" "${current:-unknown}"
    done
    printf "\n1 PermitRootLogin (no/prohibit-password)\n2 PasswordAuthentication (yes/no)\n3 PubkeyAuthentication (yes only)\n4 MaxAuthTries (3/4/5)\n5 LoginGraceTime (30/60)\n6 Port (1-65535)\n0 Cancel\n"
    read -r -p "Choice: " choice || { pause_menu; return; }
    case "$choice" in
        1) directive=PermitRootLogin; read -r -p "Value: " value || return; [[ "$value" == no || "$value" == prohibit-password ]] || { warning "Invalid value."; pause_menu; return; } ;;
        2) directive=PasswordAuthentication; read -r -p "Value (yes/no): " value || return; [[ "$value" == yes || "$value" == no ]] || { warning "Invalid value."; pause_menu; return; } ;;
        3) directive=PubkeyAuthentication; value=yes ;;
        4) directive=MaxAuthTries; read -r -p "Value (3/4/5): " value || return; [[ "$value" == 3 || "$value" == 4 || "$value" == 5 ]] || { warning "Invalid value."; pause_menu; return; } ;;
        5) directive=LoginGraceTime; read -r -p "Seconds (30/60): " value || return; [[ "$value" == 30 || "$value" == 60 ]] || { warning "Invalid value."; pause_menu; return; } ;;
        6)
            directive=Port
            read -r -p "TCP port: " value || return
            if [[ ! "$value" =~ ^[0-9]{1,5}$ ]] || (( 10#$value < 1 || 10#$value > 65535 )); then
                warning "Invalid port."; pause_menu; return
            fi
            value=$((10#$value))
            ;;
        0) return ;;
        *) warning "Invalid selection."; pause_menu; return ;;
    esac
    case "${directive,,}:${value,,}" in
        passwordauthentication:no)
            read -r -p "Verified key login in a separate session? Type YES: " answer || return
            [[ "$answer" == YES ]] || { warning "Not confirmed."; pause_menu; return; }; key_ok=yes ;;
        permitrootlogin:no)
            read -r -p "Existing sudo/wheel administrator username: " admin_user || return
            [[ -n "$admin_user" ]] || { warning "Username required."; pause_menu; return; }
            read -r -p "Confirmed this account can administer the server? Type YES: " answer || return
            [[ "$answer" == YES ]] || { warning "Not confirmed."; pause_menu; return; }; admin_ok=yes ;;
        port:*)
            read -r -p "Confirmed target TCP port is allowed by firewall policy? Type YES: " answer || return
            [[ "$answer" == YES ]] || { warning "Not confirmed."; pause_menu; return; }; firewall_ok=yes ;;
    esac

    before=$(_ssh_config_file_fingerprint "$config") || { error "Cannot fingerprint configuration."; pause_menu; return; }
    candidate=$(ssh_config_editor_stage "$config" "$directive" "$value") || { error "Cannot stage change."; pause_menu; return; }
    SSH_EDITOR_PENDING_DIRECTIVE="$directive"
    SSH_EDITOR_PENDING_VALUE="$value"
    SSH_EDITOR_KEY_CONFIRMED="$key_ok"
    SSH_EDITOR_ADMIN_CONFIRMED="$admin_ok"
    SSH_EDITOR_FIREWALL_CONFIRMED="$firewall_ok"
    SSH_EDITOR_SSHD_BIN=sshd
    SSH_EDITOR_ADMIN_USER="$admin_user"
    if ! ssh_config_editor_pending_validator "$candidate"; then
        rm -f -- "$candidate"
        error "Safety or effective-value validation failed; no changes made."; pause_menu; return
    fi
    printf "\nProposed change:\n"
    if diff -u -- "$config" "$candidate"; then :; else
        diff_status=$?
        if (( diff_status > 1 )); then rm -f -- "$candidate"; error "Diff failed."; pause_menu; return; fi
    fi
    rm -f -- "$candidate"
    read -r -p "Type APPLY to back up, commit, and reload SSH: " answer || return
    if [[ "$answer" != APPLY ]]; then info "Cancelled; no changes made."; pause_menu; return; fi
    if [[ "$(_ssh_config_file_fingerprint "$config")" != "$before" ]]; then
        error "Configuration changed after preview; reopen the editor."; pause_menu; return
    fi
    SSH_CONFIG_LAST_BACKUP=""
    if ! ssh_config_editor_transaction "$config" "$directive" "$value" ssh_config_editor_pending_validator "$before"; then
        error "Transaction failed; no change was committed."; pause_menu; return
    fi
    backup="$SSH_CONFIG_LAST_BACKUP"
    if ! sshd -t -f "$config"; then rollback_ok=no; fi
    if [[ "$rollback_ok" == yes ]]; then
        if systemctl show -p LoadState --value ssh.service 2>/dev/null | grep -qx loaded; then service_name=ssh
        elif systemctl show -p LoadState --value sshd.service 2>/dev/null | grep -qx loaded; then service_name=sshd
        else service_name=""; fi
        if [[ -z "$service_name" ]] || ! systemctl reload "$service_name"; then rollback_ok=no; fi
    fi
    if [[ "$rollback_ok" != yes ]]; then
        error "Post-apply validation or reload failed; rolling back."
        if ssh_config_editor_restore_backup "$config" "$backup"; then
            if [[ -n "$service_name" ]]; then systemctl reload "$service_name" || warning "File restored but reload failed; inspect SSH service."; fi
            warning "Original file restored from $backup"
        else
            error "CRITICAL: rollback failed. Restore manually from $backup"
        fi
        pause_menu; return
    fi
    success "SSH setting applied and service reloaded."
    info "Backup: $backup"
    log_action "SSH directive changed: $directive=$value; backup=$backup"
    pause_menu
}

ssh_editor_safe_mode() {
    show_header
    printf '%b' "${CYAN}SSH EDITOR PREFLIGHT (READ-ONLY)${NC}\\n\\n"
    local config="/etc/ssh/sshd_config"
    if [[ ! -f "$config" ]]; then error "Missing $config"; pause_menu; return; fi
    if ! sshd -t 2>/dev/null; then
        error "Current SSH configuration is invalid; fix it before editing."
        pause_menu; return
    fi
    if ! ssh_config_editor_supported "$config" "/etc/ssh/sshd_config.d"; then
        warning "Include/Match/drop-in configuration detected. Editor refuses this layout."
    elif systemctl is-active --quiet ssh.socket 2>/dev/null; then
        warning "Socket activation is active. Editor refuses to proceed."
    else
        success "Config appears eligible for a limited editor (still not enabled for writes)."
    fi
    info "No changes made."
    pause_menu
}

ssh_hardening_profile_preview() {
    show_header
    printf '%b' "${CYAN}SSH HARDENING PROFILE — PREVIEW ONLY${NC}\\n\\n"
    local config="/etc/ssh/sshd_config" effective root_value pass_value pub_value tries grace choice
    if [[ ! -f "$config" ]] || ! command -v sshd >/dev/null 2>&1; then
        error "sshd_config or sshd is missing."
        pause_menu; return
    fi
    if ! sshd -t 2>/dev/null; then
        error "Current config is invalid. No changes will be made."
        pause_menu; return
    fi
    if grep -Eq '^[[:space:]]*(Include|Match)[[:space:]]+' "$config" || { [[ -d /etc/ssh/sshd_config.d ]] && compgen -G '/etc/ssh/sshd_config.d/*.conf' >/dev/null; }; then
        warning "Complex Include/Match/drop-in config detected. Preview only; editor will not write."
    fi
    effective=$(sshd -T 2>/dev/null) || { error "Unable to obtain effective SSH config."; pause_menu; return; }
    root_value=$(awk '$1=="permitrootlogin"{print $2}' <<< "$effective" | tail -n1)
    pass_value=$(awk '$1=="passwordauthentication"{print $2}' <<< "$effective" | tail -n1)
    pub_value=$(awk '$1=="pubkeyauthentication"{print $2}' <<< "$effective" | tail -n1)
    tries=$(awk '$1=="maxauthtries"{print $2}' <<< "$effective" | tail -n1)
    grace=$(awk '$1=="logingracetime"{print $2}' <<< "$effective" | tail -n1)
    printf "Current effective settings:\\n PermitRootLogin: %s\\n PasswordAuthentication: %s\\n PubkeyAuthentication: %s\\n MaxAuthTries: %s\\n LoginGraceTime: %s\\n\\n" "$root_value" "$pass_value" "$pub_value" "$tries" "$grace"
    printf "Choose a preview profile (nothing will be written):\\n"
    printf "1. Recommended: RootLogin no, PasswordAuthentication no, PubkeyAuthentication yes, MaxAuthTries 3, LoginGraceTime 30\\n"
    printf "2. Conservative: RootLogin prohibit-password, PasswordAuthentication yes, PubkeyAuthentication yes, MaxAuthTries 3, LoginGraceTime 30\\n"
    printf "0. Cancel\\n"
    read -r -p "Choice: " choice || { pause_menu; return; }
    case "$choice" in
        1) root_value=no; pass_value=no; pub_value=yes; tries=3; grace=30 ;;
        2) root_value=prohibit-password; pass_value=yes; pub_value=yes; tries=3; grace=30 ;;
        0) return ;;
        *) warning "Invalid choice."; pause_menu; return ;;
    esac
    printf "\\nProposed values (preview):\\n PermitRootLogin %s\\n PasswordAuthentication %s\\n PubkeyAuthentication %s\\n MaxAuthTries %s\\n LoginGraceTime %s\\n\\n" "$root_value" "$pass_value" "$pub_value" "$tries" "$grace"
    warning "Preview only: no file edits, service reload, or firewall changes were made."
    log_action "SSH hardening profile preview selected: $choice (no modifications)"
    pause_menu
}


ssh_configuration_menu() {
    local choice
    while true; do
        show_header
        printf '%b' "${CYAN}SSH MANAGEMENT${NC}\n\n"
        printf "1. Full SSH security audit (read-only)\n"
        printf "2. Show effective SSH settings\n"
        printf "3. Inspect user authorized_keys (root included)\n"
        printf "4. Inspect server Host Keys\n"
        printf "5. Editor preflight (read-only)\n"
        printf "6. Interactive SSH configuration editor\n"
        printf "7. Create SSH configuration backup\n\n"
        separator
        printf "0. Back\n\n"
        read -r -p 'Select an option: ' choice || return
        case "$choice" in
            1) ssh_audit_screen ;;
            2) ssh_show_effective_config ;;
            3) ssh_keys_audit_screen ;;
            4) ssh_hostkeys_screen ;;
            5) ssh_editor_safe_mode ;;
            6) ssh_editor_interactive ;;
            7) ssh_backup_configs ;;
            0) return ;;
            *) warning "Invalid selection."; sleep 1 ;;
        esac
    done
}

audit_firewall() {
    if ! command -v ufw >/dev/null 2>&1; then audit_add WARN "UFW firewall" "Not installed"; return; fi
    local status
    status=$(ufw status 2>/dev/null | head -n1)
    if [[ "$status" == "Status: active" ]]; then
        audit_add OK "UFW firewall" "Active"
        local rules
        rules=$(ufw status 2>/dev/null | sed -n '2,8p' | paste -sd '; ' -)
        audit_add INFO "Firewall rules (sample)" "${rules:-No rules shown}"
    else
        audit_add WARN "UFW firewall" "${status:-Status unavailable}"
    fi
}

audit_fail2ban() {
    if ! command -v fail2ban-client >/dev/null 2>&1; then audit_add WARN "Fail2Ban" "Not installed"; return; fi
    if ! systemctl is-active --quiet fail2ban; then audit_add WARN "Fail2Ban service" "Installed but inactive"; return; fi
    audit_add OK "Fail2Ban service" "Active"
    local jails
    if jails=$(fail2ban-client status 2>/dev/null); then
        jails=$(sed -n 's/.*Jail list:[[:space:]]*//p' <<< "$jails" | tr -d ' ')
        if [[ -n "$jails" ]]; then
            audit_add OK "Fail2Ban jails" "$jails"
        else
            audit_add WARN "Fail2Ban jails" "No jails listed"
        fi
    else
        audit_add WARN "Fail2Ban status" "Could not read jail status"
    fi
}

audit_swap() {
    local total
    total=$(awk '/SwapTotal:/ {print $2}' /proc/meminfo)
    if (( ${total:-0} > 0 )) && swapon --show --noheadings 2>/dev/null | grep -q .; then
        audit_add OK "Swap" "Active; total configured: ${total} KiB"
    else
        audit_add WARN "Swap" "No active swap detected"
    fi
}

audit_updates() {
    if command -v apt-get >/dev/null 2>&1; then
        if [[ -f /var/lib/apt/lists/lock ]]; then audit_add INFO "Package updates" "APT metadata present; update check not run (read-only audit)" 
        else audit_add INFO "Package updates" "APT detected; audit does not refresh package lists"; fi
    else
        audit_add INFO "Package updates" "APT not detected; skipped"
    fi
    if dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q 'install ok installed'; then
        audit_add OK "Automatic security updates" "unattended-upgrades installed"
    else
        audit_add WARN "Automatic security updates" "unattended-upgrades not installed"
    fi
}

audit_sysctl() {
    local key value
    for key in net.ipv4.ip_forward net.ipv4.conf.all.accept_redirects net.ipv4.conf.all.send_redirects net.ipv4.conf.all.rp_filter; do
        if value=$(sysctl -n "$key" 2>/dev/null); then
            audit_add INFO "Sysctl: $key" "$value (value reported; suitability depends on use)"
        else
            audit_add WARN "Sysctl: $key" "Unable to read"
        fi
    done
}

audit_basic() {
    show_header
    printf '%b' "${CYAN}READ-ONLY SYSTEM AUDIT${NC}\\n\\n"
    audit_reset
    audit_add INFO "OS" "${OS_NAME} ${OS_VERSION} (${OS_ID})"
    audit_ssh
    audit_ssh_host_keys
    audit_firewall
    audit_fail2ban
    audit_swap
    audit_updates
    audit_sysctl
    audit_print
    log_action "Audit completed: ok=$AUDIT_OK warn=$AUDIT_WARN fail=$AUDIT_FAIL info=$AUDIT_INFO"
    pause_menu
}

# Feature modules are placeholders until individually designed and implemented.
# Selecting one currently makes no system changes.
module_placeholder() {
    local module_name=$1
    show_header
    info "Module '${module_name}' is not implemented yet. No changes were made."
    log_action "Placeholder selected: ${module_name}"
    pause_menu
}

main_menu() {
    local choice
    while true; do
        show_header
        printf '%b' "\033[1;37mSERVER CONFIGURATION${NC}\n\n"
        printf " 1. System updates\n"
        printf " 2. SSH configuration\n"
        printf " 3. UFW Firewall\n"
        printf " 4. Fail2Ban\n"
        printf " 5. Sysctl hardening\n"
        printf " 6. Swap\n"
        printf " 7. Utilities\n"
        printf " 8. Security auto-updates\n"
        printf " 9. Additional security settings\n\n"
        separator
        printf "10. System audit (read-only)\n"
        printf "11. Apply all recommended settings\n"
        printf "12. Configuration backups\n"
        printf "13. Restore configuration\n\n"
        printf " 0. Exit\n\n"
        read -r -p 'Select an option: ' choice || exit 0
        case "$choice" in
            1) module_placeholder 'System updates' ;;
            2) ssh_configuration_menu ;;
            3) module_placeholder 'UFW Firewall' ;;
            4) module_placeholder 'Fail2Ban' ;;
            5) module_placeholder 'Sysctl' ;;
            6) module_placeholder 'Swap' ;;
            7) module_placeholder 'Utilities' ;;
            8) module_placeholder 'Security auto-updates' ;;
            9) module_placeholder 'Additional security' ;;
            10) audit_basic ;;
            11) module_placeholder 'Apply all' ;;
            12) module_placeholder 'Backup' ;;
            13) module_placeholder 'Restore' ;;
            0) log_action 'Exited'; printf '\n'; success 'Exiting.'; exit 0 ;;
            *) warning 'Invalid selection.'; sleep 1 ;;
        esac
    done
}

# Source-safe guard: tests can load functions without starting the interactive program.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    trap 'on_error $LINENO' ERR
    trap on_interrupt INT TERM
    check_root
    check_os
    initialize
    main_menu
fi
\t'"$digest"# 1) lock the target, 2) stage beside it, 3) validate the candidate,
# 4) create a persistent metadata-preserving backup, 5) recheck the source,
# 6) atomically rename the validated candidate over the source.
# The validator receives the candidate path as its only argument.
# Validate a staged candidate with the real OpenSSH daemon parser.
# Optional second argument allows tests to supply an explicit sshd binary.
ssh_config_validate_openssh_candidate() {
    local candidate="$1" sshd_bin="${2:-sshd}"

    [[ -f "$candidate" && ! -L "$candidate" ]] || return 1
    command -v "$sshd_bin" >/dev/null 2>&1 || [[ -x "$sshd_bin" ]] || return 1
    "$sshd_bin" -t -f "$candidate"
}

ssh_config_validate_openssh_setting() {
    local candidate="$1" directive="$2" expected="$3" sshd_bin="${4:-sshd}" connection_spec="${5:-}" effective actual expected_lc

    [[ -f "$candidate" && ! -L "$candidate" ]] || return 1
    [[ "$directive" =~ ^[A-Za-z][A-Za-z0-9]*$ ]] || return 1
    [[ "$expected" =~ ^[A-Za-z0-9._@:/,-]+$ ]] || return 1
    command -v "$sshd_bin" >/dev/null 2>&1 || [[ -x "$sshd_bin" ]] || return 1

    "$sshd_bin" -t -f "$candidate" || return 1
    if [[ -n "$connection_spec" ]]; then
        effective=$("$sshd_bin" -T -f "$candidate" -C "$connection_spec") || return 1
    else
        effective=$("$sshd_bin" -T -f "$candidate") || return 1
    fi

    actual=$(awk -v key="$directive" 'tolower($1) == tolower(key) { $1=""; sub(/^[[:space:]]+/, ""); print; found=1; exit } END { if (!found) exit 1 }' <<< "$effective") || return 1
    expected_lc=$(printf "%s" "$expected" | tr "[:upper:]" "[:lower:]")
    [[ "$(printf "%s" "$actual" | tr "[:upper:]" "[:lower:]")" == "$expected_lc" ]]
}

# Refuse risky SSH changes unless the required access and network safeguards are confirmed.
ssh_config_editor_safety_guard() {
    local candidate="$1" directive="$2" expected="$3" key_confirmed="${4:-no}" admin_confirmed="${5:-no}" firewall_confirmed="${6:-no}" sshd_bin="${7:-sshd}" admin_user="${8:-}"
    local effective pubkey current_port new_port ufw_status socket_state admin_uid admin_groups

    ssh_config_validate_openssh_candidate "$candidate" "$sshd_bin" || return 1
    effective=$("$sshd_bin" -T -f "$candidate") || return 1

    case "${directive,,}:${expected,,}" in
        passwordauthentication:no)
            [[ "$key_confirmed" == yes ]] || return 1
            pubkey=$(awk '$1 == "pubkeyauthentication" { print $2; exit }' <<< "$effective")
            [[ "${pubkey,,}" == yes ]] || return 1
            ;;
        permitrootlogin:no)
            [[ "$admin_confirmed" == yes && -n "$admin_user" ]] || return 1
            admin_uid=$(id -u -- "$admin_user" 2>/dev/null) || return 1
            [[ "$admin_uid" =~ ^[0-9]+$ && "$admin_uid" != 0 ]] || return 1
            admin_groups=$(id -nG -- "$admin_user" 2>/dev/null) || return 1
            grep -Eq "(^|[[:space:]])(sudo|wheel)([[:space:]]|$)" <<< "$admin_groups" || return 1
            ;;
        port:*)
            [[ "$expected" =~ ^[0-9]{1,5}$ ]] || return 1
            new_port=$((10#$expected))
            (( new_port >= 1 && new_port <= 65535 )) || return 1
            current_port=$("$sshd_bin" -T 2>/dev/null | awk '$1 == "port" { print $2; exit }') || current_port=""
            if [[ "$current_port" != "$expected" ]]; then
                command -v systemctl >/dev/null 2>&1 || return 1
                socket_state=$(systemctl show -p ActiveState --value ssh.socket 2>/dev/null) || return 1
                case "$socket_state" in
                    inactive) ;;
                    active) return 1 ;;
                    *) return 1 ;;
                esac
                if command -v ufw >/dev/null 2>&1; then
                    ufw_status=$(ufw status 2>/dev/null | head -n1) || return 1
                    if [[ "$ufw_status" =~ ^Status:[[:space:]]*active$ ]]; then
                        ufw status 2>/dev/null | awk -v port="$expected" 'tolower($1) == port "/tcp" || tolower($1) == port { found=1 } END { exit !found }' || return 1
                    elif [[ "$ufw_status" =~ ^Status:[[:space:]]*inactive$ ]]; then
                        [[ "$firewall_confirmed" == yes ]] || return 1
                    else
                        return 1
                    fi
                else
                    [[ "$firewall_confirmed" == yes ]] || return 1
                fi
            fi
            ;;
    esac

    ssh_config_validate_openssh_setting "$candidate" "$directive" "$expected" "$sshd_bin"
}

ssh_config_editor_transaction() {
    local config="$1" key="$2" value="$3" validator="$4" expected_before="${5:-}"
    local candidate="" backup="" lock_file="" before="" after="" dir
    local lock_fd

    [[ -f "$config" && ! -L "$config" ]] || return 1
    [[ -n "$validator" ]] || return 1
    command -v "$validator" >/dev/null 2>&1 || declare -F "$validator" >/dev/null 2>&1 || return 1
    command -v flock >/dev/null 2>&1 || return 1

    # Resolve relative paths and symlinked parent components once; the final file
    # itself must remain a regular, non-symlink file.
    config=$(realpath -e -- "$config") || return 1
    [[ -f "$config" && ! -L "$config" ]] || return 1
    dir=$(dirname -- "$config")
    [[ -d "$dir" && -w "$dir" ]] || return 1
    [[ "$(stat -c '%h' -- "$config" 2>/dev/null)" == 1 ]] || return 1

    lock_file="${config}.lock"
    exec {lock_fd}>"$lock_file" || return 1
    if ! flock -n "$lock_fd"; then
        exec {lock_fd}>&-
        return 1
    fi

    before=$(_ssh_config_file_fingerprint "$config") || {
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }
    if [[ -n "$expected_before" && "$before" != "$expected_before" ]]; then
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi
    candidate=$(ssh_config_editor_stage "$config" "$key" "$value") || {
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }

    if ! "$validator" "$candidate"; then
        rm -f -- "$candidate"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    after=$(_ssh_config_file_fingerprint "$config") || after=""
    if [[ "$before" != "$after" ]]; then
        rm -f -- "$candidate"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    backup=$(mktemp "${config}.backup.XXXXXX") || {
        rm -f -- "$candidate"
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }
    if ! cp -a -- "$config" "$backup"; then
        rm -f -- "$candidate" "$backup"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    # Detect modifications that happened while the backup was being created.
    after=$(_ssh_config_file_fingerprint "$config") || after=""
    if [[ "$before" != "$after" ]]; then
        rm -f -- "$candidate" "$backup"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    if ! mv -fT -- "$candidate" "$config"; then
        rm -f -- "$candidate" "$backup"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    SSH_CONFIG_LAST_BACKUP="$backup"
    flock -u "$lock_fd"
    exec {lock_fd}>&-
    printf 'SSH configuration backup: %s\n' "$backup" >&2
    return 0
}


ssh_config_editor_pending_validator() {
    ssh_config_editor_safety_guard "$1" "$SSH_EDITOR_PENDING_DIRECTIVE" "$SSH_EDITOR_PENDING_VALUE" \
        "$SSH_EDITOR_KEY_CONFIRMED" "$SSH_EDITOR_ADMIN_CONFIRMED" \
        "$SSH_EDITOR_FIREWALL_CONFIRMED" "$SSH_EDITOR_SSHD_BIN" "$SSH_EDITOR_ADMIN_USER"
}

ssh_config_editor_restore_backup() {
    local config="$1" backup="$2" tmp
    [[ -f "$backup" && ! -L "$backup" && -f "$config" && ! -L "$config" ]] || return 1
    tmp=$(mktemp "${config}.rollback.XXXXXX") || return 1
    if ! cp -a -- "$backup" "$tmp" || ! mv -fT -- "$tmp" "$config"; then
        rm -f -- "$tmp"; return 1
    fi
    sshd -t -f "$config"
}

ssh_editor_interactive() {
    show_header
    printf '%b' "${CYAN}INTERACTIVE SSH CONFIGURATION EDITOR${NC}\n\n"
    local config="/etc/ssh/sshd_config" dropins="/etc/ssh/sshd_config.d"
    local effective directive value current choice candidate before answer
    local key_ok=no admin_ok=no firewall_ok=no admin_user=""
    local socket_state service_name="" rollback_ok=yes diff_status backup

    if (( EUID != 0 )); then error "Run as root to edit SSH configuration."; pause_menu; return; fi
    if ! command -v sshd >/dev/null 2>&1 || ! command -v systemctl >/dev/null 2>&1; then
        error "sshd and systemctl are required."; pause_menu; return
    fi
    if ! ssh_config_editor_supported "$config" "$dropins"; then
        warning "Include, Match, or drop-in files detected. This editor supports only a simple global configuration."
        info "No changes made; complex layouts remain read-only."; pause_menu; return
    fi
    if ! sshd -t -f "$config"; then error "Current SSH configuration is invalid."; pause_menu; return; fi
    socket_state=$(systemctl show -p ActiveState --value ssh.socket 2>/dev/null) || socket_state=""
    if [[ "$socket_state" != inactive ]]; then
        warning "ssh.socket is active or its state is unknown (${socket_state:-unknown}); editing is blocked."
        pause_menu; return
    fi
    effective=$(sshd -T -f "$config" 2>/dev/null) || { error "Cannot read effective SSH settings."; pause_menu; return; }
    printf "Current effective settings:\n"
    for directive in PermitRootLogin PasswordAuthentication PubkeyAuthentication MaxAuthTries LoginGraceTime Port; do
        current=$(awk -v key="${directive,,}" 'tolower($1)==key {print $2; exit}' <<< "$effective")
        printf "  %-24s %s\n" "$directive" "${current:-unknown}"
    done
    printf "\n1 PermitRootLogin (no/prohibit-password)\n2 PasswordAuthentication (yes/no)\n3 PubkeyAuthentication (yes only)\n4 MaxAuthTries (3/4/5)\n5 LoginGraceTime (30/60)\n6 Port (1-65535)\n0 Cancel\n"
    read -r -p "Choice: " choice || { pause_menu; return; }
    case "$choice" in
        1) directive=PermitRootLogin; read -r -p "Value: " value || return; [[ "$value" == no || "$value" == prohibit-password ]] || { warning "Invalid value."; pause_menu; return; } ;;
        2) directive=PasswordAuthentication; read -r -p "Value (yes/no): " value || return; [[ "$value" == yes || "$value" == no ]] || { warning "Invalid value."; pause_menu; return; } ;;
        3) directive=PubkeyAuthentication; value=yes ;;
        4) directive=MaxAuthTries; read -r -p "Value (3/4/5): " value || return; [[ "$value" == 3 || "$value" == 4 || "$value" == 5 ]] || { warning "Invalid value."; pause_menu; return; } ;;
        5) directive=LoginGraceTime; read -r -p "Seconds (30/60): " value || return; [[ "$value" == 30 || "$value" == 60 ]] || { warning "Invalid value."; pause_menu; return; } ;;
        6)
            directive=Port
            read -r -p "TCP port: " value || return
            if [[ ! "$value" =~ ^[0-9]{1,5}$ ]] || (( 10#$value < 1 || 10#$value > 65535 )); then
                warning "Invalid port."; pause_menu; return
            fi
            value=$((10#$value))
            ;;
        0) return ;;
        *) warning "Invalid selection."; pause_menu; return ;;
    esac
    case "${directive,,}:${value,,}" in
        passwordauthentication:no)
            read -r -p "Verified key login in a separate session? Type YES: " answer || return
            [[ "$answer" == YES ]] || { warning "Not confirmed."; pause_menu; return; }; key_ok=yes ;;
        permitrootlogin:no)
            read -r -p "Existing sudo/wheel administrator username: " admin_user || return
            [[ -n "$admin_user" ]] || { warning "Username required."; pause_menu; return; }
            read -r -p "Confirmed this account can administer the server? Type YES: " answer || return
            [[ "$answer" == YES ]] || { warning "Not confirmed."; pause_menu; return; }; admin_ok=yes ;;
        port:*)
            read -r -p "Confirmed target TCP port is allowed by firewall policy? Type YES: " answer || return
            [[ "$answer" == YES ]] || { warning "Not confirmed."; pause_menu; return; }; firewall_ok=yes ;;
    esac

    before=$(_ssh_config_file_fingerprint "$config") || { error "Cannot fingerprint configuration."; pause_menu; return; }
    candidate=$(ssh_config_editor_stage "$config" "$directive" "$value") || { error "Cannot stage change."; pause_menu; return; }
    SSH_EDITOR_PENDING_DIRECTIVE="$directive"
    SSH_EDITOR_PENDING_VALUE="$value"
    SSH_EDITOR_KEY_CONFIRMED="$key_ok"
    SSH_EDITOR_ADMIN_CONFIRMED="$admin_ok"
    SSH_EDITOR_FIREWALL_CONFIRMED="$firewall_ok"
    SSH_EDITOR_SSHD_BIN=sshd
    SSH_EDITOR_ADMIN_USER="$admin_user"
    if ! ssh_config_editor_pending_validator "$candidate"; then
        rm -f -- "$candidate"
        error "Safety or effective-value validation failed; no changes made."; pause_menu; return
    fi
    printf "\nProposed change:\n"
    if diff -u -- "$config" "$candidate"; then :; else
        diff_status=$?
        if (( diff_status > 1 )); then rm -f -- "$candidate"; error "Diff failed."; pause_menu; return; fi
    fi
    rm -f -- "$candidate"
    read -r -p "Type APPLY to back up, commit, and reload SSH: " answer || return
    if [[ "$answer" != APPLY ]]; then info "Cancelled; no changes made."; pause_menu; return; fi
    if [[ "$(_ssh_config_file_fingerprint "$config")" != "$before" ]]; then
        error "Configuration changed after preview; reopen the editor."; pause_menu; return
    fi
    SSH_CONFIG_LAST_BACKUP=""
    if ! ssh_config_editor_transaction "$config" "$directive" "$value" ssh_config_editor_pending_validator "$before"; then
        error "Transaction failed; no change was committed."; pause_menu; return
    fi
    backup="$SSH_CONFIG_LAST_BACKUP"
    if ! sshd -t -f "$config"; then rollback_ok=no; fi
    if [[ "$rollback_ok" == yes ]]; then
        if systemctl show -p LoadState --value ssh.service 2>/dev/null | grep -qx loaded; then service_name=ssh
        elif systemctl show -p LoadState --value sshd.service 2>/dev/null | grep -qx loaded; then service_name=sshd
        else service_name=""; fi
        if [[ -z "$service_name" ]] || ! systemctl reload "$service_name"; then rollback_ok=no; fi
    fi
    if [[ "$rollback_ok" != yes ]]; then
        error "Post-apply validation or reload failed; rolling back."
        if ssh_config_editor_restore_backup "$config" "$backup"; then
            if [[ -n "$service_name" ]]; then systemctl reload "$service_name" || warning "File restored but reload failed; inspect SSH service."; fi
            warning "Original file restored from $backup"
        else
            error "CRITICAL: rollback failed. Restore manually from $backup"
        fi
        pause_menu; return
    fi
    success "SSH setting applied and service reloaded."
    info "Backup: $backup"
    log_action "SSH directive changed: $directive=$value; backup=$backup"
    pause_menu
}

ssh_editor_safe_mode() {
    show_header
    printf '%b' "${CYAN}SSH EDITOR PREFLIGHT (READ-ONLY)${NC}\\n\\n"
    local config="/etc/ssh/sshd_config"
    if [[ ! -f "$config" ]]; then error "Missing $config"; pause_menu; return; fi
    if ! sshd -t 2>/dev/null; then
        error "Current SSH configuration is invalid; fix it before editing."
        pause_menu; return
    fi
    if ! ssh_config_editor_supported "$config" "/etc/ssh/sshd_config.d"; then
        warning "Include/Match/drop-in configuration detected. Editor refuses this layout."
    elif systemctl is-active --quiet ssh.socket 2>/dev/null; then
        warning "Socket activation is active. Editor refuses to proceed."
    else
        success "Config appears eligible for a limited editor (still not enabled for writes)."
    fi
    info "No changes made."
    pause_menu
}

ssh_hardening_profile_preview() {
    show_header
    printf '%b' "${CYAN}SSH HARDENING PROFILE — PREVIEW ONLY${NC}\\n\\n"
    local config="/etc/ssh/sshd_config" effective root_value pass_value pub_value tries grace choice
    if [[ ! -f "$config" ]] || ! command -v sshd >/dev/null 2>&1; then
        error "sshd_config or sshd is missing."
        pause_menu; return
    fi
    if ! sshd -t 2>/dev/null; then
        error "Current config is invalid. No changes will be made."
        pause_menu; return
    fi
    if grep -Eq '^[[:space:]]*(Include|Match)[[:space:]]+' "$config" || { [[ -d /etc/ssh/sshd_config.d ]] && compgen -G '/etc/ssh/sshd_config.d/*.conf' >/dev/null; }; then
        warning "Complex Include/Match/drop-in config detected. Preview only; editor will not write."
    fi
    effective=$(sshd -T 2>/dev/null) || { error "Unable to obtain effective SSH config."; pause_menu; return; }
    root_value=$(awk '$1=="permitrootlogin"{print $2}' <<< "$effective" | tail -n1)
    pass_value=$(awk '$1=="passwordauthentication"{print $2}' <<< "$effective" | tail -n1)
    pub_value=$(awk '$1=="pubkeyauthentication"{print $2}' <<< "$effective" | tail -n1)
    tries=$(awk '$1=="maxauthtries"{print $2}' <<< "$effective" | tail -n1)
    grace=$(awk '$1=="logingracetime"{print $2}' <<< "$effective" | tail -n1)
    printf "Current effective settings:\\n PermitRootLogin: %s\\n PasswordAuthentication: %s\\n PubkeyAuthentication: %s\\n MaxAuthTries: %s\\n LoginGraceTime: %s\\n\\n" "$root_value" "$pass_value" "$pub_value" "$tries" "$grace"
    printf "Choose a preview profile (nothing will be written):\\n"
    printf "1. Recommended: RootLogin no, PasswordAuthentication no, PubkeyAuthentication yes, MaxAuthTries 3, LoginGraceTime 30\\n"
    printf "2. Conservative: RootLogin prohibit-password, PasswordAuthentication yes, PubkeyAuthentication yes, MaxAuthTries 3, LoginGraceTime 30\\n"
    printf "0. Cancel\\n"
    read -r -p "Choice: " choice || { pause_menu; return; }
    case "$choice" in
        1) root_value=no; pass_value=no; pub_value=yes; tries=3; grace=30 ;;
        2) root_value=prohibit-password; pass_value=yes; pub_value=yes; tries=3; grace=30 ;;
        0) return ;;
        *) warning "Invalid choice."; pause_menu; return ;;
    esac
    printf "\\nProposed values (preview):\\n PermitRootLogin %s\\n PasswordAuthentication %s\\n PubkeyAuthentication %s\\n MaxAuthTries %s\\n LoginGraceTime %s\\n\\n" "$root_value" "$pass_value" "$pub_value" "$tries" "$grace"
    warning "Preview only: no file edits, service reload, or firewall changes were made."
    log_action "SSH hardening profile preview selected: $choice (no modifications)"
    pause_menu
}


ssh_configuration_menu() {
    local choice
    while true; do
        show_header
        printf '%b' "${CYAN}SSH MANAGEMENT${NC}\n\n"
        printf "1. Full SSH security audit (read-only)\n"
        printf "2. Show effective SSH settings\n"
        printf "3. Inspect user authorized_keys (root included)\n"
        printf "4. Inspect server Host Keys\n"
        printf "5. Editor preflight (read-only)\n"
        printf "6. Interactive SSH configuration editor\n"
        printf "7. Create SSH configuration backup\n\n"
        separator
        printf "0. Back\n\n"
        read -r -p 'Select an option: ' choice || return
        case "$choice" in
            1) ssh_audit_screen ;;
            2) ssh_show_effective_config ;;
            3) ssh_keys_audit_screen ;;
            4) ssh_hostkeys_screen ;;
            5) ssh_editor_safe_mode ;;
            6) ssh_editor_interactive ;;
            7) ssh_backup_configs ;;
            0) return ;;
            *) warning "Invalid selection."; sleep 1 ;;
        esac
    done
}

audit_firewall() {
    if ! command -v ufw >/dev/null 2>&1; then audit_add WARN "UFW firewall" "Not installed"; return; fi
    local status
    status=$(ufw status 2>/dev/null | head -n1)
    if [[ "$status" == "Status: active" ]]; then
        audit_add OK "UFW firewall" "Active"
        local rules
        rules=$(ufw status 2>/dev/null | sed -n '2,8p' | paste -sd '; ' -)
        audit_add INFO "Firewall rules (sample)" "${rules:-No rules shown}"
    else
        audit_add WARN "UFW firewall" "${status:-Status unavailable}"
    fi
}

audit_fail2ban() {
    if ! command -v fail2ban-client >/dev/null 2>&1; then audit_add WARN "Fail2Ban" "Not installed"; return; fi
    if ! systemctl is-active --quiet fail2ban; then audit_add WARN "Fail2Ban service" "Installed but inactive"; return; fi
    audit_add OK "Fail2Ban service" "Active"
    local jails
    if jails=$(fail2ban-client status 2>/dev/null); then
        jails=$(sed -n 's/.*Jail list:[[:space:]]*//p' <<< "$jails" | tr -d ' ')
        if [[ -n "$jails" ]]; then
            audit_add OK "Fail2Ban jails" "$jails"
        else
            audit_add WARN "Fail2Ban jails" "No jails listed"
        fi
    else
        audit_add WARN "Fail2Ban status" "Could not read jail status"
    fi
}

audit_swap() {
    local total
    total=$(awk '/SwapTotal:/ {print $2}' /proc/meminfo)
    if (( ${total:-0} > 0 )) && swapon --show --noheadings 2>/dev/null | grep -q .; then
        audit_add OK "Swap" "Active; total configured: ${total} KiB"
    else
        audit_add WARN "Swap" "No active swap detected"
    fi
}

audit_updates() {
    if command -v apt-get >/dev/null 2>&1; then
        if [[ -f /var/lib/apt/lists/lock ]]; then audit_add INFO "Package updates" "APT metadata present; update check not run (read-only audit)" 
        else audit_add INFO "Package updates" "APT detected; audit does not refresh package lists"; fi
    else
        audit_add INFO "Package updates" "APT not detected; skipped"
    fi
    if dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q 'install ok installed'; then
        audit_add OK "Automatic security updates" "unattended-upgrades installed"
    else
        audit_add WARN "Automatic security updates" "unattended-upgrades not installed"
    fi
}

audit_sysctl() {
    local key value
    for key in net.ipv4.ip_forward net.ipv4.conf.all.accept_redirects net.ipv4.conf.all.send_redirects net.ipv4.conf.all.rp_filter; do
        if value=$(sysctl -n "$key" 2>/dev/null); then
            audit_add INFO "Sysctl: $key" "$value (value reported; suitability depends on use)"
        else
            audit_add WARN "Sysctl: $key" "Unable to read"
        fi
    done
}

audit_basic() {
    show_header
    printf '%b' "${CYAN}READ-ONLY SYSTEM AUDIT${NC}\\n\\n"
    audit_reset
    audit_add INFO "OS" "${OS_NAME} ${OS_VERSION} (${OS_ID})"
    audit_ssh
    audit_ssh_host_keys
    audit_firewall
    audit_fail2ban
    audit_swap
    audit_updates
    audit_sysctl
    audit_print
    log_action "Audit completed: ok=$AUDIT_OK warn=$AUDIT_WARN fail=$AUDIT_FAIL info=$AUDIT_INFO"
    pause_menu
}

# Feature modules are placeholders until individually designed and implemented.
# Selecting one currently makes no system changes.
module_placeholder() {
    local module_name=$1
    show_header
    info "Module '${module_name}' is not implemented yet. No changes were made."
    log_action "Placeholder selected: ${module_name}"
    pause_menu
}

main_menu() {
    local choice
    while true; do
        show_header
        printf '%b' "\033[1;37mSERVER CONFIGURATION${NC}\n\n"
        printf " 1. System updates\n"
        printf " 2. SSH configuration\n"
        printf " 3. UFW Firewall\n"
        printf " 4. Fail2Ban\n"
        printf " 5. Sysctl hardening\n"
        printf " 6. Swap\n"
        printf " 7. Utilities\n"
        printf " 8. Security auto-updates\n"
        printf " 9. Additional security settings\n\n"
        separator
        printf "10. System audit (read-only)\n"
        printf "11. Apply all recommended settings\n"
        printf "12. Configuration backups\n"
        printf "13. Restore configuration\n\n"
        printf " 0. Exit\n\n"
        read -r -p 'Select an option: ' choice || exit 0
        case "$choice" in
            1) module_placeholder 'System updates' ;;
            2) ssh_configuration_menu ;;
            3) module_placeholder 'UFW Firewall' ;;
            4) module_placeholder 'Fail2Ban' ;;
            5) module_placeholder 'Sysctl' ;;
            6) module_placeholder 'Swap' ;;
            7) module_placeholder 'Utilities' ;;
            8) module_placeholder 'Security auto-updates' ;;
            9) module_placeholder 'Additional security' ;;
            10) audit_basic ;;
            11) module_placeholder 'Apply all' ;;
            12) module_placeholder 'Backup' ;;
            13) module_placeholder 'Restore' ;;
            0) log_action 'Exited'; printf '\n'; success 'Exiting.'; exit 0 ;;
            *) warning 'Invalid selection.'; sleep 1 ;;
        esac
    done
}

# Source-safe guard: tests can load functions without starting the interactive program.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    trap 'on_error $LINENO' ERR
    trap on_interrupt INT TERM
    check_root
    check_os
    initialize
    main_menu
fi
\t' read -r record_type _ <<< "$record"
        [[ "$record_type" != MATCH ]] || return 1
    done
    return 0
}

# Rewrite exactly one active directive in a supplied file, or append it if absent.
# This helper is intentionally path-parameterized so it can be unit-tested in temp dirs.
# Callers must backup the real file and validate the resulting sshd config before reload.
ssh_config_rewrite_directive() {
    local config="$1" key="$2" value="$3" temp count
    [[ -f "$config" && ! -L "$config" ]] || return 1
    [[ "$key" =~ ^[A-Za-z][A-Za-z0-9]*$ ]] || return 1
    [[ "$value" =~ ^[A-Za-z0-9-]+$ ]] || return 1
    count=$(grep -Eic "^[[:space:]]*${key}[[:space:]]+" "$config" || true)
    (( count <= 1 )) || return 2
    temp=$(mktemp "${config}.tmp.XXXXXX") || return 1
    if awk -v key="$key" -v val="$value" '
        BEGIN { found_directive=0 }
        /^[[:space:]]*#/ { print; next }
        {
            if (tolower($1) == tolower(key) && !found_directive) { print key " " val; found_directive=1; next }
            print
        }
        END { if (!found_directive) print key " " val }
    ' "$config" > "$temp" 2>"$temp.awk.err"; then
        rm -f "$temp.awk.err"
        # Preserve ownership, mode, ACLs, xattrs and security labels before replacement.
        if ! cp --attributes-only --preserve=all -- "$config" "$temp"; then
            rm -f -- "$temp" "$temp.awk.err"
            return 1
        fi
        if ! mv -fT -- "$temp" "$config"; then
            rm -f -- "$temp"
            return 1
        fi
        return 0
    fi
    if [[ -s "$temp.awk.err" ]]; then
        cat "$temp.awk.err" >&2
    fi
    rm -f "$temp" "$temp.awk.err"
    return 1
}

# Transaction wrapper for SSH directive edits. A caller-supplied validator (function or command)
# must validate the candidate configuration. On validation failure, restore the exact prior file.
# Return a stable fingerprint for optimistic-concurrency checks.
_ssh_config_file_fingerprint() {
    local file="$1"
    stat -c '%d:%i:%s:%Y:%Z:%a:%u:%g' -- "$file" 2>/dev/null &&
        sha256sum -- "$file" | awk '{print $1}'
}

# Create an isolated candidate beside the source file; stdout contains its path.
# The source is never opened for writing by this helper.
ssh_config_editor_stage() {
    local config="$1" key="$2" value="$3" candidate

    [[ -f "$config" && ! -L "$config" ]] || return 1
    [[ "$key" =~ ^[A-Za-z][A-Za-z0-9]*$ ]] || return 1
    [[ "$value" =~ ^[A-Za-z0-9-]+$ ]] || return 1
    candidate=$(mktemp "${config}.candidate.XXXXXX") || return 1

    if ! cp -a -- "$config" "$candidate"; then
        rm -f -- "$candidate"
        return 1
    fi
    if ! ssh_config_rewrite_directive "$candidate" "$key" "$value"; then
        rm -f -- "$candidate"
        return 1
    fi
    printf '%s\n' "$candidate"
}

# Transactional SSH edit:
# 1) lock the target, 2) stage beside it, 3) validate the candidate,
# 4) create a persistent metadata-preserving backup, 5) recheck the source,
# 6) atomically rename the validated candidate over the source.
# The validator receives the candidate path as its only argument.
# Validate a staged candidate with the real OpenSSH daemon parser.
# Optional second argument allows tests to supply an explicit sshd binary.
ssh_config_validate_openssh_candidate() {
    local candidate="$1" sshd_bin="${2:-sshd}"

    [[ -f "$candidate" && ! -L "$candidate" ]] || return 1
    command -v "$sshd_bin" >/dev/null 2>&1 || [[ -x "$sshd_bin" ]] || return 1
    "$sshd_bin" -t -f "$candidate"
}

ssh_config_validate_openssh_setting() {
    local candidate="$1" directive="$2" expected="$3" sshd_bin="${4:-sshd}" connection_spec="${5:-}" effective actual expected_lc

    [[ -f "$candidate" && ! -L "$candidate" ]] || return 1
    [[ "$directive" =~ ^[A-Za-z][A-Za-z0-9]*$ ]] || return 1
    [[ "$expected" =~ ^[A-Za-z0-9._@:/,-]+$ ]] || return 1
    command -v "$sshd_bin" >/dev/null 2>&1 || [[ -x "$sshd_bin" ]] || return 1

    "$sshd_bin" -t -f "$candidate" || return 1
    if [[ -n "$connection_spec" ]]; then
        effective=$("$sshd_bin" -T -f "$candidate" -C "$connection_spec") || return 1
    else
        effective=$("$sshd_bin" -T -f "$candidate") || return 1
    fi

    actual=$(awk -v key="$directive" 'tolower($1) == tolower(key) { $1=""; sub(/^[[:space:]]+/, ""); print; found=1; exit } END { if (!found) exit 1 }' <<< "$effective") || return 1
    expected_lc=$(printf "%s" "$expected" | tr "[:upper:]" "[:lower:]")
    [[ "$(printf "%s" "$actual" | tr "[:upper:]" "[:lower:]")" == "$expected_lc" ]]
}

# Refuse risky SSH changes unless the required access and network safeguards are confirmed.
ssh_config_editor_safety_guard() {
    local candidate="$1" directive="$2" expected="$3" key_confirmed="${4:-no}" admin_confirmed="${5:-no}" firewall_confirmed="${6:-no}" sshd_bin="${7:-sshd}" admin_user="${8:-}"
    local effective pubkey current_port new_port ufw_status socket_state admin_uid admin_groups

    ssh_config_validate_openssh_candidate "$candidate" "$sshd_bin" || return 1
    effective=$("$sshd_bin" -T -f "$candidate") || return 1

    case "${directive,,}:${expected,,}" in
        passwordauthentication:no)
            [[ "$key_confirmed" == yes ]] || return 1
            pubkey=$(awk '$1 == "pubkeyauthentication" { print $2; exit }' <<< "$effective")
            [[ "${pubkey,,}" == yes ]] || return 1
            ;;
        permitrootlogin:no)
            [[ "$admin_confirmed" == yes && -n "$admin_user" ]] || return 1
            admin_uid=$(id -u -- "$admin_user" 2>/dev/null) || return 1
            [[ "$admin_uid" =~ ^[0-9]+$ && "$admin_uid" != 0 ]] || return 1
            admin_groups=$(id -nG -- "$admin_user" 2>/dev/null) || return 1
            grep -Eq "(^|[[:space:]])(sudo|wheel)([[:space:]]|$)" <<< "$admin_groups" || return 1
            ;;
        port:*)
            [[ "$expected" =~ ^[0-9]{1,5}$ ]] || return 1
            new_port=$((10#$expected))
            (( new_port >= 1 && new_port <= 65535 )) || return 1
            current_port=$("$sshd_bin" -T 2>/dev/null | awk '$1 == "port" { print $2; exit }') || current_port=""
            if [[ "$current_port" != "$expected" ]]; then
                command -v systemctl >/dev/null 2>&1 || return 1
                socket_state=$(systemctl show -p ActiveState --value ssh.socket 2>/dev/null) || return 1
                case "$socket_state" in
                    inactive) ;;
                    active) return 1 ;;
                    *) return 1 ;;
                esac
                if command -v ufw >/dev/null 2>&1; then
                    ufw_status=$(ufw status 2>/dev/null | head -n1) || return 1
                    if [[ "$ufw_status" =~ ^Status:[[:space:]]*active$ ]]; then
                        ufw status 2>/dev/null | awk -v port="$expected" 'tolower($1) == port "/tcp" || tolower($1) == port { found=1 } END { exit !found }' || return 1
                    elif [[ "$ufw_status" =~ ^Status:[[:space:]]*inactive$ ]]; then
                        [[ "$firewall_confirmed" == yes ]] || return 1
                    else
                        return 1
                    fi
                else
                    [[ "$firewall_confirmed" == yes ]] || return 1
                fi
            fi
            ;;
    esac

    ssh_config_validate_openssh_setting "$candidate" "$directive" "$expected" "$sshd_bin"
}

ssh_config_editor_transaction() {
    local config="$1" key="$2" value="$3" validator="$4" expected_before="${5:-}"
    local candidate="" backup="" lock_file="" before="" after="" dir
    local lock_fd

    [[ -f "$config" && ! -L "$config" ]] || return 1
    [[ -n "$validator" ]] || return 1
    command -v "$validator" >/dev/null 2>&1 || declare -F "$validator" >/dev/null 2>&1 || return 1
    command -v flock >/dev/null 2>&1 || return 1

    # Resolve relative paths and symlinked parent components once; the final file
    # itself must remain a regular, non-symlink file.
    config=$(realpath -e -- "$config") || return 1
    [[ -f "$config" && ! -L "$config" ]] || return 1
    dir=$(dirname -- "$config")
    [[ -d "$dir" && -w "$dir" ]] || return 1
    [[ "$(stat -c '%h' -- "$config" 2>/dev/null)" == 1 ]] || return 1

    lock_file="${config}.lock"
    exec {lock_fd}>"$lock_file" || return 1
    if ! flock -n "$lock_fd"; then
        exec {lock_fd}>&-
        return 1
    fi

    before=$(_ssh_config_file_fingerprint "$config") || {
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }
    if [[ -n "$expected_before" && "$before" != "$expected_before" ]]; then
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi
    candidate=$(ssh_config_editor_stage "$config" "$key" "$value") || {
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }

    if ! "$validator" "$candidate"; then
        rm -f -- "$candidate"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    after=$(_ssh_config_file_fingerprint "$config") || after=""
    if [[ "$before" != "$after" ]]; then
        rm -f -- "$candidate"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    backup=$(mktemp "${config}.backup.XXXXXX") || {
        rm -f -- "$candidate"
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }
    if ! cp -a -- "$config" "$backup"; then
        rm -f -- "$candidate" "$backup"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    # Detect modifications that happened while the backup was being created.
    after=$(_ssh_config_file_fingerprint "$config") || after=""
    if [[ "$before" != "$after" ]]; then
        rm -f -- "$candidate" "$backup"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    if ! mv -fT -- "$candidate" "$config"; then
        rm -f -- "$candidate" "$backup"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    SSH_CONFIG_LAST_BACKUP="$backup"
    flock -u "$lock_fd"
    exec {lock_fd}>&-
    printf 'SSH configuration backup: %s\n' "$backup" >&2
    return 0
}


ssh_config_editor_pending_validator() {
    ssh_config_editor_safety_guard "$1" "$SSH_EDITOR_PENDING_DIRECTIVE" "$SSH_EDITOR_PENDING_VALUE" \
        "$SSH_EDITOR_KEY_CONFIRMED" "$SSH_EDITOR_ADMIN_CONFIRMED" \
        "$SSH_EDITOR_FIREWALL_CONFIRMED" "$SSH_EDITOR_SSHD_BIN" "$SSH_EDITOR_ADMIN_USER"
}

ssh_config_editor_restore_backup() {
    local config="$1" backup="$2" tmp
    [[ -f "$backup" && ! -L "$backup" && -f "$config" && ! -L "$config" ]] || return 1
    tmp=$(mktemp "${config}.rollback.XXXXXX") || return 1
    if ! cp -a -- "$backup" "$tmp" || ! mv -fT -- "$tmp" "$config"; then
        rm -f -- "$tmp"; return 1
    fi
    sshd -t -f "$config"
}

ssh_editor_interactive() {
    show_header
    printf '%b' "${CYAN}INTERACTIVE SSH CONFIGURATION EDITOR${NC}\n\n"
    local config="/etc/ssh/sshd_config" dropins="/etc/ssh/sshd_config.d"
    local effective directive value current choice candidate before answer
    local key_ok=no admin_ok=no firewall_ok=no admin_user=""
    local socket_state service_name="" rollback_ok=yes diff_status backup

    if (( EUID != 0 )); then error "Run as root to edit SSH configuration."; pause_menu; return; fi
    if ! command -v sshd >/dev/null 2>&1 || ! command -v systemctl >/dev/null 2>&1; then
        error "sshd and systemctl are required."; pause_menu; return
    fi
    if ! ssh_config_editor_supported "$config" "$dropins"; then
        warning "Include, Match, or drop-in files detected. This editor supports only a simple global configuration."
        info "No changes made; complex layouts remain read-only."; pause_menu; return
    fi
    if ! sshd -t -f "$config"; then error "Current SSH configuration is invalid."; pause_menu; return; fi
    socket_state=$(systemctl show -p ActiveState --value ssh.socket 2>/dev/null) || socket_state=""
    if [[ "$socket_state" != inactive ]]; then
        warning "ssh.socket is active or its state is unknown (${socket_state:-unknown}); editing is blocked."
        pause_menu; return
    fi
    effective=$(sshd -T -f "$config" 2>/dev/null) || { error "Cannot read effective SSH settings."; pause_menu; return; }
    printf "Current effective settings:\n"
    for directive in PermitRootLogin PasswordAuthentication PubkeyAuthentication MaxAuthTries LoginGraceTime Port; do
        current=$(awk -v key="${directive,,}" 'tolower($1)==key {print $2; exit}' <<< "$effective")
        printf "  %-24s %s\n" "$directive" "${current:-unknown}"
    done
    printf "\n1 PermitRootLogin (no/prohibit-password)\n2 PasswordAuthentication (yes/no)\n3 PubkeyAuthentication (yes only)\n4 MaxAuthTries (3/4/5)\n5 LoginGraceTime (30/60)\n6 Port (1-65535)\n0 Cancel\n"
    read -r -p "Choice: " choice || { pause_menu; return; }
    case "$choice" in
        1) directive=PermitRootLogin; read -r -p "Value: " value || return; [[ "$value" == no || "$value" == prohibit-password ]] || { warning "Invalid value."; pause_menu; return; } ;;
        2) directive=PasswordAuthentication; read -r -p "Value (yes/no): " value || return; [[ "$value" == yes || "$value" == no ]] || { warning "Invalid value."; pause_menu; return; } ;;
        3) directive=PubkeyAuthentication; value=yes ;;
        4) directive=MaxAuthTries; read -r -p "Value (3/4/5): " value || return; [[ "$value" == 3 || "$value" == 4 || "$value" == 5 ]] || { warning "Invalid value."; pause_menu; return; } ;;
        5) directive=LoginGraceTime; read -r -p "Seconds (30/60): " value || return; [[ "$value" == 30 || "$value" == 60 ]] || { warning "Invalid value."; pause_menu; return; } ;;
        6)
            directive=Port
            read -r -p "TCP port: " value || return
            if [[ ! "$value" =~ ^[0-9]{1,5}$ ]] || (( 10#$value < 1 || 10#$value > 65535 )); then
                warning "Invalid port."; pause_menu; return
            fi
            value=$((10#$value))
            ;;
        0) return ;;
        *) warning "Invalid selection."; pause_menu; return ;;
    esac
    case "${directive,,}:${value,,}" in
        passwordauthentication:no)
            read -r -p "Verified key login in a separate session? Type YES: " answer || return
            [[ "$answer" == YES ]] || { warning "Not confirmed."; pause_menu; return; }; key_ok=yes ;;
        permitrootlogin:no)
            read -r -p "Existing sudo/wheel administrator username: " admin_user || return
            [[ -n "$admin_user" ]] || { warning "Username required."; pause_menu; return; }
            read -r -p "Confirmed this account can administer the server? Type YES: " answer || return
            [[ "$answer" == YES ]] || { warning "Not confirmed."; pause_menu; return; }; admin_ok=yes ;;
        port:*)
            read -r -p "Confirmed target TCP port is allowed by firewall policy? Type YES: " answer || return
            [[ "$answer" == YES ]] || { warning "Not confirmed."; pause_menu; return; }; firewall_ok=yes ;;
    esac

    before=$(_ssh_config_file_fingerprint "$config") || { error "Cannot fingerprint configuration."; pause_menu; return; }
    candidate=$(ssh_config_editor_stage "$config" "$directive" "$value") || { error "Cannot stage change."; pause_menu; return; }
    SSH_EDITOR_PENDING_DIRECTIVE="$directive"
    SSH_EDITOR_PENDING_VALUE="$value"
    SSH_EDITOR_KEY_CONFIRMED="$key_ok"
    SSH_EDITOR_ADMIN_CONFIRMED="$admin_ok"
    SSH_EDITOR_FIREWALL_CONFIRMED="$firewall_ok"
    SSH_EDITOR_SSHD_BIN=sshd
    SSH_EDITOR_ADMIN_USER="$admin_user"
    if ! ssh_config_editor_pending_validator "$candidate"; then
        rm -f -- "$candidate"
        error "Safety or effective-value validation failed; no changes made."; pause_menu; return
    fi
    printf "\nProposed change:\n"
    if diff -u -- "$config" "$candidate"; then :; else
        diff_status=$?
        if (( diff_status > 1 )); then rm -f -- "$candidate"; error "Diff failed."; pause_menu; return; fi
    fi
    rm -f -- "$candidate"
    read -r -p "Type APPLY to back up, commit, and reload SSH: " answer || return
    if [[ "$answer" != APPLY ]]; then info "Cancelled; no changes made."; pause_menu; return; fi
    if [[ "$(_ssh_config_file_fingerprint "$config")" != "$before" ]]; then
        error "Configuration changed after preview; reopen the editor."; pause_menu; return
    fi
    SSH_CONFIG_LAST_BACKUP=""
    if ! ssh_config_editor_transaction "$config" "$directive" "$value" ssh_config_editor_pending_validator "$before"; then
        error "Transaction failed; no change was committed."; pause_menu; return
    fi
    backup="$SSH_CONFIG_LAST_BACKUP"
    if ! sshd -t -f "$config"; then rollback_ok=no; fi
    if [[ "$rollback_ok" == yes ]]; then
        if systemctl show -p LoadState --value ssh.service 2>/dev/null | grep -qx loaded; then service_name=ssh
        elif systemctl show -p LoadState --value sshd.service 2>/dev/null | grep -qx loaded; then service_name=sshd
        else service_name=""; fi
        if [[ -z "$service_name" ]] || ! systemctl reload "$service_name"; then rollback_ok=no; fi
    fi
    if [[ "$rollback_ok" != yes ]]; then
        error "Post-apply validation or reload failed; rolling back."
        if ssh_config_editor_restore_backup "$config" "$backup"; then
            if [[ -n "$service_name" ]]; then systemctl reload "$service_name" || warning "File restored but reload failed; inspect SSH service."; fi
            warning "Original file restored from $backup"
        else
            error "CRITICAL: rollback failed. Restore manually from $backup"
        fi
        pause_menu; return
    fi
    success "SSH setting applied and service reloaded."
    info "Backup: $backup"
    log_action "SSH directive changed: $directive=$value; backup=$backup"
    pause_menu
}

ssh_editor_safe_mode() {
    show_header
    printf '%b' "${CYAN}SSH EDITOR PREFLIGHT (READ-ONLY)${NC}\\n\\n"
    local config="/etc/ssh/sshd_config"
    if [[ ! -f "$config" ]]; then error "Missing $config"; pause_menu; return; fi
    if ! sshd -t 2>/dev/null; then
        error "Current SSH configuration is invalid; fix it before editing."
        pause_menu; return
    fi
    if ! ssh_config_editor_supported "$config" "/etc/ssh/sshd_config.d"; then
        warning "Include/Match/drop-in configuration detected. Editor refuses this layout."
    elif systemctl is-active --quiet ssh.socket 2>/dev/null; then
        warning "Socket activation is active. Editor refuses to proceed."
    else
        success "Config appears eligible for a limited editor (still not enabled for writes)."
    fi
    info "No changes made."
    pause_menu
}

ssh_hardening_profile_preview() {
    show_header
    printf '%b' "${CYAN}SSH HARDENING PROFILE — PREVIEW ONLY${NC}\\n\\n"
    local config="/etc/ssh/sshd_config" effective root_value pass_value pub_value tries grace choice
    if [[ ! -f "$config" ]] || ! command -v sshd >/dev/null 2>&1; then
        error "sshd_config or sshd is missing."
        pause_menu; return
    fi
    if ! sshd -t 2>/dev/null; then
        error "Current config is invalid. No changes will be made."
        pause_menu; return
    fi
    if grep -Eq '^[[:space:]]*(Include|Match)[[:space:]]+' "$config" || { [[ -d /etc/ssh/sshd_config.d ]] && compgen -G '/etc/ssh/sshd_config.d/*.conf' >/dev/null; }; then
        warning "Complex Include/Match/drop-in config detected. Preview only; editor will not write."
    fi
    effective=$(sshd -T 2>/dev/null) || { error "Unable to obtain effective SSH config."; pause_menu; return; }
    root_value=$(awk '$1=="permitrootlogin"{print $2}' <<< "$effective" | tail -n1)
    pass_value=$(awk '$1=="passwordauthentication"{print $2}' <<< "$effective" | tail -n1)
    pub_value=$(awk '$1=="pubkeyauthentication"{print $2}' <<< "$effective" | tail -n1)
    tries=$(awk '$1=="maxauthtries"{print $2}' <<< "$effective" | tail -n1)
    grace=$(awk '$1=="logingracetime"{print $2}' <<< "$effective" | tail -n1)
    printf "Current effective settings:\\n PermitRootLogin: %s\\n PasswordAuthentication: %s\\n PubkeyAuthentication: %s\\n MaxAuthTries: %s\\n LoginGraceTime: %s\\n\\n" "$root_value" "$pass_value" "$pub_value" "$tries" "$grace"
    printf "Choose a preview profile (nothing will be written):\\n"
    printf "1. Recommended: RootLogin no, PasswordAuthentication no, PubkeyAuthentication yes, MaxAuthTries 3, LoginGraceTime 30\\n"
    printf "2. Conservative: RootLogin prohibit-password, PasswordAuthentication yes, PubkeyAuthentication yes, MaxAuthTries 3, LoginGraceTime 30\\n"
    printf "0. Cancel\\n"
    read -r -p "Choice: " choice || { pause_menu; return; }
    case "$choice" in
        1) root_value=no; pass_value=no; pub_value=yes; tries=3; grace=30 ;;
        2) root_value=prohibit-password; pass_value=yes; pub_value=yes; tries=3; grace=30 ;;
        0) return ;;
        *) warning "Invalid choice."; pause_menu; return ;;
    esac
    printf "\\nProposed values (preview):\\n PermitRootLogin %s\\n PasswordAuthentication %s\\n PubkeyAuthentication %s\\n MaxAuthTries %s\\n LoginGraceTime %s\\n\\n" "$root_value" "$pass_value" "$pub_value" "$tries" "$grace"
    warning "Preview only: no file edits, service reload, or firewall changes were made."
    log_action "SSH hardening profile preview selected: $choice (no modifications)"
    pause_menu
}


ssh_configuration_menu() {
    local choice
    while true; do
        show_header
        printf '%b' "${CYAN}SSH MANAGEMENT${NC}\n\n"
        printf "1. Full SSH security audit (read-only)\n"
        printf "2. Show effective SSH settings\n"
        printf "3. Inspect user authorized_keys (root included)\n"
        printf "4. Inspect server Host Keys\n"
        printf "5. Editor preflight (read-only)\n"
        printf "6. Interactive SSH configuration editor\n"
        printf "7. Create SSH configuration backup\n\n"
        separator
        printf "0. Back\n\n"
        read -r -p 'Select an option: ' choice || return
        case "$choice" in
            1) ssh_audit_screen ;;
            2) ssh_show_effective_config ;;
            3) ssh_keys_audit_screen ;;
            4) ssh_hostkeys_screen ;;
            5) ssh_editor_safe_mode ;;
            6) ssh_editor_interactive ;;
            7) ssh_backup_configs ;;
            0) return ;;
            *) warning "Invalid selection."; sleep 1 ;;
        esac
    done
}

audit_firewall() {
    if ! command -v ufw >/dev/null 2>&1; then audit_add WARN "UFW firewall" "Not installed"; return; fi
    local status
    status=$(ufw status 2>/dev/null | head -n1)
    if [[ "$status" == "Status: active" ]]; then
        audit_add OK "UFW firewall" "Active"
        local rules
        rules=$(ufw status 2>/dev/null | sed -n '2,8p' | paste -sd '; ' -)
        audit_add INFO "Firewall rules (sample)" "${rules:-No rules shown}"
    else
        audit_add WARN "UFW firewall" "${status:-Status unavailable}"
    fi
}

audit_fail2ban() {
    if ! command -v fail2ban-client >/dev/null 2>&1; then audit_add WARN "Fail2Ban" "Not installed"; return; fi
    if ! systemctl is-active --quiet fail2ban; then audit_add WARN "Fail2Ban service" "Installed but inactive"; return; fi
    audit_add OK "Fail2Ban service" "Active"
    local jails
    if jails=$(fail2ban-client status 2>/dev/null); then
        jails=$(sed -n 's/.*Jail list:[[:space:]]*//p' <<< "$jails" | tr -d ' ')
        if [[ -n "$jails" ]]; then
            audit_add OK "Fail2Ban jails" "$jails"
        else
            audit_add WARN "Fail2Ban jails" "No jails listed"
        fi
    else
        audit_add WARN "Fail2Ban status" "Could not read jail status"
    fi
}

audit_swap() {
    local total
    total=$(awk '/SwapTotal:/ {print $2}' /proc/meminfo)
    if (( ${total:-0} > 0 )) && swapon --show --noheadings 2>/dev/null | grep -q .; then
        audit_add OK "Swap" "Active; total configured: ${total} KiB"
    else
        audit_add WARN "Swap" "No active swap detected"
    fi
}

audit_updates() {
    if command -v apt-get >/dev/null 2>&1; then
        if [[ -f /var/lib/apt/lists/lock ]]; then audit_add INFO "Package updates" "APT metadata present; update check not run (read-only audit)" 
        else audit_add INFO "Package updates" "APT detected; audit does not refresh package lists"; fi
    else
        audit_add INFO "Package updates" "APT not detected; skipped"
    fi
    if dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q 'install ok installed'; then
        audit_add OK "Automatic security updates" "unattended-upgrades installed"
    else
        audit_add WARN "Automatic security updates" "unattended-upgrades not installed"
    fi
}

audit_sysctl() {
    local key value
    for key in net.ipv4.ip_forward net.ipv4.conf.all.accept_redirects net.ipv4.conf.all.send_redirects net.ipv4.conf.all.rp_filter; do
        if value=$(sysctl -n "$key" 2>/dev/null); then
            audit_add INFO "Sysctl: $key" "$value (value reported; suitability depends on use)"
        else
            audit_add WARN "Sysctl: $key" "Unable to read"
        fi
    done
}

audit_basic() {
    show_header
    printf '%b' "${CYAN}READ-ONLY SYSTEM AUDIT${NC}\\n\\n"
    audit_reset
    audit_add INFO "OS" "${OS_NAME} ${OS_VERSION} (${OS_ID})"
    audit_ssh
    audit_ssh_host_keys
    audit_firewall
    audit_fail2ban
    audit_swap
    audit_updates
    audit_sysctl
    audit_print
    log_action "Audit completed: ok=$AUDIT_OK warn=$AUDIT_WARN fail=$AUDIT_FAIL info=$AUDIT_INFO"
    pause_menu
}

# Feature modules are placeholders until individually designed and implemented.
# Selecting one currently makes no system changes.
module_placeholder() {
    local module_name=$1
    show_header
    info "Module '${module_name}' is not implemented yet. No changes were made."
    log_action "Placeholder selected: ${module_name}"
    pause_menu
}

main_menu() {
    local choice
    while true; do
        show_header
        printf '%b' "\033[1;37mSERVER CONFIGURATION${NC}\n\n"
        printf " 1. System updates\n"
        printf " 2. SSH configuration\n"
        printf " 3. UFW Firewall\n"
        printf " 4. Fail2Ban\n"
        printf " 5. Sysctl hardening\n"
        printf " 6. Swap\n"
        printf " 7. Utilities\n"
        printf " 8. Security auto-updates\n"
        printf " 9. Additional security settings\n\n"
        separator
        printf "10. System audit (read-only)\n"
        printf "11. Apply all recommended settings\n"
        printf "12. Configuration backups\n"
        printf "13. Restore configuration\n\n"
        printf " 0. Exit\n\n"
        read -r -p 'Select an option: ' choice || exit 0
        case "$choice" in
            1) module_placeholder 'System updates' ;;
            2) ssh_configuration_menu ;;
            3) module_placeholder 'UFW Firewall' ;;
            4) module_placeholder 'Fail2Ban' ;;
            5) module_placeholder 'Sysctl' ;;
            6) module_placeholder 'Swap' ;;
            7) module_placeholder 'Utilities' ;;
            8) module_placeholder 'Security auto-updates' ;;
            9) module_placeholder 'Additional security' ;;
            10) audit_basic ;;
            11) module_placeholder 'Apply all' ;;
            12) module_placeholder 'Backup' ;;
            13) module_placeholder 'Restore' ;;
            0) log_action 'Exited'; printf '\n'; success 'Exiting.'; exit 0 ;;
            *) warning 'Invalid selection.'; sleep 1 ;;
        esac
    done
}

# Source-safe guard: tests can load functions without starting the interactive program.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    trap 'on_error $LINENO' ERR
    trap on_interrupt INT TERM
    check_root
    check_os
    initialize
    main_menu
fi
\n'
    done
    printf '%s' "$payload" | sha256sum | awk '{print $1}'
}

# Transactional SSH edit:
# 1) lock the target, 2) stage beside it, 3) validate the candidate,
# 4) create a persistent metadata-preserving backup, 5) recheck the source,
# 6) atomically rename the validated candidate over the source.
# The validator receives the candidate path as its only argument.
# Validate a staged candidate with the real OpenSSH daemon parser.
# Optional second argument allows tests to supply an explicit sshd binary.
ssh_config_validate_openssh_candidate() {
    local candidate="$1" sshd_bin="${2:-sshd}"

    [[ -f "$candidate" && ! -L "$candidate" ]] || return 1
    command -v "$sshd_bin" >/dev/null 2>&1 || [[ -x "$sshd_bin" ]] || return 1
    "$sshd_bin" -t -f "$candidate"
}

ssh_config_validate_openssh_setting() {
    local candidate="$1" directive="$2" expected="$3" sshd_bin="${4:-sshd}" connection_spec="${5:-}" effective actual expected_lc

    [[ -f "$candidate" && ! -L "$candidate" ]] || return 1
    [[ "$directive" =~ ^[A-Za-z][A-Za-z0-9]*$ ]] || return 1
    [[ "$expected" =~ ^[A-Za-z0-9._@:/,-]+$ ]] || return 1
    command -v "$sshd_bin" >/dev/null 2>&1 || [[ -x "$sshd_bin" ]] || return 1

    "$sshd_bin" -t -f "$candidate" || return 1
    if [[ -n "$connection_spec" ]]; then
        effective=$("$sshd_bin" -T -f "$candidate" -C "$connection_spec") || return 1
    else
        effective=$("$sshd_bin" -T -f "$candidate") || return 1
    fi

    actual=$(awk -v key="$directive" 'tolower($1) == tolower(key) { $1=""; sub(/^[[:space:]]+/, ""); print; found=1; exit } END { if (!found) exit 1 }' <<< "$effective") || return 1
    expected_lc=$(printf "%s" "$expected" | tr "[:upper:]" "[:lower:]")
    [[ "$(printf "%s" "$actual" | tr "[:upper:]" "[:lower:]")" == "$expected_lc" ]]
}

# Refuse risky SSH changes unless the required access and network safeguards are confirmed.
ssh_config_editor_safety_guard() {
    local candidate="$1" directive="$2" expected="$3" key_confirmed="${4:-no}" admin_confirmed="${5:-no}" firewall_confirmed="${6:-no}" sshd_bin="${7:-sshd}" admin_user="${8:-}"
    local effective pubkey current_port new_port ufw_status socket_state admin_uid admin_groups

    ssh_config_validate_openssh_candidate "$candidate" "$sshd_bin" || return 1
    effective=$("$sshd_bin" -T -f "$candidate") || return 1

    case "${directive,,}:${expected,,}" in
        passwordauthentication:no)
            [[ "$key_confirmed" == yes ]] || return 1
            pubkey=$(awk '$1 == "pubkeyauthentication" { print $2; exit }' <<< "$effective")
            [[ "${pubkey,,}" == yes ]] || return 1
            ;;
        permitrootlogin:no)
            [[ "$admin_confirmed" == yes && -n "$admin_user" ]] || return 1
            admin_uid=$(id -u -- "$admin_user" 2>/dev/null) || return 1
            [[ "$admin_uid" =~ ^[0-9]+$ && "$admin_uid" != 0 ]] || return 1
            admin_groups=$(id -nG -- "$admin_user" 2>/dev/null) || return 1
            grep -Eq "(^|[[:space:]])(sudo|wheel)([[:space:]]|$)" <<< "$admin_groups" || return 1
            ;;
        port:*)
            [[ "$expected" =~ ^[0-9]{1,5}$ ]] || return 1
            new_port=$((10#$expected))
            (( new_port >= 1 && new_port <= 65535 )) || return 1
            current_port=$("$sshd_bin" -T 2>/dev/null | awk '$1 == "port" { print $2; exit }') || current_port=""
            if [[ "$current_port" != "$expected" ]]; then
                command -v systemctl >/dev/null 2>&1 || return 1
                socket_state=$(systemctl show -p ActiveState --value ssh.socket 2>/dev/null) || return 1
                case "$socket_state" in
                    inactive) ;;
                    active) return 1 ;;
                    *) return 1 ;;
                esac
                if command -v ufw >/dev/null 2>&1; then
                    ufw_status=$(ufw status 2>/dev/null | head -n1) || return 1
                    if [[ "$ufw_status" =~ ^Status:[[:space:]]*active$ ]]; then
                        ufw status 2>/dev/null | awk -v port="$expected" 'tolower($1) == port "/tcp" || tolower($1) == port { found=1 } END { exit !found }' || return 1
                    elif [[ "$ufw_status" =~ ^Status:[[:space:]]*inactive$ ]]; then
                        [[ "$firewall_confirmed" == yes ]] || return 1
                    else
                        return 1
                    fi
                else
                    [[ "$firewall_confirmed" == yes ]] || return 1
                fi
            fi
            ;;
    esac

    ssh_config_validate_openssh_setting "$candidate" "$directive" "$expected" "$sshd_bin"
}

ssh_config_editor_transaction() {
    local config="$1" key="$2" value="$3" validator="$4" expected_before="${5:-}"
    local candidate="" backup="" lock_file="" before="" after="" dir
    local lock_fd

    [[ -f "$config" && ! -L "$config" ]] || return 1
    [[ -n "$validator" ]] || return 1
    command -v "$validator" >/dev/null 2>&1 || declare -F "$validator" >/dev/null 2>&1 || return 1
    command -v flock >/dev/null 2>&1 || return 1

    # Resolve relative paths and symlinked parent components once; the final file
    # itself must remain a regular, non-symlink file.
    config=$(realpath -e -- "$config") || return 1
    [[ -f "$config" && ! -L "$config" ]] || return 1
    dir=$(dirname -- "$config")
    [[ -d "$dir" && -w "$dir" ]] || return 1
    [[ "$(stat -c '%h' -- "$config" 2>/dev/null)" == 1 ]] || return 1

    lock_file="${config}.lock"
    exec {lock_fd}>"$lock_file" || return 1
    if ! flock -n "$lock_fd"; then
        exec {lock_fd}>&-
        return 1
    fi

    before=$(_ssh_config_file_fingerprint "$config") || {
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }
    if [[ -n "$expected_before" && "$before" != "$expected_before" ]]; then
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi
    candidate=$(ssh_config_editor_stage "$config" "$key" "$value") || {
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }

    if ! "$validator" "$candidate"; then
        rm -f -- "$candidate"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    after=$(_ssh_config_file_fingerprint "$config") || after=""
    if [[ "$before" != "$after" ]]; then
        rm -f -- "$candidate"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    backup=$(mktemp "${config}.backup.XXXXXX") || {
        rm -f -- "$candidate"
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }
    if ! cp -a -- "$config" "$backup"; then
        rm -f -- "$candidate" "$backup"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    # Detect modifications that happened while the backup was being created.
    after=$(_ssh_config_file_fingerprint "$config") || after=""
    if [[ "$before" != "$after" ]]; then
        rm -f -- "$candidate" "$backup"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    if ! mv -fT -- "$candidate" "$config"; then
        rm -f -- "$candidate" "$backup"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    SSH_CONFIG_LAST_BACKUP="$backup"
    flock -u "$lock_fd"
    exec {lock_fd}>&-
    printf 'SSH configuration backup: %s\n' "$backup" >&2
    return 0
}


ssh_config_editor_pending_validator() {
    ssh_config_editor_safety_guard "$1" "$SSH_EDITOR_PENDING_DIRECTIVE" "$SSH_EDITOR_PENDING_VALUE" \
        "$SSH_EDITOR_KEY_CONFIRMED" "$SSH_EDITOR_ADMIN_CONFIRMED" \
        "$SSH_EDITOR_FIREWALL_CONFIRMED" "$SSH_EDITOR_SSHD_BIN" "$SSH_EDITOR_ADMIN_USER"
}

ssh_config_editor_restore_backup() {
    local config="$1" backup="$2" tmp
    [[ -f "$backup" && ! -L "$backup" && -f "$config" && ! -L "$config" ]] || return 1
    tmp=$(mktemp "${config}.rollback.XXXXXX") || return 1
    if ! cp -a -- "$backup" "$tmp" || ! mv -fT -- "$tmp" "$config"; then
        rm -f -- "$tmp"; return 1
    fi
    sshd -t -f "$config"
}

ssh_editor_interactive() {
    show_header
    printf '%b' "${CYAN}INTERACTIVE SSH CONFIGURATION EDITOR${NC}\n\n"
    local config="/etc/ssh/sshd_config" dropins="/etc/ssh/sshd_config.d"
    local effective directive value current choice candidate before answer
    local key_ok=no admin_ok=no firewall_ok=no admin_user=""
    local socket_state service_name="" rollback_ok=yes diff_status backup

    if (( EUID != 0 )); then error "Run as root to edit SSH configuration."; pause_menu; return; fi
    if ! command -v sshd >/dev/null 2>&1 || ! command -v systemctl >/dev/null 2>&1; then
        error "sshd and systemctl are required."; pause_menu; return
    fi
    if ! ssh_config_editor_supported "$config" "$dropins"; then
        warning "Include, Match, or drop-in files detected. This editor supports only a simple global configuration."
        info "No changes made; complex layouts remain read-only."; pause_menu; return
    fi
    if ! sshd -t -f "$config"; then error "Current SSH configuration is invalid."; pause_menu; return; fi
    socket_state=$(systemctl show -p ActiveState --value ssh.socket 2>/dev/null) || socket_state=""
    if [[ "$socket_state" != inactive ]]; then
        warning "ssh.socket is active or its state is unknown (${socket_state:-unknown}); editing is blocked."
        pause_menu; return
    fi
    effective=$(sshd -T -f "$config" 2>/dev/null) || { error "Cannot read effective SSH settings."; pause_menu; return; }
    printf "Current effective settings:\n"
    for directive in PermitRootLogin PasswordAuthentication PubkeyAuthentication MaxAuthTries LoginGraceTime Port; do
        current=$(awk -v key="${directive,,}" 'tolower($1)==key {print $2; exit}' <<< "$effective")
        printf "  %-24s %s\n" "$directive" "${current:-unknown}"
    done
    printf "\n1 PermitRootLogin (no/prohibit-password)\n2 PasswordAuthentication (yes/no)\n3 PubkeyAuthentication (yes only)\n4 MaxAuthTries (3/4/5)\n5 LoginGraceTime (30/60)\n6 Port (1-65535)\n0 Cancel\n"
    read -r -p "Choice: " choice || { pause_menu; return; }
    case "$choice" in
        1) directive=PermitRootLogin; read -r -p "Value: " value || return; [[ "$value" == no || "$value" == prohibit-password ]] || { warning "Invalid value."; pause_menu; return; } ;;
        2) directive=PasswordAuthentication; read -r -p "Value (yes/no): " value || return; [[ "$value" == yes || "$value" == no ]] || { warning "Invalid value."; pause_menu; return; } ;;
        3) directive=PubkeyAuthentication; value=yes ;;
        4) directive=MaxAuthTries; read -r -p "Value (3/4/5): " value || return; [[ "$value" == 3 || "$value" == 4 || "$value" == 5 ]] || { warning "Invalid value."; pause_menu; return; } ;;
        5) directive=LoginGraceTime; read -r -p "Seconds (30/60): " value || return; [[ "$value" == 30 || "$value" == 60 ]] || { warning "Invalid value."; pause_menu; return; } ;;
        6)
            directive=Port
            read -r -p "TCP port: " value || return
            if [[ ! "$value" =~ ^[0-9]{1,5}$ ]] || (( 10#$value < 1 || 10#$value > 65535 )); then
                warning "Invalid port."; pause_menu; return
            fi
            value=$((10#$value))
            ;;
        0) return ;;
        *) warning "Invalid selection."; pause_menu; return ;;
    esac
    case "${directive,,}:${value,,}" in
        passwordauthentication:no)
            read -r -p "Verified key login in a separate session? Type YES: " answer || return
            [[ "$answer" == YES ]] || { warning "Not confirmed."; pause_menu; return; }; key_ok=yes ;;
        permitrootlogin:no)
            read -r -p "Existing sudo/wheel administrator username: " admin_user || return
            [[ -n "$admin_user" ]] || { warning "Username required."; pause_menu; return; }
            read -r -p "Confirmed this account can administer the server? Type YES: " answer || return
            [[ "$answer" == YES ]] || { warning "Not confirmed."; pause_menu; return; }; admin_ok=yes ;;
        port:*)
            read -r -p "Confirmed target TCP port is allowed by firewall policy? Type YES: " answer || return
            [[ "$answer" == YES ]] || { warning "Not confirmed."; pause_menu; return; }; firewall_ok=yes ;;
    esac

    before=$(_ssh_config_file_fingerprint "$config") || { error "Cannot fingerprint configuration."; pause_menu; return; }
    candidate=$(ssh_config_editor_stage "$config" "$directive" "$value") || { error "Cannot stage change."; pause_menu; return; }
    SSH_EDITOR_PENDING_DIRECTIVE="$directive"
    SSH_EDITOR_PENDING_VALUE="$value"
    SSH_EDITOR_KEY_CONFIRMED="$key_ok"
    SSH_EDITOR_ADMIN_CONFIRMED="$admin_ok"
    SSH_EDITOR_FIREWALL_CONFIRMED="$firewall_ok"
    SSH_EDITOR_SSHD_BIN=sshd
    SSH_EDITOR_ADMIN_USER="$admin_user"
    if ! ssh_config_editor_pending_validator "$candidate"; then
        rm -f -- "$candidate"
        error "Safety or effective-value validation failed; no changes made."; pause_menu; return
    fi
    printf "\nProposed change:\n"
    if diff -u -- "$config" "$candidate"; then :; else
        diff_status=$?
        if (( diff_status > 1 )); then rm -f -- "$candidate"; error "Diff failed."; pause_menu; return; fi
    fi
    rm -f -- "$candidate"
    read -r -p "Type APPLY to back up, commit, and reload SSH: " answer || return
    if [[ "$answer" != APPLY ]]; then info "Cancelled; no changes made."; pause_menu; return; fi
    if [[ "$(_ssh_config_file_fingerprint "$config")" != "$before" ]]; then
        error "Configuration changed after preview; reopen the editor."; pause_menu; return
    fi
    SSH_CONFIG_LAST_BACKUP=""
    if ! ssh_config_editor_transaction "$config" "$directive" "$value" ssh_config_editor_pending_validator "$before"; then
        error "Transaction failed; no change was committed."; pause_menu; return
    fi
    backup="$SSH_CONFIG_LAST_BACKUP"
    if ! sshd -t -f "$config"; then rollback_ok=no; fi
    if [[ "$rollback_ok" == yes ]]; then
        if systemctl show -p LoadState --value ssh.service 2>/dev/null | grep -qx loaded; then service_name=ssh
        elif systemctl show -p LoadState --value sshd.service 2>/dev/null | grep -qx loaded; then service_name=sshd
        else service_name=""; fi
        if [[ -z "$service_name" ]] || ! systemctl reload "$service_name"; then rollback_ok=no; fi
    fi
    if [[ "$rollback_ok" != yes ]]; then
        error "Post-apply validation or reload failed; rolling back."
        if ssh_config_editor_restore_backup "$config" "$backup"; then
            if [[ -n "$service_name" ]]; then systemctl reload "$service_name" || warning "File restored but reload failed; inspect SSH service."; fi
            warning "Original file restored from $backup"
        else
            error "CRITICAL: rollback failed. Restore manually from $backup"
        fi
        pause_menu; return
    fi
    success "SSH setting applied and service reloaded."
    info "Backup: $backup"
    log_action "SSH directive changed: $directive=$value; backup=$backup"
    pause_menu
}

ssh_editor_safe_mode() {
    show_header
    printf '%b' "${CYAN}SSH EDITOR PREFLIGHT (READ-ONLY)${NC}\\n\\n"
    local config="/etc/ssh/sshd_config"
    if [[ ! -f "$config" ]]; then error "Missing $config"; pause_menu; return; fi
    if ! sshd -t 2>/dev/null; then
        error "Current SSH configuration is invalid; fix it before editing."
        pause_menu; return
    fi
    if ! ssh_config_editor_supported "$config" "/etc/ssh/sshd_config.d"; then
        warning "Include/Match/drop-in configuration detected. Editor refuses this layout."
    elif systemctl is-active --quiet ssh.socket 2>/dev/null; then
        warning "Socket activation is active. Editor refuses to proceed."
    else
        success "Config appears eligible for a limited editor (still not enabled for writes)."
    fi
    info "No changes made."
    pause_menu
}

ssh_hardening_profile_preview() {
    show_header
    printf '%b' "${CYAN}SSH HARDENING PROFILE — PREVIEW ONLY${NC}\\n\\n"
    local config="/etc/ssh/sshd_config" effective root_value pass_value pub_value tries grace choice
    if [[ ! -f "$config" ]] || ! command -v sshd >/dev/null 2>&1; then
        error "sshd_config or sshd is missing."
        pause_menu; return
    fi
    if ! sshd -t 2>/dev/null; then
        error "Current config is invalid. No changes will be made."
        pause_menu; return
    fi
    if grep -Eq '^[[:space:]]*(Include|Match)[[:space:]]+' "$config" || { [[ -d /etc/ssh/sshd_config.d ]] && compgen -G '/etc/ssh/sshd_config.d/*.conf' >/dev/null; }; then
        warning "Complex Include/Match/drop-in config detected. Preview only; editor will not write."
    fi
    effective=$(sshd -T 2>/dev/null) || { error "Unable to obtain effective SSH config."; pause_menu; return; }
    root_value=$(awk '$1=="permitrootlogin"{print $2}' <<< "$effective" | tail -n1)
    pass_value=$(awk '$1=="passwordauthentication"{print $2}' <<< "$effective" | tail -n1)
    pub_value=$(awk '$1=="pubkeyauthentication"{print $2}' <<< "$effective" | tail -n1)
    tries=$(awk '$1=="maxauthtries"{print $2}' <<< "$effective" | tail -n1)
    grace=$(awk '$1=="logingracetime"{print $2}' <<< "$effective" | tail -n1)
    printf "Current effective settings:\\n PermitRootLogin: %s\\n PasswordAuthentication: %s\\n PubkeyAuthentication: %s\\n MaxAuthTries: %s\\n LoginGraceTime: %s\\n\\n" "$root_value" "$pass_value" "$pub_value" "$tries" "$grace"
    printf "Choose a preview profile (nothing will be written):\\n"
    printf "1. Recommended: RootLogin no, PasswordAuthentication no, PubkeyAuthentication yes, MaxAuthTries 3, LoginGraceTime 30\\n"
    printf "2. Conservative: RootLogin prohibit-password, PasswordAuthentication yes, PubkeyAuthentication yes, MaxAuthTries 3, LoginGraceTime 30\\n"
    printf "0. Cancel\\n"
    read -r -p "Choice: " choice || { pause_menu; return; }
    case "$choice" in
        1) root_value=no; pass_value=no; pub_value=yes; tries=3; grace=30 ;;
        2) root_value=prohibit-password; pass_value=yes; pub_value=yes; tries=3; grace=30 ;;
        0) return ;;
        *) warning "Invalid choice."; pause_menu; return ;;
    esac
    printf "\\nProposed values (preview):\\n PermitRootLogin %s\\n PasswordAuthentication %s\\n PubkeyAuthentication %s\\n MaxAuthTries %s\\n LoginGraceTime %s\\n\\n" "$root_value" "$pass_value" "$pub_value" "$tries" "$grace"
    warning "Preview only: no file edits, service reload, or firewall changes were made."
    log_action "SSH hardening profile preview selected: $choice (no modifications)"
    pause_menu
}


ssh_configuration_menu() {
    local choice
    while true; do
        show_header
        printf '%b' "${CYAN}SSH MANAGEMENT${NC}\n\n"
        printf "1. Full SSH security audit (read-only)\n"
        printf "2. Show effective SSH settings\n"
        printf "3. Inspect user authorized_keys (root included)\n"
        printf "4. Inspect server Host Keys\n"
        printf "5. Editor preflight (read-only)\n"
        printf "6. Interactive SSH configuration editor\n"
        printf "7. Create SSH configuration backup\n\n"
        separator
        printf "0. Back\n\n"
        read -r -p 'Select an option: ' choice || return
        case "$choice" in
            1) ssh_audit_screen ;;
            2) ssh_show_effective_config ;;
            3) ssh_keys_audit_screen ;;
            4) ssh_hostkeys_screen ;;
            5) ssh_editor_safe_mode ;;
            6) ssh_editor_interactive ;;
            7) ssh_backup_configs ;;
            0) return ;;
            *) warning "Invalid selection."; sleep 1 ;;
        esac
    done
}

audit_firewall() {
    if ! command -v ufw >/dev/null 2>&1; then audit_add WARN "UFW firewall" "Not installed"; return; fi
    local status
    status=$(ufw status 2>/dev/null | head -n1)
    if [[ "$status" == "Status: active" ]]; then
        audit_add OK "UFW firewall" "Active"
        local rules
        rules=$(ufw status 2>/dev/null | sed -n '2,8p' | paste -sd '; ' -)
        audit_add INFO "Firewall rules (sample)" "${rules:-No rules shown}"
    else
        audit_add WARN "UFW firewall" "${status:-Status unavailable}"
    fi
}

audit_fail2ban() {
    if ! command -v fail2ban-client >/dev/null 2>&1; then audit_add WARN "Fail2Ban" "Not installed"; return; fi
    if ! systemctl is-active --quiet fail2ban; then audit_add WARN "Fail2Ban service" "Installed but inactive"; return; fi
    audit_add OK "Fail2Ban service" "Active"
    local jails
    if jails=$(fail2ban-client status 2>/dev/null); then
        jails=$(sed -n 's/.*Jail list:[[:space:]]*//p' <<< "$jails" | tr -d ' ')
        if [[ -n "$jails" ]]; then
            audit_add OK "Fail2Ban jails" "$jails"
        else
            audit_add WARN "Fail2Ban jails" "No jails listed"
        fi
    else
        audit_add WARN "Fail2Ban status" "Could not read jail status"
    fi
}

audit_swap() {
    local total
    total=$(awk '/SwapTotal:/ {print $2}' /proc/meminfo)
    if (( ${total:-0} > 0 )) && swapon --show --noheadings 2>/dev/null | grep -q .; then
        audit_add OK "Swap" "Active; total configured: ${total} KiB"
    else
        audit_add WARN "Swap" "No active swap detected"
    fi
}

audit_updates() {
    if command -v apt-get >/dev/null 2>&1; then
        if [[ -f /var/lib/apt/lists/lock ]]; then audit_add INFO "Package updates" "APT metadata present; update check not run (read-only audit)" 
        else audit_add INFO "Package updates" "APT detected; audit does not refresh package lists"; fi
    else
        audit_add INFO "Package updates" "APT not detected; skipped"
    fi
    if dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q 'install ok installed'; then
        audit_add OK "Automatic security updates" "unattended-upgrades installed"
    else
        audit_add WARN "Automatic security updates" "unattended-upgrades not installed"
    fi
}

audit_sysctl() {
    local key value
    for key in net.ipv4.ip_forward net.ipv4.conf.all.accept_redirects net.ipv4.conf.all.send_redirects net.ipv4.conf.all.rp_filter; do
        if value=$(sysctl -n "$key" 2>/dev/null); then
            audit_add INFO "Sysctl: $key" "$value (value reported; suitability depends on use)"
        else
            audit_add WARN "Sysctl: $key" "Unable to read"
        fi
    done
}

audit_basic() {
    show_header
    printf '%b' "${CYAN}READ-ONLY SYSTEM AUDIT${NC}\\n\\n"
    audit_reset
    audit_add INFO "OS" "${OS_NAME} ${OS_VERSION} (${OS_ID})"
    audit_ssh
    audit_ssh_host_keys
    audit_firewall
    audit_fail2ban
    audit_swap
    audit_updates
    audit_sysctl
    audit_print
    log_action "Audit completed: ok=$AUDIT_OK warn=$AUDIT_WARN fail=$AUDIT_FAIL info=$AUDIT_INFO"
    pause_menu
}

# Feature modules are placeholders until individually designed and implemented.
# Selecting one currently makes no system changes.
module_placeholder() {
    local module_name=$1
    show_header
    info "Module '${module_name}' is not implemented yet. No changes were made."
    log_action "Placeholder selected: ${module_name}"
    pause_menu
}

main_menu() {
    local choice
    while true; do
        show_header
        printf '%b' "\033[1;37mSERVER CONFIGURATION${NC}\n\n"
        printf " 1. System updates\n"
        printf " 2. SSH configuration\n"
        printf " 3. UFW Firewall\n"
        printf " 4. Fail2Ban\n"
        printf " 5. Sysctl hardening\n"
        printf " 6. Swap\n"
        printf " 7. Utilities\n"
        printf " 8. Security auto-updates\n"
        printf " 9. Additional security settings\n\n"
        separator
        printf "10. System audit (read-only)\n"
        printf "11. Apply all recommended settings\n"
        printf "12. Configuration backups\n"
        printf "13. Restore configuration\n\n"
        printf " 0. Exit\n\n"
        read -r -p 'Select an option: ' choice || exit 0
        case "$choice" in
            1) module_placeholder 'System updates' ;;
            2) ssh_configuration_menu ;;
            3) module_placeholder 'UFW Firewall' ;;
            4) module_placeholder 'Fail2Ban' ;;
            5) module_placeholder 'Sysctl' ;;
            6) module_placeholder 'Swap' ;;
            7) module_placeholder 'Utilities' ;;
            8) module_placeholder 'Security auto-updates' ;;
            9) module_placeholder 'Additional security' ;;
            10) audit_basic ;;
            11) module_placeholder 'Apply all' ;;
            12) module_placeholder 'Backup' ;;
            13) module_placeholder 'Restore' ;;
            0) log_action 'Exited'; printf '\n'; success 'Exiting.'; exit 0 ;;
            *) warning 'Invalid selection.'; sleep 1 ;;
        esac
    done
}

# Source-safe guard: tests can load functions without starting the interactive program.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    trap 'on_error $LINENO' ERR
    trap on_interrupt INT TERM
    check_root
    check_os
    initialize
    main_menu
fi
\t' read -r record_type _ <<< "$record"
        [[ "$record_type" != MATCH ]] || return 1
    done
    return 0
}

# Rewrite exactly one active directive in a supplied file, or append it if absent.
# This helper is intentionally path-parameterized so it can be unit-tested in temp dirs.
# Callers must backup the real file and validate the resulting sshd config before reload.
ssh_config_rewrite_directive() {
    local config="$1" key="$2" value="$3" temp count
    [[ -f "$config" && ! -L "$config" ]] || return 1
    [[ "$key" =~ ^[A-Za-z][A-Za-z0-9]*$ ]] || return 1
    [[ "$value" =~ ^[A-Za-z0-9-]+$ ]] || return 1
    count=$(grep -Eic "^[[:space:]]*${key}[[:space:]]+" "$config" || true)
    (( count <= 1 )) || return 2
    temp=$(mktemp "${config}.tmp.XXXXXX") || return 1
    if awk -v key="$key" -v val="$value" '
        BEGIN { found_directive=0 }
        /^[[:space:]]*#/ { print; next }
        {
            if (tolower($1) == tolower(key) && !found_directive) { print key " " val; found_directive=1; next }
            print
        }
        END { if (!found_directive) print key " " val }
    ' "$config" > "$temp" 2>"$temp.awk.err"; then
        rm -f "$temp.awk.err"
        # Preserve ownership, mode, ACLs, xattrs and security labels before replacement.
        if ! cp --attributes-only --preserve=all -- "$config" "$temp"; then
            rm -f -- "$temp" "$temp.awk.err"
            return 1
        fi
        if ! mv -fT -- "$temp" "$config"; then
            rm -f -- "$temp"
            return 1
        fi
        return 0
    fi
    if [[ -s "$temp.awk.err" ]]; then
        cat "$temp.awk.err" >&2
    fi
    rm -f "$temp" "$temp.awk.err"
    return 1
}

# Transaction wrapper for SSH directive edits. A caller-supplied validator (function or command)
# must validate the candidate configuration. On validation failure, restore the exact prior file.
# Return a stable fingerprint for optimistic-concurrency checks.
_ssh_config_file_fingerprint() {
    local file="$1"
    stat -c '%d:%i:%s:%Y:%Z:%a:%u:%g' -- "$file" 2>/dev/null &&
        sha256sum -- "$file" | awk '{print $1}'
}

# Create an isolated candidate beside the source file; stdout contains its path.
# The source is never opened for writing by this helper.
ssh_config_editor_stage() {
    local config="$1" key="$2" value="$3" candidate

    [[ -f "$config" && ! -L "$config" ]] || return 1
    [[ "$key" =~ ^[A-Za-z][A-Za-z0-9]*$ ]] || return 1
    [[ "$value" =~ ^[A-Za-z0-9-]+$ ]] || return 1
    candidate=$(mktemp "${config}.candidate.XXXXXX") || return 1

    if ! cp -a -- "$config" "$candidate"; then
        rm -f -- "$candidate"
        return 1
    fi
    if ! ssh_config_rewrite_directive "$candidate" "$key" "$value"; then
        rm -f -- "$candidate"
        return 1
    fi
    printf '%s\n' "$candidate"
}

# Transactional SSH edit:
# 1) lock the target, 2) stage beside it, 3) validate the candidate,
# 4) create a persistent metadata-preserving backup, 5) recheck the source,
# 6) atomically rename the validated candidate over the source.
# The validator receives the candidate path as its only argument.
# Validate a staged candidate with the real OpenSSH daemon parser.
# Optional second argument allows tests to supply an explicit sshd binary.
ssh_config_validate_openssh_candidate() {
    local candidate="$1" sshd_bin="${2:-sshd}"

    [[ -f "$candidate" && ! -L "$candidate" ]] || return 1
    command -v "$sshd_bin" >/dev/null 2>&1 || [[ -x "$sshd_bin" ]] || return 1
    "$sshd_bin" -t -f "$candidate"
}

ssh_config_validate_openssh_setting() {
    local candidate="$1" directive="$2" expected="$3" sshd_bin="${4:-sshd}" connection_spec="${5:-}" effective actual expected_lc

    [[ -f "$candidate" && ! -L "$candidate" ]] || return 1
    [[ "$directive" =~ ^[A-Za-z][A-Za-z0-9]*$ ]] || return 1
    [[ "$expected" =~ ^[A-Za-z0-9._@:/,-]+$ ]] || return 1
    command -v "$sshd_bin" >/dev/null 2>&1 || [[ -x "$sshd_bin" ]] || return 1

    "$sshd_bin" -t -f "$candidate" || return 1
    if [[ -n "$connection_spec" ]]; then
        effective=$("$sshd_bin" -T -f "$candidate" -C "$connection_spec") || return 1
    else
        effective=$("$sshd_bin" -T -f "$candidate") || return 1
    fi

    actual=$(awk -v key="$directive" 'tolower($1) == tolower(key) { $1=""; sub(/^[[:space:]]+/, ""); print; found=1; exit } END { if (!found) exit 1 }' <<< "$effective") || return 1
    expected_lc=$(printf "%s" "$expected" | tr "[:upper:]" "[:lower:]")
    [[ "$(printf "%s" "$actual" | tr "[:upper:]" "[:lower:]")" == "$expected_lc" ]]
}

# Refuse risky SSH changes unless the required access and network safeguards are confirmed.
ssh_config_editor_safety_guard() {
    local candidate="$1" directive="$2" expected="$3" key_confirmed="${4:-no}" admin_confirmed="${5:-no}" firewall_confirmed="${6:-no}" sshd_bin="${7:-sshd}" admin_user="${8:-}"
    local effective pubkey current_port new_port ufw_status socket_state admin_uid admin_groups

    ssh_config_validate_openssh_candidate "$candidate" "$sshd_bin" || return 1
    effective=$("$sshd_bin" -T -f "$candidate") || return 1

    case "${directive,,}:${expected,,}" in
        passwordauthentication:no)
            [[ "$key_confirmed" == yes ]] || return 1
            pubkey=$(awk '$1 == "pubkeyauthentication" { print $2; exit }' <<< "$effective")
            [[ "${pubkey,,}" == yes ]] || return 1
            ;;
        permitrootlogin:no)
            [[ "$admin_confirmed" == yes && -n "$admin_user" ]] || return 1
            admin_uid=$(id -u -- "$admin_user" 2>/dev/null) || return 1
            [[ "$admin_uid" =~ ^[0-9]+$ && "$admin_uid" != 0 ]] || return 1
            admin_groups=$(id -nG -- "$admin_user" 2>/dev/null) || return 1
            grep -Eq "(^|[[:space:]])(sudo|wheel)([[:space:]]|$)" <<< "$admin_groups" || return 1
            ;;
        port:*)
            [[ "$expected" =~ ^[0-9]{1,5}$ ]] || return 1
            new_port=$((10#$expected))
            (( new_port >= 1 && new_port <= 65535 )) || return 1
            current_port=$("$sshd_bin" -T 2>/dev/null | awk '$1 == "port" { print $2; exit }') || current_port=""
            if [[ "$current_port" != "$expected" ]]; then
                command -v systemctl >/dev/null 2>&1 || return 1
                socket_state=$(systemctl show -p ActiveState --value ssh.socket 2>/dev/null) || return 1
                case "$socket_state" in
                    inactive) ;;
                    active) return 1 ;;
                    *) return 1 ;;
                esac
                if command -v ufw >/dev/null 2>&1; then
                    ufw_status=$(ufw status 2>/dev/null | head -n1) || return 1
                    if [[ "$ufw_status" =~ ^Status:[[:space:]]*active$ ]]; then
                        ufw status 2>/dev/null | awk -v port="$expected" 'tolower($1) == port "/tcp" || tolower($1) == port { found=1 } END { exit !found }' || return 1
                    elif [[ "$ufw_status" =~ ^Status:[[:space:]]*inactive$ ]]; then
                        [[ "$firewall_confirmed" == yes ]] || return 1
                    else
                        return 1
                    fi
                else
                    [[ "$firewall_confirmed" == yes ]] || return 1
                fi
            fi
            ;;
    esac

    ssh_config_validate_openssh_setting "$candidate" "$directive" "$expected" "$sshd_bin"
}

ssh_config_editor_transaction() {
    local config="$1" key="$2" value="$3" validator="$4" expected_before="${5:-}"
    local candidate="" backup="" lock_file="" before="" after="" dir
    local lock_fd

    [[ -f "$config" && ! -L "$config" ]] || return 1
    [[ -n "$validator" ]] || return 1
    command -v "$validator" >/dev/null 2>&1 || declare -F "$validator" >/dev/null 2>&1 || return 1
    command -v flock >/dev/null 2>&1 || return 1

    # Resolve relative paths and symlinked parent components once; the final file
    # itself must remain a regular, non-symlink file.
    config=$(realpath -e -- "$config") || return 1
    [[ -f "$config" && ! -L "$config" ]] || return 1
    dir=$(dirname -- "$config")
    [[ -d "$dir" && -w "$dir" ]] || return 1
    [[ "$(stat -c '%h' -- "$config" 2>/dev/null)" == 1 ]] || return 1

    lock_file="${config}.lock"
    exec {lock_fd}>"$lock_file" || return 1
    if ! flock -n "$lock_fd"; then
        exec {lock_fd}>&-
        return 1
    fi

    before=$(_ssh_config_file_fingerprint "$config") || {
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }
    if [[ -n "$expected_before" && "$before" != "$expected_before" ]]; then
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi
    candidate=$(ssh_config_editor_stage "$config" "$key" "$value") || {
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }

    if ! "$validator" "$candidate"; then
        rm -f -- "$candidate"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    after=$(_ssh_config_file_fingerprint "$config") || after=""
    if [[ "$before" != "$after" ]]; then
        rm -f -- "$candidate"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    backup=$(mktemp "${config}.backup.XXXXXX") || {
        rm -f -- "$candidate"
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }
    if ! cp -a -- "$config" "$backup"; then
        rm -f -- "$candidate" "$backup"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    # Detect modifications that happened while the backup was being created.
    after=$(_ssh_config_file_fingerprint "$config") || after=""
    if [[ "$before" != "$after" ]]; then
        rm -f -- "$candidate" "$backup"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    if ! mv -fT -- "$candidate" "$config"; then
        rm -f -- "$candidate" "$backup"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    SSH_CONFIG_LAST_BACKUP="$backup"
    flock -u "$lock_fd"
    exec {lock_fd}>&-
    printf 'SSH configuration backup: %s\n' "$backup" >&2
    return 0
}


ssh_config_editor_pending_validator() {
    ssh_config_editor_safety_guard "$1" "$SSH_EDITOR_PENDING_DIRECTIVE" "$SSH_EDITOR_PENDING_VALUE" \
        "$SSH_EDITOR_KEY_CONFIRMED" "$SSH_EDITOR_ADMIN_CONFIRMED" \
        "$SSH_EDITOR_FIREWALL_CONFIRMED" "$SSH_EDITOR_SSHD_BIN" "$SSH_EDITOR_ADMIN_USER"
}

ssh_config_editor_restore_backup() {
    local config="$1" backup="$2" tmp
    [[ -f "$backup" && ! -L "$backup" && -f "$config" && ! -L "$config" ]] || return 1
    tmp=$(mktemp "${config}.rollback.XXXXXX") || return 1
    if ! cp -a -- "$backup" "$tmp" || ! mv -fT -- "$tmp" "$config"; then
        rm -f -- "$tmp"; return 1
    fi
    sshd -t -f "$config"
}

ssh_editor_interactive() {
    show_header
    printf '%b' "${CYAN}INTERACTIVE SSH CONFIGURATION EDITOR${NC}\n\n"
    local config="/etc/ssh/sshd_config" dropins="/etc/ssh/sshd_config.d"
    local effective directive value current choice candidate before answer
    local key_ok=no admin_ok=no firewall_ok=no admin_user=""
    local socket_state service_name="" rollback_ok=yes diff_status backup

    if (( EUID != 0 )); then error "Run as root to edit SSH configuration."; pause_menu; return; fi
    if ! command -v sshd >/dev/null 2>&1 || ! command -v systemctl >/dev/null 2>&1; then
        error "sshd and systemctl are required."; pause_menu; return
    fi
    if ! ssh_config_editor_supported "$config" "$dropins"; then
        warning "Include, Match, or drop-in files detected. This editor supports only a simple global configuration."
        info "No changes made; complex layouts remain read-only."; pause_menu; return
    fi
    if ! sshd -t -f "$config"; then error "Current SSH configuration is invalid."; pause_menu; return; fi
    socket_state=$(systemctl show -p ActiveState --value ssh.socket 2>/dev/null) || socket_state=""
    if [[ "$socket_state" != inactive ]]; then
        warning "ssh.socket is active or its state is unknown (${socket_state:-unknown}); editing is blocked."
        pause_menu; return
    fi
    effective=$(sshd -T -f "$config" 2>/dev/null) || { error "Cannot read effective SSH settings."; pause_menu; return; }
    printf "Current effective settings:\n"
    for directive in PermitRootLogin PasswordAuthentication PubkeyAuthentication MaxAuthTries LoginGraceTime Port; do
        current=$(awk -v key="${directive,,}" 'tolower($1)==key {print $2; exit}' <<< "$effective")
        printf "  %-24s %s\n" "$directive" "${current:-unknown}"
    done
    printf "\n1 PermitRootLogin (no/prohibit-password)\n2 PasswordAuthentication (yes/no)\n3 PubkeyAuthentication (yes only)\n4 MaxAuthTries (3/4/5)\n5 LoginGraceTime (30/60)\n6 Port (1-65535)\n0 Cancel\n"
    read -r -p "Choice: " choice || { pause_menu; return; }
    case "$choice" in
        1) directive=PermitRootLogin; read -r -p "Value: " value || return; [[ "$value" == no || "$value" == prohibit-password ]] || { warning "Invalid value."; pause_menu; return; } ;;
        2) directive=PasswordAuthentication; read -r -p "Value (yes/no): " value || return; [[ "$value" == yes || "$value" == no ]] || { warning "Invalid value."; pause_menu; return; } ;;
        3) directive=PubkeyAuthentication; value=yes ;;
        4) directive=MaxAuthTries; read -r -p "Value (3/4/5): " value || return; [[ "$value" == 3 || "$value" == 4 || "$value" == 5 ]] || { warning "Invalid value."; pause_menu; return; } ;;
        5) directive=LoginGraceTime; read -r -p "Seconds (30/60): " value || return; [[ "$value" == 30 || "$value" == 60 ]] || { warning "Invalid value."; pause_menu; return; } ;;
        6)
            directive=Port
            read -r -p "TCP port: " value || return
            if [[ ! "$value" =~ ^[0-9]{1,5}$ ]] || (( 10#$value < 1 || 10#$value > 65535 )); then
                warning "Invalid port."; pause_menu; return
            fi
            value=$((10#$value))
            ;;
        0) return ;;
        *) warning "Invalid selection."; pause_menu; return ;;
    esac
    case "${directive,,}:${value,,}" in
        passwordauthentication:no)
            read -r -p "Verified key login in a separate session? Type YES: " answer || return
            [[ "$answer" == YES ]] || { warning "Not confirmed."; pause_menu; return; }; key_ok=yes ;;
        permitrootlogin:no)
            read -r -p "Existing sudo/wheel administrator username: " admin_user || return
            [[ -n "$admin_user" ]] || { warning "Username required."; pause_menu; return; }
            read -r -p "Confirmed this account can administer the server? Type YES: " answer || return
            [[ "$answer" == YES ]] || { warning "Not confirmed."; pause_menu; return; }; admin_ok=yes ;;
        port:*)
            read -r -p "Confirmed target TCP port is allowed by firewall policy? Type YES: " answer || return
            [[ "$answer" == YES ]] || { warning "Not confirmed."; pause_menu; return; }; firewall_ok=yes ;;
    esac

    before=$(_ssh_config_file_fingerprint "$config") || { error "Cannot fingerprint configuration."; pause_menu; return; }
    candidate=$(ssh_config_editor_stage "$config" "$directive" "$value") || { error "Cannot stage change."; pause_menu; return; }
    SSH_EDITOR_PENDING_DIRECTIVE="$directive"
    SSH_EDITOR_PENDING_VALUE="$value"
    SSH_EDITOR_KEY_CONFIRMED="$key_ok"
    SSH_EDITOR_ADMIN_CONFIRMED="$admin_ok"
    SSH_EDITOR_FIREWALL_CONFIRMED="$firewall_ok"
    SSH_EDITOR_SSHD_BIN=sshd
    SSH_EDITOR_ADMIN_USER="$admin_user"
    if ! ssh_config_editor_pending_validator "$candidate"; then
        rm -f -- "$candidate"
        error "Safety or effective-value validation failed; no changes made."; pause_menu; return
    fi
    printf "\nProposed change:\n"
    if diff -u -- "$config" "$candidate"; then :; else
        diff_status=$?
        if (( diff_status > 1 )); then rm -f -- "$candidate"; error "Diff failed."; pause_menu; return; fi
    fi
    rm -f -- "$candidate"
    read -r -p "Type APPLY to back up, commit, and reload SSH: " answer || return
    if [[ "$answer" != APPLY ]]; then info "Cancelled; no changes made."; pause_menu; return; fi
    if [[ "$(_ssh_config_file_fingerprint "$config")" != "$before" ]]; then
        error "Configuration changed after preview; reopen the editor."; pause_menu; return
    fi
    SSH_CONFIG_LAST_BACKUP=""
    if ! ssh_config_editor_transaction "$config" "$directive" "$value" ssh_config_editor_pending_validator "$before"; then
        error "Transaction failed; no change was committed."; pause_menu; return
    fi
    backup="$SSH_CONFIG_LAST_BACKUP"
    if ! sshd -t -f "$config"; then rollback_ok=no; fi
    if [[ "$rollback_ok" == yes ]]; then
        if systemctl show -p LoadState --value ssh.service 2>/dev/null | grep -qx loaded; then service_name=ssh
        elif systemctl show -p LoadState --value sshd.service 2>/dev/null | grep -qx loaded; then service_name=sshd
        else service_name=""; fi
        if [[ -z "$service_name" ]] || ! systemctl reload "$service_name"; then rollback_ok=no; fi
    fi
    if [[ "$rollback_ok" != yes ]]; then
        error "Post-apply validation or reload failed; rolling back."
        if ssh_config_editor_restore_backup "$config" "$backup"; then
            if [[ -n "$service_name" ]]; then systemctl reload "$service_name" || warning "File restored but reload failed; inspect SSH service."; fi
            warning "Original file restored from $backup"
        else
            error "CRITICAL: rollback failed. Restore manually from $backup"
        fi
        pause_menu; return
    fi
    success "SSH setting applied and service reloaded."
    info "Backup: $backup"
    log_action "SSH directive changed: $directive=$value; backup=$backup"
    pause_menu
}

ssh_editor_safe_mode() {
    show_header
    printf '%b' "${CYAN}SSH EDITOR PREFLIGHT (READ-ONLY)${NC}\\n\\n"
    local config="/etc/ssh/sshd_config"
    if [[ ! -f "$config" ]]; then error "Missing $config"; pause_menu; return; fi
    if ! sshd -t 2>/dev/null; then
        error "Current SSH configuration is invalid; fix it before editing."
        pause_menu; return
    fi
    if ! ssh_config_editor_supported "$config" "/etc/ssh/sshd_config.d"; then
        warning "Include/Match/drop-in configuration detected. Editor refuses this layout."
    elif systemctl is-active --quiet ssh.socket 2>/dev/null; then
        warning "Socket activation is active. Editor refuses to proceed."
    else
        success "Config appears eligible for a limited editor (still not enabled for writes)."
    fi
    info "No changes made."
    pause_menu
}

ssh_hardening_profile_preview() {
    show_header
    printf '%b' "${CYAN}SSH HARDENING PROFILE — PREVIEW ONLY${NC}\\n\\n"
    local config="/etc/ssh/sshd_config" effective root_value pass_value pub_value tries grace choice
    if [[ ! -f "$config" ]] || ! command -v sshd >/dev/null 2>&1; then
        error "sshd_config or sshd is missing."
        pause_menu; return
    fi
    if ! sshd -t 2>/dev/null; then
        error "Current config is invalid. No changes will be made."
        pause_menu; return
    fi
    if grep -Eq '^[[:space:]]*(Include|Match)[[:space:]]+' "$config" || { [[ -d /etc/ssh/sshd_config.d ]] && compgen -G '/etc/ssh/sshd_config.d/*.conf' >/dev/null; }; then
        warning "Complex Include/Match/drop-in config detected. Preview only; editor will not write."
    fi
    effective=$(sshd -T 2>/dev/null) || { error "Unable to obtain effective SSH config."; pause_menu; return; }
    root_value=$(awk '$1=="permitrootlogin"{print $2}' <<< "$effective" | tail -n1)
    pass_value=$(awk '$1=="passwordauthentication"{print $2}' <<< "$effective" | tail -n1)
    pub_value=$(awk '$1=="pubkeyauthentication"{print $2}' <<< "$effective" | tail -n1)
    tries=$(awk '$1=="maxauthtries"{print $2}' <<< "$effective" | tail -n1)
    grace=$(awk '$1=="logingracetime"{print $2}' <<< "$effective" | tail -n1)
    printf "Current effective settings:\\n PermitRootLogin: %s\\n PasswordAuthentication: %s\\n PubkeyAuthentication: %s\\n MaxAuthTries: %s\\n LoginGraceTime: %s\\n\\n" "$root_value" "$pass_value" "$pub_value" "$tries" "$grace"
    printf "Choose a preview profile (nothing will be written):\\n"
    printf "1. Recommended: RootLogin no, PasswordAuthentication no, PubkeyAuthentication yes, MaxAuthTries 3, LoginGraceTime 30\\n"
    printf "2. Conservative: RootLogin prohibit-password, PasswordAuthentication yes, PubkeyAuthentication yes, MaxAuthTries 3, LoginGraceTime 30\\n"
    printf "0. Cancel\\n"
    read -r -p "Choice: " choice || { pause_menu; return; }
    case "$choice" in
        1) root_value=no; pass_value=no; pub_value=yes; tries=3; grace=30 ;;
        2) root_value=prohibit-password; pass_value=yes; pub_value=yes; tries=3; grace=30 ;;
        0) return ;;
        *) warning "Invalid choice."; pause_menu; return ;;
    esac
    printf "\\nProposed values (preview):\\n PermitRootLogin %s\\n PasswordAuthentication %s\\n PubkeyAuthentication %s\\n MaxAuthTries %s\\n LoginGraceTime %s\\n\\n" "$root_value" "$pass_value" "$pub_value" "$tries" "$grace"
    warning "Preview only: no file edits, service reload, or firewall changes were made."
    log_action "SSH hardening profile preview selected: $choice (no modifications)"
    pause_menu
}


ssh_configuration_menu() {
    local choice
    while true; do
        show_header
        printf '%b' "${CYAN}SSH MANAGEMENT${NC}\n\n"
        printf "1. Full SSH security audit (read-only)\n"
        printf "2. Show effective SSH settings\n"
        printf "3. Inspect user authorized_keys (root included)\n"
        printf "4. Inspect server Host Keys\n"
        printf "5. Editor preflight (read-only)\n"
        printf "6. Interactive SSH configuration editor\n"
        printf "7. Create SSH configuration backup\n\n"
        separator
        printf "0. Back\n\n"
        read -r -p 'Select an option: ' choice || return
        case "$choice" in
            1) ssh_audit_screen ;;
            2) ssh_show_effective_config ;;
            3) ssh_keys_audit_screen ;;
            4) ssh_hostkeys_screen ;;
            5) ssh_editor_safe_mode ;;
            6) ssh_editor_interactive ;;
            7) ssh_backup_configs ;;
            0) return ;;
            *) warning "Invalid selection."; sleep 1 ;;
        esac
    done
}

audit_firewall() {
    if ! command -v ufw >/dev/null 2>&1; then audit_add WARN "UFW firewall" "Not installed"; return; fi
    local status
    status=$(ufw status 2>/dev/null | head -n1)
    if [[ "$status" == "Status: active" ]]; then
        audit_add OK "UFW firewall" "Active"
        local rules
        rules=$(ufw status 2>/dev/null | sed -n '2,8p' | paste -sd '; ' -)
        audit_add INFO "Firewall rules (sample)" "${rules:-No rules shown}"
    else
        audit_add WARN "UFW firewall" "${status:-Status unavailable}"
    fi
}

audit_fail2ban() {
    if ! command -v fail2ban-client >/dev/null 2>&1; then audit_add WARN "Fail2Ban" "Not installed"; return; fi
    if ! systemctl is-active --quiet fail2ban; then audit_add WARN "Fail2Ban service" "Installed but inactive"; return; fi
    audit_add OK "Fail2Ban service" "Active"
    local jails
    if jails=$(fail2ban-client status 2>/dev/null); then
        jails=$(sed -n 's/.*Jail list:[[:space:]]*//p' <<< "$jails" | tr -d ' ')
        if [[ -n "$jails" ]]; then
            audit_add OK "Fail2Ban jails" "$jails"
        else
            audit_add WARN "Fail2Ban jails" "No jails listed"
        fi
    else
        audit_add WARN "Fail2Ban status" "Could not read jail status"
    fi
}

audit_swap() {
    local total
    total=$(awk '/SwapTotal:/ {print $2}' /proc/meminfo)
    if (( ${total:-0} > 0 )) && swapon --show --noheadings 2>/dev/null | grep -q .; then
        audit_add OK "Swap" "Active; total configured: ${total} KiB"
    else
        audit_add WARN "Swap" "No active swap detected"
    fi
}

audit_updates() {
    if command -v apt-get >/dev/null 2>&1; then
        if [[ -f /var/lib/apt/lists/lock ]]; then audit_add INFO "Package updates" "APT metadata present; update check not run (read-only audit)" 
        else audit_add INFO "Package updates" "APT detected; audit does not refresh package lists"; fi
    else
        audit_add INFO "Package updates" "APT not detected; skipped"
    fi
    if dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q 'install ok installed'; then
        audit_add OK "Automatic security updates" "unattended-upgrades installed"
    else
        audit_add WARN "Automatic security updates" "unattended-upgrades not installed"
    fi
}

audit_sysctl() {
    local key value
    for key in net.ipv4.ip_forward net.ipv4.conf.all.accept_redirects net.ipv4.conf.all.send_redirects net.ipv4.conf.all.rp_filter; do
        if value=$(sysctl -n "$key" 2>/dev/null); then
            audit_add INFO "Sysctl: $key" "$value (value reported; suitability depends on use)"
        else
            audit_add WARN "Sysctl: $key" "Unable to read"
        fi
    done
}

audit_basic() {
    show_header
    printf '%b' "${CYAN}READ-ONLY SYSTEM AUDIT${NC}\\n\\n"
    audit_reset
    audit_add INFO "OS" "${OS_NAME} ${OS_VERSION} (${OS_ID})"
    audit_ssh
    audit_ssh_host_keys
    audit_firewall
    audit_fail2ban
    audit_swap
    audit_updates
    audit_sysctl
    audit_print
    log_action "Audit completed: ok=$AUDIT_OK warn=$AUDIT_WARN fail=$AUDIT_FAIL info=$AUDIT_INFO"
    pause_menu
}

# Feature modules are placeholders until individually designed and implemented.
# Selecting one currently makes no system changes.
module_placeholder() {
    local module_name=$1
    show_header
    info "Module '${module_name}' is not implemented yet. No changes were made."
    log_action "Placeholder selected: ${module_name}"
    pause_menu
}

main_menu() {
    local choice
    while true; do
        show_header
        printf '%b' "\033[1;37mSERVER CONFIGURATION${NC}\n\n"
        printf " 1. System updates\n"
        printf " 2. SSH configuration\n"
        printf " 3. UFW Firewall\n"
        printf " 4. Fail2Ban\n"
        printf " 5. Sysctl hardening\n"
        printf " 6. Swap\n"
        printf " 7. Utilities\n"
        printf " 8. Security auto-updates\n"
        printf " 9. Additional security settings\n\n"
        separator
        printf "10. System audit (read-only)\n"
        printf "11. Apply all recommended settings\n"
        printf "12. Configuration backups\n"
        printf "13. Restore configuration\n\n"
        printf " 0. Exit\n\n"
        read -r -p 'Select an option: ' choice || exit 0
        case "$choice" in
            1) module_placeholder 'System updates' ;;
            2) ssh_configuration_menu ;;
            3) module_placeholder 'UFW Firewall' ;;
            4) module_placeholder 'Fail2Ban' ;;
            5) module_placeholder 'Sysctl' ;;
            6) module_placeholder 'Swap' ;;
            7) module_placeholder 'Utilities' ;;
            8) module_placeholder 'Security auto-updates' ;;
            9) module_placeholder 'Additional security' ;;
            10) audit_basic ;;
            11) module_placeholder 'Apply all' ;;
            12) module_placeholder 'Backup' ;;
            13) module_placeholder 'Restore' ;;
            0) log_action 'Exited'; printf '\n'; success 'Exiting.'; exit 0 ;;
            *) warning 'Invalid selection.'; sleep 1 ;;
        esac
    done
}

# Source-safe guard: tests can load functions without starting the interactive program.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    trap 'on_error $LINENO' ERR
    trap on_interrupt INT TERM
    check_root
    check_os
    initialize
    main_menu
fi
