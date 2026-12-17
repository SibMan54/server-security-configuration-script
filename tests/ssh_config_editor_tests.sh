#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="${SCRIPT_DIR}/../security_configuration_script_v2.sh"
source "$SCRIPT"

TEST_ROOT=$(mktemp -d)
trap 'rm -rf "$TEST_ROOT"' EXIT

pass=0
fail=0
assert_true() {
 local name="$1"; shift
 if "$@"; then printf 'PASS: %s\n' "$name"; ((pass+=1)); else printf 'FAIL: %s\n' "$name"; ((fail+=1)); fi
}
assert_false() {
 local name="$1"; shift
 if "$@"; then printf 'FAIL: %s\n' "$name"; ((fail+=1)); else printf 'PASS: %s\n' "$name"; ((pass+=1)); fi
}
assert_contains() {
 local name="$1" expected="$2" file="$3"
 if grep -Fq -- "$expected" "$file"; then printf 'PASS: %s\n' "$name"; ((pass+=1)); else printf 'FAIL: %s\n' "$name"; ((fail+=1)); fi
}
assert_not_contains() {
 local name="$1" expected="$2" file="$3"
 if grep -Fq -- "$expected" "$file"; then printf 'FAIL: %s\n' "$name"; ((fail+=1)); else printf 'PASS: %s\n' "$name"; ((pass+=1)); fi
}

cfg="$TEST_ROOT/sshd_config"
printf 'Port 22\nPasswordAuthentication yes\n' > "$cfg"
assert_true "rewrite existing directive succeeds" ssh_config_rewrite_directive "$cfg" PasswordAuthentication no
assert_contains "existing directive updated" "PasswordAuthentication no" "$cfg"
assert_not_contains "old active value removed" "PasswordAuthentication yes" "$cfg"
assert_true "append missing directive succeeds" ssh_config_rewrite_directive "$cfg" PermitRootLogin no
assert_contains "missing directive appended" "PermitRootLogin no" "$cfg"

cfg_comment="$TEST_ROOT/commented.conf"
printf '# PasswordAuthentication yes\nPort 22\n' > "$cfg_comment"
assert_true "commented directive rewrite succeeds" ssh_config_rewrite_directive "$cfg_comment" PasswordAuthentication no
assert_contains "comment remains" "# PasswordAuthentication yes" "$cfg_comment"
assert_contains "active value appended" "PasswordAuthentication no" "$cfg_comment"

cfg_dupe="$TEST_ROOT/duplicate.conf"
printf 'PasswordAuthentication yes\nPasswordAuthentication no\n' > "$cfg_dupe"
before=$(sha256sum "$cfg_dupe")
assert_false "duplicate directives refused" ssh_config_rewrite_directive "$cfg_dupe" PasswordAuthentication no
after=$(sha256sum "$cfg_dupe")
if [[ "$before" == "$after" ]]; then printf 'PASS: duplicate file remains unchanged\n'; ((pass+=1)); else printf 'FAIL: duplicate file remains unchanged\n'; ((fail+=1)); fi

assert_false "reject invalid directive name" ssh_config_rewrite_directive "$cfg" 'Bad Key' no
assert_false "reject unsafe value" ssh_config_rewrite_directive "$cfg" PasswordAuthentication 'no; touch /tmp/x'

# SSH directives are case-insensitive: test mixed case and duplicate rejection.
cfg_case="$TEST_ROOT/case-mixed.conf"
printf 'passwordauthentication yes\n' > "$cfg_case"
assert_true "mixed-case directive rewrite succeeds" ssh_config_rewrite_directive "$cfg_case" PasswordAuthentication no
assert_contains "mixed-case directive replaced" "PasswordAuthentication no" "$cfg_case"
assert_not_contains "mixed-case old value absent" "passwordauthentication yes" "$cfg_case"

cfg_case_dupe="$TEST_ROOT/case-duplicate.conf"
printf 'PasswordAuthentication yes\npasswordauthentication no\n' > "$cfg_case_dupe"
before_case=$(sha256sum "$cfg_case_dupe")
assert_false "case-insensitive duplicates rejected" ssh_config_rewrite_directive "$cfg_case_dupe" PasswordAuthentication no
after_case=$(sha256sum "$cfg_case_dupe")
if [[ "$before_case" == "$after_case" ]]; then printf 'PASS: mixed-case duplicate file remains unchanged\n'; ((pass+=1)); else printf 'FAIL: mixed-case duplicate file remains unchanged\n'; ((fail+=1)); fi

cfg_mode="$TEST_ROOT/mode.conf"
printf 'Port 22\n' > "$cfg_mode"
chmod 640 "$cfg_mode"
assert_true "rewrite with permissions" ssh_config_rewrite_directive "$cfg_mode" Port 2222

# A failed final rename must be reported and its temporary file removed.
cfg_mv_fail="$TEST_ROOT/mv-failure.conf"
printf "Port 22\n" > "$cfg_mv_fail"
mv_fail_before=$(sha256sum "$cfg_mv_fail")
mv_stub_dir="$TEST_ROOT/mv-failure-bin"
mkdir -p "$mv_stub_dir"
real_mv=$(command -v mv)
{
    printf "#!/usr/bin/env bash\n"
    printf "target=%q\n" "$cfg_mv_fail"
    printf "real_mv=%q\n" "$real_mv"
    printf "%s\n" 'last_arg="${!#}"' 'if [[ "$last_arg" == "$target" ]]; then exit 1; fi' 'exec "$real_mv" "$@"'
} > "$mv_stub_dir/mv"
chmod 700 "$mv_stub_dir/mv"
assert_false "rewrite reports atomic rename failure" env PATH="$mv_stub_dir:$PATH" bash -c 'source "$1"; ssh_config_rewrite_directive "$2" Port 2222' _ "$SCRIPT" "$cfg_mv_fail"
assert_true "rename failure leaves source bytes unchanged" test "$(sha256sum "$cfg_mv_fail")" = "$mv_fail_before"
if ! compgen -G "$cfg_mv_fail.tmp.*" >/dev/null; then
    printf "PASS: rename failure cleans temporary file\n"; ((pass+=1))
else
    printf "FAIL: rename failure cleans temporary file\n"; ((fail+=1))
    rm -f -- "$cfg_mv_fail".tmp.*
fi
mode=$(stat -c '%a' "$cfg_mode")
if [[ "$mode" == 640 ]]; then printf 'PASS: permissions preserved (640)\n'; ((pass+=1)); else printf 'FAIL: permissions preserved (got %s)\n' "$mode"; ((fail+=1)); fi

simple="$TEST_ROOT/simple.conf"
dropins="$TEST_ROOT/empty-dropins"
mkdir -p "$dropins"
printf 'Port 22\n' > "$simple"
assert_true "simple configuration eligible" ssh_config_editor_supported "$simple" "$dropins"

inc_empty="$TEST_ROOT/empty-include"
mkdir -p "$inc_empty"
inc="$TEST_ROOT/include.conf"
printf 'Include %s/*.conf\nPort 22\n' "$inc_empty" > "$inc"
assert_true "absolute Include wildcard with no matches is accepted" ssh_config_editor_supported "$inc" "$dropins"
match="$TEST_ROOT/match.conf"
printf 'Port 22\nMatch User test\n PasswordAuthentication yes\n' > "$match"
assert_false "Match block remains read-only" ssh_config_editor_supported "$match" "$dropins"

# Directive names are case-insensitive, so lowercase Include/Match are also refused.
inc_lower="$TEST_ROOT/include-lowercase.conf"
printf 'include %s/*.conf\n' "$inc_empty" > "$inc_lower"
assert_true "lowercase Include wildcard is accepted" ssh_config_editor_supported "$inc_lower" "$dropins"
match_lower="$TEST_ROOT/match-lowercase.conf"
printf 'match user test\\n passwordauthentication yes\\n' > "$match_lower"
assert_false "lowercase Match rejected" ssh_config_editor_supported "$match_lower" "$dropins"

printf 'PasswordAuthentication no\n' > "$dropins/10-hardening.conf"
assert_true "unreferenced empty drop-in directory does not block editor" ssh_config_editor_supported "$simple" "$dropins"
assert_false "missing config rejected" ssh_config_editor_supported "$TEST_ROOT/missing.conf" "$dropins"

# The limited editor must reject symlinked config paths and drop-in directories.
symlink_config_target="$TEST_ROOT/symlink-config-target.conf"
symlink_config="$TEST_ROOT/symlink-config.conf"
printf 'Port 22\\n' > "$symlink_config_target"
ln -s "$symlink_config_target" "$symlink_config"
assert_false "symlinked main config rejected" ssh_config_editor_supported "$symlink_config" "$dropins"

real_dropins="$TEST_ROOT/real-dropins"
linked_dropins="$TEST_ROOT/linked-dropins"
mkdir -p "$real_dropins"
ln -s "$real_dropins" "$linked_dropins"
assert_false "symlinked drop-in directory rejected" ssh_config_editor_supported "$simple" "$linked_dropins"

not_a_directory="$TEST_ROOT/dropins-file"
printf 'not a directory\\n' > "$not_a_directory"
assert_false "non-directory drop-in path rejected" ssh_config_editor_supported "$simple" "$not_a_directory"


include_editor_root="$TEST_ROOT/include-editor"
mkdir -p "$include_editor_root/sshd_config.d"
include_editor_config="$include_editor_root/sshd_config"
cat > "$include_editor_config" <<'INCLUDE_EDITOR_ROOT'
Include sshd_config.d/*.conf
Port 22
INCLUDE_EDITOR_ROOT
cat > "$include_editor_root/sshd_config.d/50-cloud.conf" <<'INCLUDE_EDITOR_DROPIN'
PasswordAuthentication yes
INCLUDE_EDITOR_DROPIN
assert_true "Include and regular drop-in tree is editor-eligible" ssh_config_editor_supported "$include_editor_config" "$include_editor_root/sshd_config.d"
include_candidate=$(ssh_config_editor_stage_global_override "$include_editor_config" PasswordAuthentication no)
assert_true "global override candidate stages successfully" test -f "$include_candidate"
assert_contains "managed override marker is present" "Managed by VPS security configuration script: SSH editor" "$include_candidate"
assert_contains "managed override appears before Include" "PasswordAuthentication no" "$include_candidate"
assert_contains "original Include remains in main config" "Include sshd_config.d/*.conf" "$include_candidate"
assert_contains "drop-in source remains unchanged" "PasswordAuthentication yes" "$include_editor_root/sshd_config.d/50-cloud.conf"

include_candidate_second=$(ssh_config_editor_stage_global_override "$include_candidate" PermitRootLogin no)
assert_true "second managed override stages successfully" test -f "$include_candidate_second"
assert_contains "second managed override is retained" "PermitRootLogin no" "$include_candidate_second"
assert_contains "first managed override is retained" "PasswordAuthentication no" "$include_candidate_second"
assert_true "managed block has one begin marker" test "$(grep -Fc "# BEGIN Managed by VPS security configuration script: SSH editor" "$include_candidate_second")" -eq 1
assert_true "managed block has one end marker" test "$(grep -Fc "# END Managed by VPS security configuration script: SSH editor" "$include_candidate_second")" -eq 1
assert_false "Port is excluded from global override editor" ssh_config_editor_directive_supported Port

# Effective configuration queries are delegated to OpenSSH, including optional Match context.
fake_sshd="$TEST_ROOT/fake-sshd"
fake_sshd_args="$TEST_ROOT/fake-sshd-args"
export SSHD_TEST_ARGS="$fake_sshd_args"
cat > "$fake_sshd" <<'FAKE_SSHD'
#!/usr/bin/env bash
printf '%s\n' "$@" >> "$SSHD_TEST_ARGS"
printf 'port 22\npasswordauthentication no\n'
FAKE_SSHD
chmod 700 "$fake_sshd"

effective_output=$(SSHD_TEST_ARGS="$fake_sshd_args" ssh_config_effective_dump "$simple" "$fake_sshd")
assert_contains "effective dump returns OpenSSH output" "passwordauthentication no" <(printf '%s\\n' "$effective_output")
assert_contains "effective dump passes test config path" "$simple" "$fake_sshd_args"
assert_contains "effective dump requests -T" "-T" "$fake_sshd_args"

: > "$fake_sshd_args"
effective_context=$(SSHD_TEST_ARGS="$fake_sshd_args" ssh_config_effective_dump "$simple" "$fake_sshd" testuser client.example.test 192.0.2.10)
assert_contains "connection context passed to OpenSSH" "user=testuser,host=client.example.test,addr=192.0.2.10" "$fake_sshd_args"
assert_contains "context query returns effective output" "port 22" <(printf '%s\\n' "$effective_context")

: > "$fake_sshd_args"
assert_false "partial Match context rejected" ssh_config_effective_dump "$simple" "$fake_sshd" testuser "" 192.0.2.10
assert_false "unsafe user context rejected" ssh_config_effective_dump "$simple" "$fake_sshd" 'test,user' client.example.test 192.0.2.10
assert_false "unsafe host context rejected" ssh_config_effective_dump "$simple" "$fake_sshd" testuser 'host,other' 192.0.2.10
assert_false "unsafe address context rejected" ssh_config_effective_dump "$simple" "$fake_sshd" testuser client.example.test '192.0.2.10,other'

assert_true "effective dump accepts hyphenated control username" ssh_config_effective_dump "$simple" "$fake_sshd" vps-editor-control-user client.example.test 192.0.2.10
printf -v dollar_user 'service%c' 36
assert_true "effective dump accepts trailing-dollar system username" ssh_config_effective_dump "$simple" "$fake_sshd" "$dollar_user" client.example.test 192.0.2.10
assert_false "effective dump rejects symlinked config" ssh_config_effective_dump "$symlink_config" "$fake_sshd"

# Read-only Include tree source map: lexical glob order, nested includes and Match labels.
tree_root="$TEST_ROOT/tree"
mkdir -p "$tree_root/conf.d" "$tree_root/nested"
tree_config="$tree_root/sshd_config"
cat > "$tree_config" <<'TREE_ROOT'
Port 2222
Include conf.d/*.conf
PasswordAuthentication no
TREE_ROOT
cat > "$tree_root/conf.d/20-last.conf" <<'TREE_LAST'
PubkeyAuthentication yes
TREE_LAST
cat > "$tree_root/conf.d/10-first.conf" <<'TREE_FIRST'
Match User alice
PermitRootLogin no
Include nested/*.conf
TREE_FIRST
cat > "$tree_root/nested/05-nested.conf" <<'TREE_NESTED'
MaxAuthTries 3
TREE_NESTED

tree_dump="$TEST_ROOT/tree-dump"
tree_errors="$TEST_ROOT/tree-errors"
assert_true "Include tree source map succeeds" ssh_config_tree_analyze "$tree_config" "$tree_root" > "$tree_dump" 2> "$tree_errors"
assert_contains "main config appears in source map" "$tree_config" "$tree_dump"
assert_contains "nested include appears in source map" "$tree_root/nested/05-nested.conf" "$tree_dump"
assert_contains "Match scope is labelled" "MATCH:User alice" "$tree_dump"
assert_contains "nested directive is listed" "MaxAuthTries" "$tree_dump"
assert_contains "include directive is listed" "INCLUDE" "$tree_dump"

line_first=$(grep -nF "$tree_root/conf.d/10-first.conf" "$tree_dump" | head -n1 | cut -d: -f1)
line_last=$(grep -nF "$tree_root/conf.d/20-last.conf" "$tree_dump" | head -n1 | cut -d: -f1)
if (( line_first < line_last )); then printf 'PASS: Include glob uses lexical order\n'; ((pass+=1)); else printf 'FAIL: Include glob uses lexical order\n'; ((fail+=1)); fi

tree_missing="$tree_root/missing-include.conf"
printf 'Include absent/*.conf\n' > "$tree_missing"
assert_true "unmatched Include pattern is harmless" ssh_config_tree_analyze "$tree_missing" "$tree_root" > "$TEST_ROOT/missing-dump" 2> "$TEST_ROOT/missing-errors"
assert_not_contains "no warning for harmless unmatched Include wildcard" "matched no files" "$TEST_ROOT/missing-errors"

tree_cycle_a="$tree_root/cycle-a.conf"
tree_cycle_b="$tree_root/cycle-b.conf"
printf 'Include cycle-b.conf\n' > "$tree_cycle_a"
printf 'Include cycle-a.conf\n' > "$tree_cycle_b"
assert_false "recursive Include cycle is rejected" ssh_config_tree_analyze "$tree_cycle_a" "$tree_root" > "$TEST_ROOT/cycle-dump" 2> "$TEST_ROOT/cycle-errors"
assert_contains "cycle diagnostic emitted" "Include cycle detected" "$TEST_ROOT/cycle-errors"

tree_link="$tree_root/link.conf"
ln -s "$tree_root/conf.d/20-last.conf" "$tree_link"
printf 'Include link.conf\n' > "$tree_root/link-root.conf"
assert_false "symlinked Include target is rejected" ssh_config_tree_analyze "$tree_root/link-root.conf" "$tree_root" > "$TEST_ROOT/link-dump" 2> "$TEST_ROOT/link-errors"
assert_contains "symlink Include diagnostic emitted" "Symlinked Include target refused" "$TEST_ROOT/link-errors"

quoted_include="$tree_root/quoted.conf"
printf 'Include "conf.d/10-first.conf"\n' > "$quoted_include"
assert_false "quoted Include pattern is not guessed" ssh_config_tree_analyze "$quoted_include" "$tree_root" > "$TEST_ROOT/quoted-dump" 2> "$TEST_ROOT/quoted-errors"


# Conservative Match User editor staging: exact single-user blocks only.
match_user_root="$TEST_ROOT/match-user-stage"
mkdir -p "$match_user_root"
match_user_config="$match_user_root/sshd_config"
ssh-keygen -q -t ed25519 -N '' -f "$match_user_root/host_ed25519"
cat > "$match_user_config" <<MATCH_USER_CONFIG
Port 2222
HostKey $match_user_root/host_ed25519
PasswordAuthentication yes
Match User alice
    PasswordAuthentication yes
MATCH_USER_CONFIG
assert_true "one exact Match User block is eligible" ssh_config_match_user_supported "$match_user_config" alice
assert_false "Match User rejects wildcard account patterns" ssh_config_match_user_supported "$match_user_config" '*'
assert_false "Match User rejects Include directives" bash -c 'printf "Include other.conf\nMatch User alice\n" > "$1"; source "$2"; ssh_config_match_user_supported "$1" alice' _ "$match_user_root/with-include.conf" "$SCRIPT"
assert_false "Match User rejects compound Match criteria" bash -c 'printf "Match User alice Address 192.0.2.0/24\n" > "$1"; source "$2"; ssh_config_match_user_supported "$1" alice' _ "$match_user_root/compound.conf" "$SCRIPT"

match_address_config="$match_user_root/address.conf"
cat > "$match_address_config" <<MATCH_ADDRESS_CONFIG
Port 2222
HostKey $match_user_root/host_ed25519
PasswordAuthentication yes
Match Address 192.0.2.0/24
    PasswordAuthentication yes
MATCH_ADDRESS_CONFIG
assert_true "exact IPv4 Match Address CIDR is supported" ssh_config_match_condition_supported "$match_address_config" "Address 192.0.2.0/24"
assert_true "address inside CIDR is detected" ssh_config_ipv4_in_cidr 192.0.2.10 192.0.2.0/24
assert_false "address outside CIDR is rejected" ssh_config_ipv4_in_cidr 198.51.100.10 192.0.2.0/24
assert_false "invalid IPv4 octet is rejected" ssh_config_ipv4_cidr_valid 192.0.2.999/24
assert_false "IPv6 CIDR remains unsupported in this phase" ssh_config_match_condition_supported "$match_address_config" "Address 2001:db8::/32"
assert_false "multiple Match blocks remain unsupported" bash -c 'printf "Match Address 192.0.2.0/24\\nPasswordAuthentication no\\nMatch User alice\\nPasswordAuthentication yes\\n" > "$1"; source "$2"; ssh_config_match_condition_supported "$1" "Address 192.0.2.0/24"' _ "$match_user_root/multiple.conf" "$SCRIPT"

match_address_candidate=$(ssh_config_match_condition_stage "$match_address_config" "Address 192.0.2.0/24" PasswordAuthentication no)
assert_true "Match Address candidate is staged" test -f "$match_address_candidate"
assert_contains "Match Address candidate changes requested directive" "PasswordAuthentication no" "$match_address_candidate"
if command -v sshd >/dev/null 2>&1; then
    assert_true "sshd accepts Match Address candidate" sshd -t -f "$match_address_candidate"
    address_match_effective=$(sshd -T -f "$match_address_candidate" -C 'user=alice,host=localhost,addr=192.0.2.10')
    address_control_effective=$(sshd -T -f "$match_address_candidate" -C 'user=alice,host=localhost,addr=198.51.100.10')
    assert_contains "Match Address applies inside CIDR" "passwordauthentication no" <(printf '%s\\n' "$address_match_effective")
    assert_contains "Match Address does not apply outside CIDR" "passwordauthentication yes" <(printf '%s\\n' "$address_control_effective")
fi
rm -f -- "$match_address_candidate"

match_combined_config="$match_user_root/combined.conf"
cat > "$match_combined_config" <<MATCH_COMBINED_CONFIG
Port 2222
HostKey $match_user_root/host_ed25519
PasswordAuthentication yes
Match User alice Address 192.0.2.0/24
    PasswordAuthentication yes
MATCH_COMBINED_CONFIG
assert_true "exact combined User and Address criteria are supported" ssh_config_match_condition_supported "$match_combined_config" "User alice Address 192.0.2.0/24"
match_combined_candidate=$(ssh_config_match_condition_stage "$match_combined_config" "User alice Address 192.0.2.0/24" PasswordAuthentication no)
assert_true "combined Match candidate is staged" test -f "$match_combined_candidate"
if command -v sshd >/dev/null 2>&1; then
    assert_true "sshd accepts combined Match candidate" sshd -t -f "$match_combined_candidate"
    combined_match_effective=$(sshd -T -f "$match_combined_candidate" -C 'user=alice,host=localhost,addr=192.0.2.10')
    combined_user_control=$(sshd -T -f "$match_combined_candidate" -C 'user=bob,host=localhost,addr=192.0.2.10')
    combined_addr_control=$(sshd -T -f "$match_combined_candidate" -C 'user=alice,host=localhost,addr=198.51.100.10')
    assert_contains "combined Match applies only to matching user and address" "passwordauthentication no" <(printf '%s\\n' "$combined_match_effective")
    assert_contains "combined Match excludes another user" "passwordauthentication yes" <(printf '%s\\n' "$combined_user_control")
    assert_contains "combined Match excludes address outside CIDR" "passwordauthentication yes" <(printf '%s\\n' "$combined_addr_control")
fi
rm -f -- "$match_combined_candidate"



match_user_candidate=$(ssh_config_match_user_stage "$match_user_config" alice PasswordAuthentication no)
assert_true "Match User candidate is staged separately" test -f "$match_user_candidate"
assert_contains "Match User candidate contains requested directive" "PasswordAuthentication no" "$match_user_candidate"
assert_contains "Match User source remains unchanged" "PasswordAuthentication yes" "$match_user_config"
if command -v sshd >/dev/null 2>&1; then
    assert_true "sshd accepts staged Match User candidate" sshd -t -f "$match_user_candidate"
    alice_stage_effective=$(sshd -T -f "$match_user_candidate" -C 'user=alice,host=localhost,addr=127.0.0.1')
    bob_stage_effective=$(sshd -T -f "$match_user_candidate" -C 'user=bob,host=localhost,addr=127.0.0.1')
    assert_contains "Match User change affects selected account" "passwordauthentication no" <(printf '%s\n' "$alice_stage_effective")
    assert_contains "Match User change leaves other account unchanged" "passwordauthentication yes" <(printf '%s\n' "$bob_stage_effective")
fi
rm -f -- "$match_user_candidate"

# Match scope is inline across Include boundaries. Verify the source map and real OpenSSH.
match_root="$TEST_ROOT/match-inline"
mkdir -p "$match_root/conf.d"
ssh-keygen -q -t ed25519 -N '' -f "$match_root/test_host_ed25519"
cat > "$match_root/sshd_config" <<MATCH_ROOT
Port 2222
HostKey $match_root/test_host_ed25519
Include $match_root/conf.d/*.conf
MATCH_ROOT
cat > "$match_root/conf.d/10-match.conf" <<'MATCH_INCLUDE'
Match User alice
PasswordAuthentication no
MATCH_INCLUDE
match_dump="$TEST_ROOT/match-inline-dump"
assert_true "Match context remains active after included file" ssh_config_tree_analyze "$match_root/sshd_config" "$match_root" > "$match_dump" 2> "$TEST_ROOT/match-inline-errors"
if grep -E 'DIRECTIVE.*MATCH:User alice.*PasswordAuthentication' "$match_dump" >/dev/null; then
    printf 'PASS: parent directive inherits included Match scope\n'
    ((pass+=1))
else
    printf 'FAIL: parent directive inherits included Match scope\n'
    ((fail+=1))
fi

if command -v sshd >/dev/null 2>&1; then
    match_config="$match_root/sshd_config"
    if sshd -t -f "$match_config"; then
        printf 'PASS: OpenSSH accepts Match/Include fixture\n'
        ((pass+=1))
    else
        printf 'FAIL: OpenSSH accepts Match/Include fixture\n'
        ((fail+=1))
    fi
    alice_effective=$(sshd -T -f "$match_config" -C 'user=alice,host=example.test,addr=192.0.2.10' 2>"$TEST_ROOT/sshd-alice-errors" || true)
    bob_effective=$(sshd -T -f "$match_config" -C 'user=bob,host=example.test,addr=192.0.2.10' 2>"$TEST_ROOT/sshd-bob-errors" || true)
    if grep -Fxq 'passwordauthentication no' <<< "$alice_effective"; then
        printf 'PASS: OpenSSH applies included Match override for alice\n'
        ((pass+=1))
    else
        printf 'FAIL: OpenSSH evaluates included Match for alice\n'
        ((fail+=1))
    fi
    if grep -Fxq 'passwordauthentication yes' <<< "$bob_effective"; then
        printf 'PASS: OpenSSH keeps global value for bob\n'
        ((pass+=1))
    else
        printf 'FAIL: OpenSSH keeps global value for bob\n'
        ((fail+=1))
    fi


    # Match User updates use the same guarded atomic transaction path.
    SSH_MATCH_EDIT_USER=alice
    SSH_MATCH_EDIT_CRITERIA="User alice"
    SSH_MATCH_EDIT_SOURCE_CONFIG="$match_user_config"
    SSH_MATCH_EDIT_HOST=localhost
    SSH_MATCH_EDIT_ADDR=127.0.0.1
    SSH_MATCH_EDIT_DIRECTIVE=PasswordAuthentication
    SSH_MATCH_EDIT_VALUE=no
    SSH_MATCH_EDIT_KEY_CONFIRMED=yes
    SSH_EDITOR_SSHD_BIN=sshd
    match_user_before=$(_ssh_config_file_fingerprint "$match_user_config")
    assert_true "Match User transaction commits only after contextual sshd validation" \
        ssh_config_editor_transaction "$match_user_config" PasswordAuthentication no \
        ssh_config_match_user_pending_validator "$match_user_before" ssh_config_match_user_stage_for_transaction
    alice_transaction_effective=$(sshd -T -f "$match_user_config" -C 'user=alice,host=localhost,addr=127.0.0.1')
    bob_transaction_effective=$(sshd -T -f "$match_user_config" -C 'user=bob,host=localhost,addr=127.0.0.1')
    assert_contains "transaction preserves Alice Match policy" "passwordauthentication no" <(printf '%s\n' "$alice_transaction_effective")
    assert_contains "transaction preserves Bob global policy" "passwordauthentication yes" <(printf '%s\n' "$bob_transaction_effective")
    match_user_backup="${SSH_CONFIG_LAST_BACKUP:-}"
    assert_true "Match User transaction creates backup" test -f "$match_user_backup"
    assert_contains "Match User backup contains original value" "PasswordAuthentication yes" "$match_user_backup"
    SSH_MATCH_EDIT_USER=""
    SSH_MATCH_EDIT_CRITERIA=""
    SSH_MATCH_EDIT_SOURCE_CONFIG=""
    SSH_MATCH_EDIT_HOST=""
    SSH_MATCH_EDIT_ADDR=""
    SSH_MATCH_EDIT_DIRECTIVE=""
    SSH_MATCH_EDIT_VALUE=""

    # Context report must distinguish global defaults from a Match-specific result.
    match_report=$(ssh_config_match_context_report "$match_config" "$match_root" sshd alice example.test 192.0.2.10)
    assert_contains "Match report identifies selected user context" "user=alice" <(printf '%s\n' "$match_report")
    assert_contains "Match report shows Alice-specific password policy" "passwordauthentication" <(printf '%s\n' "$match_report")
    assert_contains "Match report marks contextual override" "MATCH_OVERRIDE" <(printf '%s\n' "$match_report")
    bob_report=$(ssh_config_match_context_report "$match_config" "$match_root" sshd bob example.test 192.0.2.10)
    assert_contains "Match report identifies Bob context" "user=bob" <(printf '%s\n' "$bob_report")
    assert_contains "Match report shows global value for Bob" "CONTEXT=yes" <(printf '%s\n' "$bob_report")

else
    printf 'FAIL: OpenSSH integration tests require sshd\n'
    ((fail+=1))
fi

# Sequential Match blocks and Include nested inside Match.
nested_match_root="$TEST_ROOT/nested-match"
mkdir -p "$nested_match_root/conf.d/nested"
ssh-keygen -q -t ed25519 -N '' -f "$nested_match_root/test_host_ed25519"
cat > "$nested_match_root/sshd_config" <<NESTED_MATCH_ROOT
Port 2222
HostKey $nested_match_root/test_host_ed25519
Include $nested_match_root/conf.d/10-alice.conf
Match User bob
PasswordAuthentication no
Include $nested_match_root/conf.d/20-bob-extra.conf
Match User carol
X11Forwarding no
NESTED_MATCH_ROOT
cat > "$nested_match_root/conf.d/10-alice.conf" <<NESTED_ALICE
Match User alice
Include $nested_match_root/conf.d/nested/15-alice-inner.conf
AllowTcpForwarding no
NESTED_ALICE
cat > "$nested_match_root/conf.d/nested/15-alice-inner.conf" <<'NESTED_ALICE_INNER'
PasswordAuthentication no
NESTED_ALICE_INNER
cat > "$nested_match_root/conf.d/20-bob-extra.conf" <<'NESTED_BOB'
AllowTcpForwarding no
NESTED_BOB

nested_dump="$TEST_ROOT/nested-match-dump"
assert_true "nested Match Include source map succeeds" ssh_config_tree_analyze "$nested_match_root/sshd_config" "$nested_match_root" > "$nested_dump" 2> "$TEST_ROOT/nested-match-errors"
assert_contains "nested Match Include file is recorded" "$nested_match_root/conf.d/nested/15-alice-inner.conf" "$nested_dump"
if grep -E 'DIRECTIVE.*MATCH:User alice.*PasswordAuthentication' "$nested_dump" >/dev/null &&
   grep -E 'DIRECTIVE.*MATCH:User alice.*AllowTcpForwarding' "$nested_dump" >/dev/null; then
    printf 'PASS: nested Include and parent retain alice Match scope\n'
    ((pass+=1))
else
    printf 'FAIL: nested Include and parent retain alice Match scope\n'
    ((fail+=1))
fi
if grep -E 'DIRECTIVE.*MATCH:User bob.*PasswordAuthentication' "$nested_dump" >/dev/null &&
   grep -E 'DIRECTIVE.*MATCH:User bob.*AllowTcpForwarding' "$nested_dump" >/dev/null &&
   grep -E 'DIRECTIVE.*MATCH:User carol.*X11Forwarding' "$nested_dump" >/dev/null; then
    printf 'PASS: sequential Match blocks replace the active scope\n'
    ((pass+=1))
else
    printf 'FAIL: sequential Match blocks replace the active scope\n'
    ((fail+=1))
fi

if command -v sshd >/dev/null 2>&1; then
    if sshd -t -f "$nested_match_root/sshd_config"; then
        printf 'PASS: OpenSSH accepts nested Include inside Match fixture\n'
        ((pass+=1))
    else
        printf 'FAIL: OpenSSH accepts nested Include inside Match fixture\n'
        ((fail+=1))
    fi
    alice_nested=$(sshd -T -f "$nested_match_root/sshd_config" -C 'user=alice,host=example.test,addr=192.0.2.10' 2>"$TEST_ROOT/sshd-alice-nested-errors" || true)
    bob_nested=$(sshd -T -f "$nested_match_root/sshd_config" -C 'user=bob,host=example.test,addr=192.0.2.10' 2>"$TEST_ROOT/sshd-bob-nested-errors" || true)
    carol_nested=$(sshd -T -f "$nested_match_root/sshd_config" -C 'user=carol,host=example.test,addr=192.0.2.10' 2>"$TEST_ROOT/sshd-carol-nested-errors" || true)
    if grep -Fxq 'passwordauthentication no' <<< "$alice_nested" &&
       grep -Fxq 'allowtcpforwarding no' <<< "$alice_nested"; then
        printf 'PASS: OpenSSH applies nested alice Match directives\n'
        ((pass+=1))
    else
        printf 'FAIL: OpenSSH applies nested alice Match directives\n'
        ((fail+=1))
    fi
    if grep -Fxq 'passwordauthentication no' <<< "$bob_nested" &&
       grep -Fxq 'allowtcpforwarding no' <<< "$bob_nested"; then
        printf 'PASS: OpenSSH applies bob Match and included directive\n'
        ((pass+=1))
    else
        printf 'FAIL: OpenSSH applies bob Match and included directive\n'
        ((fail+=1))
    fi
    if grep -Fxq 'x11forwarding no' <<< "$carol_nested"; then
        printf 'PASS: OpenSSH applies later carol Match block\n'
        ((pass+=1))
    else
        printf 'FAIL: OpenSSH applies later carol Match block\n'
        ((fail+=1))
    fi
else
    printf 'FAIL: OpenSSH integration tests require sshd\n'
    ((fail+=1))
fi

# Provenance report: source candidates are informational; sshd -T is authoritative.
report_file="$TEST_ROOT/provenance-report"
if ssh_config_directive_report "$match_root/sshd_config" "$match_root" PasswordAuthentication sshd alice example.test 192.0.2.10 > "$report_file"; then
    if grep -Fq "$match_root/conf.d/10-match.conf" "$report_file" && grep -Fq "$(printf "EFFECTIVE\tno")" "$report_file"; then
        printf "PASS: provenance report lists source and effective value\n"
        ((pass+=1))
    else
        printf "FAIL: provenance report lists source and effective value\n"
        ((fail+=1))
    fi
else
    printf "FAIL: provenance report runs successfully\n"
    ((fail+=1))
fi

# Transaction tests: validator sees a separate candidate; source replacement occurs only after success.

# Candidate staging never modifies the source and preserves candidate metadata.
cfg_stage="$TEST_ROOT/stage.conf"
printf 'PasswordAuthentication yes\nPort 22\n' > "$cfg_stage"
chmod 640 "$cfg_stage"
stage_hash=$(sha256sum "$cfg_stage")
stage_candidate=$(ssh_config_editor_stage "$cfg_stage" PasswordAuthentication no)
if [[ -f "$stage_candidate" && "$stage_candidate" != "$cfg_stage" ]]; then
    printf 'PASS: candidate is created separately\n'; ((pass+=1))
else
    printf 'FAIL: candidate is created separately\n'; ((fail+=1))
fi
if [[ "$(sha256sum "$cfg_stage")" == "$stage_hash" ]]; then
    printf 'PASS: staging leaves source bytes unchanged\n'; ((pass+=1))
else
    printf 'FAIL: staging leaves source bytes unchanged\n'; ((fail+=1))
fi
assert_contains "candidate contains proposed value" "PasswordAuthentication no" "$stage_candidate"
if [[ "$(stat -c '%a' "$stage_candidate")" == 640 ]]; then
    printf 'PASS: candidate preserves source mode\n'; ((pass+=1))
else
    printf 'FAIL: candidate preserves source mode\n'; ((fail+=1))
fi
rm -f -- "$stage_candidate"

validator_accept() { [[ -f "$1" && "$1" != "$cfg_tx_ok" ]] && grep -q 'PasswordAuthentication no' "$1"; }
validator_reject() { [[ -f "$1" && "$1" != "$cfg_tx_fail" ]] && return 1; }

cfg_tx_ok="$TEST_ROOT/transaction-success.conf"
printf 'PasswordAuthentication yes\nPort 22\n' > "$cfg_tx_ok"
chmod 640 "$cfg_tx_ok"
if command -v setfattr >/dev/null 2>&1 && command -v getfattr >/dev/null 2>&1; then
    setfattr -n user.ssh_editor_transaction -v persisted "$cfg_tx_ok"
    tx_xattr_supported=1
else
    tx_xattr_supported=0
fi
if command -v setfacl >/dev/null 2>&1 && command -v getfacl >/dev/null 2>&1; then
    setfacl -m u:65534:r-- "$cfg_tx_ok"
    tx_acl_supported=1
    tx_acl_before=$(getfacl -cp "$cfg_tx_ok")
else
    tx_acl_supported=0
fi
metadata_before=$(stat -c '%u:%g:%a' "$cfg_tx_ok")
assert_true "transaction accepted by validator" ssh_config_editor_transaction "$cfg_tx_ok" PasswordAuthentication no validator_accept
assert_contains "transactional edit persisted" "PasswordAuthentication no" "$cfg_tx_ok"
metadata_after=$(stat -c '%u:%g:%a' "$cfg_tx_ok")
if [[ "$metadata_before" == "$metadata_after" ]]; then
    printf 'PASS: transaction preserves owner, group and mode\n'
    ((pass+=1))
else
    printf 'FAIL: transaction preserves owner, group and mode (before=%s after=%s)\n' "$metadata_before" "$metadata_after"
    ((fail+=1))
fi
if [[ "$tx_xattr_supported" == 1 ]]; then
    if [[ "$(getfattr --only-values -n user.ssh_editor_transaction "$cfg_tx_ok" 2>/dev/null)" == persisted ]]; then
        printf 'PASS: transaction preserves extended attributes\n'; ((pass+=1))
    else
        printf 'FAIL: transaction preserves extended attributes\n'; ((fail+=1))
    fi
fi
if [[ "$tx_acl_supported" == 1 ]]; then
    tx_acl_after=$(getfacl -cp "$cfg_tx_ok")
    if [[ "$tx_acl_before" == "$tx_acl_after" ]]; then
        printf 'PASS: transaction preserves ACL entries\n'; ((pass+=1))
    else
        printf 'FAIL: transaction preserves ACL entries\n'; ((fail+=1))
    fi
fi
mode_tx=$(stat -c '%a' "$cfg_tx_ok")
if [[ "$mode_tx" == 640 ]]; then printf 'PASS: transaction preserves mode (640)\\n'; ((pass+=1)); else printf 'FAIL: transaction preserves mode (got %s)\\n' "$mode_tx"; ((fail+=1)); fi

cfg_tx_fail="$TEST_ROOT/transaction-rollback.conf"
printf 'PasswordAuthentication yes\nPort 22\n' > "$cfg_tx_fail"
chmod 640 "$cfg_tx_fail"
before_tx=$(sha256sum "$cfg_tx_fail")
assert_false "transaction rejected by validator" ssh_config_editor_transaction "$cfg_tx_fail" PasswordAuthentication no validator_reject
after_tx=$(sha256sum "$cfg_tx_fail")
if [[ "$before_tx" == "$after_tx" ]]; then printf 'PASS: rollback restores exact file contents\\n'; ((pass+=1)); else printf 'FAIL: rollback restores exact file contents\\n'; ((fail+=1)); fi
mode_after_tx=$(stat -c '%a' "$cfg_tx_fail")
if [[ "$mode_after_tx" == 640 ]]; then printf 'PASS: rollback restores file mode (640)\\n'; ((pass+=1)); else printf 'FAIL: rollback restores file mode (got %s)\\n' "$mode_after_tx"; ((fail+=1)); fi


# A concurrent writer during validation must make the transaction abort.
validator_mutates_source() {
    local candidate="$1"
    printf '# concurrent external edit\n' >> "$cfg_tx_race"
    grep -q 'PasswordAuthentication no' "$candidate"
}
cfg_tx_race="$TEST_ROOT/transaction-concurrent.conf"
printf 'PasswordAuthentication yes\nPort 22\n' > "$cfg_tx_race"
assert_false "transaction aborts when source changes during validation" ssh_config_editor_transaction "$cfg_tx_race" PasswordAuthentication no validator_mutates_source
assert_contains "concurrent source edit is preserved" "# concurrent external edit" "$cfg_tx_race"
assert_contains "original directive is not overwritten after concurrent edit" "PasswordAuthentication yes" "$cfg_tx_race"

# Backup creation failure must abort without touching the source.
cfg_tx_backup_fail="$TEST_ROOT/transaction-backup-fail.conf"
printf 'PasswordAuthentication yes\nPort 22\n' > "$cfg_tx_backup_fail"
backup_fail_before=$(sha256sum "$cfg_tx_backup_fail")
backup_stub_dir="$TEST_ROOT/backup-fail-bin"
mkdir -p "$backup_stub_dir"
real_mktemp=$(command -v mktemp)
cat > "$backup_stub_dir/mktemp" <<EOF
#!/usr/bin/env bash
case "\${1:-}" in
    *.backup.XXXXXX) exit 1 ;;
    *) exec "$real_mktemp" "\$@" ;;
esac
EOF
chmod 700 "$backup_stub_dir/mktemp"
PATH="$backup_stub_dir:$PATH"
assert_false "transaction aborts when backup creation fails" ssh_config_editor_transaction "$cfg_tx_backup_fail" PasswordAuthentication no validator_accept
PATH="${PATH#"$backup_stub_dir:"}"
assert_true "backup failure leaves source bytes unchanged" test "$(sha256sum "$cfg_tx_backup_fail")" = "$backup_fail_before"
if ! compgen -G "$cfg_tx_backup_fail.candidate.*" >/dev/null; then
    printf 'PASS: backup failure cleans candidate\n'; ((pass+=1))
else
    printf 'FAIL: backup failure cleans candidate\n'; ((fail+=1))
    rm -f -- "$cfg_tx_backup_fail".candidate.*
fi

# Atomic replacement failure must leave the original source untouched.
cfg_tx_replace_fail="$TEST_ROOT/transaction-replace-fail.conf"
printf 'PasswordAuthentication yes\nPort 22\n' > "$cfg_tx_replace_fail"
replace_fail_before=$(sha256sum "$cfg_tx_replace_fail")
replace_stub_dir="$TEST_ROOT/replace-fail-bin"
mkdir -p "$replace_stub_dir"
real_mv=$(command -v mv)
cat > "$replace_stub_dir/mv" <<EOF
#!/usr/bin/env bash
last_arg="\${!#}"
case "\$last_arg" in
    "$cfg_tx_replace_fail") exit 1 ;;
    *) exec "$real_mv" "\$@" ;;
esac
EOF
chmod 700 "$replace_stub_dir/mv"
PATH="$replace_stub_dir:$PATH"
assert_false "transaction aborts when atomic replacement fails" ssh_config_editor_transaction "$cfg_tx_replace_fail" PasswordAuthentication no validator_accept
PATH="${PATH#"$replace_stub_dir:"}"
assert_true "replacement failure leaves source bytes unchanged" test "$(sha256sum "$cfg_tx_replace_fail")" = "$replace_fail_before"
if ! compgen -G "$cfg_tx_replace_fail.candidate.*" >/dev/null; then
    printf 'PASS: replacement failure cleans candidate\n'; ((pass+=1))
else
    printf 'FAIL: replacement failure cleans candidate\n'; ((fail+=1))
    rm -f -- "$cfg_tx_replace_fail".candidate.*
fi

# Symlink safety: editor must refuse to follow links to another file.
cfg_link_target="$TEST_ROOT/link-target.conf"
cfg_link="$TEST_ROOT/link.conf"
printf 'PasswordAuthentication yes\\n' > "$cfg_link_target"
ln -s "$cfg_link_target" "$cfg_link"
assert_false "rewrite refuses symlink target" ssh_config_rewrite_directive "$cfg_link" PasswordAuthentication no
assert_false "transaction refuses symlink target" ssh_config_editor_transaction "$cfg_link" PasswordAuthentication no validator_accept
assert_contains "symlink target content unchanged" "PasswordAuthentication yes" "$cfg_link_target"


# The successful transaction leaves a durable backup with original bytes and mode.
backup_path=$(find "$TEST_ROOT" -maxdepth 1 -type f -name 'transaction-success.conf.backup.*' -print -quit)
if [[ -n "$backup_path" ]] && grep -q 'PasswordAuthentication yes' "$backup_path"; then
    printf 'PASS: successful transaction keeps original backup\n'; ((pass+=1))
else
    printf 'FAIL: successful transaction keeps original backup\n'; ((fail+=1))
fi
if [[ -n "$backup_path" && "$(stat -c '%a' "$backup_path")" == 640 ]]; then
    printf 'PASS: backup preserves original mode\n'; ((pass+=1))
else
    printf 'FAIL: backup preserves original mode\n'; ((fail+=1))
fi


# Real OpenSSH validation of staged candidates (valid and invalid fixtures).
if command -v sshd >/dev/null 2>&1; then
    openssh_root="$TEST_ROOT/openssh-validation"
    mkdir -p "$openssh_root"
    ssh-keygen -q -t ed25519 -N '' -f "$openssh_root/host_ed25519"
    cat > "$openssh_root/valid.conf" <<OPENSSH_VALID
Port 2222
HostKey $openssh_root/host_ed25519
PasswordAuthentication yes
OPENSSH_VALID
    assert_true "real sshd accepts valid staged candidate" ssh_config_validate_openssh_candidate "$openssh_root/valid.conf"
    openssh_effective=$(sshd -T -f "$openssh_root/valid.conf" 2>"$TEST_ROOT/openssh-effective-errors")
    assert_contains "sshd -T reports effective candidate value" "passwordauthentication yes" <(printf '%s\n' "$openssh_effective")

    cat > "$openssh_root/invalid.conf" <<'OPENSSH_INVALID'
Port 2222
DefinitelyNotAnSSHDirective yes
OPENSSH_INVALID
    assert_false "real sshd rejects invalid staged candidate" ssh_config_validate_openssh_candidate "$openssh_root/invalid.conf"
    assert_true "effective validator accepts expected sshd -T value" ssh_config_validate_openssh_setting "$openssh_root/valid.conf" PasswordAuthentication yes
    assert_false "effective validator rejects unexpected sshd -T value" ssh_config_validate_openssh_setting "$openssh_root/valid.conf" PasswordAuthentication no

    # Risk guard tests use command stubs; no host SSH service or firewall is touched.
    guard_bin="$TEST_ROOT/guard-bin"
    mkdir -p "$guard_bin"
    cat > "$guard_bin/systemctl" <<'GUARD_SYSTEMCTL'
#!/usr/bin/env bash
[[ "${SSH_TEST_SYSTEMCTL_ERROR:-no}" != yes ]] || exit 1
if [[ "${SSH_TEST_SOCKET_ACTIVE:-no}" == yes ]]; then
    printf "active\n"
else
    printf "inactive\n"
fi
GUARD_SYSTEMCTL
    cat > "$guard_bin/ufw" <<'GUARD_UFW'
#!/usr/bin/env bash
if [[ "${SSH_TEST_UFW_ACTIVE:-no}" == yes ]]; then
    printf 'Status: active\n'
    printf '%s ALLOW IN Anywhere\n' "${SSH_TEST_UFW_RULE:-22/tcp}"
else
    printf 'Status: inactive\n'
fi
GUARD_UFW
    chmod 700 "$guard_bin/systemctl" "$guard_bin/ufw"
    cat > "$guard_bin/sshd" <<'GUARD_SSHD'
#!/usr/bin/env bash
if [[ "$1" == -T && "$2" != -f ]]; then printf "port 22\n"; exit 0; fi
exec /usr/sbin/sshd "$@"
GUARD_SSHD
    chmod 700 "$guard_bin/sshd"
    cat > "$guard_bin/id" <<'GUARD_ID'
#!/usr/bin/env bash
operation="$1"
shift
[[ "${1:-}" == -- ]] && shift
case "$operation" in
    -u) [[ "${1:-}" == nobody ]] && printf "65534\n" || exit 1 ;;
    -nG) [[ "${1:-}" == nobody ]] && printf "nobody sudo\n" || exit 1 ;;
    *) exit 1 ;;
esac
GUARD_ID
    chmod 700 "$guard_bin/id"
    run_ssh_guard() { local test_path="$1"; shift; PATH="$test_path" ssh_config_editor_safety_guard "$@"; }
    password_candidate="$openssh_root/password-no.conf"
    cp -a "$openssh_root/valid.conf" "$password_candidate"
    sed -i "s/^PasswordAuthentication yes$/PasswordAuthentication no/" "$password_candidate"
    root_candidate="$openssh_root/root-no.conf"
    cp -a "$openssh_root/valid.conf" "$root_candidate"
    printf "PermitRootLogin no\n" >> "$root_candidate"
    assert_false "password auth disable requires key-access confirmation" run_ssh_guard "$guard_bin:$PATH" "$password_candidate" PasswordAuthentication no no no yes sshd
    assert_true "password auth disable allowed after key-access confirmation" run_ssh_guard "$guard_bin:$PATH" "$password_candidate" PasswordAuthentication no yes no yes sshd
    assert_false "root login disable requires alternate-admin confirmation" run_ssh_guard "$guard_bin:$PATH" "$root_candidate" PermitRootLogin no yes no yes sshd nobody
    assert_true "root login disable allowed after alternate-admin confirmation and account check" run_ssh_guard "$guard_bin:$PATH" "$root_candidate" PermitRootLogin no yes yes yes sshd nobody
    assert_false "root login disable rejects nonexistent alternate admin" run_ssh_guard "$guard_bin:$PATH" "$root_candidate" PermitRootLogin no yes yes yes sshd ssh-editor-no-such-user

    port_candidate="$openssh_root/port.conf"
    cat > "$port_candidate" <<OPENSSH_PORT
Port 2222
HostKey $openssh_root/host_ed25519
OPENSSH_PORT
    assert_true "port change allowed with inactive socket and firewall confirmation" run_ssh_guard "$guard_bin:$PATH" "$port_candidate" Port 2222 no no yes sshd
    assert_false "port change blocked when ssh.socket is active" env SSH_TEST_SOCKET_ACTIVE=yes SSH_TEST_UFW_ACTIVE=no PATH="$guard_bin:$PATH" bash -c 'source "$1"; shift; ssh_config_editor_safety_guard "$@"' _ "$SCRIPT" "$port_candidate" Port 2222 no no yes sshd
    assert_false "port change blocked when active UFW lacks allow rule" env SSH_TEST_SOCKET_ACTIVE=no SSH_TEST_UFW_ACTIVE=yes SSH_TEST_UFW_RULE=22/tcp PATH="$guard_bin:$PATH" bash -c 'source "$1"; shift; ssh_config_editor_safety_guard "$@"' _ "$SCRIPT" "$port_candidate" Port 2222 no no yes sshd
    assert_true "port change allowed when active UFW allows target TCP port" env SSH_TEST_SOCKET_ACTIVE=no SSH_TEST_UFW_ACTIVE=yes SSH_TEST_UFW_RULE=2222/tcp PATH="$guard_bin:$PATH" bash -c 'source "$1"; shift; ssh_config_editor_safety_guard "$@"' _ "$SCRIPT" "$port_candidate" Port 2222 no no no sshd
    assert_false "port change rejects socket-state probe errors" env SSH_TEST_SYSTEMCTL_ERROR=yes SSH_TEST_UFW_ACTIVE=no PATH="$guard_bin:$PATH" bash -c 'source "$1"; shift; ssh_config_editor_safety_guard "$@"' _ "$SCRIPT" "$port_candidate" Port 2222 no no yes sshd

    cp -a -- "$openssh_root/valid.conf" "$openssh_root/transaction.conf"
    validator_openssh_setting() {
        ssh_config_validate_openssh_setting "$1" PasswordAuthentication no
    }
    assert_true "transaction applies only after sshd -t and effective-value validation" ssh_config_editor_transaction "$openssh_root/transaction.conf" PasswordAuthentication no validator_openssh_setting
    openssh_transaction_effective=$(sshd -T -f "$openssh_root/transaction.conf" 2>"$TEST_ROOT/openssh-transaction-errors")
    assert_contains "transaction leaves expected effective SSH setting" "passwordauthentication no" <(printf "%s\n" "$openssh_transaction_effective")

    # The editor must refuse to commit if the file changes after the user reviewed the diff.
    stale_config="$openssh_root/stale.conf"
    cp -a -- "$openssh_root/valid.conf" "$stale_config"
    stale_fingerprint=$(_ssh_config_file_fingerprint "$stale_config")
    printf "# external edit after preview\n" >> "$stale_config"
    stale_before=$(sha256sum "$stale_config")
    assert_false "transaction rejects stale preview fingerprint" ssh_config_editor_transaction "$stale_config" PasswordAuthentication no validator_openssh_setting "$stale_fingerprint"
    assert_true "stale fingerprint rejection leaves external edit untouched" test "$(sha256sum "$stale_config")" = "$stale_before"

    # Rollback helper restores the exact backup content and validates it with sshd -t.
    rollback_config="$openssh_root/rollback.conf"
    rollback_backup="$openssh_root/rollback.backup"
    cp -a -- "$openssh_root/valid.conf" "$rollback_config"
    cp -a -- "$rollback_config" "$rollback_backup"
    printf "# intentionally modified after backup\n" >> "$rollback_config"
    assert_true "rollback helper restores validated backup" ssh_config_editor_restore_backup "$rollback_config" "$rollback_backup"
    assert_true "rollback restores exact original bytes" cmp -s "$rollback_config" "$rollback_backup"
else
    printf 'FAIL: OpenSSH candidate validation requires sshd\n'
    ((fail+=1))
fi

# SELinux labels are tested only when the host has an active SELinux policy.
if command -v getenforce >/dev/null 2>&1 && command -v ls >/dev/null 2>&1 &&
   [[ "$(getenforce 2>/dev/null)" != Disabled ]]; then
    selinux_file="$TEST_ROOT/selinux-transaction.conf"
    printf 'Port 22\nPasswordAuthentication yes\n' > "$selinux_file"
    selinux_before=$(ls -Zd -- "$selinux_file" 2>/dev/null | awk '{print $1}')
    selinux_candidate=$(ssh_config_editor_stage "$selinux_file" PasswordAuthentication no) || selinux_candidate=""
    if [[ -n "$selinux_candidate" ]]; then
        selinux_candidate_context=$(ls -Zd -- "$selinux_candidate" 2>/dev/null | awk '{print $1}')
        if [[ -n "$selinux_before" && "$selinux_before" == "$selinux_candidate_context" ]]; then
            printf 'PASS: staging preserves SELinux context\n'; ((pass+=1))
        else
            printf 'FAIL: staging preserves SELinux context\n'; ((fail+=1))
        fi
        rm -f -- "$selinux_candidate"
    else
        printf 'FAIL: SELinux staging candidate creation\n'; ((fail+=1))
    fi
    validator_selinux_accept() { grep -q 'PasswordAuthentication no' "$1"; }
    if [[ -n "$selinux_before" ]] && ssh_config_editor_transaction "$selinux_file" PasswordAuthentication no validator_selinux_accept; then
        selinux_after=$(ls -Zd -- "$selinux_file" 2>/dev/null | awk '{print $1}')
        if [[ "$selinux_before" == "$selinux_after" ]]; then
            printf 'PASS: transaction preserves SELinux context\n'; ((pass+=1))
        else
            printf 'FAIL: transaction preserves SELinux context\n'; ((fail+=1))
        fi
    else
        printf 'FAIL: SELinux transaction succeeds\n'; ((fail+=1))
    fi
else
    printf 'SKIP: SELinux is unavailable or disabled\n'
fi

# Candidate and backup preserve extended metadata where the runner supports it.
if command -v setfattr >/dev/null 2>&1 && command -v getfattr >/dev/null 2>&1; then
    metadata_file="$TEST_ROOT/metadata.conf"
    printf 'Port 22\n' > "$metadata_file"
    setfattr -n user.ssh_editor_test -v preserved "$metadata_file"
    metadata_candidate=$(ssh_config_editor_stage "$metadata_file" Port 2222)
    if [[ "$(getfattr --only-values -n user.ssh_editor_test "$metadata_candidate" 2>/dev/null)" == preserved ]]; then
        printf 'PASS: candidate preserves extended attributes\n'; ((pass+=1))
    else
        printf 'FAIL: candidate preserves extended attributes\n'; ((fail+=1))
    fi
    rm -f -- "$metadata_candidate"
else
    printf 'SKIP: extended attribute tools unavailable\n'
fi

printf '\nTest results: %d passed, %d failed\n' "$pass" "$fail"
(( fail == 0 ))
 client.example.test 192.0.2.10
assert_false "effective dump rejects unsafe username punctuation" ssh_config_effective_dump "$simple" "$fake_sshd" 'bad,user' client.example.test 192.0.2.10
assert_false "effective dump rejects symlinked config" ssh_config_effective_dump "$symlink_config" "$fake_sshd"

# Read-only Include tree source map: lexical glob order, nested includes and Match labels.
tree_root="$TEST_ROOT/tree"
mkdir -p "$tree_root/conf.d" "$tree_root/nested"
tree_config="$tree_root/sshd_config"
cat > "$tree_config" <<'TREE_ROOT'
Port 2222
Include conf.d/*.conf
PasswordAuthentication no
TREE_ROOT
cat > "$tree_root/conf.d/20-last.conf" <<'TREE_LAST'
PubkeyAuthentication yes
TREE_LAST
cat > "$tree_root/conf.d/10-first.conf" <<'TREE_FIRST'
Match User alice
PermitRootLogin no
Include nested/*.conf
TREE_FIRST
cat > "$tree_root/nested/05-nested.conf" <<'TREE_NESTED'
MaxAuthTries 3
TREE_NESTED

tree_dump="$TEST_ROOT/tree-dump"
tree_errors="$TEST_ROOT/tree-errors"
assert_true "Include tree source map succeeds" ssh_config_tree_analyze "$tree_config" "$tree_root" > "$tree_dump" 2> "$tree_errors"
assert_contains "main config appears in source map" "$tree_config" "$tree_dump"
assert_contains "nested include appears in source map" "$tree_root/nested/05-nested.conf" "$tree_dump"
assert_contains "Match scope is labelled" "MATCH:User alice" "$tree_dump"
assert_contains "nested directive is listed" "MaxAuthTries" "$tree_dump"
assert_contains "include directive is listed" "INCLUDE" "$tree_dump"

line_first=$(grep -nF "$tree_root/conf.d/10-first.conf" "$tree_dump" | head -n1 | cut -d: -f1)
line_last=$(grep -nF "$tree_root/conf.d/20-last.conf" "$tree_dump" | head -n1 | cut -d: -f1)
if (( line_first < line_last )); then printf 'PASS: Include glob uses lexical order\n'; ((pass+=1)); else printf 'FAIL: Include glob uses lexical order\n'; ((fail+=1)); fi

tree_missing="$tree_root/missing-include.conf"
printf 'Include absent/*.conf\n' > "$tree_missing"
assert_true "unmatched Include pattern is harmless" ssh_config_tree_analyze "$tree_missing" "$tree_root" > "$TEST_ROOT/missing-dump" 2> "$TEST_ROOT/missing-errors"
assert_not_contains "no warning for harmless unmatched Include wildcard" "matched no files" "$TEST_ROOT/missing-errors"

tree_cycle_a="$tree_root/cycle-a.conf"
tree_cycle_b="$tree_root/cycle-b.conf"
printf 'Include cycle-b.conf\n' > "$tree_cycle_a"
printf 'Include cycle-a.conf\n' > "$tree_cycle_b"
assert_false "recursive Include cycle is rejected" ssh_config_tree_analyze "$tree_cycle_a" "$tree_root" > "$TEST_ROOT/cycle-dump" 2> "$TEST_ROOT/cycle-errors"
assert_contains "cycle diagnostic emitted" "Include cycle detected" "$TEST_ROOT/cycle-errors"

tree_link="$tree_root/link.conf"
ln -s "$tree_root/conf.d/20-last.conf" "$tree_link"
printf 'Include link.conf\n' > "$tree_root/link-root.conf"
assert_false "symlinked Include target is rejected" ssh_config_tree_analyze "$tree_root/link-root.conf" "$tree_root" > "$TEST_ROOT/link-dump" 2> "$TEST_ROOT/link-errors"
assert_contains "symlink Include diagnostic emitted" "Symlinked Include target refused" "$TEST_ROOT/link-errors"

quoted_include="$tree_root/quoted.conf"
printf 'Include "conf.d/10-first.conf"\n' > "$quoted_include"
assert_false "quoted Include pattern is not guessed" ssh_config_tree_analyze "$quoted_include" "$tree_root" > "$TEST_ROOT/quoted-dump" 2> "$TEST_ROOT/quoted-errors"


# Conservative Match User editor staging: exact single-user blocks only.
match_user_root="$TEST_ROOT/match-user-stage"
mkdir -p "$match_user_root"
match_user_config="$match_user_root/sshd_config"
ssh-keygen -q -t ed25519 -N '' -f "$match_user_root/host_ed25519"
cat > "$match_user_config" <<MATCH_USER_CONFIG
Port 2222
HostKey $match_user_root/host_ed25519
PasswordAuthentication yes
Match User alice
    PasswordAuthentication yes
MATCH_USER_CONFIG
assert_true "one exact Match User block is eligible" ssh_config_match_user_supported "$match_user_config" alice
assert_false "Match User rejects wildcard account patterns" ssh_config_match_user_supported "$match_user_config" '*'
assert_false "Match User rejects Include directives" bash -c 'printf "Include other.conf\nMatch User alice\n" > "$1"; source "$2"; ssh_config_match_user_supported "$1" alice' _ "$match_user_root/with-include.conf" "$SCRIPT"
assert_false "Match User rejects compound Match criteria" bash -c 'printf "Match User alice Address 192.0.2.0/24\n" > "$1"; source "$2"; ssh_config_match_user_supported "$1" alice' _ "$match_user_root/compound.conf" "$SCRIPT"

match_address_config="$match_user_root/address.conf"
cat > "$match_address_config" <<MATCH_ADDRESS_CONFIG
Port 2222
HostKey $match_user_root/host_ed25519
PasswordAuthentication yes
Match Address 192.0.2.0/24
    PasswordAuthentication yes
MATCH_ADDRESS_CONFIG
assert_true "exact IPv4 Match Address CIDR is supported" ssh_config_match_condition_supported "$match_address_config" "Address 192.0.2.0/24"
assert_true "address inside CIDR is detected" ssh_config_ipv4_in_cidr 192.0.2.10 192.0.2.0/24
assert_false "address outside CIDR is rejected" ssh_config_ipv4_in_cidr 198.51.100.10 192.0.2.0/24
assert_false "invalid IPv4 octet is rejected" ssh_config_ipv4_cidr_valid 192.0.2.999/24
assert_false "IPv6 CIDR remains unsupported in this phase" ssh_config_match_condition_supported "$match_address_config" "Address 2001:db8::/32"
assert_false "multiple Match blocks remain unsupported" bash -c 'printf "Match Address 192.0.2.0/24\\nPasswordAuthentication no\\nMatch User alice\\nPasswordAuthentication yes\\n" > "$1"; source "$2"; ssh_config_match_condition_supported "$1" "Address 192.0.2.0/24"' _ "$match_user_root/multiple.conf" "$SCRIPT"

match_address_candidate=$(ssh_config_match_condition_stage "$match_address_config" "Address 192.0.2.0/24" PasswordAuthentication no)
assert_true "Match Address candidate is staged" test -f "$match_address_candidate"
assert_contains "Match Address candidate changes requested directive" "PasswordAuthentication no" "$match_address_candidate"
if command -v sshd >/dev/null 2>&1; then
    assert_true "sshd accepts Match Address candidate" sshd -t -f "$match_address_candidate"
    address_match_effective=$(sshd -T -f "$match_address_candidate" -C 'user=alice,host=localhost,addr=192.0.2.10')
    address_control_effective=$(sshd -T -f "$match_address_candidate" -C 'user=alice,host=localhost,addr=198.51.100.10')
    assert_contains "Match Address applies inside CIDR" "passwordauthentication no" <(printf '%s\\n' "$address_match_effective")
    assert_contains "Match Address does not apply outside CIDR" "passwordauthentication yes" <(printf '%s\\n' "$address_control_effective")
fi
rm -f -- "$match_address_candidate"

match_combined_config="$match_user_root/combined.conf"
cat > "$match_combined_config" <<MATCH_COMBINED_CONFIG
Port 2222
HostKey $match_user_root/host_ed25519
PasswordAuthentication yes
Match User alice Address 192.0.2.0/24
    PasswordAuthentication yes
MATCH_COMBINED_CONFIG
assert_true "exact combined User and Address criteria are supported" ssh_config_match_condition_supported "$match_combined_config" "User alice Address 192.0.2.0/24"
match_combined_candidate=$(ssh_config_match_condition_stage "$match_combined_config" "User alice Address 192.0.2.0/24" PasswordAuthentication no)
assert_true "combined Match candidate is staged" test -f "$match_combined_candidate"
if command -v sshd >/dev/null 2>&1; then
    assert_true "sshd accepts combined Match candidate" sshd -t -f "$match_combined_candidate"
    combined_match_effective=$(sshd -T -f "$match_combined_candidate" -C 'user=alice,host=localhost,addr=192.0.2.10')
    combined_user_control=$(sshd -T -f "$match_combined_candidate" -C 'user=bob,host=localhost,addr=192.0.2.10')
    combined_addr_control=$(sshd -T -f "$match_combined_candidate" -C 'user=alice,host=localhost,addr=198.51.100.10')
    assert_contains "combined Match applies only to matching user and address" "passwordauthentication no" <(printf '%s\\n' "$combined_match_effective")
    assert_contains "combined Match excludes another user" "passwordauthentication yes" <(printf '%s\\n' "$combined_user_control")
    assert_contains "combined Match excludes address outside CIDR" "passwordauthentication yes" <(printf '%s\\n' "$combined_addr_control")
fi
rm -f -- "$match_combined_candidate"



match_user_candidate=$(ssh_config_match_user_stage "$match_user_config" alice PasswordAuthentication no)
assert_true "Match User candidate is staged separately" test -f "$match_user_candidate"
assert_contains "Match User candidate contains requested directive" "PasswordAuthentication no" "$match_user_candidate"
assert_contains "Match User source remains unchanged" "PasswordAuthentication yes" "$match_user_config"
if command -v sshd >/dev/null 2>&1; then
    assert_true "sshd accepts staged Match User candidate" sshd -t -f "$match_user_candidate"
    alice_stage_effective=$(sshd -T -f "$match_user_candidate" -C 'user=alice,host=localhost,addr=127.0.0.1')
    bob_stage_effective=$(sshd -T -f "$match_user_candidate" -C 'user=bob,host=localhost,addr=127.0.0.1')
    assert_contains "Match User change affects selected account" "passwordauthentication no" <(printf '%s\n' "$alice_stage_effective")
    assert_contains "Match User change leaves other account unchanged" "passwordauthentication yes" <(printf '%s\n' "$bob_stage_effective")
fi
rm -f -- "$match_user_candidate"

# Match scope is inline across Include boundaries. Verify the source map and real OpenSSH.
match_root="$TEST_ROOT/match-inline"
mkdir -p "$match_root/conf.d"
ssh-keygen -q -t ed25519 -N '' -f "$match_root/test_host_ed25519"
cat > "$match_root/sshd_config" <<MATCH_ROOT
Port 2222
HostKey $match_root/test_host_ed25519
Include $match_root/conf.d/*.conf
MATCH_ROOT
cat > "$match_root/conf.d/10-match.conf" <<'MATCH_INCLUDE'
Match User alice
PasswordAuthentication no
MATCH_INCLUDE
match_dump="$TEST_ROOT/match-inline-dump"
assert_true "Match context remains active after included file" ssh_config_tree_analyze "$match_root/sshd_config" "$match_root" > "$match_dump" 2> "$TEST_ROOT/match-inline-errors"
if grep -E 'DIRECTIVE.*MATCH:User alice.*PasswordAuthentication' "$match_dump" >/dev/null; then
    printf 'PASS: parent directive inherits included Match scope\n'
    ((pass+=1))
else
    printf 'FAIL: parent directive inherits included Match scope\n'
    ((fail+=1))
fi

if command -v sshd >/dev/null 2>&1; then
    match_config="$match_root/sshd_config"
    if sshd -t -f "$match_config"; then
        printf 'PASS: OpenSSH accepts Match/Include fixture\n'
        ((pass+=1))
    else
        printf 'FAIL: OpenSSH accepts Match/Include fixture\n'
        ((fail+=1))
    fi
    alice_effective=$(sshd -T -f "$match_config" -C 'user=alice,host=example.test,addr=192.0.2.10' 2>"$TEST_ROOT/sshd-alice-errors" || true)
    bob_effective=$(sshd -T -f "$match_config" -C 'user=bob,host=example.test,addr=192.0.2.10' 2>"$TEST_ROOT/sshd-bob-errors" || true)
    if grep -Fxq 'passwordauthentication no' <<< "$alice_effective"; then
        printf 'PASS: OpenSSH applies included Match override for alice\n'
        ((pass+=1))
    else
        printf 'FAIL: OpenSSH evaluates included Match for alice\n'
        ((fail+=1))
    fi
    if grep -Fxq 'passwordauthentication yes' <<< "$bob_effective"; then
        printf 'PASS: OpenSSH keeps global value for bob\n'
        ((pass+=1))
    else
        printf 'FAIL: OpenSSH keeps global value for bob\n'
        ((fail+=1))
    fi


    # Match User updates use the same guarded atomic transaction path.
    SSH_MATCH_EDIT_USER=alice
    SSH_MATCH_EDIT_CRITERIA="User alice"
    SSH_MATCH_EDIT_SOURCE_CONFIG="$match_user_config"
    SSH_MATCH_EDIT_HOST=localhost
    SSH_MATCH_EDIT_ADDR=127.0.0.1
    SSH_MATCH_EDIT_DIRECTIVE=PasswordAuthentication
    SSH_MATCH_EDIT_VALUE=no
    SSH_MATCH_EDIT_KEY_CONFIRMED=yes
    SSH_EDITOR_SSHD_BIN=sshd
    match_user_before=$(_ssh_config_file_fingerprint "$match_user_config")
    assert_true "Match User transaction commits only after contextual sshd validation" \
        ssh_config_editor_transaction "$match_user_config" PasswordAuthentication no \
        ssh_config_match_user_pending_validator "$match_user_before" ssh_config_match_user_stage_for_transaction
    alice_transaction_effective=$(sshd -T -f "$match_user_config" -C 'user=alice,host=localhost,addr=127.0.0.1')
    bob_transaction_effective=$(sshd -T -f "$match_user_config" -C 'user=bob,host=localhost,addr=127.0.0.1')
    assert_contains "transaction preserves Alice Match policy" "passwordauthentication no" <(printf '%s\n' "$alice_transaction_effective")
    assert_contains "transaction preserves Bob global policy" "passwordauthentication yes" <(printf '%s\n' "$bob_transaction_effective")
    match_user_backup="${SSH_CONFIG_LAST_BACKUP:-}"
    assert_true "Match User transaction creates backup" test -f "$match_user_backup"
    assert_contains "Match User backup contains original value" "PasswordAuthentication yes" "$match_user_backup"
    SSH_MATCH_EDIT_USER=""
    SSH_MATCH_EDIT_CRITERIA=""
    SSH_MATCH_EDIT_SOURCE_CONFIG=""
    SSH_MATCH_EDIT_HOST=""
    SSH_MATCH_EDIT_ADDR=""
    SSH_MATCH_EDIT_DIRECTIVE=""
    SSH_MATCH_EDIT_VALUE=""

    # Context report must distinguish global defaults from a Match-specific result.
    match_report=$(ssh_config_match_context_report "$match_config" "$match_root" sshd alice example.test 192.0.2.10)
    assert_contains "Match report identifies selected user context" "user=alice" <(printf '%s\n' "$match_report")
    assert_contains "Match report shows Alice-specific password policy" "passwordauthentication" <(printf '%s\n' "$match_report")
    assert_contains "Match report marks contextual override" "MATCH_OVERRIDE" <(printf '%s\n' "$match_report")
    bob_report=$(ssh_config_match_context_report "$match_config" "$match_root" sshd bob example.test 192.0.2.10)
    assert_contains "Match report identifies Bob context" "user=bob" <(printf '%s\n' "$bob_report")
    assert_contains "Match report shows global value for Bob" "CONTEXT=yes" <(printf '%s\n' "$bob_report")

else
    printf 'FAIL: OpenSSH integration tests require sshd\n'
    ((fail+=1))
fi

# Sequential Match blocks and Include nested inside Match.
nested_match_root="$TEST_ROOT/nested-match"
mkdir -p "$nested_match_root/conf.d/nested"
ssh-keygen -q -t ed25519 -N '' -f "$nested_match_root/test_host_ed25519"
cat > "$nested_match_root/sshd_config" <<NESTED_MATCH_ROOT
Port 2222
HostKey $nested_match_root/test_host_ed25519
Include $nested_match_root/conf.d/10-alice.conf
Match User bob
PasswordAuthentication no
Include $nested_match_root/conf.d/20-bob-extra.conf
Match User carol
X11Forwarding no
NESTED_MATCH_ROOT
cat > "$nested_match_root/conf.d/10-alice.conf" <<NESTED_ALICE
Match User alice
Include $nested_match_root/conf.d/nested/15-alice-inner.conf
AllowTcpForwarding no
NESTED_ALICE
cat > "$nested_match_root/conf.d/nested/15-alice-inner.conf" <<'NESTED_ALICE_INNER'
PasswordAuthentication no
NESTED_ALICE_INNER
cat > "$nested_match_root/conf.d/20-bob-extra.conf" <<'NESTED_BOB'
AllowTcpForwarding no
NESTED_BOB

nested_dump="$TEST_ROOT/nested-match-dump"
assert_true "nested Match Include source map succeeds" ssh_config_tree_analyze "$nested_match_root/sshd_config" "$nested_match_root" > "$nested_dump" 2> "$TEST_ROOT/nested-match-errors"
assert_contains "nested Match Include file is recorded" "$nested_match_root/conf.d/nested/15-alice-inner.conf" "$nested_dump"
if grep -E 'DIRECTIVE.*MATCH:User alice.*PasswordAuthentication' "$nested_dump" >/dev/null &&
   grep -E 'DIRECTIVE.*MATCH:User alice.*AllowTcpForwarding' "$nested_dump" >/dev/null; then
    printf 'PASS: nested Include and parent retain alice Match scope\n'
    ((pass+=1))
else
    printf 'FAIL: nested Include and parent retain alice Match scope\n'
    ((fail+=1))
fi
if grep -E 'DIRECTIVE.*MATCH:User bob.*PasswordAuthentication' "$nested_dump" >/dev/null &&
   grep -E 'DIRECTIVE.*MATCH:User bob.*AllowTcpForwarding' "$nested_dump" >/dev/null &&
   grep -E 'DIRECTIVE.*MATCH:User carol.*X11Forwarding' "$nested_dump" >/dev/null; then
    printf 'PASS: sequential Match blocks replace the active scope\n'
    ((pass+=1))
else
    printf 'FAIL: sequential Match blocks replace the active scope\n'
    ((fail+=1))
fi

if command -v sshd >/dev/null 2>&1; then
    if sshd -t -f "$nested_match_root/sshd_config"; then
        printf 'PASS: OpenSSH accepts nested Include inside Match fixture\n'
        ((pass+=1))
    else
        printf 'FAIL: OpenSSH accepts nested Include inside Match fixture\n'
        ((fail+=1))
    fi
    alice_nested=$(sshd -T -f "$nested_match_root/sshd_config" -C 'user=alice,host=example.test,addr=192.0.2.10' 2>"$TEST_ROOT/sshd-alice-nested-errors" || true)
    bob_nested=$(sshd -T -f "$nested_match_root/sshd_config" -C 'user=bob,host=example.test,addr=192.0.2.10' 2>"$TEST_ROOT/sshd-bob-nested-errors" || true)
    carol_nested=$(sshd -T -f "$nested_match_root/sshd_config" -C 'user=carol,host=example.test,addr=192.0.2.10' 2>"$TEST_ROOT/sshd-carol-nested-errors" || true)
    if grep -Fxq 'passwordauthentication no' <<< "$alice_nested" &&
       grep -Fxq 'allowtcpforwarding no' <<< "$alice_nested"; then
        printf 'PASS: OpenSSH applies nested alice Match directives\n'
        ((pass+=1))
    else
        printf 'FAIL: OpenSSH applies nested alice Match directives\n'
        ((fail+=1))
    fi
    if grep -Fxq 'passwordauthentication no' <<< "$bob_nested" &&
       grep -Fxq 'allowtcpforwarding no' <<< "$bob_nested"; then
        printf 'PASS: OpenSSH applies bob Match and included directive\n'
        ((pass+=1))
    else
        printf 'FAIL: OpenSSH applies bob Match and included directive\n'
        ((fail+=1))
    fi
    if grep -Fxq 'x11forwarding no' <<< "$carol_nested"; then
        printf 'PASS: OpenSSH applies later carol Match block\n'
        ((pass+=1))
    else
        printf 'FAIL: OpenSSH applies later carol Match block\n'
        ((fail+=1))
    fi
else
    printf 'FAIL: OpenSSH integration tests require sshd\n'
    ((fail+=1))
fi

# Provenance report: source candidates are informational; sshd -T is authoritative.
report_file="$TEST_ROOT/provenance-report"
if ssh_config_directive_report "$match_root/sshd_config" "$match_root" PasswordAuthentication sshd alice example.test 192.0.2.10 > "$report_file"; then
    if grep -Fq "$match_root/conf.d/10-match.conf" "$report_file" && grep -Fq "$(printf "EFFECTIVE\tno")" "$report_file"; then
        printf "PASS: provenance report lists source and effective value\n"
        ((pass+=1))
    else
        printf "FAIL: provenance report lists source and effective value\n"
        ((fail+=1))
    fi
else
    printf "FAIL: provenance report runs successfully\n"
    ((fail+=1))
fi

# Transaction tests: validator sees a separate candidate; source replacement occurs only after success.

# Candidate staging never modifies the source and preserves candidate metadata.
cfg_stage="$TEST_ROOT/stage.conf"
printf 'PasswordAuthentication yes\nPort 22\n' > "$cfg_stage"
chmod 640 "$cfg_stage"
stage_hash=$(sha256sum "$cfg_stage")
stage_candidate=$(ssh_config_editor_stage "$cfg_stage" PasswordAuthentication no)
if [[ -f "$stage_candidate" && "$stage_candidate" != "$cfg_stage" ]]; then
    printf 'PASS: candidate is created separately\n'; ((pass+=1))
else
    printf 'FAIL: candidate is created separately\n'; ((fail+=1))
fi
if [[ "$(sha256sum "$cfg_stage")" == "$stage_hash" ]]; then
    printf 'PASS: staging leaves source bytes unchanged\n'; ((pass+=1))
else
    printf 'FAIL: staging leaves source bytes unchanged\n'; ((fail+=1))
fi
assert_contains "candidate contains proposed value" "PasswordAuthentication no" "$stage_candidate"
if [[ "$(stat -c '%a' "$stage_candidate")" == 640 ]]; then
    printf 'PASS: candidate preserves source mode\n'; ((pass+=1))
else
    printf 'FAIL: candidate preserves source mode\n'; ((fail+=1))
fi
rm -f -- "$stage_candidate"

validator_accept() { [[ -f "$1" && "$1" != "$cfg_tx_ok" ]] && grep -q 'PasswordAuthentication no' "$1"; }
validator_reject() { [[ -f "$1" && "$1" != "$cfg_tx_fail" ]] && return 1; }

cfg_tx_ok="$TEST_ROOT/transaction-success.conf"
printf 'PasswordAuthentication yes\nPort 22\n' > "$cfg_tx_ok"
chmod 640 "$cfg_tx_ok"
if command -v setfattr >/dev/null 2>&1 && command -v getfattr >/dev/null 2>&1; then
    setfattr -n user.ssh_editor_transaction -v persisted "$cfg_tx_ok"
    tx_xattr_supported=1
else
    tx_xattr_supported=0
fi
if command -v setfacl >/dev/null 2>&1 && command -v getfacl >/dev/null 2>&1; then
    setfacl -m u:65534:r-- "$cfg_tx_ok"
    tx_acl_supported=1
    tx_acl_before=$(getfacl -cp "$cfg_tx_ok")
else
    tx_acl_supported=0
fi
metadata_before=$(stat -c '%u:%g:%a' "$cfg_tx_ok")
assert_true "transaction accepted by validator" ssh_config_editor_transaction "$cfg_tx_ok" PasswordAuthentication no validator_accept
assert_contains "transactional edit persisted" "PasswordAuthentication no" "$cfg_tx_ok"
metadata_after=$(stat -c '%u:%g:%a' "$cfg_tx_ok")
if [[ "$metadata_before" == "$metadata_after" ]]; then
    printf 'PASS: transaction preserves owner, group and mode\n'; ((pass+=1))
else
    printf 'FAIL: transaction preserves owner, group and mode (before=%s after=%s)\n' "$metadata_before" "$metadata_after"
    ((fail+=1))
fi
if [[ "$tx_xattr_supported" == 1 ]]; then
    if [[ "$(getfattr --only-values -n user.ssh_editor_transaction "$cfg_tx_ok" 2>/dev/null)" == persisted ]]; then
        printf 'PASS: transaction preserves extended attributes\n'; ((pass+=1))
    else
        printf 'FAIL: transaction preserves extended attributes\n'; ((fail+=1))
    fi
fi
if [[ "$tx_acl_supported" == 1 ]]; then
    tx_acl_after=$(getfacl -cp "$cfg_tx_ok")
    if [[ "$tx_acl_before" == "$tx_acl_after" ]]; then
        printf 'PASS: transaction preserves ACL entries\n'; ((pass+=1))
    else
        printf 'FAIL: transaction preserves ACL entries\n'; ((fail+=1))
    fi
fi
mode_tx=$(stat -c '%a' "$cfg_tx_ok")
if [[ "$mode_tx" == 640 ]]; then printf 'PASS: transaction preserves mode (640)\\n'; ((pass+=1)); else printf 'FAIL: transaction preserves mode (got %s)\\n' "$mode_tx"; ((fail+=1)); fi

cfg_tx_fail="$TEST_ROOT/transaction-rollback.conf"
printf 'PasswordAuthentication yes\nPort 22\n' > "$cfg_tx_fail"
chmod 640 "$cfg_tx_fail"
before_tx=$(sha256sum "$cfg_tx_fail")
assert_false "transaction rejected by validator" ssh_config_editor_transaction "$cfg_tx_fail" PasswordAuthentication no validator_reject
after_tx=$(sha256sum "$cfg_tx_fail")
if [[ "$before_tx" == "$after_tx" ]]; then printf 'PASS: rollback restores exact file contents\\n'; ((pass+=1)); else printf 'FAIL: rollback restores exact file contents\\n'; ((fail+=1)); fi
mode_after_tx=$(stat -c '%a' "$cfg_tx_fail")
if [[ "$mode_after_tx" == 640 ]]; then printf 'PASS: rollback restores file mode (640)\\n'; ((pass+=1)); else printf 'FAIL: rollback restores file mode (got %s)\\n' "$mode_after_tx"; ((fail+=1)); fi


# A concurrent writer during validation must make the transaction abort.
validator_mutates_source() {
    local candidate="$1"
    printf '# concurrent external edit\n' >> "$cfg_tx_race"
    grep -q 'PasswordAuthentication no' "$candidate"
}
cfg_tx_race="$TEST_ROOT/transaction-concurrent.conf"
printf 'PasswordAuthentication yes\nPort 22\n' > "$cfg_tx_race"
assert_false "transaction aborts when source changes during validation" ssh_config_editor_transaction "$cfg_tx_race" PasswordAuthentication no validator_mutates_source
assert_contains "concurrent source edit is preserved" "# concurrent external edit" "$cfg_tx_race"
assert_contains "original directive is not overwritten after concurrent edit" "PasswordAuthentication yes" "$cfg_tx_race"

# Backup creation failure must abort without touching the source.
cfg_tx_backup_fail="$TEST_ROOT/transaction-backup-fail.conf"
printf 'PasswordAuthentication yes\nPort 22\n' > "$cfg_tx_backup_fail"
backup_fail_before=$(sha256sum "$cfg_tx_backup_fail")
backup_stub_dir="$TEST_ROOT/backup-fail-bin"
mkdir -p "$backup_stub_dir"
real_mktemp=$(command -v mktemp)
cat > "$backup_stub_dir/mktemp" <<EOF
#!/usr/bin/env bash
case "\${1:-}" in
    *.backup.XXXXXX) exit 1 ;;
    *) exec "$real_mktemp" "\$@" ;;
esac
EOF
chmod 700 "$backup_stub_dir/mktemp"
PATH="$backup_stub_dir:$PATH"
assert_false "transaction aborts when backup creation fails" ssh_config_editor_transaction "$cfg_tx_backup_fail" PasswordAuthentication no validator_accept
PATH="${PATH#"$backup_stub_dir:"}"
assert_true "backup failure leaves source bytes unchanged" test "$(sha256sum "$cfg_tx_backup_fail")" = "$backup_fail_before"
if ! compgen -G "$cfg_tx_backup_fail.candidate.*" >/dev/null; then
    printf 'PASS: backup failure cleans candidate\n'; ((pass+=1))
else
    printf 'FAIL: backup failure cleans candidate\n'; ((fail+=1))
    rm -f -- "$cfg_tx_backup_fail".candidate.*
fi

# Atomic replacement failure must leave the original source untouched.
cfg_tx_replace_fail="$TEST_ROOT/transaction-replace-fail.conf"
printf 'PasswordAuthentication yes\nPort 22\n' > "$cfg_tx_replace_fail"
replace_fail_before=$(sha256sum "$cfg_tx_replace_fail")
replace_stub_dir="$TEST_ROOT/replace-fail-bin"
mkdir -p "$replace_stub_dir"
real_mv=$(command -v mv)
cat > "$replace_stub_dir/mv" <<EOF
#!/usr/bin/env bash
last_arg="\${!#}"
case "\$last_arg" in
    "$cfg_tx_replace_fail") exit 1 ;;
    *) exec "$real_mv" "\$@" ;;
esac
EOF
chmod 700 "$replace_stub_dir/mv"
PATH="$replace_stub_dir:$PATH"
assert_false "transaction aborts when atomic replacement fails" ssh_config_editor_transaction "$cfg_tx_replace_fail" PasswordAuthentication no validator_accept
PATH="${PATH#"$replace_stub_dir:"}"
assert_true "replacement failure leaves source bytes unchanged" test "$(sha256sum "$cfg_tx_replace_fail")" = "$replace_fail_before"
if ! compgen -G "$cfg_tx_replace_fail.candidate.*" >/dev/null; then
    printf 'PASS: replacement failure cleans candidate\n'; ((pass+=1))
else
    printf 'FAIL: replacement failure cleans candidate\n'; ((fail+=1))
    rm -f -- "$cfg_tx_replace_fail".candidate.*
fi

# Symlink safety: editor must refuse to follow links to another file.
cfg_link_target="$TEST_ROOT/link-target.conf"
cfg_link="$TEST_ROOT/link.conf"
printf 'PasswordAuthentication yes\\n' > "$cfg_link_target"
ln -s "$cfg_link_target" "$cfg_link"
assert_false "rewrite refuses symlink target" ssh_config_rewrite_directive "$cfg_link" PasswordAuthentication no
assert_false "transaction refuses symlink target" ssh_config_editor_transaction "$cfg_link" PasswordAuthentication no validator_accept
assert_contains "symlink target content unchanged" "PasswordAuthentication yes" "$cfg_link_target"


# The successful transaction leaves a durable backup with original bytes and mode.
backup_path=$(find "$TEST_ROOT" -maxdepth 1 -type f -name 'transaction-success.conf.backup.*' -print -quit)
if [[ -n "$backup_path" ]] && grep -q 'PasswordAuthentication yes' "$backup_path"; then
    printf 'PASS: successful transaction keeps original backup\n'; ((pass+=1))
else
    printf 'FAIL: successful transaction keeps original backup\n'; ((fail+=1))
fi
if [[ -n "$backup_path" && "$(stat -c '%a' "$backup_path")" == 640 ]]; then
    printf 'PASS: backup preserves original mode\n'; ((pass+=1))
else
    printf 'FAIL: backup preserves original mode\n'; ((fail+=1))
fi


# Real OpenSSH validation of staged candidates (valid and invalid fixtures).
if command -v sshd >/dev/null 2>&1; then
    openssh_root="$TEST_ROOT/openssh-validation"
    mkdir -p "$openssh_root"
    ssh-keygen -q -t ed25519 -N '' -f "$openssh_root/host_ed25519"
    cat > "$openssh_root/valid.conf" <<OPENSSH_VALID
Port 2222
HostKey $openssh_root/host_ed25519
PasswordAuthentication yes
OPENSSH_VALID
    assert_true "real sshd accepts valid staged candidate" ssh_config_validate_openssh_candidate "$openssh_root/valid.conf"
    openssh_effective=$(sshd -T -f "$openssh_root/valid.conf" 2>"$TEST_ROOT/openssh-effective-errors")
    assert_contains "sshd -T reports effective candidate value" "passwordauthentication yes" <(printf '%s\n' "$openssh_effective")

    cat > "$openssh_root/invalid.conf" <<'OPENSSH_INVALID'
Port 2222
DefinitelyNotAnSSHDirective yes
OPENSSH_INVALID
    assert_false "real sshd rejects invalid staged candidate" ssh_config_validate_openssh_candidate "$openssh_root/invalid.conf"
    assert_true "effective validator accepts expected sshd -T value" ssh_config_validate_openssh_setting "$openssh_root/valid.conf" PasswordAuthentication yes
    assert_false "effective validator rejects unexpected sshd -T value" ssh_config_validate_openssh_setting "$openssh_root/valid.conf" PasswordAuthentication no

    # Risk guard tests use command stubs; no host SSH service or firewall is touched.
    guard_bin="$TEST_ROOT/guard-bin"
    mkdir -p "$guard_bin"
    cat > "$guard_bin/systemctl" <<'GUARD_SYSTEMCTL'
#!/usr/bin/env bash
[[ "${SSH_TEST_SYSTEMCTL_ERROR:-no}" != yes ]] || exit 1
if [[ "${SSH_TEST_SOCKET_ACTIVE:-no}" == yes ]]; then
    printf "active\n"
else
    printf "inactive\n"
fi
GUARD_SYSTEMCTL
    cat > "$guard_bin/ufw" <<'GUARD_UFW'
#!/usr/bin/env bash
if [[ "${SSH_TEST_UFW_ACTIVE:-no}" == yes ]]; then
    printf 'Status: active\n'
    printf '%s ALLOW IN Anywhere\n' "${SSH_TEST_UFW_RULE:-22/tcp}"
else
    printf 'Status: inactive\n'
fi
GUARD_UFW
    chmod 700 "$guard_bin/systemctl" "$guard_bin/ufw"
    cat > "$guard_bin/sshd" <<'GUARD_SSHD'
#!/usr/bin/env bash
if [[ "$1" == -T && "$2" != -f ]]; then printf "port 22\n"; exit 0; fi
exec /usr/sbin/sshd "$@"
GUARD_SSHD
    chmod 700 "$guard_bin/sshd"
    cat > "$guard_bin/id" <<'GUARD_ID'
#!/usr/bin/env bash
operation="$1"
shift
[[ "${1:-}" == -- ]] && shift
case "$operation" in
    -u) [[ "${1:-}" == nobody ]] && printf "65534\n" || exit 1 ;;
    -nG) [[ "${1:-}" == nobody ]] && printf "nobody sudo\n" || exit 1 ;;
    *) exit 1 ;;
esac
GUARD_ID
    chmod 700 "$guard_bin/id"
    run_ssh_guard() { local test_path="$1"; shift; PATH="$test_path" ssh_config_editor_safety_guard "$@"; }
    password_candidate="$openssh_root/password-no.conf"
    cp -a "$openssh_root/valid.conf" "$password_candidate"
    sed -i "s/^PasswordAuthentication yes$/PasswordAuthentication no/" "$password_candidate"
    root_candidate="$openssh_root/root-no.conf"
    cp -a "$openssh_root/valid.conf" "$root_candidate"
    printf "PermitRootLogin no\n" >> "$root_candidate"
    assert_false "password auth disable requires key-access confirmation" run_ssh_guard "$guard_bin:$PATH" "$password_candidate" PasswordAuthentication no no no yes sshd
    assert_true "password auth disable allowed after key-access confirmation" run_ssh_guard "$guard_bin:$PATH" "$password_candidate" PasswordAuthentication no yes no yes sshd
    assert_false "root login disable requires alternate-admin confirmation" run_ssh_guard "$guard_bin:$PATH" "$root_candidate" PermitRootLogin no yes no yes sshd nobody
    assert_true "root login disable allowed after alternate-admin confirmation and account check" run_ssh_guard "$guard_bin:$PATH" "$root_candidate" PermitRootLogin no yes yes yes sshd nobody
    assert_false "root login disable rejects nonexistent alternate admin" run_ssh_guard "$guard_bin:$PATH" "$root_candidate" PermitRootLogin no yes yes yes sshd ssh-editor-no-such-user

    port_candidate="$openssh_root/port.conf"
    cat > "$port_candidate" <<OPENSSH_PORT
Port 2222
HostKey $openssh_root/host_ed25519
OPENSSH_PORT
    assert_true "port change allowed with inactive socket and firewall confirmation" run_ssh_guard "$guard_bin:$PATH" "$port_candidate" Port 2222 no no yes sshd
    assert_false "port change blocked when ssh.socket is active" env SSH_TEST_SOCKET_ACTIVE=yes SSH_TEST_UFW_ACTIVE=no PATH="$guard_bin:$PATH" bash -c 'source "$1"; shift; ssh_config_editor_safety_guard "$@"' _ "$SCRIPT" "$port_candidate" Port 2222 no no yes sshd
    assert_false "port change blocked when active UFW lacks allow rule" env SSH_TEST_SOCKET_ACTIVE=no SSH_TEST_UFW_ACTIVE=yes SSH_TEST_UFW_RULE=22/tcp PATH="$guard_bin:$PATH" bash -c 'source "$1"; shift; ssh_config_editor_safety_guard "$@"' _ "$SCRIPT" "$port_candidate" Port 2222 no no yes sshd
    assert_true "port change allowed when active UFW allows target TCP port" env SSH_TEST_SOCKET_ACTIVE=no SSH_TEST_UFW_ACTIVE=yes SSH_TEST_UFW_RULE=2222/tcp PATH="$guard_bin:$PATH" bash -c 'source "$1"; shift; ssh_config_editor_safety_guard "$@"' _ "$SCRIPT" "$port_candidate" Port 2222 no no no sshd
    assert_false "port change rejects socket-state probe errors" env SSH_TEST_SYSTEMCTL_ERROR=yes SSH_TEST_UFW_ACTIVE=no PATH="$guard_bin:$PATH" bash -c 'source "$1"; shift; ssh_config_editor_safety_guard "$@"' _ "$SCRIPT" "$port_candidate" Port 2222 no no yes sshd

    cp -a -- "$openssh_root/valid.conf" "$openssh_root/transaction.conf"
    validator_openssh_setting() {
        ssh_config_validate_openssh_setting "$1" PasswordAuthentication no
    }
    assert_true "transaction applies only after sshd -t and effective-value validation" ssh_config_editor_transaction "$openssh_root/transaction.conf" PasswordAuthentication no validator_openssh_setting
    openssh_transaction_effective=$(sshd -T -f "$openssh_root/transaction.conf" 2>"$TEST_ROOT/openssh-transaction-errors")
    assert_contains "transaction leaves expected effective SSH setting" "passwordauthentication no" <(printf "%s\n" "$openssh_transaction_effective")

    # The editor must refuse to commit if the file changes after the user reviewed the diff.
    stale_config="$openssh_root/stale.conf"
    cp -a -- "$openssh_root/valid.conf" "$stale_config"
    stale_fingerprint=$(_ssh_config_file_fingerprint "$stale_config")
    printf "# external edit after preview\n" >> "$stale_config"
    stale_before=$(sha256sum "$stale_config")
    assert_false "transaction rejects stale preview fingerprint" ssh_config_editor_transaction "$stale_config" PasswordAuthentication no validator_openssh_setting "$stale_fingerprint"
    assert_true "stale fingerprint rejection leaves external edit untouched" test "$(sha256sum "$stale_config")" = "$stale_before"

    # Rollback helper restores the exact backup content and validates it with sshd -t.
    rollback_config="$openssh_root/rollback.conf"
    rollback_backup="$openssh_root/rollback.backup"
    cp -a -- "$openssh_root/valid.conf" "$rollback_config"
    cp -a -- "$rollback_config" "$rollback_backup"
    printf "# intentionally modified after backup\n" >> "$rollback_config"
    assert_true "rollback helper restores validated backup" ssh_config_editor_restore_backup "$rollback_config" "$rollback_backup"
    assert_true "rollback restores exact original bytes" cmp -s "$rollback_config" "$rollback_backup"
else
    printf 'FAIL: OpenSSH candidate validation requires sshd\n'
    ((fail+=1))
fi

# SELinux labels are tested only when the host has an active SELinux policy.
if command -v getenforce >/dev/null 2>&1 && command -v ls >/dev/null 2>&1 &&
   [[ "$(getenforce 2>/dev/null)" != Disabled ]]; then
    selinux_file="$TEST_ROOT/selinux-transaction.conf"
    printf 'Port 22\nPasswordAuthentication yes\n' > "$selinux_file"
    selinux_before=$(ls -Zd -- "$selinux_file" 2>/dev/null | awk '{print $1}')
    selinux_candidate=$(ssh_config_editor_stage "$selinux_file" PasswordAuthentication no) || selinux_candidate=""
    if [[ -n "$selinux_candidate" ]]; then
        selinux_candidate_context=$(ls -Zd -- "$selinux_candidate" 2>/dev/null | awk '{print $1}')
        if [[ -n "$selinux_before" && "$selinux_before" == "$selinux_candidate_context" ]]; then
            printf 'PASS: staging preserves SELinux context\n'; ((pass+=1))
        else
            printf 'FAIL: staging preserves SELinux context\n'; ((fail+=1))
        fi
        rm -f -- "$selinux_candidate"
    else
        printf 'FAIL: SELinux staging candidate creation\n'; ((fail+=1))
    fi
    validator_selinux_accept() { grep -q 'PasswordAuthentication no' "$1"; }
    if [[ -n "$selinux_before" ]] && ssh_config_editor_transaction "$selinux_file" PasswordAuthentication no validator_selinux_accept; then
        selinux_after=$(ls -Zd -- "$selinux_file" 2>/dev/null | awk '{print $1}')
        if [[ "$selinux_before" == "$selinux_after" ]]; then
            printf 'PASS: transaction preserves SELinux context\n'; ((pass+=1))
        else
            printf 'FAIL: transaction preserves SELinux context\n'; ((fail+=1))
        fi
    else
        printf 'FAIL: SELinux transaction succeeds\n'; ((fail+=1))
    fi
else
    printf 'SKIP: SELinux is unavailable or disabled\n'
fi

# Candidate and backup preserve extended metadata where the runner supports it.
if command -v setfattr >/dev/null 2>&1 && command -v getfattr >/dev/null 2>&1; then
    metadata_file="$TEST_ROOT/metadata.conf"
    printf 'Port 22\n' > "$metadata_file"
    setfattr -n user.ssh_editor_test -v preserved "$metadata_file"
    metadata_candidate=$(ssh_config_editor_stage "$metadata_file" Port 2222)
    if [[ "$(getfattr --only-values -n user.ssh_editor_test "$metadata_candidate" 2>/dev/null)" == preserved ]]; then
        printf 'PASS: candidate preserves extended attributes\n'; ((pass+=1))
    else
        printf 'FAIL: candidate preserves extended attributes\n'; ((fail+=1))
    fi
    rm -f -- "$metadata_candidate"
else
    printf 'SKIP: extended attribute tools unavailable\n'
fi

printf '\nTest results: %d passed, %d failed\n' "$pass" "$fail"
(( fail == 0 ))
 client.example.test 192.0.2.10
assert_false "effective dump rejects symlinked config" ssh_config_effective_dump "$symlink_config" "$fake_sshd"

# Read-only Include tree source map: lexical glob order, nested includes and Match labels.
tree_root="$TEST_ROOT/tree"
mkdir -p "$tree_root/conf.d" "$tree_root/nested"
tree_config="$tree_root/sshd_config"
cat > "$tree_config" <<'TREE_ROOT'
Port 2222
Include conf.d/*.conf
PasswordAuthentication no
TREE_ROOT
cat > "$tree_root/conf.d/20-last.conf" <<'TREE_LAST'
PubkeyAuthentication yes
TREE_LAST
cat > "$tree_root/conf.d/10-first.conf" <<'TREE_FIRST'
Match User alice
PermitRootLogin no
Include nested/*.conf
TREE_FIRST
cat > "$tree_root/nested/05-nested.conf" <<'TREE_NESTED'
MaxAuthTries 3
TREE_NESTED

tree_dump="$TEST_ROOT/tree-dump"
tree_errors="$TEST_ROOT/tree-errors"
assert_true "Include tree source map succeeds" ssh_config_tree_analyze "$tree_config" "$tree_root" > "$tree_dump" 2> "$tree_errors"
assert_contains "main config appears in source map" "$tree_config" "$tree_dump"
assert_contains "nested include appears in source map" "$tree_root/nested/05-nested.conf" "$tree_dump"
assert_contains "Match scope is labelled" "MATCH:User alice" "$tree_dump"
assert_contains "nested directive is listed" "MaxAuthTries" "$tree_dump"
assert_contains "include directive is listed" "INCLUDE" "$tree_dump"

line_first=$(grep -nF "$tree_root/conf.d/10-first.conf" "$tree_dump" | head -n1 | cut -d: -f1)
line_last=$(grep -nF "$tree_root/conf.d/20-last.conf" "$tree_dump" | head -n1 | cut -d: -f1)
if (( line_first < line_last )); then printf 'PASS: Include glob uses lexical order\n'; ((pass+=1)); else printf 'FAIL: Include glob uses lexical order\n'; ((fail+=1)); fi

tree_missing="$tree_root/missing-include.conf"
printf 'Include absent/*.conf\n' > "$tree_missing"
assert_true "unmatched Include pattern is harmless" ssh_config_tree_analyze "$tree_missing" "$tree_root" > "$TEST_ROOT/missing-dump" 2> "$TEST_ROOT/missing-errors"
assert_not_contains "no warning for harmless unmatched Include wildcard" "matched no files" "$TEST_ROOT/missing-errors"

tree_cycle_a="$tree_root/cycle-a.conf"
tree_cycle_b="$tree_root/cycle-b.conf"
printf 'Include cycle-b.conf\n' > "$tree_cycle_a"
printf 'Include cycle-a.conf\n' > "$tree_cycle_b"
assert_false "recursive Include cycle is rejected" ssh_config_tree_analyze "$tree_cycle_a" "$tree_root" > "$TEST_ROOT/cycle-dump" 2> "$TEST_ROOT/cycle-errors"
assert_contains "cycle diagnostic emitted" "Include cycle detected" "$TEST_ROOT/cycle-errors"

tree_link="$tree_root/link.conf"
ln -s "$tree_root/conf.d/20-last.conf" "$tree_link"
printf 'Include link.conf\n' > "$tree_root/link-root.conf"
assert_false "symlinked Include target is rejected" ssh_config_tree_analyze "$tree_root/link-root.conf" "$tree_root" > "$TEST_ROOT/link-dump" 2> "$TEST_ROOT/link-errors"
assert_contains "symlink Include diagnostic emitted" "Symlinked Include target refused" "$TEST_ROOT/link-errors"

quoted_include="$tree_root/quoted.conf"
printf 'Include "conf.d/10-first.conf"\n' > "$quoted_include"
assert_false "quoted Include pattern is not guessed" ssh_config_tree_analyze "$quoted_include" "$tree_root" > "$TEST_ROOT/quoted-dump" 2> "$TEST_ROOT/quoted-errors"


# Conservative Match User editor staging: exact single-user blocks only.
match_user_root="$TEST_ROOT/match-user-stage"
mkdir -p "$match_user_root"
match_user_config="$match_user_root/sshd_config"
ssh-keygen -q -t ed25519 -N '' -f "$match_user_root/host_ed25519"
cat > "$match_user_config" <<MATCH_USER_CONFIG
Port 2222
HostKey $match_user_root/host_ed25519
PasswordAuthentication yes
Match User alice
    PasswordAuthentication yes
MATCH_USER_CONFIG
assert_true "one exact Match User block is eligible" ssh_config_match_user_supported "$match_user_config" alice
assert_false "Match User rejects wildcard account patterns" ssh_config_match_user_supported "$match_user_config" '*'
assert_false "Match User rejects Include directives" bash -c 'printf "Include other.conf\nMatch User alice\n" > "$1"; source "$2"; ssh_config_match_user_supported "$1" alice' _ "$match_user_root/with-include.conf" "$SCRIPT"
assert_false "Match User rejects compound Match criteria" bash -c 'printf "Match User alice Address 192.0.2.0/24\n" > "$1"; source "$2"; ssh_config_match_user_supported "$1" alice' _ "$match_user_root/compound.conf" "$SCRIPT"

match_address_config="$match_user_root/address.conf"
cat > "$match_address_config" <<MATCH_ADDRESS_CONFIG
Port 2222
HostKey $match_user_root/host_ed25519
PasswordAuthentication yes
Match Address 192.0.2.0/24
    PasswordAuthentication yes
MATCH_ADDRESS_CONFIG
assert_true "exact IPv4 Match Address CIDR is supported" ssh_config_match_condition_supported "$match_address_config" "Address 192.0.2.0/24"
assert_true "address inside CIDR is detected" ssh_config_ipv4_in_cidr 192.0.2.10 192.0.2.0/24
assert_false "address outside CIDR is rejected" ssh_config_ipv4_in_cidr 198.51.100.10 192.0.2.0/24
assert_false "invalid IPv4 octet is rejected" ssh_config_ipv4_cidr_valid 192.0.2.999/24
assert_false "IPv6 CIDR remains unsupported in this phase" ssh_config_match_condition_supported "$match_address_config" "Address 2001:db8::/32"
assert_false "multiple Match blocks remain unsupported" bash -c 'printf "Match Address 192.0.2.0/24\\nPasswordAuthentication no\\nMatch User alice\\nPasswordAuthentication yes\\n" > "$1"; source "$2"; ssh_config_match_condition_supported "$1" "Address 192.0.2.0/24"' _ "$match_user_root/multiple.conf" "$SCRIPT"

match_address_candidate=$(ssh_config_match_condition_stage "$match_address_config" "Address 192.0.2.0/24" PasswordAuthentication no)
assert_true "Match Address candidate is staged" test -f "$match_address_candidate"
assert_contains "Match Address candidate changes requested directive" "PasswordAuthentication no" "$match_address_candidate"
if command -v sshd >/dev/null 2>&1; then
    assert_true "sshd accepts Match Address candidate" sshd -t -f "$match_address_candidate"
    address_match_effective=$(sshd -T -f "$match_address_candidate" -C 'user=alice,host=localhost,addr=192.0.2.10')
    address_control_effective=$(sshd -T -f "$match_address_candidate" -C 'user=alice,host=localhost,addr=198.51.100.10')
    assert_contains "Match Address applies inside CIDR" "passwordauthentication no" <(printf '%s\\n' "$address_match_effective")
    assert_contains "Match Address does not apply outside CIDR" "passwordauthentication yes" <(printf '%s\\n' "$address_control_effective")
fi
rm -f -- "$match_address_candidate"

match_combined_config="$match_user_root/combined.conf"
cat > "$match_combined_config" <<MATCH_COMBINED_CONFIG
Port 2222
HostKey $match_user_root/host_ed25519
PasswordAuthentication yes
Match User alice Address 192.0.2.0/24
    PasswordAuthentication yes
MATCH_COMBINED_CONFIG
assert_true "exact combined User and Address criteria are supported" ssh_config_match_condition_supported "$match_combined_config" "User alice Address 192.0.2.0/24"
match_combined_candidate=$(ssh_config_match_condition_stage "$match_combined_config" "User alice Address 192.0.2.0/24" PasswordAuthentication no)
assert_true "combined Match candidate is staged" test -f "$match_combined_candidate"
if command -v sshd >/dev/null 2>&1; then
    assert_true "sshd accepts combined Match candidate" sshd -t -f "$match_combined_candidate"
    combined_match_effective=$(sshd -T -f "$match_combined_candidate" -C 'user=alice,host=localhost,addr=192.0.2.10')
    combined_user_control=$(sshd -T -f "$match_combined_candidate" -C 'user=bob,host=localhost,addr=192.0.2.10')
    combined_addr_control=$(sshd -T -f "$match_combined_candidate" -C 'user=alice,host=localhost,addr=198.51.100.10')
    assert_contains "combined Match applies only to matching user and address" "passwordauthentication no" <(printf '%s\\n' "$combined_match_effective")
    assert_contains "combined Match excludes another user" "passwordauthentication yes" <(printf '%s\\n' "$combined_user_control")
    assert_contains "combined Match excludes address outside CIDR" "passwordauthentication yes" <(printf '%s\\n' "$combined_addr_control")
fi
rm -f -- "$match_combined_candidate"



match_user_candidate=$(ssh_config_match_user_stage "$match_user_config" alice PasswordAuthentication no)
assert_true "Match User candidate is staged separately" test -f "$match_user_candidate"
assert_contains "Match User candidate contains requested directive" "PasswordAuthentication no" "$match_user_candidate"
assert_contains "Match User source remains unchanged" "PasswordAuthentication yes" "$match_user_config"
if command -v sshd >/dev/null 2>&1; then
    assert_true "sshd accepts staged Match User candidate" sshd -t -f "$match_user_candidate"
    alice_stage_effective=$(sshd -T -f "$match_user_candidate" -C 'user=alice,host=localhost,addr=127.0.0.1')
    bob_stage_effective=$(sshd -T -f "$match_user_candidate" -C 'user=bob,host=localhost,addr=127.0.0.1')
    assert_contains "Match User change affects selected account" "passwordauthentication no" <(printf '%s\n' "$alice_stage_effective")
    assert_contains "Match User change leaves other account unchanged" "passwordauthentication yes" <(printf '%s\n' "$bob_stage_effective")
fi
rm -f -- "$match_user_candidate"

# Match scope is inline across Include boundaries. Verify the source map and real OpenSSH.
match_root="$TEST_ROOT/match-inline"
mkdir -p "$match_root/conf.d"
ssh-keygen -q -t ed25519 -N '' -f "$match_root/test_host_ed25519"
cat > "$match_root/sshd_config" <<MATCH_ROOT
Port 2222
HostKey $match_root/test_host_ed25519
Include $match_root/conf.d/*.conf
MATCH_ROOT
cat > "$match_root/conf.d/10-match.conf" <<'MATCH_INCLUDE'
Match User alice
PasswordAuthentication no
MATCH_INCLUDE
match_dump="$TEST_ROOT/match-inline-dump"
assert_true "Match context remains active after included file" ssh_config_tree_analyze "$match_root/sshd_config" "$match_root" > "$match_dump" 2> "$TEST_ROOT/match-inline-errors"
if grep -E 'DIRECTIVE.*MATCH:User alice.*PasswordAuthentication' "$match_dump" >/dev/null; then
    printf 'PASS: parent directive inherits included Match scope\n'
    ((pass+=1))
else
    printf 'FAIL: parent directive inherits included Match scope\n'
    ((fail+=1))
fi

if command -v sshd >/dev/null 2>&1; then
    match_config="$match_root/sshd_config"
    if sshd -t -f "$match_config"; then
        printf 'PASS: OpenSSH accepts Match/Include fixture\n'
        ((pass+=1))
    else
        printf 'FAIL: OpenSSH accepts Match/Include fixture\n'
        ((fail+=1))
    fi
    alice_effective=$(sshd -T -f "$match_config" -C 'user=alice,host=example.test,addr=192.0.2.10' 2>"$TEST_ROOT/sshd-alice-errors" || true)
    bob_effective=$(sshd -T -f "$match_config" -C 'user=bob,host=example.test,addr=192.0.2.10' 2>"$TEST_ROOT/sshd-bob-errors" || true)
    if grep -Fxq 'passwordauthentication no' <<< "$alice_effective"; then
        printf 'PASS: OpenSSH applies included Match override for alice\n'
        ((pass+=1))
    else
        printf 'FAIL: OpenSSH evaluates included Match for alice\n'
        ((fail+=1))
    fi
    if grep -Fxq 'passwordauthentication yes' <<< "$bob_effective"; then
        printf 'PASS: OpenSSH keeps global value for bob\n'
        ((pass+=1))
    else
        printf 'FAIL: OpenSSH keeps global value for bob\n'
        ((fail+=1))
    fi


    # Match User updates use the same guarded atomic transaction path.
    SSH_MATCH_EDIT_USER=alice
    SSH_MATCH_EDIT_CRITERIA="User alice"
    SSH_MATCH_EDIT_SOURCE_CONFIG="$match_user_config"
    SSH_MATCH_EDIT_HOST=localhost
    SSH_MATCH_EDIT_ADDR=127.0.0.1
    SSH_MATCH_EDIT_DIRECTIVE=PasswordAuthentication
    SSH_MATCH_EDIT_VALUE=no
    SSH_MATCH_EDIT_KEY_CONFIRMED=yes
    SSH_EDITOR_SSHD_BIN=sshd
    match_user_before=$(_ssh_config_file_fingerprint "$match_user_config")
    assert_true "Match User transaction commits only after contextual sshd validation" \
        ssh_config_editor_transaction "$match_user_config" PasswordAuthentication no \
        ssh_config_match_user_pending_validator "$match_user_before" ssh_config_match_user_stage_for_transaction
    alice_transaction_effective=$(sshd -T -f "$match_user_config" -C 'user=alice,host=localhost,addr=127.0.0.1')
    bob_transaction_effective=$(sshd -T -f "$match_user_config" -C 'user=bob,host=localhost,addr=127.0.0.1')
    assert_contains "transaction preserves Alice Match policy" "passwordauthentication no" <(printf '%s\n' "$alice_transaction_effective")
    assert_contains "transaction preserves Bob global policy" "passwordauthentication yes" <(printf '%s\n' "$bob_transaction_effective")
    match_user_backup="${SSH_CONFIG_LAST_BACKUP:-}"
    assert_true "Match User transaction creates backup" test -f "$match_user_backup"
    assert_contains "Match User backup contains original value" "PasswordAuthentication yes" "$match_user_backup"
    SSH_MATCH_EDIT_USER=""
    SSH_MATCH_EDIT_CRITERIA=""
    SSH_MATCH_EDIT_SOURCE_CONFIG=""
    SSH_MATCH_EDIT_HOST=""
    SSH_MATCH_EDIT_ADDR=""
    SSH_MATCH_EDIT_DIRECTIVE=""
    SSH_MATCH_EDIT_VALUE=""

    # Context report must distinguish global defaults from a Match-specific result.
    match_report=$(ssh_config_match_context_report "$match_config" "$match_root" sshd alice example.test 192.0.2.10)
    assert_contains "Match report identifies selected user context" "user=alice" <(printf '%s\n' "$match_report")
    assert_contains "Match report shows Alice-specific password policy" "passwordauthentication" <(printf '%s\n' "$match_report")
    assert_contains "Match report marks contextual override" "MATCH_OVERRIDE" <(printf '%s\n' "$match_report")
    bob_report=$(ssh_config_match_context_report "$match_config" "$match_root" sshd bob example.test 192.0.2.10)
    assert_contains "Match report identifies Bob context" "user=bob" <(printf '%s\n' "$bob_report")
    assert_contains "Match report shows global value for Bob" "CONTEXT=yes" <(printf '%s\n' "$bob_report")

else
    printf 'FAIL: OpenSSH integration tests require sshd\n'
    ((fail+=1))
fi

# Sequential Match blocks and Include nested inside Match.
nested_match_root="$TEST_ROOT/nested-match"
mkdir -p "$nested_match_root/conf.d/nested"
ssh-keygen -q -t ed25519 -N '' -f "$nested_match_root/test_host_ed25519"
cat > "$nested_match_root/sshd_config" <<NESTED_MATCH_ROOT
Port 2222
HostKey $nested_match_root/test_host_ed25519
Include $nested_match_root/conf.d/10-alice.conf
Match User bob
PasswordAuthentication no
Include $nested_match_root/conf.d/20-bob-extra.conf
Match User carol
X11Forwarding no
NESTED_MATCH_ROOT
cat > "$nested_match_root/conf.d/10-alice.conf" <<NESTED_ALICE
Match User alice
Include $nested_match_root/conf.d/nested/15-alice-inner.conf
AllowTcpForwarding no
NESTED_ALICE
cat > "$nested_match_root/conf.d/nested/15-alice-inner.conf" <<'NESTED_ALICE_INNER'
PasswordAuthentication no
NESTED_ALICE_INNER
cat > "$nested_match_root/conf.d/20-bob-extra.conf" <<'NESTED_BOB'
AllowTcpForwarding no
NESTED_BOB

nested_dump="$TEST_ROOT/nested-match-dump"
assert_true "nested Match Include source map succeeds" ssh_config_tree_analyze "$nested_match_root/sshd_config" "$nested_match_root" > "$nested_dump" 2> "$TEST_ROOT/nested-match-errors"
assert_contains "nested Match Include file is recorded" "$nested_match_root/conf.d/nested/15-alice-inner.conf" "$nested_dump"
if grep -E 'DIRECTIVE.*MATCH:User alice.*PasswordAuthentication' "$nested_dump" >/dev/null &&
   grep -E 'DIRECTIVE.*MATCH:User alice.*AllowTcpForwarding' "$nested_dump" >/dev/null; then
    printf 'PASS: nested Include and parent retain alice Match scope\n'
    ((pass+=1))
else
    printf 'FAIL: nested Include and parent retain alice Match scope\n'
    ((fail+=1))
fi
if grep -E 'DIRECTIVE.*MATCH:User bob.*PasswordAuthentication' "$nested_dump" >/dev/null &&
   grep -E 'DIRECTIVE.*MATCH:User bob.*AllowTcpForwarding' "$nested_dump" >/dev/null &&
   grep -E 'DIRECTIVE.*MATCH:User carol.*X11Forwarding' "$nested_dump" >/dev/null; then
    printf 'PASS: sequential Match blocks replace the active scope\n'
    ((pass+=1))
else
    printf 'FAIL: sequential Match blocks replace the active scope\n'
    ((fail+=1))
fi

if command -v sshd >/dev/null 2>&1; then
    if sshd -t -f "$nested_match_root/sshd_config"; then
        printf 'PASS: OpenSSH accepts nested Include inside Match fixture\n'
        ((pass+=1))
    else
        printf 'FAIL: OpenSSH accepts nested Include inside Match fixture\n'
        ((fail+=1))
    fi
    alice_nested=$(sshd -T -f "$nested_match_root/sshd_config" -C 'user=alice,host=example.test,addr=192.0.2.10' 2>"$TEST_ROOT/sshd-alice-nested-errors" || true)
    bob_nested=$(sshd -T -f "$nested_match_root/sshd_config" -C 'user=bob,host=example.test,addr=192.0.2.10' 2>"$TEST_ROOT/sshd-bob-nested-errors" || true)
    carol_nested=$(sshd -T -f "$nested_match_root/sshd_config" -C 'user=carol,host=example.test,addr=192.0.2.10' 2>"$TEST_ROOT/sshd-carol-nested-errors" || true)
    if grep -Fxq 'passwordauthentication no' <<< "$alice_nested" &&
       grep -Fxq 'allowtcpforwarding no' <<< "$alice_nested"; then
        printf 'PASS: OpenSSH applies nested alice Match directives\n'
        ((pass+=1))
    else
        printf 'FAIL: OpenSSH applies nested alice Match directives\n'
        ((fail+=1))
    fi
    if grep -Fxq 'passwordauthentication no' <<< "$bob_nested" &&
       grep -Fxq 'allowtcpforwarding no' <<< "$bob_nested"; then
        printf 'PASS: OpenSSH applies bob Match and included directive\n'
        ((pass+=1))
    else
        printf 'FAIL: OpenSSH applies bob Match and included directive\n'
        ((fail+=1))
    fi
    if grep -Fxq 'x11forwarding no' <<< "$carol_nested"; then
        printf 'PASS: OpenSSH applies later carol Match block\n'
        ((pass+=1))
    else
        printf 'FAIL: OpenSSH applies later carol Match block\n'
        ((fail+=1))
    fi
else
    printf 'FAIL: OpenSSH integration tests require sshd\n'
    ((fail+=1))
fi

# Provenance report: source candidates are informational; sshd -T is authoritative.
report_file="$TEST_ROOT/provenance-report"
if ssh_config_directive_report "$match_root/sshd_config" "$match_root" PasswordAuthentication sshd alice example.test 192.0.2.10 > "$report_file"; then
    if grep -Fq "$match_root/conf.d/10-match.conf" "$report_file" && grep -Fq "$(printf "EFFECTIVE\tno")" "$report_file"; then
        printf "PASS: provenance report lists source and effective value\n"
        ((pass+=1))
    else
        printf "FAIL: provenance report lists source and effective value\n"
        ((fail+=1))
    fi
else
    printf "FAIL: provenance report runs successfully\n"
    ((fail+=1))
fi

# Transaction tests: validator sees a separate candidate; source replacement occurs only after success.

# Candidate staging never modifies the source and preserves candidate metadata.
cfg_stage="$TEST_ROOT/stage.conf"
printf 'PasswordAuthentication yes\nPort 22\n' > "$cfg_stage"
chmod 640 "$cfg_stage"
stage_hash=$(sha256sum "$cfg_stage")
stage_candidate=$(ssh_config_editor_stage "$cfg_stage" PasswordAuthentication no)
if [[ -f "$stage_candidate" && "$stage_candidate" != "$cfg_stage" ]]; then
    printf 'PASS: candidate is created separately\n'; ((pass+=1))
else
    printf 'FAIL: candidate is created separately\n'; ((fail+=1))
fi
if [[ "$(sha256sum "$cfg_stage")" == "$stage_hash" ]]; then
    printf 'PASS: staging leaves source bytes unchanged\n'; ((pass+=1))
else
    printf 'FAIL: staging leaves source bytes unchanged\n'; ((fail+=1))
fi
assert_contains "candidate contains proposed value" "PasswordAuthentication no" "$stage_candidate"
if [[ "$(stat -c '%a' "$stage_candidate")" == 640 ]]; then
    printf 'PASS: candidate preserves source mode\n'; ((pass+=1))
else
    printf 'FAIL: candidate preserves source mode\n'; ((fail+=1))
fi
rm -f -- "$stage_candidate"

validator_accept() { [[ -f "$1" && "$1" != "$cfg_tx_ok" ]] && grep -q 'PasswordAuthentication no' "$1"; }
validator_reject() { [[ -f "$1" && "$1" != "$cfg_tx_fail" ]] && return 1; }

cfg_tx_ok="$TEST_ROOT/transaction-success.conf"
printf 'PasswordAuthentication yes\nPort 22\n' > "$cfg_tx_ok"
chmod 640 "$cfg_tx_ok"
if command -v setfattr >/dev/null 2>&1 && command -v getfattr >/dev/null 2>&1; then
    setfattr -n user.ssh_editor_transaction -v persisted "$cfg_tx_ok"
    tx_xattr_supported=1
else
    tx_xattr_supported=0
fi
if command -v setfacl >/dev/null 2>&1 && command -v getfacl >/dev/null 2>&1; then
    setfacl -m u:65534:r-- "$cfg_tx_ok"
    tx_acl_supported=1
    tx_acl_before=$(getfacl -cp "$cfg_tx_ok")
else
    tx_acl_supported=0
fi
metadata_before=$(stat -c '%u:%g:%a' "$cfg_tx_ok")
assert_true "transaction accepted by validator" ssh_config_editor_transaction "$cfg_tx_ok" PasswordAuthentication no validator_accept
assert_contains "transactional edit persisted" "PasswordAuthentication no" "$cfg_tx_ok"
metadata_after=$(stat -c '%u:%g:%a' "$cfg_tx_ok")
if [[ "$metadata_before" == "$metadata_after" ]]; then
    printf 'PASS: transaction preserves owner, group and mode\n'
    ((pass+=1))
else
    printf 'FAIL: transaction preserves owner, group and mode (before=%s after=%s)\n' "$metadata_before" "$metadata_after"
    ((fail+=1))
fi
if [[ "$tx_xattr_supported" == 1 ]]; then
    if [[ "$(getfattr --only-values -n user.ssh_editor_transaction "$cfg_tx_ok" 2>/dev/null)" == persisted ]]; then
        printf 'PASS: transaction preserves extended attributes\n'; ((pass+=1))
    else
        printf 'FAIL: transaction preserves extended attributes\n'; ((fail+=1))
    fi
fi
if [[ "$tx_acl_supported" == 1 ]]; then
    tx_acl_after=$(getfacl -cp "$cfg_tx_ok")
    if [[ "$tx_acl_before" == "$tx_acl_after" ]]; then
        printf 'PASS: transaction preserves ACL entries\n'; ((pass+=1))
    else
        printf 'FAIL: transaction preserves ACL entries\n'; ((fail+=1))
    fi
fi
mode_tx=$(stat -c '%a' "$cfg_tx_ok")
if [[ "$mode_tx" == 640 ]]; then printf 'PASS: transaction preserves mode (640)\\n'; ((pass+=1)); else printf 'FAIL: transaction preserves mode (got %s)\\n' "$mode_tx"; ((fail+=1)); fi

cfg_tx_fail="$TEST_ROOT/transaction-rollback.conf"
printf 'PasswordAuthentication yes\nPort 22\n' > "$cfg_tx_fail"
chmod 640 "$cfg_tx_fail"
before_tx=$(sha256sum "$cfg_tx_fail")
assert_false "transaction rejected by validator" ssh_config_editor_transaction "$cfg_tx_fail" PasswordAuthentication no validator_reject
after_tx=$(sha256sum "$cfg_tx_fail")
if [[ "$before_tx" == "$after_tx" ]]; then printf 'PASS: rollback restores exact file contents\\n'; ((pass+=1)); else printf 'FAIL: rollback restores exact file contents\\n'; ((fail+=1)); fi
mode_after_tx=$(stat -c '%a' "$cfg_tx_fail")
if [[ "$mode_after_tx" == 640 ]]; then printf 'PASS: rollback restores file mode (640)\\n'; ((pass+=1)); else printf 'FAIL: rollback restores file mode (got %s)\\n' "$mode_after_tx"; ((fail+=1)); fi


# A concurrent writer during validation must make the transaction abort.
validator_mutates_source() {
    local candidate="$1"
    printf '# concurrent external edit\n' >> "$cfg_tx_race"
    grep -q 'PasswordAuthentication no' "$candidate"
}
cfg_tx_race="$TEST_ROOT/transaction-concurrent.conf"
printf 'PasswordAuthentication yes\nPort 22\n' > "$cfg_tx_race"
assert_false "transaction aborts when source changes during validation" ssh_config_editor_transaction "$cfg_tx_race" PasswordAuthentication no validator_mutates_source
assert_contains "concurrent source edit is preserved" "# concurrent external edit" "$cfg_tx_race"
assert_contains "original directive is not overwritten after concurrent edit" "PasswordAuthentication yes" "$cfg_tx_race"

# Backup creation failure must abort without touching the source.
cfg_tx_backup_fail="$TEST_ROOT/transaction-backup-fail.conf"
printf 'PasswordAuthentication yes\nPort 22\n' > "$cfg_tx_backup_fail"
backup_fail_before=$(sha256sum "$cfg_tx_backup_fail")
backup_stub_dir="$TEST_ROOT/backup-fail-bin"
mkdir -p "$backup_stub_dir"
real_mktemp=$(command -v mktemp)
cat > "$backup_stub_dir/mktemp" <<EOF
#!/usr/bin/env bash
case "\${1:-}" in
    *.backup.XXXXXX) exit 1 ;;
    *) exec "$real_mktemp" "\$@" ;;
esac
EOF
chmod 700 "$backup_stub_dir/mktemp"
PATH="$backup_stub_dir:$PATH"
assert_false "transaction aborts when backup creation fails" ssh_config_editor_transaction "$cfg_tx_backup_fail" PasswordAuthentication no validator_accept
PATH="${PATH#"$backup_stub_dir:"}"
assert_true "backup failure leaves source bytes unchanged" test "$(sha256sum "$cfg_tx_backup_fail")" = "$backup_fail_before"
if ! compgen -G "$cfg_tx_backup_fail.candidate.*" >/dev/null; then
    printf 'PASS: backup failure cleans candidate\n'; ((pass+=1))
else
    printf 'FAIL: backup failure cleans candidate\n'; ((fail+=1))
    rm -f -- "$cfg_tx_backup_fail".candidate.*
fi

# Atomic replacement failure must leave the original source untouched.
cfg_tx_replace_fail="$TEST_ROOT/transaction-replace-fail.conf"
printf 'PasswordAuthentication yes\nPort 22\n' > "$cfg_tx_replace_fail"
replace_fail_before=$(sha256sum "$cfg_tx_replace_fail")
replace_stub_dir="$TEST_ROOT/replace-fail-bin"
mkdir -p "$replace_stub_dir"
real_mv=$(command -v mv)
cat > "$replace_stub_dir/mv" <<EOF
#!/usr/bin/env bash
last_arg="\${!#}"
case "\$last_arg" in
    "$cfg_tx_replace_fail") exit 1 ;;
    *) exec "$real_mv" "\$@" ;;
esac
EOF
chmod 700 "$replace_stub_dir/mv"
PATH="$replace_stub_dir:$PATH"
assert_false "transaction aborts when atomic replacement fails" ssh_config_editor_transaction "$cfg_tx_replace_fail" PasswordAuthentication no validator_accept
PATH="${PATH#"$replace_stub_dir:"}"
assert_true "replacement failure leaves source bytes unchanged" test "$(sha256sum "$cfg_tx_replace_fail")" = "$replace_fail_before"
if ! compgen -G "$cfg_tx_replace_fail.candidate.*" >/dev/null; then
    printf 'PASS: replacement failure cleans candidate\n'; ((pass+=1))
else
    printf 'FAIL: replacement failure cleans candidate\n'; ((fail+=1))
    rm -f -- "$cfg_tx_replace_fail".candidate.*
fi

# Symlink safety: editor must refuse to follow links to another file.
cfg_link_target="$TEST_ROOT/link-target.conf"
cfg_link="$TEST_ROOT/link.conf"
printf 'PasswordAuthentication yes\\n' > "$cfg_link_target"
ln -s "$cfg_link_target" "$cfg_link"
assert_false "rewrite refuses symlink target" ssh_config_rewrite_directive "$cfg_link" PasswordAuthentication no
assert_false "transaction refuses symlink target" ssh_config_editor_transaction "$cfg_link" PasswordAuthentication no validator_accept
assert_contains "symlink target content unchanged" "PasswordAuthentication yes" "$cfg_link_target"


# The successful transaction leaves a durable backup with original bytes and mode.
backup_path=$(find "$TEST_ROOT" -maxdepth 1 -type f -name 'transaction-success.conf.backup.*' -print -quit)
if [[ -n "$backup_path" ]] && grep -q 'PasswordAuthentication yes' "$backup_path"; then
    printf 'PASS: successful transaction keeps original backup\n'; ((pass+=1))
else
    printf 'FAIL: successful transaction keeps original backup\n'; ((fail+=1))
fi
if [[ -n "$backup_path" && "$(stat -c '%a' "$backup_path")" == 640 ]]; then
    printf 'PASS: backup preserves original mode\n'; ((pass+=1))
else
    printf 'FAIL: backup preserves original mode\n'; ((fail+=1))
fi


# Real OpenSSH validation of staged candidates (valid and invalid fixtures).
if command -v sshd >/dev/null 2>&1; then
    openssh_root="$TEST_ROOT/openssh-validation"
    mkdir -p "$openssh_root"
    ssh-keygen -q -t ed25519 -N '' -f "$openssh_root/host_ed25519"
    cat > "$openssh_root/valid.conf" <<OPENSSH_VALID
Port 2222
HostKey $openssh_root/host_ed25519
PasswordAuthentication yes
OPENSSH_VALID
    assert_true "real sshd accepts valid staged candidate" ssh_config_validate_openssh_candidate "$openssh_root/valid.conf"
    openssh_effective=$(sshd -T -f "$openssh_root/valid.conf" 2>"$TEST_ROOT/openssh-effective-errors")
    assert_contains "sshd -T reports effective candidate value" "passwordauthentication yes" <(printf '%s\n' "$openssh_effective")

    cat > "$openssh_root/invalid.conf" <<'OPENSSH_INVALID'
Port 2222
DefinitelyNotAnSSHDirective yes
OPENSSH_INVALID
    assert_false "real sshd rejects invalid staged candidate" ssh_config_validate_openssh_candidate "$openssh_root/invalid.conf"
    assert_true "effective validator accepts expected sshd -T value" ssh_config_validate_openssh_setting "$openssh_root/valid.conf" PasswordAuthentication yes
    assert_false "effective validator rejects unexpected sshd -T value" ssh_config_validate_openssh_setting "$openssh_root/valid.conf" PasswordAuthentication no

    # Risk guard tests use command stubs; no host SSH service or firewall is touched.
    guard_bin="$TEST_ROOT/guard-bin"
    mkdir -p "$guard_bin"
    cat > "$guard_bin/systemctl" <<'GUARD_SYSTEMCTL'
#!/usr/bin/env bash
[[ "${SSH_TEST_SYSTEMCTL_ERROR:-no}" != yes ]] || exit 1
if [[ "${SSH_TEST_SOCKET_ACTIVE:-no}" == yes ]]; then
    printf "active\n"
else
    printf "inactive\n"
fi
GUARD_SYSTEMCTL
    cat > "$guard_bin/ufw" <<'GUARD_UFW'
#!/usr/bin/env bash
if [[ "${SSH_TEST_UFW_ACTIVE:-no}" == yes ]]; then
    printf 'Status: active\n'
    printf '%s ALLOW IN Anywhere\n' "${SSH_TEST_UFW_RULE:-22/tcp}"
else
    printf 'Status: inactive\n'
fi
GUARD_UFW
    chmod 700 "$guard_bin/systemctl" "$guard_bin/ufw"
    cat > "$guard_bin/sshd" <<'GUARD_SSHD'
#!/usr/bin/env bash
if [[ "$1" == -T && "$2" != -f ]]; then printf "port 22\n"; exit 0; fi
exec /usr/sbin/sshd "$@"
GUARD_SSHD
    chmod 700 "$guard_bin/sshd"
    cat > "$guard_bin/id" <<'GUARD_ID'
#!/usr/bin/env bash
operation="$1"
shift
[[ "${1:-}" == -- ]] && shift
case "$operation" in
    -u) [[ "${1:-}" == nobody ]] && printf "65534\n" || exit 1 ;;
    -nG) [[ "${1:-}" == nobody ]] && printf "nobody sudo\n" || exit 1 ;;
    *) exit 1 ;;
esac
GUARD_ID
    chmod 700 "$guard_bin/id"
    run_ssh_guard() { local test_path="$1"; shift; PATH="$test_path" ssh_config_editor_safety_guard "$@"; }
    password_candidate="$openssh_root/password-no.conf"
    cp -a "$openssh_root/valid.conf" "$password_candidate"
    sed -i "s/^PasswordAuthentication yes$/PasswordAuthentication no/" "$password_candidate"
    root_candidate="$openssh_root/root-no.conf"
    cp -a "$openssh_root/valid.conf" "$root_candidate"
    printf "PermitRootLogin no\n" >> "$root_candidate"
    assert_false "password auth disable requires key-access confirmation" run_ssh_guard "$guard_bin:$PATH" "$password_candidate" PasswordAuthentication no no no yes sshd
    assert_true "password auth disable allowed after key-access confirmation" run_ssh_guard "$guard_bin:$PATH" "$password_candidate" PasswordAuthentication no yes no yes sshd
    assert_false "root login disable requires alternate-admin confirmation" run_ssh_guard "$guard_bin:$PATH" "$root_candidate" PermitRootLogin no yes no yes sshd nobody
    assert_true "root login disable allowed after alternate-admin confirmation and account check" run_ssh_guard "$guard_bin:$PATH" "$root_candidate" PermitRootLogin no yes yes yes sshd nobody
    assert_false "root login disable rejects nonexistent alternate admin" run_ssh_guard "$guard_bin:$PATH" "$root_candidate" PermitRootLogin no yes yes yes sshd ssh-editor-no-such-user

    port_candidate="$openssh_root/port.conf"
    cat > "$port_candidate" <<OPENSSH_PORT
Port 2222
HostKey $openssh_root/host_ed25519
OPENSSH_PORT
    assert_true "port change allowed with inactive socket and firewall confirmation" run_ssh_guard "$guard_bin:$PATH" "$port_candidate" Port 2222 no no yes sshd
    assert_false "port change blocked when ssh.socket is active" env SSH_TEST_SOCKET_ACTIVE=yes SSH_TEST_UFW_ACTIVE=no PATH="$guard_bin:$PATH" bash -c 'source "$1"; shift; ssh_config_editor_safety_guard "$@"' _ "$SCRIPT" "$port_candidate" Port 2222 no no yes sshd
    assert_false "port change blocked when active UFW lacks allow rule" env SSH_TEST_SOCKET_ACTIVE=no SSH_TEST_UFW_ACTIVE=yes SSH_TEST_UFW_RULE=22/tcp PATH="$guard_bin:$PATH" bash -c 'source "$1"; shift; ssh_config_editor_safety_guard "$@"' _ "$SCRIPT" "$port_candidate" Port 2222 no no yes sshd
    assert_true "port change allowed when active UFW allows target TCP port" env SSH_TEST_SOCKET_ACTIVE=no SSH_TEST_UFW_ACTIVE=yes SSH_TEST_UFW_RULE=2222/tcp PATH="$guard_bin:$PATH" bash -c 'source "$1"; shift; ssh_config_editor_safety_guard "$@"' _ "$SCRIPT" "$port_candidate" Port 2222 no no no sshd
    assert_false "port change rejects socket-state probe errors" env SSH_TEST_SYSTEMCTL_ERROR=yes SSH_TEST_UFW_ACTIVE=no PATH="$guard_bin:$PATH" bash -c 'source "$1"; shift; ssh_config_editor_safety_guard "$@"' _ "$SCRIPT" "$port_candidate" Port 2222 no no yes sshd

    cp -a -- "$openssh_root/valid.conf" "$openssh_root/transaction.conf"
    validator_openssh_setting() {
        ssh_config_validate_openssh_setting "$1" PasswordAuthentication no
    }
    assert_true "transaction applies only after sshd -t and effective-value validation" ssh_config_editor_transaction "$openssh_root/transaction.conf" PasswordAuthentication no validator_openssh_setting
    openssh_transaction_effective=$(sshd -T -f "$openssh_root/transaction.conf" 2>"$TEST_ROOT/openssh-transaction-errors")
    assert_contains "transaction leaves expected effective SSH setting" "passwordauthentication no" <(printf "%s\n" "$openssh_transaction_effective")

    # The editor must refuse to commit if the file changes after the user reviewed the diff.
    stale_config="$openssh_root/stale.conf"
    cp -a -- "$openssh_root/valid.conf" "$stale_config"
    stale_fingerprint=$(_ssh_config_file_fingerprint "$stale_config")
    printf "# external edit after preview\n" >> "$stale_config"
    stale_before=$(sha256sum "$stale_config")
    assert_false "transaction rejects stale preview fingerprint" ssh_config_editor_transaction "$stale_config" PasswordAuthentication no validator_openssh_setting "$stale_fingerprint"
    assert_true "stale fingerprint rejection leaves external edit untouched" test "$(sha256sum "$stale_config")" = "$stale_before"

    # Rollback helper restores the exact backup content and validates it with sshd -t.
    rollback_config="$openssh_root/rollback.conf"
    rollback_backup="$openssh_root/rollback.backup"
    cp -a -- "$openssh_root/valid.conf" "$rollback_config"
    cp -a -- "$rollback_config" "$rollback_backup"
    printf "# intentionally modified after backup\n" >> "$rollback_config"
    assert_true "rollback helper restores validated backup" ssh_config_editor_restore_backup "$rollback_config" "$rollback_backup"
    assert_true "rollback restores exact original bytes" cmp -s "$rollback_config" "$rollback_backup"
else
    printf 'FAIL: OpenSSH candidate validation requires sshd\n'
    ((fail+=1))
fi

# SELinux labels are tested only when the host has an active SELinux policy.
if command -v getenforce >/dev/null 2>&1 && command -v ls >/dev/null 2>&1 &&
   [[ "$(getenforce 2>/dev/null)" != Disabled ]]; then
    selinux_file="$TEST_ROOT/selinux-transaction.conf"
    printf 'Port 22\nPasswordAuthentication yes\n' > "$selinux_file"
    selinux_before=$(ls -Zd -- "$selinux_file" 2>/dev/null | awk '{print $1}')
    selinux_candidate=$(ssh_config_editor_stage "$selinux_file" PasswordAuthentication no) || selinux_candidate=""
    if [[ -n "$selinux_candidate" ]]; then
        selinux_candidate_context=$(ls -Zd -- "$selinux_candidate" 2>/dev/null | awk '{print $1}')
        if [[ -n "$selinux_before" && "$selinux_before" == "$selinux_candidate_context" ]]; then
            printf 'PASS: staging preserves SELinux context\n'; ((pass+=1))
        else
            printf 'FAIL: staging preserves SELinux context\n'; ((fail+=1))
        fi
        rm -f -- "$selinux_candidate"
    else
        printf 'FAIL: SELinux staging candidate creation\n'; ((fail+=1))
    fi
    validator_selinux_accept() { grep -q 'PasswordAuthentication no' "$1"; }
    if [[ -n "$selinux_before" ]] && ssh_config_editor_transaction "$selinux_file" PasswordAuthentication no validator_selinux_accept; then
        selinux_after=$(ls -Zd -- "$selinux_file" 2>/dev/null | awk '{print $1}')
        if [[ "$selinux_before" == "$selinux_after" ]]; then
            printf 'PASS: transaction preserves SELinux context\n'; ((pass+=1))
        else
            printf 'FAIL: transaction preserves SELinux context\n'; ((fail+=1))
        fi
    else
        printf 'FAIL: SELinux transaction succeeds\n'; ((fail+=1))
    fi
else
    printf 'SKIP: SELinux is unavailable or disabled\n'
fi

# Candidate and backup preserve extended metadata where the runner supports it.
if command -v setfattr >/dev/null 2>&1 && command -v getfattr >/dev/null 2>&1; then
    metadata_file="$TEST_ROOT/metadata.conf"
    printf 'Port 22\n' > "$metadata_file"
    setfattr -n user.ssh_editor_test -v preserved "$metadata_file"
    metadata_candidate=$(ssh_config_editor_stage "$metadata_file" Port 2222)
    if [[ "$(getfattr --only-values -n user.ssh_editor_test "$metadata_candidate" 2>/dev/null)" == preserved ]]; then
        printf 'PASS: candidate preserves extended attributes\n'; ((pass+=1))
    else
        printf 'FAIL: candidate preserves extended attributes\n'; ((fail+=1))
    fi
    rm -f -- "$metadata_candidate"
else
    printf 'SKIP: extended attribute tools unavailable\n'
fi

printf '\nTest results: %d passed, %d failed\n' "$pass" "$fail"
(( fail == 0 ))
 client.example.test 192.0.2.10
assert_false "effective dump rejects unsafe username punctuation" ssh_config_effective_dump "$simple" "$fake_sshd" 'bad,user' client.example.test 192.0.2.10
assert_false "effective dump rejects symlinked config" ssh_config_effective_dump "$symlink_config" "$fake_sshd"

# Read-only Include tree source map: lexical glob order, nested includes and Match labels.
tree_root="$TEST_ROOT/tree"
mkdir -p "$tree_root/conf.d" "$tree_root/nested"
tree_config="$tree_root/sshd_config"
cat > "$tree_config" <<'TREE_ROOT'
Port 2222
Include conf.d/*.conf
PasswordAuthentication no
TREE_ROOT
cat > "$tree_root/conf.d/20-last.conf" <<'TREE_LAST'
PubkeyAuthentication yes
TREE_LAST
cat > "$tree_root/conf.d/10-first.conf" <<'TREE_FIRST'
Match User alice
PermitRootLogin no
Include nested/*.conf
TREE_FIRST
cat > "$tree_root/nested/05-nested.conf" <<'TREE_NESTED'
MaxAuthTries 3
TREE_NESTED

tree_dump="$TEST_ROOT/tree-dump"
tree_errors="$TEST_ROOT/tree-errors"
assert_true "Include tree source map succeeds" ssh_config_tree_analyze "$tree_config" "$tree_root" > "$tree_dump" 2> "$tree_errors"
assert_contains "main config appears in source map" "$tree_config" "$tree_dump"
assert_contains "nested include appears in source map" "$tree_root/nested/05-nested.conf" "$tree_dump"
assert_contains "Match scope is labelled" "MATCH:User alice" "$tree_dump"
assert_contains "nested directive is listed" "MaxAuthTries" "$tree_dump"
assert_contains "include directive is listed" "INCLUDE" "$tree_dump"

line_first=$(grep -nF "$tree_root/conf.d/10-first.conf" "$tree_dump" | head -n1 | cut -d: -f1)
line_last=$(grep -nF "$tree_root/conf.d/20-last.conf" "$tree_dump" | head -n1 | cut -d: -f1)
if (( line_first < line_last )); then printf 'PASS: Include glob uses lexical order\n'; ((pass+=1)); else printf 'FAIL: Include glob uses lexical order\n'; ((fail+=1)); fi

tree_missing="$tree_root/missing-include.conf"
printf 'Include absent/*.conf\n' > "$tree_missing"
assert_true "unmatched Include pattern is harmless" ssh_config_tree_analyze "$tree_missing" "$tree_root" > "$TEST_ROOT/missing-dump" 2> "$TEST_ROOT/missing-errors"
assert_not_contains "no warning for harmless unmatched Include wildcard" "matched no files" "$TEST_ROOT/missing-errors"

tree_cycle_a="$tree_root/cycle-a.conf"
tree_cycle_b="$tree_root/cycle-b.conf"
printf 'Include cycle-b.conf\n' > "$tree_cycle_a"
printf 'Include cycle-a.conf\n' > "$tree_cycle_b"
assert_false "recursive Include cycle is rejected" ssh_config_tree_analyze "$tree_cycle_a" "$tree_root" > "$TEST_ROOT/cycle-dump" 2> "$TEST_ROOT/cycle-errors"
assert_contains "cycle diagnostic emitted" "Include cycle detected" "$TEST_ROOT/cycle-errors"

tree_link="$tree_root/link.conf"
ln -s "$tree_root/conf.d/20-last.conf" "$tree_link"
printf 'Include link.conf\n' > "$tree_root/link-root.conf"
assert_false "symlinked Include target is rejected" ssh_config_tree_analyze "$tree_root/link-root.conf" "$tree_root" > "$TEST_ROOT/link-dump" 2> "$TEST_ROOT/link-errors"
assert_contains "symlink Include diagnostic emitted" "Symlinked Include target refused" "$TEST_ROOT/link-errors"

quoted_include="$tree_root/quoted.conf"
printf 'Include "conf.d/10-first.conf"\n' > "$quoted_include"
assert_false "quoted Include pattern is not guessed" ssh_config_tree_analyze "$quoted_include" "$tree_root" > "$TEST_ROOT/quoted-dump" 2> "$TEST_ROOT/quoted-errors"


# Conservative Match User editor staging: exact single-user blocks only.
match_user_root="$TEST_ROOT/match-user-stage"
mkdir -p "$match_user_root"
match_user_config="$match_user_root/sshd_config"
ssh-keygen -q -t ed25519 -N '' -f "$match_user_root/host_ed25519"
cat > "$match_user_config" <<MATCH_USER_CONFIG
Port 2222
HostKey $match_user_root/host_ed25519
PasswordAuthentication yes
Match User alice
    PasswordAuthentication yes
MATCH_USER_CONFIG
assert_true "one exact Match User block is eligible" ssh_config_match_user_supported "$match_user_config" alice
assert_false "Match User rejects wildcard account patterns" ssh_config_match_user_supported "$match_user_config" '*'
assert_false "Match User rejects Include directives" bash -c 'printf "Include other.conf\nMatch User alice\n" > "$1"; source "$2"; ssh_config_match_user_supported "$1" alice' _ "$match_user_root/with-include.conf" "$SCRIPT"
assert_false "Match User rejects compound Match criteria" bash -c 'printf "Match User alice Address 192.0.2.0/24\n" > "$1"; source "$2"; ssh_config_match_user_supported "$1" alice' _ "$match_user_root/compound.conf" "$SCRIPT"

match_address_config="$match_user_root/address.conf"
cat > "$match_address_config" <<MATCH_ADDRESS_CONFIG
Port 2222
HostKey $match_user_root/host_ed25519
PasswordAuthentication yes
Match Address 192.0.2.0/24
    PasswordAuthentication yes
MATCH_ADDRESS_CONFIG
assert_true "exact IPv4 Match Address CIDR is supported" ssh_config_match_condition_supported "$match_address_config" "Address 192.0.2.0/24"
assert_true "address inside CIDR is detected" ssh_config_ipv4_in_cidr 192.0.2.10 192.0.2.0/24
assert_false "address outside CIDR is rejected" ssh_config_ipv4_in_cidr 198.51.100.10 192.0.2.0/24
assert_false "invalid IPv4 octet is rejected" ssh_config_ipv4_cidr_valid 192.0.2.999/24
assert_false "IPv6 CIDR remains unsupported in this phase" ssh_config_match_condition_supported "$match_address_config" "Address 2001:db8::/32"
assert_false "multiple Match blocks remain unsupported" bash -c 'printf "Match Address 192.0.2.0/24\\nPasswordAuthentication no\\nMatch User alice\\nPasswordAuthentication yes\\n" > "$1"; source "$2"; ssh_config_match_condition_supported "$1" "Address 192.0.2.0/24"' _ "$match_user_root/multiple.conf" "$SCRIPT"

match_address_candidate=$(ssh_config_match_condition_stage "$match_address_config" "Address 192.0.2.0/24" PasswordAuthentication no)
assert_true "Match Address candidate is staged" test -f "$match_address_candidate"
assert_contains "Match Address candidate changes requested directive" "PasswordAuthentication no" "$match_address_candidate"
if command -v sshd >/dev/null 2>&1; then
    assert_true "sshd accepts Match Address candidate" sshd -t -f "$match_address_candidate"
    address_match_effective=$(sshd -T -f "$match_address_candidate" -C 'user=alice,host=localhost,addr=192.0.2.10')
    address_control_effective=$(sshd -T -f "$match_address_candidate" -C 'user=alice,host=localhost,addr=198.51.100.10')
    assert_contains "Match Address applies inside CIDR" "passwordauthentication no" <(printf '%s\\n' "$address_match_effective")
    assert_contains "Match Address does not apply outside CIDR" "passwordauthentication yes" <(printf '%s\\n' "$address_control_effective")
fi
rm -f -- "$match_address_candidate"

match_combined_config="$match_user_root/combined.conf"
cat > "$match_combined_config" <<MATCH_COMBINED_CONFIG
Port 2222
HostKey $match_user_root/host_ed25519
PasswordAuthentication yes
Match User alice Address 192.0.2.0/24
    PasswordAuthentication yes
MATCH_COMBINED_CONFIG
assert_true "exact combined User and Address criteria are supported" ssh_config_match_condition_supported "$match_combined_config" "User alice Address 192.0.2.0/24"
match_combined_candidate=$(ssh_config_match_condition_stage "$match_combined_config" "User alice Address 192.0.2.0/24" PasswordAuthentication no)
assert_true "combined Match candidate is staged" test -f "$match_combined_candidate"
if command -v sshd >/dev/null 2>&1; then
    assert_true "sshd accepts combined Match candidate" sshd -t -f "$match_combined_candidate"
    combined_match_effective=$(sshd -T -f "$match_combined_candidate" -C 'user=alice,host=localhost,addr=192.0.2.10')
    combined_user_control=$(sshd -T -f "$match_combined_candidate" -C 'user=bob,host=localhost,addr=192.0.2.10')
    combined_addr_control=$(sshd -T -f "$match_combined_candidate" -C 'user=alice,host=localhost,addr=198.51.100.10')
    assert_contains "combined Match applies only to matching user and address" "passwordauthentication no" <(printf '%s\\n' "$combined_match_effective")
    assert_contains "combined Match excludes another user" "passwordauthentication yes" <(printf '%s\\n' "$combined_user_control")
    assert_contains "combined Match excludes address outside CIDR" "passwordauthentication yes" <(printf '%s\\n' "$combined_addr_control")
fi
rm -f -- "$match_combined_candidate"



match_user_candidate=$(ssh_config_match_user_stage "$match_user_config" alice PasswordAuthentication no)
assert_true "Match User candidate is staged separately" test -f "$match_user_candidate"
assert_contains "Match User candidate contains requested directive" "PasswordAuthentication no" "$match_user_candidate"
assert_contains "Match User source remains unchanged" "PasswordAuthentication yes" "$match_user_config"
if command -v sshd >/dev/null 2>&1; then
    assert_true "sshd accepts staged Match User candidate" sshd -t -f "$match_user_candidate"
    alice_stage_effective=$(sshd -T -f "$match_user_candidate" -C 'user=alice,host=localhost,addr=127.0.0.1')
    bob_stage_effective=$(sshd -T -f "$match_user_candidate" -C 'user=bob,host=localhost,addr=127.0.0.1')
    assert_contains "Match User change affects selected account" "passwordauthentication no" <(printf '%s\n' "$alice_stage_effective")
    assert_contains "Match User change leaves other account unchanged" "passwordauthentication yes" <(printf '%s\n' "$bob_stage_effective")
fi
rm -f -- "$match_user_candidate"

# Match scope is inline across Include boundaries. Verify the source map and real OpenSSH.
match_root="$TEST_ROOT/match-inline"
mkdir -p "$match_root/conf.d"
ssh-keygen -q -t ed25519 -N '' -f "$match_root/test_host_ed25519"
cat > "$match_root/sshd_config" <<MATCH_ROOT
Port 2222
HostKey $match_root/test_host_ed25519
Include $match_root/conf.d/*.conf
MATCH_ROOT
cat > "$match_root/conf.d/10-match.conf" <<'MATCH_INCLUDE'
Match User alice
PasswordAuthentication no
MATCH_INCLUDE
match_dump="$TEST_ROOT/match-inline-dump"
assert_true "Match context remains active after included file" ssh_config_tree_analyze "$match_root/sshd_config" "$match_root" > "$match_dump" 2> "$TEST_ROOT/match-inline-errors"
if grep -E 'DIRECTIVE.*MATCH:User alice.*PasswordAuthentication' "$match_dump" >/dev/null; then
    printf 'PASS: parent directive inherits included Match scope\n'
    ((pass+=1))
else
    printf 'FAIL: parent directive inherits included Match scope\n'
    ((fail+=1))
fi

if command -v sshd >/dev/null 2>&1; then
    match_config="$match_root/sshd_config"
    if sshd -t -f "$match_config"; then
        printf 'PASS: OpenSSH accepts Match/Include fixture\n'
        ((pass+=1))
    else
        printf 'FAIL: OpenSSH accepts Match/Include fixture\n'
        ((fail+=1))
    fi
    alice_effective=$(sshd -T -f "$match_config" -C 'user=alice,host=example.test,addr=192.0.2.10' 2>"$TEST_ROOT/sshd-alice-errors" || true)
    bob_effective=$(sshd -T -f "$match_config" -C 'user=bob,host=example.test,addr=192.0.2.10' 2>"$TEST_ROOT/sshd-bob-errors" || true)
    if grep -Fxq 'passwordauthentication no' <<< "$alice_effective"; then
        printf 'PASS: OpenSSH applies included Match override for alice\n'
        ((pass+=1))
    else
        printf 'FAIL: OpenSSH evaluates included Match for alice\n'
        ((fail+=1))
    fi
    if grep -Fxq 'passwordauthentication yes' <<< "$bob_effective"; then
        printf 'PASS: OpenSSH keeps global value for bob\n'
        ((pass+=1))
    else
        printf 'FAIL: OpenSSH keeps global value for bob\n'
        ((fail+=1))
    fi


    # Match User updates use the same guarded atomic transaction path.
    SSH_MATCH_EDIT_USER=alice
    SSH_MATCH_EDIT_CRITERIA="User alice"
    SSH_MATCH_EDIT_SOURCE_CONFIG="$match_user_config"
    SSH_MATCH_EDIT_HOST=localhost
    SSH_MATCH_EDIT_ADDR=127.0.0.1
    SSH_MATCH_EDIT_DIRECTIVE=PasswordAuthentication
    SSH_MATCH_EDIT_VALUE=no
    SSH_MATCH_EDIT_KEY_CONFIRMED=yes
    SSH_EDITOR_SSHD_BIN=sshd
    match_user_before=$(_ssh_config_file_fingerprint "$match_user_config")
    assert_true "Match User transaction commits only after contextual sshd validation" \
        ssh_config_editor_transaction "$match_user_config" PasswordAuthentication no \
        ssh_config_match_user_pending_validator "$match_user_before" ssh_config_match_user_stage_for_transaction
    alice_transaction_effective=$(sshd -T -f "$match_user_config" -C 'user=alice,host=localhost,addr=127.0.0.1')
    bob_transaction_effective=$(sshd -T -f "$match_user_config" -C 'user=bob,host=localhost,addr=127.0.0.1')
    assert_contains "transaction preserves Alice Match policy" "passwordauthentication no" <(printf '%s\n' "$alice_transaction_effective")
    assert_contains "transaction preserves Bob global policy" "passwordauthentication yes" <(printf '%s\n' "$bob_transaction_effective")
    match_user_backup="${SSH_CONFIG_LAST_BACKUP:-}"
    assert_true "Match User transaction creates backup" test -f "$match_user_backup"
    assert_contains "Match User backup contains original value" "PasswordAuthentication yes" "$match_user_backup"
    SSH_MATCH_EDIT_USER=""
    SSH_MATCH_EDIT_CRITERIA=""
    SSH_MATCH_EDIT_SOURCE_CONFIG=""
    SSH_MATCH_EDIT_HOST=""
    SSH_MATCH_EDIT_ADDR=""
    SSH_MATCH_EDIT_DIRECTIVE=""
    SSH_MATCH_EDIT_VALUE=""

    # Context report must distinguish global defaults from a Match-specific result.
    match_report=$(ssh_config_match_context_report "$match_config" "$match_root" sshd alice example.test 192.0.2.10)
    assert_contains "Match report identifies selected user context" "user=alice" <(printf '%s\n' "$match_report")
    assert_contains "Match report shows Alice-specific password policy" "passwordauthentication" <(printf '%s\n' "$match_report")
    assert_contains "Match report marks contextual override" "MATCH_OVERRIDE" <(printf '%s\n' "$match_report")
    bob_report=$(ssh_config_match_context_report "$match_config" "$match_root" sshd bob example.test 192.0.2.10)
    assert_contains "Match report identifies Bob context" "user=bob" <(printf '%s\n' "$bob_report")
    assert_contains "Match report shows global value for Bob" "CONTEXT=yes" <(printf '%s\n' "$bob_report")

else
    printf 'FAIL: OpenSSH integration tests require sshd\n'
    ((fail+=1))
fi

# Sequential Match blocks and Include nested inside Match.
nested_match_root="$TEST_ROOT/nested-match"
mkdir -p "$nested_match_root/conf.d/nested"
ssh-keygen -q -t ed25519 -N '' -f "$nested_match_root/test_host_ed25519"
cat > "$nested_match_root/sshd_config" <<NESTED_MATCH_ROOT
Port 2222
HostKey $nested_match_root/test_host_ed25519
Include $nested_match_root/conf.d/10-alice.conf
Match User bob
PasswordAuthentication no
Include $nested_match_root/conf.d/20-bob-extra.conf
Match User carol
X11Forwarding no
NESTED_MATCH_ROOT
cat > "$nested_match_root/conf.d/10-alice.conf" <<NESTED_ALICE
Match User alice
Include $nested_match_root/conf.d/nested/15-alice-inner.conf
AllowTcpForwarding no
NESTED_ALICE
cat > "$nested_match_root/conf.d/nested/15-alice-inner.conf" <<'NESTED_ALICE_INNER'
PasswordAuthentication no
NESTED_ALICE_INNER
cat > "$nested_match_root/conf.d/20-bob-extra.conf" <<'NESTED_BOB'
AllowTcpForwarding no
NESTED_BOB

nested_dump="$TEST_ROOT/nested-match-dump"
assert_true "nested Match Include source map succeeds" ssh_config_tree_analyze "$nested_match_root/sshd_config" "$nested_match_root" > "$nested_dump" 2> "$TEST_ROOT/nested-match-errors"
assert_contains "nested Match Include file is recorded" "$nested_match_root/conf.d/nested/15-alice-inner.conf" "$nested_dump"
if grep -E 'DIRECTIVE.*MATCH:User alice.*PasswordAuthentication' "$nested_dump" >/dev/null &&
   grep -E 'DIRECTIVE.*MATCH:User alice.*AllowTcpForwarding' "$nested_dump" >/dev/null; then
    printf 'PASS: nested Include and parent retain alice Match scope\n'
    ((pass+=1))
else
    printf 'FAIL: nested Include and parent retain alice Match scope\n'
    ((fail+=1))
fi
if grep -E 'DIRECTIVE.*MATCH:User bob.*PasswordAuthentication' "$nested_dump" >/dev/null &&
   grep -E 'DIRECTIVE.*MATCH:User bob.*AllowTcpForwarding' "$nested_dump" >/dev/null &&
   grep -E 'DIRECTIVE.*MATCH:User carol.*X11Forwarding' "$nested_dump" >/dev/null; then
    printf 'PASS: sequential Match blocks replace the active scope\n'
    ((pass+=1))
else
    printf 'FAIL: sequential Match blocks replace the active scope\n'
    ((fail+=1))
fi

if command -v sshd >/dev/null 2>&1; then
    if sshd -t -f "$nested_match_root/sshd_config"; then
        printf 'PASS: OpenSSH accepts nested Include inside Match fixture\n'
        ((pass+=1))
    else
        printf 'FAIL: OpenSSH accepts nested Include inside Match fixture\n'
        ((fail+=1))
    fi
    alice_nested=$(sshd -T -f "$nested_match_root/sshd_config" -C 'user=alice,host=example.test,addr=192.0.2.10' 2>"$TEST_ROOT/sshd-alice-nested-errors" || true)
    bob_nested=$(sshd -T -f "$nested_match_root/sshd_config" -C 'user=bob,host=example.test,addr=192.0.2.10' 2>"$TEST_ROOT/sshd-bob-nested-errors" || true)
    carol_nested=$(sshd -T -f "$nested_match_root/sshd_config" -C 'user=carol,host=example.test,addr=192.0.2.10' 2>"$TEST_ROOT/sshd-carol-nested-errors" || true)
    if grep -Fxq 'passwordauthentication no' <<< "$alice_nested" &&
       grep -Fxq 'allowtcpforwarding no' <<< "$alice_nested"; then
        printf 'PASS: OpenSSH applies nested alice Match directives\n'
        ((pass+=1))
    else
        printf 'FAIL: OpenSSH applies nested alice Match directives\n'
        ((fail+=1))
    fi
    if grep -Fxq 'passwordauthentication no' <<< "$bob_nested" &&
       grep -Fxq 'allowtcpforwarding no' <<< "$bob_nested"; then
        printf 'PASS: OpenSSH applies bob Match and included directive\n'
        ((pass+=1))
    else
        printf 'FAIL: OpenSSH applies bob Match and included directive\n'
        ((fail+=1))
    fi
    if grep -Fxq 'x11forwarding no' <<< "$carol_nested"; then
        printf 'PASS: OpenSSH applies later carol Match block\n'
        ((pass+=1))
    else
        printf 'FAIL: OpenSSH applies later carol Match block\n'
        ((fail+=1))
    fi
else
    printf 'FAIL: OpenSSH integration tests require sshd\n'
    ((fail+=1))
fi

# Provenance report: source candidates are informational; sshd -T is authoritative.
report_file="$TEST_ROOT/provenance-report"
if ssh_config_directive_report "$match_root/sshd_config" "$match_root" PasswordAuthentication sshd alice example.test 192.0.2.10 > "$report_file"; then
    if grep -Fq "$match_root/conf.d/10-match.conf" "$report_file" && grep -Fq "$(printf "EFFECTIVE\tno")" "$report_file"; then
        printf "PASS: provenance report lists source and effective value\n"
        ((pass+=1))
    else
        printf "FAIL: provenance report lists source and effective value\n"
        ((fail+=1))
    fi
else
    printf "FAIL: provenance report runs successfully\n"
    ((fail+=1))
fi

# Transaction tests: validator sees a separate candidate; source replacement occurs only after success.

# Candidate staging never modifies the source and preserves candidate metadata.
cfg_stage="$TEST_ROOT/stage.conf"
printf 'PasswordAuthentication yes\nPort 22\n' > "$cfg_stage"
chmod 640 "$cfg_stage"
stage_hash=$(sha256sum "$cfg_stage")
stage_candidate=$(ssh_config_editor_stage "$cfg_stage" PasswordAuthentication no)
if [[ -f "$stage_candidate" && "$stage_candidate" != "$cfg_stage" ]]; then
    printf 'PASS: candidate is created separately\n'; ((pass+=1))
else
    printf 'FAIL: candidate is created separately\n'; ((fail+=1))
fi
if [[ "$(sha256sum "$cfg_stage")" == "$stage_hash" ]]; then
    printf 'PASS: staging leaves source bytes unchanged\n'; ((pass+=1))
else
    printf 'FAIL: staging leaves source bytes unchanged\n'; ((fail+=1))
fi
assert_contains "candidate contains proposed value" "PasswordAuthentication no" "$stage_candidate"
if [[ "$(stat -c '%a' "$stage_candidate")" == 640 ]]; then
    printf 'PASS: candidate preserves source mode\n'; ((pass+=1))
else
    printf 'FAIL: candidate preserves source mode\n'; ((fail+=1))
fi
rm -f -- "$stage_candidate"

validator_accept() { [[ -f "$1" && "$1" != "$cfg_tx_ok" ]] && grep -q 'PasswordAuthentication no' "$1"; }
validator_reject() { [[ -f "$1" && "$1" != "$cfg_tx_fail" ]] && return 1; }

cfg_tx_ok="$TEST_ROOT/transaction-success.conf"
printf 'PasswordAuthentication yes\nPort 22\n' > "$cfg_tx_ok"
chmod 640 "$cfg_tx_ok"
if command -v setfattr >/dev/null 2>&1 && command -v getfattr >/dev/null 2>&1; then
    setfattr -n user.ssh_editor_transaction -v persisted "$cfg_tx_ok"
    tx_xattr_supported=1
else
    tx_xattr_supported=0
fi
if command -v setfacl >/dev/null 2>&1 && command -v getfacl >/dev/null 2>&1; then
    setfacl -m u:65534:r-- "$cfg_tx_ok"
    tx_acl_supported=1
    tx_acl_before=$(getfacl -cp "$cfg_tx_ok")
else
    tx_acl_supported=0
fi
metadata_before=$(stat -c '%u:%g:%a' "$cfg_tx_ok")
assert_true "transaction accepted by validator" ssh_config_editor_transaction "$cfg_tx_ok" PasswordAuthentication no validator_accept
assert_contains "transactional edit persisted" "PasswordAuthentication no" "$cfg_tx_ok"
metadata_after=$(stat -c '%u:%g:%a' "$cfg_tx_ok")
if [[ "$metadata_before" == "$metadata_after" ]]; then
    printf 'PASS: transaction preserves owner, group and mode\n'; ((pass+=1))
else
    printf 'FAIL: transaction preserves owner, group and mode (before=%s after=%s)\n' "$metadata_before" "$metadata_after"
    ((fail+=1))
fi
if [[ "$tx_xattr_supported" == 1 ]]; then
    if [[ "$(getfattr --only-values -n user.ssh_editor_transaction "$cfg_tx_ok" 2>/dev/null)" == persisted ]]; then
        printf 'PASS: transaction preserves extended attributes\n'; ((pass+=1))
    else
        printf 'FAIL: transaction preserves extended attributes\n'; ((fail+=1))
    fi
fi
if [[ "$tx_acl_supported" == 1 ]]; then
    tx_acl_after=$(getfacl -cp "$cfg_tx_ok")
    if [[ "$tx_acl_before" == "$tx_acl_after" ]]; then
        printf 'PASS: transaction preserves ACL entries\n'; ((pass+=1))
    else
        printf 'FAIL: transaction preserves ACL entries\n'; ((fail+=1))
    fi
fi
mode_tx=$(stat -c '%a' "$cfg_tx_ok")
if [[ "$mode_tx" == 640 ]]; then printf 'PASS: transaction preserves mode (640)\\n'; ((pass+=1)); else printf 'FAIL: transaction preserves mode (got %s)\\n' "$mode_tx"; ((fail+=1)); fi

cfg_tx_fail="$TEST_ROOT/transaction-rollback.conf"
printf 'PasswordAuthentication yes\nPort 22\n' > "$cfg_tx_fail"
chmod 640 "$cfg_tx_fail"
before_tx=$(sha256sum "$cfg_tx_fail")
assert_false "transaction rejected by validator" ssh_config_editor_transaction "$cfg_tx_fail" PasswordAuthentication no validator_reject
after_tx=$(sha256sum "$cfg_tx_fail")
if [[ "$before_tx" == "$after_tx" ]]; then printf 'PASS: rollback restores exact file contents\\n'; ((pass+=1)); else printf 'FAIL: rollback restores exact file contents\\n'; ((fail+=1)); fi
mode_after_tx=$(stat -c '%a' "$cfg_tx_fail")
if [[ "$mode_after_tx" == 640 ]]; then printf 'PASS: rollback restores file mode (640)\\n'; ((pass+=1)); else printf 'FAIL: rollback restores file mode (got %s)\\n' "$mode_after_tx"; ((fail+=1)); fi


# A concurrent writer during validation must make the transaction abort.
validator_mutates_source() {
    local candidate="$1"
    printf '# concurrent external edit\n' >> "$cfg_tx_race"
    grep -q 'PasswordAuthentication no' "$candidate"
}
cfg_tx_race="$TEST_ROOT/transaction-concurrent.conf"
printf 'PasswordAuthentication yes\nPort 22\n' > "$cfg_tx_race"
assert_false "transaction aborts when source changes during validation" ssh_config_editor_transaction "$cfg_tx_race" PasswordAuthentication no validator_mutates_source
assert_contains "concurrent source edit is preserved" "# concurrent external edit" "$cfg_tx_race"
assert_contains "original directive is not overwritten after concurrent edit" "PasswordAuthentication yes" "$cfg_tx_race"

# Backup creation failure must abort without touching the source.
cfg_tx_backup_fail="$TEST_ROOT/transaction-backup-fail.conf"
printf 'PasswordAuthentication yes\nPort 22\n' > "$cfg_tx_backup_fail"
backup_fail_before=$(sha256sum "$cfg_tx_backup_fail")
backup_stub_dir="$TEST_ROOT/backup-fail-bin"
mkdir -p "$backup_stub_dir"
real_mktemp=$(command -v mktemp)
cat > "$backup_stub_dir/mktemp" <<EOF
#!/usr/bin/env bash
case "\${1:-}" in
    *.backup.XXXXXX) exit 1 ;;
    *) exec "$real_mktemp" "\$@" ;;
esac
EOF
chmod 700 "$backup_stub_dir/mktemp"
PATH="$backup_stub_dir:$PATH"
assert_false "transaction aborts when backup creation fails" ssh_config_editor_transaction "$cfg_tx_backup_fail" PasswordAuthentication no validator_accept
PATH="${PATH#"$backup_stub_dir:"}"
assert_true "backup failure leaves source bytes unchanged" test "$(sha256sum "$cfg_tx_backup_fail")" = "$backup_fail_before"
if ! compgen -G "$cfg_tx_backup_fail.candidate.*" >/dev/null; then
    printf 'PASS: backup failure cleans candidate\n'; ((pass+=1))
else
    printf 'FAIL: backup failure cleans candidate\n'; ((fail+=1))
    rm -f -- "$cfg_tx_backup_fail".candidate.*
fi

# Atomic replacement failure must leave the original source untouched.
cfg_tx_replace_fail="$TEST_ROOT/transaction-replace-fail.conf"
printf 'PasswordAuthentication yes\nPort 22\n' > "$cfg_tx_replace_fail"
replace_fail_before=$(sha256sum "$cfg_tx_replace_fail")
replace_stub_dir="$TEST_ROOT/replace-fail-bin"
mkdir -p "$replace_stub_dir"
real_mv=$(command -v mv)
cat > "$replace_stub_dir/mv" <<EOF
#!/usr/bin/env bash
last_arg="\${!#}"
case "\$last_arg" in
    "$cfg_tx_replace_fail") exit 1 ;;
    *) exec "$real_mv" "\$@" ;;
esac
EOF
chmod 700 "$replace_stub_dir/mv"
PATH="$replace_stub_dir:$PATH"
assert_false "transaction aborts when atomic replacement fails" ssh_config_editor_transaction "$cfg_tx_replace_fail" PasswordAuthentication no validator_accept
PATH="${PATH#"$replace_stub_dir:"}"
assert_true "replacement failure leaves source bytes unchanged" test "$(sha256sum "$cfg_tx_replace_fail")" = "$replace_fail_before"
if ! compgen -G "$cfg_tx_replace_fail.candidate.*" >/dev/null; then
    printf 'PASS: replacement failure cleans candidate\n'; ((pass+=1))
else
    printf 'FAIL: replacement failure cleans candidate\n'; ((fail+=1))
    rm -f -- "$cfg_tx_replace_fail".candidate.*
fi

# Symlink safety: editor must refuse to follow links to another file.
cfg_link_target="$TEST_ROOT/link-target.conf"
cfg_link="$TEST_ROOT/link.conf"
printf 'PasswordAuthentication yes\\n' > "$cfg_link_target"
ln -s "$cfg_link_target" "$cfg_link"
assert_false "rewrite refuses symlink target" ssh_config_rewrite_directive "$cfg_link" PasswordAuthentication no
assert_false "transaction refuses symlink target" ssh_config_editor_transaction "$cfg_link" PasswordAuthentication no validator_accept
assert_contains "symlink target content unchanged" "PasswordAuthentication yes" "$cfg_link_target"


# The successful transaction leaves a durable backup with original bytes and mode.
backup_path=$(find "$TEST_ROOT" -maxdepth 1 -type f -name 'transaction-success.conf.backup.*' -print -quit)
if [[ -n "$backup_path" ]] && grep -q 'PasswordAuthentication yes' "$backup_path"; then
    printf 'PASS: successful transaction keeps original backup\n'; ((pass+=1))
else
    printf 'FAIL: successful transaction keeps original backup\n'; ((fail+=1))
fi
if [[ -n "$backup_path" && "$(stat -c '%a' "$backup_path")" == 640 ]]; then
    printf 'PASS: backup preserves original mode\n'; ((pass+=1))
else
    printf 'FAIL: backup preserves original mode\n'; ((fail+=1))
fi


# Real OpenSSH validation of staged candidates (valid and invalid fixtures).
if command -v sshd >/dev/null 2>&1; then
    openssh_root="$TEST_ROOT/openssh-validation"
    mkdir -p "$openssh_root"
    ssh-keygen -q -t ed25519 -N '' -f "$openssh_root/host_ed25519"
    cat > "$openssh_root/valid.conf" <<OPENSSH_VALID
Port 2222
HostKey $openssh_root/host_ed25519
PasswordAuthentication yes
OPENSSH_VALID
    assert_true "real sshd accepts valid staged candidate" ssh_config_validate_openssh_candidate "$openssh_root/valid.conf"
    openssh_effective=$(sshd -T -f "$openssh_root/valid.conf" 2>"$TEST_ROOT/openssh-effective-errors")
    assert_contains "sshd -T reports effective candidate value" "passwordauthentication yes" <(printf '%s\n' "$openssh_effective")

    cat > "$openssh_root/invalid.conf" <<'OPENSSH_INVALID'
Port 2222
DefinitelyNotAnSSHDirective yes
OPENSSH_INVALID
    assert_false "real sshd rejects invalid staged candidate" ssh_config_validate_openssh_candidate "$openssh_root/invalid.conf"
    assert_true "effective validator accepts expected sshd -T value" ssh_config_validate_openssh_setting "$openssh_root/valid.conf" PasswordAuthentication yes
    assert_false "effective validator rejects unexpected sshd -T value" ssh_config_validate_openssh_setting "$openssh_root/valid.conf" PasswordAuthentication no

    # Risk guard tests use command stubs; no host SSH service or firewall is touched.
    guard_bin="$TEST_ROOT/guard-bin"
    mkdir -p "$guard_bin"
    cat > "$guard_bin/systemctl" <<'GUARD_SYSTEMCTL'
#!/usr/bin/env bash
[[ "${SSH_TEST_SYSTEMCTL_ERROR:-no}" != yes ]] || exit 1
if [[ "${SSH_TEST_SOCKET_ACTIVE:-no}" == yes ]]; then
    printf "active\n"
else
    printf "inactive\n"
fi
GUARD_SYSTEMCTL
    cat > "$guard_bin/ufw" <<'GUARD_UFW'
#!/usr/bin/env bash
if [[ "${SSH_TEST_UFW_ACTIVE:-no}" == yes ]]; then
    printf 'Status: active\n'
    printf '%s ALLOW IN Anywhere\n' "${SSH_TEST_UFW_RULE:-22/tcp}"
else
    printf 'Status: inactive\n'
fi
GUARD_UFW
    chmod 700 "$guard_bin/systemctl" "$guard_bin/ufw"
    cat > "$guard_bin/sshd" <<'GUARD_SSHD'
#!/usr/bin/env bash
if [[ "$1" == -T && "$2" != -f ]]; then printf "port 22\n"; exit 0; fi
exec /usr/sbin/sshd "$@"
GUARD_SSHD
    chmod 700 "$guard_bin/sshd"
    cat > "$guard_bin/id" <<'GUARD_ID'
#!/usr/bin/env bash
operation="$1"
shift
[[ "${1:-}" == -- ]] && shift
case "$operation" in
    -u) [[ "${1:-}" == nobody ]] && printf "65534\n" || exit 1 ;;
    -nG) [[ "${1:-}" == nobody ]] && printf "nobody sudo\n" || exit 1 ;;
    *) exit 1 ;;
esac
GUARD_ID
    chmod 700 "$guard_bin/id"
    run_ssh_guard() { local test_path="$1"; shift; PATH="$test_path" ssh_config_editor_safety_guard "$@"; }
    password_candidate="$openssh_root/password-no.conf"
    cp -a "$openssh_root/valid.conf" "$password_candidate"
    sed -i "s/^PasswordAuthentication yes$/PasswordAuthentication no/" "$password_candidate"
    root_candidate="$openssh_root/root-no.conf"
    cp -a "$openssh_root/valid.conf" "$root_candidate"
    printf "PermitRootLogin no\n" >> "$root_candidate"
    assert_false "password auth disable requires key-access confirmation" run_ssh_guard "$guard_bin:$PATH" "$password_candidate" PasswordAuthentication no no no yes sshd
    assert_true "password auth disable allowed after key-access confirmation" run_ssh_guard "$guard_bin:$PATH" "$password_candidate" PasswordAuthentication no yes no yes sshd
    assert_false "root login disable requires alternate-admin confirmation" run_ssh_guard "$guard_bin:$PATH" "$root_candidate" PermitRootLogin no yes no yes sshd nobody
    assert_true "root login disable allowed after alternate-admin confirmation and account check" run_ssh_guard "$guard_bin:$PATH" "$root_candidate" PermitRootLogin no yes yes yes sshd nobody
    assert_false "root login disable rejects nonexistent alternate admin" run_ssh_guard "$guard_bin:$PATH" "$root_candidate" PermitRootLogin no yes yes yes sshd ssh-editor-no-such-user

    port_candidate="$openssh_root/port.conf"
    cat > "$port_candidate" <<OPENSSH_PORT
Port 2222
HostKey $openssh_root/host_ed25519
OPENSSH_PORT
    assert_true "port change allowed with inactive socket and firewall confirmation" run_ssh_guard "$guard_bin:$PATH" "$port_candidate" Port 2222 no no yes sshd
    assert_false "port change blocked when ssh.socket is active" env SSH_TEST_SOCKET_ACTIVE=yes SSH_TEST_UFW_ACTIVE=no PATH="$guard_bin:$PATH" bash -c 'source "$1"; shift; ssh_config_editor_safety_guard "$@"' _ "$SCRIPT" "$port_candidate" Port 2222 no no yes sshd
    assert_false "port change blocked when active UFW lacks allow rule" env SSH_TEST_SOCKET_ACTIVE=no SSH_TEST_UFW_ACTIVE=yes SSH_TEST_UFW_RULE=22/tcp PATH="$guard_bin:$PATH" bash -c 'source "$1"; shift; ssh_config_editor_safety_guard "$@"' _ "$SCRIPT" "$port_candidate" Port 2222 no no yes sshd
    assert_true "port change allowed when active UFW allows target TCP port" env SSH_TEST_SOCKET_ACTIVE=no SSH_TEST_UFW_ACTIVE=yes SSH_TEST_UFW_RULE=2222/tcp PATH="$guard_bin:$PATH" bash -c 'source "$1"; shift; ssh_config_editor_safety_guard "$@"' _ "$SCRIPT" "$port_candidate" Port 2222 no no no sshd
    assert_false "port change rejects socket-state probe errors" env SSH_TEST_SYSTEMCTL_ERROR=yes SSH_TEST_UFW_ACTIVE=no PATH="$guard_bin:$PATH" bash -c 'source "$1"; shift; ssh_config_editor_safety_guard "$@"' _ "$SCRIPT" "$port_candidate" Port 2222 no no yes sshd

    cp -a -- "$openssh_root/valid.conf" "$openssh_root/transaction.conf"
    validator_openssh_setting() {
        ssh_config_validate_openssh_setting "$1" PasswordAuthentication no
    }
    assert_true "transaction applies only after sshd -t and effective-value validation" ssh_config_editor_transaction "$openssh_root/transaction.conf" PasswordAuthentication no validator_openssh_setting
    openssh_transaction_effective=$(sshd -T -f "$openssh_root/transaction.conf" 2>"$TEST_ROOT/openssh-transaction-errors")
    assert_contains "transaction leaves expected effective SSH setting" "passwordauthentication no" <(printf "%s\n" "$openssh_transaction_effective")

    # The editor must refuse to commit if the file changes after the user reviewed the diff.
    stale_config="$openssh_root/stale.conf"
    cp -a -- "$openssh_root/valid.conf" "$stale_config"
    stale_fingerprint=$(_ssh_config_file_fingerprint "$stale_config")
    printf "# external edit after preview\n" >> "$stale_config"
    stale_before=$(sha256sum "$stale_config")
    assert_false "transaction rejects stale preview fingerprint" ssh_config_editor_transaction "$stale_config" PasswordAuthentication no validator_openssh_setting "$stale_fingerprint"
    assert_true "stale fingerprint rejection leaves external edit untouched" test "$(sha256sum "$stale_config")" = "$stale_before"

    # Rollback helper restores the exact backup content and validates it with sshd -t.
    rollback_config="$openssh_root/rollback.conf"
    rollback_backup="$openssh_root/rollback.backup"
    cp -a -- "$openssh_root/valid.conf" "$rollback_config"
    cp -a -- "$rollback_config" "$rollback_backup"
    printf "# intentionally modified after backup\n" >> "$rollback_config"
    assert_true "rollback helper restores validated backup" ssh_config_editor_restore_backup "$rollback_config" "$rollback_backup"
    assert_true "rollback restores exact original bytes" cmp -s "$rollback_config" "$rollback_backup"
else
    printf 'FAIL: OpenSSH candidate validation requires sshd\n'
    ((fail+=1))
fi

# SELinux labels are tested only when the host has an active SELinux policy.
if command -v getenforce >/dev/null 2>&1 && command -v ls >/dev/null 2>&1 &&
   [[ "$(getenforce 2>/dev/null)" != Disabled ]]; then
    selinux_file="$TEST_ROOT/selinux-transaction.conf"
    printf 'Port 22\nPasswordAuthentication yes\n' > "$selinux_file"
    selinux_before=$(ls -Zd -- "$selinux_file" 2>/dev/null | awk '{print $1}')
    selinux_candidate=$(ssh_config_editor_stage "$selinux_file" PasswordAuthentication no) || selinux_candidate=""
    if [[ -n "$selinux_candidate" ]]; then
        selinux_candidate_context=$(ls -Zd -- "$selinux_candidate" 2>/dev/null | awk '{print $1}')
        if [[ -n "$selinux_before" && "$selinux_before" == "$selinux_candidate_context" ]]; then
            printf 'PASS: staging preserves SELinux context\n'; ((pass+=1))
        else
            printf 'FAIL: staging preserves SELinux context\n'; ((fail+=1))
        fi
        rm -f -- "$selinux_candidate"
    else
        printf 'FAIL: SELinux staging candidate creation\n'; ((fail+=1))
    fi
    validator_selinux_accept() { grep -q 'PasswordAuthentication no' "$1"; }
    if [[ -n "$selinux_before" ]] && ssh_config_editor_transaction "$selinux_file" PasswordAuthentication no validator_selinux_accept; then
        selinux_after=$(ls -Zd -- "$selinux_file" 2>/dev/null | awk '{print $1}')
        if [[ "$selinux_before" == "$selinux_after" ]]; then
            printf 'PASS: transaction preserves SELinux context\n'; ((pass+=1))
        else
            printf 'FAIL: transaction preserves SELinux context\n'; ((fail+=1))
        fi
    else
        printf 'FAIL: SELinux transaction succeeds\n'; ((fail+=1))
    fi
else
    printf 'SKIP: SELinux is unavailable or disabled\n'
fi

# Candidate and backup preserve extended metadata where the runner supports it.
if command -v setfattr >/dev/null 2>&1 && command -v getfattr >/dev/null 2>&1; then
    metadata_file="$TEST_ROOT/metadata.conf"
    printf 'Port 22\n' > "$metadata_file"
    setfattr -n user.ssh_editor_test -v preserved "$metadata_file"
    metadata_candidate=$(ssh_config_editor_stage "$metadata_file" Port 2222)
    if [[ "$(getfattr --only-values -n user.ssh_editor_test "$metadata_candidate" 2>/dev/null)" == preserved ]]; then
        printf 'PASS: candidate preserves extended attributes\n'; ((pass+=1))
    else
        printf 'FAIL: candidate preserves extended attributes\n'; ((fail+=1))
    fi
    rm -f -- "$metadata_candidate"
else
    printf 'SKIP: extended attribute tools unavailable\n'
fi

printf '\nTest results: %d passed, %d failed\n' "$pass" "$fail"
(( fail == 0 ))
