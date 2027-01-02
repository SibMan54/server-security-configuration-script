#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="${SCRIPT_DIR}/../security_configuration_script_v2.sh"
source "$SCRIPT"

TEST_ROOT=$(mktemp -d)
trap 'rm -rf "$TEST_ROOT"' EXIT
SSH_BACKUP_DIR="$TEST_ROOT"
export SSH_BACKUP_DIR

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
assert_status() {
 local expected="$1" name="$2" actual
 shift 2
 if "$@"; then actual=0; else actual=$?; fi
 if [[ "$actual" == "$expected" ]]; then printf 'PASS: %s (status %s)\n' "$name" "$actual"; ((pass+=1)); else printf 'FAIL: %s (expected %s, got %s)\n' "$name" "$expected" "$actual"; ((fail+=1)); fi
}
assert_contains() {
 local name="$1" expected="$2" file="$3"
 if grep -Fq -- "$expected" "$file"; then printf 'PASS: %s\n' "$name"; ((pass+=1)); else printf 'FAIL: %s\n' "$name"; ((fail+=1)); fi
}
assert_not_contains() {
 local name="$1" expected="$2" file="$3"
 if grep -Fq -- "$expected" "$file"; then printf 'FAIL: %s\n' "$name"; ((fail+=1)); else printf 'PASS: %s\n' "$name"; ((pass+=1)); fi
}
assert_true "test backup directory is private" test "$(stat -c '%a' "$SSH_BACKUP_DIR")" = 700
assert_true "PermitRootLogin accepts yes" ssh_config_editor_validate_value PermitRootLogin yes
assert_true "PermitRootLogin accepts no" ssh_config_editor_validate_value PermitRootLogin no
assert_true "PermitRootLogin accepts prohibit-password" ssh_config_editor_validate_value PermitRootLogin prohibit-password
assert_false "PermitRootLogin rejects unsupported values" ssh_config_editor_validate_value PermitRootLogin enabled



cfg="$TEST_ROOT/sshd_config"
printf 'Port 22\nPasswordAuthentication yes\n' > "$cfg"
assert_true "rewrite existing directive succeeds" ssh_config_rewrite_directive "$cfg" PasswordAuthentication no
assert_contains "existing directive updated" "PasswordAuthentication no" "$cfg"
assert_not_contains "old active value removed" "PasswordAuthentication yes" "$cfg"

cfg_missing="$TEST_ROOT/missing-directive.conf"
printf 'Port 22\n' > "$cfg_missing"
missing_before=$(sha256sum "$cfg_missing")
assert_status 2 "missing directive is refused rather than appended" ssh_config_rewrite_directive "$cfg_missing" PermitRootLogin no
assert_true "missing directive refusal leaves file unchanged" test "$(sha256sum "$cfg_missing")" = "$missing_before"

cfg_comment="$TEST_ROOT/commented.conf"
printf '# MaxAuthTries 6 # OpenSSH default\nPort 22\n' > "$cfg_comment"
comment_lines_before=$(wc -l < "$cfg_comment")
assert_true "commented directive rewrite succeeds" ssh_config_rewrite_directive "$cfg_comment" MaxAuthTries 4
assert_contains "commented directive is activated and updated in place" "MaxAuthTries 4 # OpenSSH default" "$cfg_comment"
assert_not_contains "old commented directive is replaced" "# MaxAuthTries 6" "$cfg_comment"
assert_true "commented directive edit does not add a line" test "$(wc -l < "$cfg_comment")" -eq "$comment_lines_before"

cfg_dupe="$TEST_ROOT/duplicate.conf"
printf 'PasswordAuthentication yes\nPasswordAuthentication no\n' > "$cfg_dupe"
before=$(sha256sum "$cfg_dupe")
assert_status 2 "duplicate active directives refused" ssh_config_rewrite_directive "$cfg_dupe" PasswordAuthentication no
after=$(sha256sum "$cfg_dupe")
if [[ "$before" == "$after" ]]; then printf 'PASS: duplicate file remains unchanged\n'; ((pass+=1)); else printf 'FAIL: duplicate file remains unchanged\n'; ((fail+=1)); fi

cfg_comment_dupe="$TEST_ROOT/commented-duplicate.conf"
printf '#MaxAuthTries 6\n# MaxAuthTries 5\n' > "$cfg_comment_dupe"
before_comment_dupe=$(sha256sum "$cfg_comment_dupe")
assert_status 2 "ambiguous commented defaults refused" ssh_config_rewrite_directive "$cfg_comment_dupe" MaxAuthTries 4
assert_true "ambiguous commented defaults leave file unchanged" test "$(sha256sum "$cfg_comment_dupe")" = "$before_comment_dupe"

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
assert_status 2 "case-insensitive duplicates rejected" ssh_config_rewrite_directive "$cfg_case_dupe" PasswordAuthentication no
after_case=$(sha256sum "$cfg_case_dupe")
if [[ "$before_case" == "$after_case" ]]; then printf 'PASS: mixed-case duplicate file remains unchanged\n'; ((pass+=1)); else printf 'FAIL: mixed-case duplicate file remains unchanged\n'; ((fail+=1)); fi

cfg_mode="$TEST_ROOT/mode.conf"
printf 'Port 22\n# LoginGraceTime 2m\n' > "$cfg_mode"
chmod 640 "$cfg_mode"
assert_true "rewrite preserves permissions" ssh_config_rewrite_directive "$cfg_mode" LoginGraceTime 60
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
#PasswordAuthentication yes
#PermitRootLogin prohibit-password
Port 22
INCLUDE_EDITOR_ROOT
cat > "$include_editor_root/sshd_config.d/50-cloud.conf" <<'INCLUDE_EDITOR_DROPIN'
UseDNS no
INCLUDE_EDITOR_DROPIN
assert_true "Include and regular drop-in tree is editor-eligible" ssh_config_editor_supported "$include_editor_config" "$include_editor_root/sshd_config.d"
include_candidate=$(ssh_config_editor_stage_in_place "$include_editor_config" PasswordAuthentication no)
assert_true "in-place candidate stages successfully" test -f "$include_candidate"
assert_contains "commented setting is changed in place" "PasswordAuthentication no" "$include_candidate"
assert_not_contains "old commented setting is removed" "#PasswordAuthentication yes" "$include_candidate"
assert_not_contains "managed override marker is not added" "Managed by VPS security configuration script: SSH editor" "$include_candidate"
assert_contains "original Include remains in main config" "Include sshd_config.d/*.conf" "$include_candidate"
assert_contains "drop-in source remains unchanged" "UseDNS no" "$include_editor_root/sshd_config.d/50-cloud.conf"

include_candidate_second=$(ssh_config_editor_stage_in_place "$include_candidate" PermitRootLogin no)
assert_true "second in-place edit stages successfully" test -f "$include_candidate_second"
assert_contains "second existing commented setting is updated" "PermitRootLogin no" "$include_candidate_second"
assert_contains "first setting remains updated" "PasswordAuthentication no" "$include_candidate_second"
assert_not_contains "second edit does not add managed block" "Managed by VPS security configuration script: SSH editor" "$include_candidate_second"

assert_true "Port is supported by the guarded global editor" ssh_config_editor_directive_supported Port
assert_false "unsupported directive name is rejected by allowlist" ssh_config_editor_directive_supported UnsupportedDirective
assert_true "PermitEmptyPasswords is supported by the global editor" ssh_config_editor_directive_supported PermitEmptyPasswords
assert_true "AllowTcpForwarding is supported by the global editor" ssh_config_editor_directive_supported AllowTcpForwarding
assert_true "X11Forwarding is supported by the global editor" ssh_config_editor_directive_supported X11Forwarding
assert_true "ClientAliveInterval is supported by the global editor" ssh_config_editor_directive_supported ClientAliveInterval
assert_true "ClientAliveCountMax is supported by the global editor" ssh_config_editor_directive_supported ClientAliveCountMax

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

# Per-config flock: a second editor must fail fast while another process owns the lock.
cfg_tx_locked="$TEST_ROOT/transaction-locked.conf"
printf 'PasswordAuthentication yes\nPort 22\n' > "$cfg_tx_locked"
lock_ready="$TEST_ROOT/transaction-lock-ready"
lock_release="$TEST_ROOT/transaction-lock-release"
flock -n "${cfg_tx_locked}.lock" bash -c '
    : > "$1"
    while [[ ! -e "$2" ]]; do sleep 0.05; done
' _ "$lock_ready" "$lock_release" &
lock_holder_pid=$!
for _ in {1..100}; do
    [[ -e "$lock_ready" ]] && break
    sleep 0.05
done
assert_true "lock holder acquired per-config lock" test -f "$lock_ready"
locked_before=$(sha256sum "$cfg_tx_locked")
assert_false "second transaction refuses a held lock" ssh_config_editor_transaction "$cfg_tx_locked" PasswordAuthentication no validator_accept
assert_true "busy-lock rejection leaves source unchanged" test "$(sha256sum "$cfg_tx_locked")" = "$locked_before"
: > "$lock_release"
wait "$lock_holder_pid"
assert_true "transaction succeeds after lock is released" ssh_config_editor_transaction "$cfg_tx_locked" PasswordAuthentication no validator_accept

# SIGKILL after backup creation but before final rename leaves recoverable state.
cfg_tx_interrupt="$TEST_ROOT/transaction-interrupt.conf"
cfg_tx_interrupt_original="$TEST_ROOT/transaction-interrupt-original.conf"
printf 'PasswordAuthentication yes\nPort 22\n' > "$cfg_tx_interrupt"
cp -a -- "$cfg_tx_interrupt" "$cfg_tx_interrupt_original"
interrupt_stub_dir="$TEST_ROOT/interrupt-mv-bin"
mkdir -p "$interrupt_stub_dir"
interrupt_marker="$TEST_ROOT/interrupt-final-mv-reached"
interrupt_release="$TEST_ROOT/interrupt-final-mv-release"
interrupt_pgid_file="$TEST_ROOT/interrupt-process-group"
interrupt_real_mv=$(command -v mv)
cat > "$interrupt_stub_dir/mv" <<EOF
#!/usr/bin/env bash
last_arg="\${!#}"
if [[ "\$last_arg" == "$cfg_tx_interrupt" ]]; then
    : > "$interrupt_marker"
    while [[ ! -e "$interrupt_release" ]]; do sleep 0.05; done
fi
exec "$interrupt_real_mv" "\$@"
EOF
chmod 700 "$interrupt_stub_dir/mv"
if command -v setsid >/dev/null 2>&1; then
    setsid bash -c '
        source "$1"
        stub_dir="$2"
        config="$3"
        pgid_file="$4"
        validator_interrupt() { grep -q "PasswordAuthentication no" "$1"; }
        printf "%s\n" "$BASHPID" > "$pgid_file"
        PATH="$stub_dir:$PATH"
        ssh_config_editor_transaction "$config" PasswordAuthentication no validator_interrupt
    ' _ "$SCRIPT" "$interrupt_stub_dir" "$cfg_tx_interrupt" "$interrupt_pgid_file" \
        > "$TEST_ROOT/interrupt-transaction.log" 2>&1 &
    interrupt_launcher_pid=$!
    for _ in {1..200}; do
        [[ -e "$interrupt_marker" ]] && break
        kill -0 "$interrupt_launcher_pid" 2>/dev/null || break
        sleep 0.05
    done
    assert_true "transaction reaches final rename after backup creation" test -f "$interrupt_marker"
    interrupt_backup=$(find "$SSH_BACKUP_DIR" -maxdepth 1 -type f -name 'transaction-interrupt.conf.backup.*' -print -quit)
    assert_true "backup exists before simulated interruption" test -n "$interrupt_backup" -a -f "$interrupt_backup"
    if [[ -n "$interrupt_backup" ]] && cmp -s -- "$cfg_tx_interrupt_original" "$interrupt_backup"; then
        printf 'PASS: pre-interruption backup matches original bytes\n'; ((pass+=1))
    else
        printf 'FAIL: pre-interruption backup matches original bytes\n'; ((fail+=1))
    fi
    if [[ -e "$interrupt_marker" && -s "$interrupt_pgid_file" ]]; then
        interrupt_pgid=$(<"$interrupt_pgid_file")
        kill -KILL -- "-$interrupt_pgid" 2>/dev/null || true
        wait "$interrupt_launcher_pid" 2>/dev/null || true
    else
        : > "$interrupt_release"
        wait "$interrupt_launcher_pid" 2>/dev/null || true
        printf 'FAIL: interrupted transaction process group was started\n'; ((fail+=1))
    fi
    assert_true "interruption leaves original source unchanged" cmp -s -- "$cfg_tx_interrupt" "$cfg_tx_interrupt_original"
    if compgen -G "$cfg_tx_interrupt.candidate.*" >/dev/null; then
        printf 'PASS: interruption leaves an orphan candidate for recovery\n'; ((pass+=1))
    else
        printf 'FAIL: interruption leaves an orphan candidate for recovery\n'; ((fail+=1))
    fi
    # The next locked transaction reclaims only candidates, keeps backups and proceeds.
    assert_true "next transaction recovers after SIGKILL" ssh_config_editor_transaction "$cfg_tx_interrupt" PasswordAuthentication no validator_accept
    if ! compgen -G "$cfg_tx_interrupt.candidate.*" >/dev/null; then
        printf 'PASS: next transaction removes orphan candidate\n'; ((pass+=1))
    else
        printf 'FAIL: next transaction removes orphan candidate\n'; ((fail+=1))
        rm -f -- "$cfg_tx_interrupt".candidate.*
    fi
    assert_true "recovery backup remains available after next transaction" test -n "$interrupt_backup" -a -f "$interrupt_backup"
else
    printf 'FAIL: setsid is required for SIGKILL recovery integration test\n'
    ((fail+=1))
fi

# Backup creation failure must abort without touching the source.
cfg_tx_backup_fail="$TEST_ROOT/transaction-backup-fail.conf"
printf 'PasswordAuthentication yes\nPort 22\n' > "$cfg_tx_backup_fail"
backup_fail_before=$(sha256sum "$cfg_tx_backup_fail")
backup_stub_dir="$TEST_ROOT/backup-fail-bin"
mkdir -p "$backup_stub_dir"
cat > "$backup_stub_dir/date" <<'BACKUP_DATE_FAILURE'
#!/usr/bin/env bash
exit 1
BACKUP_DATE_FAILURE
chmod 700 "$backup_stub_dir/date"
backup_fail_saved_path="$PATH"
PATH="$backup_stub_dir:$PATH"
assert_false "transaction aborts when backup creation fails" ssh_config_editor_transaction "$cfg_tx_backup_fail" PasswordAuthentication no validator_accept
PATH="$backup_fail_saved_path"
assert_true "backup failure leaves source bytes unchanged" test "$(sha256sum "$cfg_tx_backup_fail")" = "$backup_fail_before"
if ! compgen -G "$cfg_tx_backup_fail.candidate.*" >/dev/null; then
    printf 'PASS: backup failure cleans candidate\n'; ((pass+=1))
else
    printf 'FAIL: backup failure cleans candidate\n'; ((fail+=1))
    rm -f -- "$cfg_tx_backup_fail".candidate.*
fi

# Atomic replacement failure must leave the original source untouched.
cfg_tx_replace_fail="$TEST_ROOT/transaction-replace-fail.conf"
cfg_tx_replace_original="$TEST_ROOT/transaction-replace-original.conf"
printf 'PasswordAuthentication yes\nPort 22\n' > "$cfg_tx_replace_fail"
cp -a -- "$cfg_tx_replace_fail" "$cfg_tx_replace_original"
replace_fail_before=$(sha256sum "$cfg_tx_replace_fail")
SSH_CONFIG_LAST_BACKUP=""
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
replace_fail_backup="${SSH_CONFIG_LAST_BACKUP:-}"
assert_true "replacement failure retains recovery backup" test -n "$replace_fail_backup" -a -f "$replace_fail_backup"
if [[ -n "$replace_fail_backup" ]] && cmp -s -- "$cfg_tx_replace_original" "$replace_fail_backup"; then
    printf 'PASS: retained backup matches original bytes\n'; ((pass+=1))
else
    printf 'FAIL: retained backup matches original bytes\n'; ((fail+=1))
fi
if [[ -n "$replace_fail_backup" && "$(stat -c '%a' "$replace_fail_backup" 2>/dev/null)" == "$(stat -c '%a' "$cfg_tx_replace_original")" ]]; then
    printf 'PASS: retained backup preserves original mode\n'; ((pass+=1))
else
    printf 'FAIL: retained backup preserves original mode\n'; ((fail+=1))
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
backup_path=$(find "$SSH_BACKUP_DIR" -maxdepth 1 -type f -name 'transaction-success.conf.backup.*' -print -quit)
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

    # Source resolution must follow OpenSSH Include order and edit the file that
    # supplies the first effective global directive, not an unrelated main-file default.
    source_tree_root="$TEST_ROOT/source-tree"
    mkdir -p "$source_tree_root/sshd_config.d"
    source_tree_config="$source_tree_root/sshd_config"
    source_tree_dropin="$source_tree_root/sshd_config.d/10-cloud.conf"
    cat > "$source_tree_config" <<SOURCE_TREE_MAIN
Port 2222
HostKey $openssh_root/host_ed25519
Include $source_tree_root/sshd_config.d/*.conf
PasswordAuthentication yes
# MaxAuthTries 6
SOURCE_TREE_MAIN
    cat > "$source_tree_dropin" <<'SOURCE_TREE_DROPIN'
PasswordAuthentication yes
PubkeyAuthentication yes
SOURCE_TREE_DROPIN
    assert_true "real Include tree passes sshd syntax validation" ssh_config_validate_openssh_candidate "$source_tree_config"
    source_tree_effective=$(sshd -T -f "$source_tree_config" 2>"$TEST_ROOT/source-tree-errors")
    assert_contains "drop-in contributes effective password setting" "passwordauthentication yes" <(printf '%s\n' "$source_tree_effective")
    assert_true "source resolver finds active directive in included drop-in" ssh_config_editor_resolve_directive_source "$source_tree_config" PasswordAuthentication
    assert_true "resolved source points to the effective drop-in" test "$SSH_EDITOR_RESOLVED_SOURCE" = "$source_tree_dropin"
    assert_true "resolver labels active source" test "$SSH_EDITOR_SOURCE_KIND" = active

    # Exercise the complete target-file transaction while validating the main tree.
    SSH_EDITOR_CONFIG_PATH="$source_tree_config"
    SSH_EDITOR_TREE_FINGERPRINT=$(_ssh_config_tree_fingerprint "$source_tree_config")
    SSH_EDITOR_PENDING_DIRECTIVE=PasswordAuthentication
    SSH_EDITOR_PENDING_VALUE=no
    SSH_EDITOR_KEY_CONFIRMED=yes
    SSH_EDITOR_ADMIN_CONFIRMED=no
    SSH_EDITOR_FIREWALL_CONFIRMED=no
    SSH_EDITOR_SSHD_BIN="$(command -v sshd)"
    SSH_EDITOR_ADMIN_USER=""
    SSH_EDITOR_APPLY_SOCKET_MODE=inactive
    source_tree_before=$(_ssh_config_file_fingerprint "$source_tree_dropin")
    source_tree_systemctl="$TEST_ROOT/source-tree-systemctl"
    mkdir -p "$source_tree_systemctl"
    cat > "$source_tree_systemctl/systemctl" <<'SOURCE_TREE_SYSTEMCTL'
#!/usr/bin/env bash
case "$*" in
    "show -p LoadState --value ssh.service") printf 'loaded\n' ;;
    "show -p NeedDaemonReload --value ssh.service") printf 'no\n' ;;
    "reload ssh") exit 0 ;;
    *) exit 1 ;;
esac
SOURCE_TREE_SYSTEMCTL
    chmod 700 "$source_tree_systemctl/systemctl"
    source_tree_saved_path="$PATH"
    PATH="$source_tree_systemctl:$PATH"
    export PATH
    assert_true "drop-in transaction commits and reloads through the main config" \
        ssh_config_editor_apply_transaction "$source_tree_dropin" PasswordAuthentication no \
        ssh_config_editor_pending_validator "$source_tree_before" ssh_config_editor_stage_in_place \
        PasswordAuthentication no "$source_tree_config"
    PATH="$source_tree_saved_path"
    source_tree_after=$(sshd -T -f "$source_tree_config" 2>"$TEST_ROOT/source-tree-after-errors")
    assert_contains "committed drop-in changes effective root password setting" "passwordauthentication no" <(printf '%s\n' "$source_tree_after")
    assert_contains "drop-in transaction leaves requested directive in its original source" "PasswordAuthentication no" "$source_tree_dropin"
    assert_true "drop-in transaction creates backup in central backup directory" test -n "$SSH_CONFIG_LAST_BACKUP" -a -f "$SSH_CONFIG_LAST_BACKUP"

    # A unique commented directive may be enabled in place when no active source exists.
    comment_tree_root="$TEST_ROOT/comment-source-tree"
    mkdir -p "$comment_tree_root/sshd_config.d"
    comment_tree_config="$comment_tree_root/sshd_config"
    comment_tree_dropin="$comment_tree_root/sshd_config.d/20-defaults.conf"
    printf 'HostKey %s\nInclude %s/sshd_config.d/*.conf\n' "$openssh_root/host_ed25519" "$comment_tree_root" > "$comment_tree_config"
    printf '#MaxAuthTries 6\n' > "$comment_tree_dropin"
    assert_true "unique commented directive resolves inside drop-in" ssh_config_editor_resolve_directive_source "$comment_tree_config" MaxAuthTries
    assert_true "commented source is the drop-in" test "$SSH_EDITOR_RESOLVED_SOURCE" = "$comment_tree_dropin"
    assert_true "commented source kind is reported" test "$SSH_EDITOR_SOURCE_KIND" = commented

    # Two commented candidates in separate files are ambiguous and must not be edited.
    printf '# MaxAuthTries 5\n' >> "$comment_tree_config"
    assert_false "multiple commented defaults across Include tree are refused" ssh_config_editor_resolve_directive_source "$comment_tree_config" MaxAuthTries

    # End-to-end matrix: every legacy SSH hardening directive is changed in
    # a real Include drop-in, then checked through the effective root config.
    dropin_matrix_root="$TEST_ROOT/dropin-matrix"
    mkdir -p "$dropin_matrix_root/sshd_config.d" "$dropin_matrix_root/bin"
    dropin_matrix_config="$dropin_matrix_root/sshd_config"
    dropin_matrix_file="$dropin_matrix_root/sshd_config.d/10-security.conf"
    cat > "$dropin_matrix_config" <<DROPIN_MATRIX_ROOT
HostKey $openssh_root/host_ed25519
Include $dropin_matrix_root/sshd_config.d/*.conf
DROPIN_MATRIX_ROOT
    cat > "$dropin_matrix_file" <<'DROPIN_MATRIX_FILE'
PermitRootLogin prohibit-password
PasswordAuthentication yes
PermitEmptyPasswords yes
PubkeyAuthentication yes
MaxAuthTries 6
LoginGraceTime 120
AllowTcpForwarding yes
X11Forwarding yes
ClientAliveInterval 0
ClientAliveCountMax 3
DROPIN_MATRIX_FILE

    cat > "$dropin_matrix_root/bin/systemctl" <<'DROPIN_MATRIX_SYSTEMCTL'
#!/usr/bin/env bash
case "$*" in
    "show -p LoadState --value ssh.service") printf 'loaded\n' ;;
    "show -p NeedDaemonReload --value ssh.service") printf 'no\n' ;;
    "show -p ActiveState --value ssh.socket") printf 'inactive\n' ;;
    "reload ssh") exit 0 ;;
    *) exit 1 ;;
esac
DROPIN_MATRIX_SYSTEMCTL
    cat > "$dropin_matrix_root/bin/ufw" <<'DROPIN_MATRIX_UFW'
#!/usr/bin/env bash
case "$1" in
    status) printf 'Status: inactive\n' ;;
    show)
        [[ "${2:-}" == added ]] || exit 1
        printf 'Added user rules:\n'
        printf 'ufw allow %s\n' "${SSH_TEST_DROPIN_UFW_RULE:-2223/tcp}"
        ;;
    *) exit 1 ;;
esac
DROPIN_MATRIX_UFW
    cat > "$dropin_matrix_root/bin/id" <<'DROPIN_MATRIX_ID'
#!/usr/bin/env bash
operation="$1"
shift
[[ "${1:-}" == -- ]] && shift
case "$operation" in
    -u) [[ "${1:-}" == nobody ]] && printf '65534\n' || exit 1 ;;
    -nG) [[ "${1:-}" == nobody ]] && printf 'nobody sudo\n' || exit 1 ;;
    *) exit 1 ;;
esac
DROPIN_MATRIX_ID
    chmod 700 "$dropin_matrix_root/bin/systemctl" "$dropin_matrix_root/bin/ufw" "$dropin_matrix_root/bin/id"

    run_dropin_matrix_setting() {
        local config="$1" directive="$2" value="$3"
        local key_confirmed="${4:-no}" admin_confirmed="${5:-no}" firewall_confirmed="${6:-no}"
        local source before candidate

        ssh_config_editor_resolve_directive_source "$config" "$directive" || return 1
        source="$SSH_EDITOR_RESOLVED_SOURCE"
        before=$(_ssh_config_file_fingerprint "$source") || return 1

        SSH_EDITOR_CONFIG_PATH="$config"
        SSH_EDITOR_TREE_FINGERPRINT=$(_ssh_config_tree_fingerprint "$config") || return 1
        SSH_EDITOR_PENDING_DIRECTIVE="$directive"
        SSH_EDITOR_PENDING_VALUE="$value"
        SSH_EDITOR_KEY_CONFIRMED="$key_confirmed"
        SSH_EDITOR_ADMIN_CONFIRMED="$admin_confirmed"
        SSH_EDITOR_FIREWALL_CONFIRMED="$firewall_confirmed"
        SSH_EDITOR_SSHD_BIN="$(command -v sshd)"
        SSH_EDITOR_ADMIN_USER="nobody"
        SSH_EDITOR_APPLY_SOCKET_MODE=inactive

        candidate=$(ssh_config_editor_stage_in_place "$source" "$directive" "$value") || return 1
        if ! ssh_config_editor_pending_validator "$candidate"; then
            rm -f -- "$candidate"
            return 1
        fi
        rm -f -- "$candidate"

        ssh_config_editor_apply_transaction "$source" "$directive" "$value" \
            ssh_config_editor_pending_validator "$before" ssh_config_editor_stage_in_place \
            "$directive" "$value" "$config" "$config" "$SSH_EDITOR_TREE_FINGERPRINT"
    }

    dropin_matrix_saved_path="$PATH"
    PATH="$dropin_matrix_root/bin:$PATH"
    export PATH

    assert_true "drop-in PermitRootLogin=no transaction succeeds" \
        run_dropin_matrix_setting "$dropin_matrix_config" PermitRootLogin no no yes
    assert_true "drop-in PermitRootLogin=no is effective" \
        ssh_config_validate_openssh_setting "$dropin_matrix_config" PermitRootLogin no
    assert_false "drop-in PermitRootLogin=yes requires alternate-admin confirmation" \
        run_dropin_matrix_setting "$dropin_matrix_config" PermitRootLogin yes no no
    assert_true "drop-in PermitRootLogin=yes transaction succeeds with verified alternate admin" \
        run_dropin_matrix_setting "$dropin_matrix_config" PermitRootLogin yes no yes
    assert_true "drop-in PermitRootLogin=yes is effective after transaction" \
        ssh_config_validate_openssh_setting "$dropin_matrix_config" PermitRootLogin yes


    assert_true "drop-in PasswordAuthentication=no transaction succeeds" \
        run_dropin_matrix_setting "$dropin_matrix_config" PasswordAuthentication no yes
    assert_true "drop-in PasswordAuthentication=no is effective" \
        ssh_config_validate_openssh_setting "$dropin_matrix_config" PasswordAuthentication no

    assert_true "drop-in PasswordAuthentication=yes can be restored" \
        run_dropin_matrix_setting "$dropin_matrix_config" PasswordAuthentication yes
    assert_true "drop-in PasswordAuthentication=yes is effective" \
        ssh_config_validate_openssh_setting "$dropin_matrix_config" PasswordAuthentication yes

    assert_true "drop-in PubkeyAuthentication=no transaction succeeds" \
        run_dropin_matrix_setting "$dropin_matrix_config" PubkeyAuthentication no yes
    assert_true "drop-in PubkeyAuthentication=no is effective" \
        ssh_config_validate_openssh_setting "$dropin_matrix_config" PubkeyAuthentication no

    assert_true "drop-in PubkeyAuthentication=yes can be restored" \
        run_dropin_matrix_setting "$dropin_matrix_config" PubkeyAuthentication yes
    assert_true "drop-in PubkeyAuthentication=yes is effective" \
        ssh_config_validate_openssh_setting "$dropin_matrix_config" PubkeyAuthentication yes

    assert_true "drop-in PermitEmptyPasswords=no transaction succeeds" \
        run_dropin_matrix_setting "$dropin_matrix_config" PermitEmptyPasswords no
    assert_true "drop-in PermitEmptyPasswords=no is effective" \
        ssh_config_validate_openssh_setting "$dropin_matrix_config" PermitEmptyPasswords no

    assert_true "drop-in MaxAuthTries=4 transaction succeeds" \
        run_dropin_matrix_setting "$dropin_matrix_config" MaxAuthTries 4
    assert_true "drop-in MaxAuthTries=4 is effective" \
        ssh_config_validate_openssh_setting "$dropin_matrix_config" MaxAuthTries 4

    assert_true "drop-in LoginGraceTime=60 transaction succeeds" \
        run_dropin_matrix_setting "$dropin_matrix_config" LoginGraceTime 60
    assert_true "drop-in LoginGraceTime=60 is effective" \
        ssh_config_validate_openssh_setting "$dropin_matrix_config" LoginGraceTime 60

    assert_true "drop-in AllowTcpForwarding=no transaction succeeds" \
        run_dropin_matrix_setting "$dropin_matrix_config" AllowTcpForwarding no
    assert_true "drop-in AllowTcpForwarding=no is effective" \
        ssh_config_validate_openssh_setting "$dropin_matrix_config" AllowTcpForwarding no

    assert_true "drop-in X11Forwarding=no transaction succeeds" \
        run_dropin_matrix_setting "$dropin_matrix_config" X11Forwarding no
    assert_true "drop-in X11Forwarding=no is effective" \
        ssh_config_validate_openssh_setting "$dropin_matrix_config" X11Forwarding no

    assert_true "drop-in ClientAliveInterval=300 transaction succeeds" \
        run_dropin_matrix_setting "$dropin_matrix_config" ClientAliveInterval 300
    assert_true "drop-in ClientAliveInterval=300 is effective" \
        ssh_config_validate_openssh_setting "$dropin_matrix_config" ClientAliveInterval 300

    assert_true "drop-in ClientAliveCountMax=2 transaction succeeds" \
        run_dropin_matrix_setting "$dropin_matrix_config" ClientAliveCountMax 2
    assert_true "drop-in ClientAliveCountMax=2 is effective" \
        ssh_config_validate_openssh_setting "$dropin_matrix_config" ClientAliveCountMax 2

    # Port uses a separate root tree because the editor intentionally rejects
    # multiple active Port directives. Mock ss so the preflight sees no listener
    # and the post-reload probe sees the expected listener.
    dropin_port_root="$TEST_ROOT/dropin-port-matrix"
    mkdir -p "$dropin_port_root/sshd_config.d" "$dropin_port_root/bin"
    dropin_port_config="$dropin_port_root/sshd_config"
    dropin_port_file="$dropin_port_root/sshd_config.d/10-port.conf"
    cat > "$dropin_port_config" <<DROPIN_PORT_ROOT
HostKey $openssh_root/host_ed25519
Include $dropin_port_root/sshd_config.d/*.conf
DROPIN_PORT_ROOT
    printf 'Port 2222\n' > "$dropin_port_file"
    cp -- "$dropin_matrix_root/bin/systemctl" "$dropin_port_root/bin/systemctl"
    cp -- "$dropin_matrix_root/bin/ufw" "$dropin_port_root/bin/ufw"
    cat > "$dropin_port_root/bin/ss" <<'DROPIN_PORT_SS'
#!/usr/bin/env bash
count=0
[[ -f "$SSH_TEST_SS_COUNT_FILE" ]] && read -r count < "$SSH_TEST_SS_COUNT_FILE"
count=$((count + 1))
printf '%s\n' "$count" > "$SSH_TEST_SS_COUNT_FILE"
if (( count >= 3 )); then
    printf 'LISTEN 0 128 0.0.0.0:2223 0.0.0.0:*\n'
fi
DROPIN_PORT_SS
    chmod 700 "$dropin_port_root/bin/systemctl" "$dropin_port_root/bin/ufw" "$dropin_port_root/bin/ss"

    SSH_TEST_SS_COUNT_FILE="$dropin_port_root/ss-count"
    export SSH_TEST_SS_COUNT_FILE
    dropin_port_saved_path="$PATH"
    PATH="$dropin_port_root/bin:$PATH"
    export PATH
    assert_true "drop-in Port=2223 transaction succeeds" \
        run_dropin_matrix_setting "$dropin_port_config" Port 2223 no no yes
    assert_true "drop-in Port=2223 is effective" \
        ssh_config_validate_openssh_setting "$dropin_port_config" Port 2223
    assert_contains "drop-in SSH port source is updated in place" "Port 2223" "$dropin_port_file"

    PATH="$dropin_port_saved_path"
    export PATH
    unset SSH_TEST_SS_COUNT_FILE

    # Do not leak the temporary Include-tree context into later independent tests.
    SSH_EDITOR_CONFIG_PATH=""
    SSH_EDITOR_TREE_FINGERPRINT=""
    SSH_EDITOR_PENDING_DIRECTIVE=""
    SSH_EDITOR_PENDING_VALUE=""
    SSH_EDITOR_KEY_CONFIRMED=no
    SSH_EDITOR_ADMIN_CONFIRMED=no
    SSH_EDITOR_FIREWALL_CONFIRMED=no
    SSH_EDITOR_ADMIN_USER=""
    SSH_EDITOR_APPLY_SOCKET_MODE=""

    # Risk guard tests use command stubs; no host SSH service or firewall is touched.
    guard_bin="$TEST_ROOT/guard-bin"
    mkdir -p "$guard_bin"
    cat > "$guard_bin/systemctl" <<'GUARD_SYSTEMCTL'
#!/usr/bin/env bash
[[ "${SSH_TEST_SYSTEMCTL_ERROR:-no}" != yes ]] || exit 1
[[ "$1" == show ]] || exit 1
property="${3:-}"
unit="${5:-}"
case "$property:$unit" in
    LoadState:ssh.socket)
        printf '%s\n' "${SSH_TEST_SOCKET_LOAD_STATE:-loaded}"
        ;;
    ActiveState:ssh.socket)
        if [[ -n "${SSH_TEST_SOCKET_STATE:-}" ]]; then
            printf '%s\n' "$SSH_TEST_SOCKET_STATE"
        elif [[ "${SSH_TEST_SOCKET_ACTIVE:-no}" == yes ]]; then
            printf 'active\n'
        else
            printf 'inactive\n'
        fi
        ;;
    SubState:ssh.socket)
        if [[ -n "${SSH_TEST_SOCKET_SUBSTATE:-}" ]]; then
            printf '%s\n' "$SSH_TEST_SOCKET_SUBSTATE"
        elif [[ "${SSH_TEST_SOCKET_STATE:-${SSH_TEST_SOCKET_ACTIVE:-no}}" == active ]]; then
            printf 'listening\n'
        else
            printf 'dead\n'
        fi
        ;;
    Listen:ssh.socket)
        case "${SSH_TEST_SOCKET_LISTEN-__default__}" in
            __default__) printf '0.0.0.0:22 (Stream)\n' ;;
            __empty__) printf '\n' ;;
            *) printf '%s\n' "$SSH_TEST_SOCKET_LISTEN" ;;
        esac
        ;;
    Triggers:ssh.socket)
        printf '%s\\n' "${SSH_TEST_SOCKET_TRIGGERS:-ssh.service}"
        ;;
    LoadState:ssh.service)
        printf '%s\n' "${SSH_TEST_SSH_SERVICE_LOAD_STATE:-loaded}"
        ;;
    ActiveState:ssh.service)
        printf '%s\n' "${SSH_TEST_SSH_SERVICE_STATE:-inactive}"
        ;;
    LoadState:sshd.service)
        printf '%s\n' "${SSH_TEST_SSHD_SERVICE_LOAD_STATE:-not-found}"
        ;;
    ActiveState:sshd.service)
        printf '%s\n' "${SSH_TEST_SSHD_SERVICE_STATE:-inactive}"
        ;;
    *) exit 1 ;;
esac
GUARD_SYSTEMCTL
    cat > "$guard_bin/ufw" <<'GUARD_UFW'
#!/usr/bin/env bash
case "$1" in
    status)
        if [[ "${SSH_TEST_UFW_ACTIVE:-no}" == yes ]]; then
            printf 'Status: active\n'
            printf '%s ALLOW IN Anywhere\n' "${SSH_TEST_UFW_RULE:-22/tcp}"
        else
            printf 'Status: inactive\n'
        fi
        ;;
    show)
        [[ "${2:-}" == added ]] || exit 1
        printf 'Added user rules:\n'
        printf 'ufw allow %s\n' "${SSH_TEST_UFW_RULE:-}"
        ;;
    *) exit 1 ;;
esac
GUARD_UFW
    chmod 700 "$guard_bin/systemctl" "$guard_bin/ufw"
    cat > "$guard_bin/sshd" <<'GUARD_SSHD'
#!/usr/bin/env bash
if [[ "${SSH_TEST_RUNTIME_REQUIRED:-no}" == yes && "$1" == -t ]]; then
    runtime_root="${SSH_TEST_RUNTIME_ROOT:-/run}"
    [[ -d "$runtime_root/sshd" ]] || {
        printf 'Missing privilege separation directory: /run/sshd\\n' >&2
        exit 1
    }
    exit 0
fi
if [[ "$1" == -T && "$2" != -f ]]; then printf "port 22\\n"; exit 0; fi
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
    root_yes_candidate="$openssh_root/root-yes.conf"
    cp -a -- "$openssh_root/valid.conf" "$root_yes_candidate"
    printf 'PermitRootLogin yes\n' >> "$root_yes_candidate"
    assert_false "root login yes requires alternate-admin confirmation" run_ssh_guard "$guard_bin:$PATH" "$root_yes_candidate" PermitRootLogin yes no no yes sshd nobody
    assert_true "root login yes is allowed after alternate-admin confirmation" run_ssh_guard "$guard_bin:$PATH" "$root_yes_candidate" PermitRootLogin yes no yes yes sshd nobody
    assert_false "root login yes rejects a nonexistent alternate admin" run_ssh_guard "$guard_bin:$PATH" "$root_yes_candidate" PermitRootLogin yes no yes yes sshd ssh-editor-no-such-user

    port_candidate="$openssh_root/port.conf"
    cat > "$port_candidate" <<OPENSSH_PORT
Port 2222
HostKey $openssh_root/host_ed25519
OPENSSH_PORT
    SSH_TEST_UFW_RULE=2222/tcp assert_true "port change allowed with inactive socket, persistent UFW rule and provider confirmation" run_ssh_guard "$guard_bin:$PATH" "$port_candidate" Port 2222 no no yes sshd
    assert_true "port change allowed with supported socket activation" env SSH_EDITOR_APPLY_SOCKET_MODE=active SSH_EDITOR_SOCKET_PORT_SUPPORTED=yes SSH_TEST_SOCKET_ACTIVE=yes SSH_TEST_UFW_ACTIVE=no SSH_TEST_UFW_RULE=2222/tcp PATH="$guard_bin:$PATH" bash -c 'source "$1"; shift; ssh_config_editor_safety_guard "$@"' _ "$SCRIPT" "$port_candidate" Port 2222 no no yes sshd
    assert_false "port change blocked when socket generator/KillMode support is not confirmed" env SSH_EDITOR_APPLY_SOCKET_MODE=active SSH_EDITOR_SOCKET_PORT_SUPPORTED=no SSH_TEST_SOCKET_ACTIVE=yes SSH_TEST_UFW_ACTIVE=no PATH="$guard_bin:$PATH" bash -c 'source "$1"; shift; ssh_config_editor_safety_guard "$@"' _ "$SCRIPT" "$port_candidate" Port 2222 no no yes sshd
    assert_false "port change blocked when active UFW lacks allow rule" env SSH_TEST_SOCKET_ACTIVE=no SSH_TEST_UFW_ACTIVE=yes SSH_TEST_UFW_RULE=22/tcp PATH="$guard_bin:$PATH" bash -c 'source "$1"; shift; ssh_config_editor_safety_guard "$@"' _ "$SCRIPT" "$port_candidate" Port 2222 no no yes sshd
    assert_true "interactive preview can defer only the not-yet-created UFW rule" env SSH_EDITOR_SKIP_UFW_CHECK=yes SSH_TEST_SOCKET_ACTIVE=no SSH_TEST_UFW_ACTIVE=yes SSH_TEST_UFW_RULE=22/tcp PATH="$guard_bin:$PATH" bash -c 'source "$1"; shift; ssh_config_editor_safety_guard "$@"' _ "$SCRIPT" "$port_candidate" Port 2222 no no yes sshd
    assert_false "port change requires explicit provider-firewall confirmation even with UFW rule" env SSH_TEST_SOCKET_ACTIVE=no SSH_TEST_UFW_ACTIVE=yes SSH_TEST_UFW_RULE=2222/tcp PATH="$guard_bin:$PATH" bash -c 'source "$1"; shift; ssh_config_editor_safety_guard "$@"' _ "$SCRIPT" "$port_candidate" Port 2222 no no no sshd
    assert_true "port change allowed when active UFW allows target TCP port and provider firewall is confirmed" env SSH_TEST_SOCKET_ACTIVE=no SSH_TEST_UFW_ACTIVE=yes SSH_TEST_UFW_RULE=2222/tcp PATH="$guard_bin:$PATH" bash -c 'source "$1"; shift; ssh_config_editor_safety_guard "$@"' _ "$SCRIPT" "$port_candidate" Port 2222 no no yes sshd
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

    # Post-apply validation failure: restore the verified original file without reloading.
    finalize_root="$openssh_root/finalize-recovery"
    mkdir -p "$finalize_root"
    finalize_invalid="$finalize_root/postapply-invalid.conf"
    finalize_invalid_backup="$finalize_root/postapply-invalid.backup"
    cp -a -- "$openssh_root/valid.conf" "$finalize_invalid"
    cp -a -- "$finalize_invalid" "$finalize_invalid_backup"
    printf 'DefinitelyNotAnSSHDirective yes\n' >> "$finalize_invalid"
    finalize_invalid_applied=$(_ssh_config_file_fingerprint "$finalize_invalid")
    assert_false "post-apply validation failure reports recovered state" ssh_config_editor_finalize_apply "$finalize_invalid" "$finalize_invalid_backup" "$(command -v sshd)" "$finalize_invalid_applied"
    assert_true "post-apply validation failure restores original bytes" cmp -s "$finalize_invalid" "$finalize_invalid_backup"
    assert_true "post-apply validation failure retains backup" test -f "$finalize_invalid_backup"
    assert_true "restored config passes real sshd validation" ssh_config_validate_openssh_candidate "$finalize_invalid" "$(command -v sshd)"


    # End-to-end global SSH Editor path: MaxAuthTries=4 must be in the committed file
    # and confirmed by sshd -T before the apply transaction may report success.
    maxauth_config="$finalize_root/maxauthtries.conf"
    maxauth_backup_expected="$finalize_root/maxauthtries-original.conf"
    cp -a -- "$openssh_root/valid.conf" "$maxauth_config"
    printf '#MaxAuthTries 6
' >> "$maxauth_config"
    cp -a -- "$maxauth_config" "$maxauth_backup_expected"
    maxauth_bin="$finalize_root/maxauth-bin"
    mkdir -p "$maxauth_bin"
    cat > "$maxauth_bin/systemctl" <<'MAXAUTH_SYSTEMCTL'
#!/usr/bin/env bash
case "$1" in
    show)
        if [[ "${3:-}" == NeedDaemonReload ]]; then printf 'no\n'; else printf 'loaded\n'; fi
        ;;
    reload|try-reload-or-restart|daemon-reload) exit 0 ;;
    *) exit 1 ;;
esac
MAXAUTH_SYSTEMCTL
    chmod 700 "$maxauth_bin/systemctl"
    SSH_EDITOR_CONFIG_PATH="$maxauth_config"
    SSH_EDITOR_TREE_FINGERPRINT=$(_ssh_config_tree_fingerprint "$maxauth_config")
    SSH_EDITOR_PENDING_DIRECTIVE=MaxAuthTries
    SSH_EDITOR_PENDING_VALUE=4
    SSH_EDITOR_KEY_CONFIRMED=no
    SSH_EDITOR_ADMIN_CONFIRMED=no
    SSH_EDITOR_FIREWALL_CONFIRMED=no
    SSH_EDITOR_SSHD_BIN="$(command -v sshd)"
    SSH_EDITOR_ADMIN_USER=""
    SSH_EDITOR_APPLY_SOCKET_MODE=inactive
    maxauth_before=$(_ssh_config_file_fingerprint "$maxauth_config")
    maxauth_saved_path="$PATH"
    PATH="$maxauth_bin:$PATH"
    export PATH
    assert_true "MaxAuthTries=4 transaction applies successfully" \
        ssh_config_editor_apply_transaction "$maxauth_config" MaxAuthTries 4 ssh_config_editor_pending_validator "$maxauth_before" ssh_config_editor_stage_in_place MaxAuthTries 4 "$maxauth_config" "$maxauth_config" "$SSH_EDITOR_TREE_FINGERPRINT"
    assert_contains "MaxAuthTries=4 replaces the commented default in place" "MaxAuthTries 4" "$maxauth_config"
    assert_not_contains "old commented MaxAuthTries default is removed" "#MaxAuthTries 6" "$maxauth_config"
    assert_not_contains "MaxAuthTries edit does not create a managed block" "Managed by VPS security configuration script: SSH editor" "$maxauth_config"
    assert_true "sshd -T confirms effective MaxAuthTries=4" ssh_config_validate_openssh_setting "$maxauth_config" MaxAuthTries 4 "$(command -v sshd)"
    assert_true "MaxAuthTries transaction keeps original backup in central dir" test -n "$SSH_CONFIG_LAST_BACKUP" -a -f "$SSH_CONFIG_LAST_BACKUP"
    assert_true "MaxAuthTries backup is outside /etc/ssh config directory" test "$(dirname "$SSH_CONFIG_LAST_BACKUP")" = "$SSH_BACKUP_DIR"

    # A mismatch between the committed file and requested effective value must roll back.
    maxauth_mismatch="$finalize_root/maxauthtries-mismatch.conf"
    maxauth_mismatch_backup="$finalize_root/maxauthtries-mismatch.backup"
    cp -a -- "$openssh_root/valid.conf" "$maxauth_mismatch"
    cp -a -- "$maxauth_mismatch" "$maxauth_mismatch_backup"
    maxauth_mismatch_applied=$(_ssh_config_file_fingerprint "$maxauth_mismatch")
    assert_status 1 "effective-value mismatch is reported as an apply failure" \
        ssh_config_editor_finalize_apply "$maxauth_mismatch" "$maxauth_mismatch_backup" "$(command -v sshd)" "$maxauth_mismatch_applied" MaxAuthTries 4
    assert_true "effective-value mismatch restores exact original file" cmp -s "$maxauth_mismatch" "$maxauth_mismatch_backup"
    PATH="$maxauth_saved_path"
    export PATH

    # Reload failure: first reload fails, rollback restores the original file, second reload succeeds.
    finalize_reload="$finalize_root/reload-failure.conf"
    finalize_reload_backup="$finalize_root/reload-failure.backup"
    cp -a -- "$openssh_root/valid.conf" "$finalize_reload_backup"
    cp -a -- "$openssh_root/valid.conf" "$finalize_reload"
    sed -i 's/^PasswordAuthentication yes$/PasswordAuthentication no/' "$finalize_reload"
    finalize_bin="$finalize_root/bin"
    mkdir -p "$finalize_bin"
    finalize_reload_count="$finalize_root/reload-count"
    cat > "$finalize_bin/systemctl" <<'FINALIZE_SYSTEMCTL'
#!/usr/bin/env bash
case "$1" in
    show)
        printf 'loaded\n'
        ;;
    reload)
        count=0
        [[ ! -f "$SSH_FINALIZE_RELOAD_COUNT" ]] || read -r count < "$SSH_FINALIZE_RELOAD_COUNT"
        ((count+=1))
        printf '%s\n' "$count" > "$SSH_FINALIZE_RELOAD_COUNT"
        [[ "$count" -ne 1 ]]
        ;;
    *)
        exit 1
        ;;
esac
FINALIZE_SYSTEMCTL
    chmod 700 "$finalize_bin/systemctl"
    finalize_reload_applied=$(_ssh_config_file_fingerprint "$finalize_reload")
    SSH_FINALIZE_RELOAD_COUNT="$finalize_reload_count" PATH="$finalize_bin:$PATH" \
        assert_false "reload failure with successful rollback is reported" \
        ssh_config_editor_finalize_apply "$finalize_reload" "$finalize_reload_backup" "$(command -v sshd)" "$finalize_reload_applied"
    assert_true "reload failure restores original bytes" cmp -s "$finalize_reload" "$finalize_reload_backup"
    assert_true "reload failure retains recovery backup" test -f "$finalize_reload_backup"
    assert_true "restored file is valid after reload failure" ssh_config_validate_openssh_candidate "$finalize_reload" "$(command -v sshd)"
    assert_true "restored service reload is retried" test "$(<"$finalize_reload_count")" -eq 2

    # Rollback failure: an invalid recovery backup must never overwrite the applied file.
    finalize_rollback_fail="$finalize_root/rollback-failure.conf"
    finalize_bad_backup="$finalize_root/rollback-failure.bad-backup"
    cp -a -- "$openssh_root/valid.conf" "$finalize_rollback_fail"
    sed -i 's/^PasswordAuthentication yes$/PasswordAuthentication no/' "$finalize_rollback_fail"
    cp -a -- "$openssh_root/valid.conf" "$finalize_bad_backup"
    printf 'DefinitelyNotAnSSHDirective yes\n' >> "$finalize_bad_backup"
    finalize_fail_bin="$finalize_root/fail-bin"
    mkdir -p "$finalize_fail_bin"
    cat > "$finalize_fail_bin/systemctl" <<'FINALIZE_SYSTEMCTL_FAIL'
#!/usr/bin/env bash
case "$1" in
    show) printf 'loaded\n' ;;
    reload) exit 1 ;;
    *) exit 1 ;;
esac
FINALIZE_SYSTEMCTL_FAIL
    chmod 700 "$finalize_fail_bin/systemctl"
    finalize_applied_before=$(sha256sum "$finalize_rollback_fail")
    finalize_rollback_applied=$(_ssh_config_file_fingerprint "$finalize_rollback_fail")
    FINALIZE_SYSTEMCTL_FAIL=yes PATH="$finalize_fail_bin:$PATH" \
        assert_status 2 "invalid backup causes manual-intervention status" \
        ssh_config_editor_finalize_apply "$finalize_rollback_fail" "$finalize_bad_backup" "$(command -v sshd)" "$finalize_rollback_applied"
    assert_true "failed rollback does not overwrite applied config" test "$(sha256sum "$finalize_rollback_fail")" = "$finalize_applied_before"
    assert_true "failed rollback preserves recovery backup" test -f "$finalize_bad_backup"
    assert_true "failed rollback leaves applied config syntactically valid" ssh_config_validate_openssh_candidate "$finalize_rollback_fail" "$(command -v sshd)"

    # File rollback may succeed even when reloading the restored service fails again.
    finalize_second_reload="$finalize_root/second-reload-failure.conf"
    finalize_second_backup="$finalize_root/second-reload-failure.backup"
    cp -a -- "$openssh_root/valid.conf" "$finalize_second_backup"
    cp -a -- "$openssh_root/valid.conf" "$finalize_second_reload"
    sed -i 's/^PasswordAuthentication yes$/PasswordAuthentication no/' "$finalize_second_reload"
    finalize_second_applied=$(_ssh_config_file_fingerprint "$finalize_second_reload")
    PATH="$finalize_fail_bin:$PATH" assert_status 2 "second reload failure requests manual service inspection" \
        ssh_config_editor_finalize_apply "$finalize_second_reload" "$finalize_second_backup" "$(command -v sshd)" "$finalize_second_applied"
    assert_true "second reload failure still restores original file" cmp -s "$finalize_second_reload" "$finalize_second_backup"
    assert_true "second reload failure retains backup" test -f "$finalize_second_backup"
 
    # An administrator changes the file after our atomic commit but before finalization.
    finalize_concurrent="$finalize_root/concurrent-after-commit.conf"
    finalize_concurrent_backup="$finalize_root/concurrent-after-commit.backup"
    cp -a -- "$openssh_root/valid.conf" "$finalize_concurrent_backup"
    cp -a -- "$openssh_root/valid.conf" "$finalize_concurrent"
    sed -i 's/^PasswordAuthentication yes$/PasswordAuthentication no/' "$finalize_concurrent"
    finalize_concurrent_applied=$(_ssh_config_file_fingerprint "$finalize_concurrent")
    printf '# administrator change after commit\n' >> "$finalize_concurrent"
    finalize_concurrent_before=$(sha256sum "$finalize_concurrent")
    assert_status 3 "post-commit external edit blocks automatic rollback" \
        ssh_config_editor_finalize_apply "$finalize_concurrent" "$finalize_concurrent_backup" "$(command -v sshd)" "$finalize_concurrent_applied"
    assert_true "post-commit external edit remains untouched" test "$(sha256sum "$finalize_concurrent")" = "$finalize_concurrent_before"
    assert_true "post-commit external edit backup is retained" test -f "$finalize_concurrent_backup"
    assert_contains "post-commit external edit marker remains" "# administrator change after commit" "$finalize_concurrent"

    # A non-cooperating writer edits the config while systemctl state is queried.
    finalize_during_probe="$finalize_root/concurrent-during-probe.conf"
    finalize_probe_backup="$finalize_root/concurrent-during-probe.backup"
    cp -a -- "$openssh_root/valid.conf" "$finalize_probe_backup"
    cp -a -- "$openssh_root/valid.conf" "$finalize_during_probe"
    sed -i 's/^PasswordAuthentication yes$/PasswordAuthentication no/' "$finalize_during_probe"
    finalize_probe_applied=$(_ssh_config_file_fingerprint "$finalize_during_probe")
    finalize_probe_bin="$finalize_root/probe-bin"
    mkdir -p "$finalize_probe_bin"
    cat > "$finalize_probe_bin/systemctl" <<'FINALIZE_PROBE_SYSTEMCTL'
#!/usr/bin/env bash
case "$1" in
    show)
        printf '# administrator edit during service probe\n' >> "$SSH_FINALIZE_MUTATE_FILE"
        printf 'loaded\n'
        ;;
    reload)
        : > "$SSH_FINALIZE_RELOAD_MARKER"
        exit 0
        ;;
    *) exit 1 ;;
esac
FINALIZE_PROBE_SYSTEMCTL
    chmod 700 "$finalize_probe_bin/systemctl"
    finalize_probe_reload_marker="$finalize_root/probe-reload-called"
    SSH_FINALIZE_MUTATE_FILE="$finalize_during_probe" SSH_FINALIZE_RELOAD_MARKER="$finalize_probe_reload_marker" \
        PATH="$finalize_probe_bin:$PATH" \
        assert_status 3 "edit during service probe aborts finalization" \
        ssh_config_editor_finalize_apply "$finalize_during_probe" "$finalize_probe_backup" "$(command -v sshd)" "$finalize_probe_applied"
    assert_contains "service-probe external edit is preserved" "# administrator edit during service probe" "$finalize_during_probe"
    assert_true "reload is not called after probe detects changed file" test ! -e "$finalize_probe_reload_marker"
    assert_true "service-probe backup remains available" test -f "$finalize_probe_backup"

    # A writer edits the file during a failed reload; rollback must detect the new version and stop.
    finalize_during_reload="$finalize_root/concurrent-during-reload.conf"
    finalize_reload_race_backup="$finalize_root/concurrent-during-reload.backup"
    cp -a -- "$openssh_root/valid.conf" "$finalize_reload_race_backup"
    cp -a -- "$openssh_root/valid.conf" "$finalize_during_reload"
    sed -i 's/^PasswordAuthentication yes$/PasswordAuthentication no/' "$finalize_during_reload"
    finalize_reload_race_applied=$(_ssh_config_file_fingerprint "$finalize_during_reload")
    finalize_reload_race_bin="$finalize_root/reload-race-bin"
    mkdir -p "$finalize_reload_race_bin"
    cat > "$finalize_reload_race_bin/systemctl" <<'FINALIZE_RELOAD_RACE_SYSTEMCTL'
#!/usr/bin/env bash
case "$1" in
    show) printf 'loaded\n' ;;
    reload)
        printf '# administrator edit during reload\n' >> "$SSH_FINALIZE_MUTATE_FILE"
        exit 1
        ;;
    *) exit 1 ;;
esac
FINALIZE_RELOAD_RACE_SYSTEMCTL
    chmod 700 "$finalize_reload_race_bin/systemctl"
    finalize_reload_race_before="$finalize_root/reload-race-before"
    cp -a -- "$finalize_during_reload" "$finalize_reload_race_before"
    SSH_FINALIZE_MUTATE_FILE="$finalize_during_reload" PATH="$finalize_reload_race_bin:$PATH" \
        assert_status 3 "edit during failed reload prevents stale rollback" \
        ssh_config_editor_finalize_apply "$finalize_during_reload" "$finalize_reload_race_backup" "$(command -v sshd)" "$finalize_reload_race_applied"
    assert_contains "edit made during reload is preserved" "# administrator edit during reload" "$finalize_during_reload"
    assert_not_contains "stale backup content was not restored" "PasswordAuthentication yes" "$finalize_during_reload"
    assert_true "reload-race recovery backup is retained" test -f "$finalize_reload_race_backup"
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

# Continuous commit-to-finalize lock and recovery-path tests.
continuous_root="$openssh_root/continuous-lock"
mkdir -p "$continuous_root"
continuous_config="$continuous_root/sshd_config"
cp -a -- "$openssh_root/valid.conf" "$continuous_config"
validator_continuous_apply() {
    ssh_config_validate_openssh_candidate "$1" "$(command -v sshd)" &&
        grep -q "^PasswordAuthentication no$" "$1"
}
SSH_CONFIG_TRANSACTION_LOCK_FD=""
SSH_CONFIG_TRANSACTION_LOCK_CONFIG=""
assert_true "transaction commits and retains lock for finalization" \
    ssh_config_editor_transaction "$continuous_config" PasswordAuthentication no \
    validator_continuous_apply "" ssh_config_editor_stage yes
continuous_backup="$SSH_CONFIG_LAST_BACKUP"
assert_true "continuous transaction exposes retained lock descriptor" test -n "$SSH_CONFIG_TRANSACTION_LOCK_FD"
assert_false "second cooperating writer cannot acquire lock before finalization" \
    flock -n "$continuous_config.lock" true

continuous_bin="$continuous_root/bin"
mkdir -p "$continuous_bin"
cat > "$continuous_bin/systemctl" <<'CONTINUOUS_SYSTEMCTL'
#!/usr/bin/env bash
case "$1" in
    show) printf 'loaded\n' ;;
    reload) exit 0 ;;
    *) exit 1 ;;
esac
CONTINUOUS_SYSTEMCTL
chmod 700 "$continuous_bin/systemctl"
PATH="$continuous_bin:$PATH" assert_true "finalization completes while reusing retained lock" \
    ssh_config_editor_finalize_apply "$continuous_config" "$continuous_backup" "$(command -v sshd)" "$SSH_CONFIG_LAST_APPLIED_FINGERPRINT"
assert_true "finalization clears retained lock state" test -z "$SSH_CONFIG_TRANSACTION_LOCK_FD" -a -z "$SSH_CONFIG_TRANSACTION_LOCK_CONFIG"
assert_true "finalization releases lock for next cooperating writer" flock -n "$continuous_config.lock" true
assert_true "finalized config has requested value" grep -q "^PasswordAuthentication no$" "$continuous_config"

# Missing applied fingerprint must fail closed and release the retained lock.
missing_fp_config="$continuous_root/missing-fingerprint.conf"
cp -a -- "$openssh_root/valid.conf" "$missing_fp_config"
assert_true "transaction retains lock before missing-fingerprint test" \
    ssh_config_editor_transaction "$missing_fp_config" PasswordAuthentication no \
    validator_continuous_apply "" ssh_config_editor_stage yes
missing_fp_backup="$SSH_CONFIG_LAST_BACKUP"
SSH_CONFIG_LAST_APPLIED_FINGERPRINT=""
assert_status 2 "finalizer rejects missing applied fingerprint" \
    ssh_config_editor_finalize_apply "$missing_fp_config" "$missing_fp_backup" "$(command -v sshd)" ""
assert_true "missing-fingerprint failure clears retained lock state" test -z "$SSH_CONFIG_TRANSACTION_LOCK_FD" -a -z "$SSH_CONFIG_TRANSACTION_LOCK_CONFIG"
assert_true "missing-fingerprint failure releases lock" flock -n "$missing_fp_config.lock" true
assert_true "missing-fingerprint failure preserves backup" test -f "$missing_fp_backup"

# A writer that ignores flock can still edit the file: detection must preserve it.
noncooperative_config="$continuous_root/noncooperative-writer.conf"
cp -a -- "$openssh_root/valid.conf" "$noncooperative_config"
assert_true "transaction commits while retaining lock for noncooperating-writer test" \
    ssh_config_editor_transaction "$noncooperative_config" PasswordAuthentication no \
    validator_continuous_apply "" ssh_config_editor_stage yes
noncooperative_backup="$SSH_CONFIG_LAST_BACKUP"
noncooperative_applied="$SSH_CONFIG_LAST_APPLIED_FINGERPRINT"
printf "# non-cooperating administrator edit\n" >> "$noncooperative_config"
noncooperative_before=$(sha256sum "$noncooperative_config")
assert_status 3 "finalizer detects non-cooperating writer despite held flock" \
    ssh_config_editor_finalize_apply "$noncooperative_config" "$noncooperative_backup" "$(command -v sshd)" "$noncooperative_applied"
assert_true "non-cooperating writer edit is preserved" test "$(sha256sum "$noncooperative_config")" = "$noncooperative_before"
assert_true "non-cooperating writer backup is preserved" test -f "$noncooperative_backup"
assert_true "non-cooperating writer path releases retained lock" flock -n "$noncooperative_config.lock" true


# Final-audit tests: lockfile anti-symlink protection and shared preflight.
lock_audit_config="$openssh_root/lock-audit.conf"
cp -a -- "$openssh_root/valid.conf" "$lock_audit_config"
assert_true "lockfile helper creates a secure lock file" _ssh_config_editor_prepare_lockfile "$lock_audit_config"
assert_true "lockfile is mode 600 after preparation" test "$(stat -c '%a' "$lock_audit_config.lock")" = 600
lock_sentinel="$TEST_ROOT/lock-sentinel"
printf 'do-not-overwrite\n' > "$lock_sentinel"
rm -f -- "$lock_audit_config.lock"
ln -s "$lock_sentinel" "$lock_audit_config.lock"
assert_false "lockfile helper rejects symlink lock path" _ssh_config_editor_prepare_lockfile "$lock_audit_config"
assert_true "symlink lock target remains unchanged" grep -qx 'do-not-overwrite' "$lock_sentinel"
assert_false "transaction rejects symlink lock path" ssh_config_editor_transaction "$lock_audit_config" PasswordAuthentication no validator_accept
assert_true "transaction does not truncate symlink lock target" grep -qx 'do-not-overwrite' "$lock_sentinel"
rm -f -- "$lock_audit_config.lock"

assert_true "shared preflight accepts valid config with inactive socket" \
    ssh_config_editor_preflight "$openssh_root/valid.conf" "$openssh_root/not-present-dropins" "$guard_bin/sshd" "$guard_bin/systemctl"
assert_true "shared preflight accepts absent ssh.socket unit" \
    env SSH_TEST_SOCKET_LOAD_STATE=not-found bash -c 'source "$1"; ssh_config_editor_preflight "$2" "$3" "$4" "$5"' _ "$SCRIPT" "$openssh_root/valid.conf" "$openssh_root/not-present-dropins" "$guard_bin/sshd" "$guard_bin/systemctl"
assert_false "shared preflight rejects unknown ssh.socket LoadState" \
    env SSH_TEST_SOCKET_LOAD_STATE=unknown bash -c 'source "$1"; ssh_config_editor_preflight "$2" "$3" "$4" "$5"' _ "$SCRIPT" "$openssh_root/valid.conf" "$openssh_root/not-present-dropins" "$guard_bin/sshd" "$guard_bin/systemctl"
assert_true "shared preflight accepts active listening ssh.socket with inactive service" \
    env SSH_TEST_SOCKET_STATE=active SSH_TEST_SSH_SERVICE_STATE=inactive PATH="$guard_bin:$PATH" bash -c 'source "$1"; ssh_config_editor_preflight "$2" "$3" "$4" "$5" && [[ "$SSH_EDITOR_SOCKET_MODE" == active && "$SSH_EDITOR_SOCKET_SERVICE_STATE" == inactive ]]' _ "$SCRIPT" "$openssh_root/valid.conf" "$openssh_root/not-present-dropins" "$guard_bin/sshd" "$guard_bin/systemctl"
assert_true "shared preflight accepts active listening ssh.socket with active service" \
    env SSH_TEST_SOCKET_STATE=active SSH_TEST_SSH_SERVICE_STATE=active PATH="$guard_bin:$PATH" bash -c 'source "$1"; ssh_config_editor_preflight "$2" "$3" "$4" "$5" && [[ "$SSH_EDITOR_SOCKET_MODE" == active && "$SSH_EDITOR_SOCKET_SERVICE_STATE" == active ]]' _ "$SCRIPT" "$openssh_root/valid.conf" "$openssh_root/not-present-dropins" "$guard_bin/sshd" "$guard_bin/systemctl"
assert_false "shared preflight rejects active ssh.socket without ssh.service" \
    env SSH_TEST_SOCKET_STATE=active SSH_TEST_SSH_SERVICE_LOAD_STATE=not-found PATH="$guard_bin:$PATH" bash -c 'source "$1"; ssh_config_editor_preflight "$2" "$3" "$4" "$5"' _ "$SCRIPT" "$openssh_root/valid.conf" "$openssh_root/not-present-dropins" "$guard_bin/sshd" "$guard_bin/systemctl"
assert_true "shared preflight accepts active socket with running substate and valid Listen property" \
    env SSH_TEST_SOCKET_STATE=active SSH_TEST_SOCKET_SUBSTATE=running PATH="$guard_bin:$PATH" bash -c 'source "$1"; ssh_config_editor_preflight "$2" "$3" "$4" "$5" && [[ "$SSH_EDITOR_SOCKET_MODE" == active ]]' _ "$SCRIPT" "$openssh_root/valid.conf" "$openssh_root/not-present-dropins" "$guard_bin/sshd" "$guard_bin/systemctl"
assert_false "shared preflight rejects active socket without Listen property and valid substate" \
    env SSH_TEST_SOCKET_STATE=active SSH_TEST_SOCKET_SUBSTATE=failed SSH_TEST_SOCKET_LISTEN=__empty__ PATH="$guard_bin:$PATH" bash -c 'source "$1"; ssh_config_editor_preflight "$2" "$3" "$4" "$5"' _ "$SCRIPT" "$openssh_root/valid.conf" "$openssh_root/not-present-dropins" "$guard_bin/sshd" "$guard_bin/systemctl"
assert_contains "socket preflight reports failed SubState" "SubState=failed" <(env SSH_TEST_SOCKET_STATE=active SSH_TEST_SOCKET_SUBSTATE=failed SSH_TEST_SOCKET_LISTEN=__empty__ PATH="$guard_bin:$PATH" bash -c 'source "$1"; ssh_config_editor_preflight "$2" "$3" "$4" "$5" || true; printf "%s\\n" "$SSH_EDITOR_SOCKET_DIAGNOSTIC"' _ "$SCRIPT" "$openssh_root/valid.conf" "$openssh_root/not-present-dropins" "$guard_bin/sshd" "$guard_bin/systemctl")
assert_false "shared preflight blocks unknown ssh.socket state" \
    env SSH_TEST_SOCKET_STATE=unknown bash -c 'source "$1"; ssh_config_editor_preflight "$2" "$3" "$4" "$5"' _ "$SCRIPT" "$openssh_root/valid.conf" "$openssh_root/not-present-dropins" "$guard_bin/sshd" "$guard_bin/systemctl"
assert_false "shared preflight blocks unreadable ssh.socket state" \
    env SSH_TEST_SYSTEMCTL_ERROR=yes bash -c 'source "$1"; ssh_config_editor_preflight "$2" "$3" "$4" "$5"' _ "$SCRIPT" "$openssh_root/valid.conf" "$openssh_root/not-present-dropins" "$guard_bin/sshd" "$guard_bin/systemctl"

assert_true "shared preflight accepts active ssh.socket with systemd Listen data" \
    env SSH_TEST_SOCKET_STATE=active SSH_TEST_SOCKET_SUBSTATE=unknown PATH="$guard_bin:$PATH" bash -c 'source "$1"; ssh_config_editor_preflight "$2" "$3" "$4" "$5" && [[ "$SSH_EDITOR_SOCKET_MODE" == active ]]' _ "$SCRIPT" "$openssh_root/valid.conf" "$openssh_root/not-present-dropins" "$guard_bin/sshd" "$guard_bin/systemctl"
assert_true "shared preflight restores service-only mode after inactive socket" \
    env SSH_TEST_SOCKET_STATE=inactive PATH="$guard_bin:$PATH" bash -c 'source "$1"; ssh_config_editor_preflight "$2" "$3" "$4" "$5" && [[ "$SSH_EDITOR_SOCKET_MODE" == inactive ]]' _ "$SCRIPT" "$openssh_root/valid.conf" "$openssh_root/not-present-dropins" "$guard_bin/sshd" "$guard_bin/systemctl"

assert_false "shared preflight rejects invalid SSH config" \
    ssh_config_editor_preflight "$openssh_root/invalid.conf" "$openssh_root/not-present-dropins" "$guard_bin/sshd" "$guard_bin/systemctl"

# Ubuntu 24.04 socket activation may leave /run/sshd absent until ssh.service starts.
runtime_root_test="$TEST_ROOT/runtime-root"
mkdir -m 700 "$runtime_root_test"
assert_true "runtime helper creates missing sshd runtime directory" ssh_config_editor_ensure_runtime_dir "$runtime_root_test"
assert_true "created sshd runtime directory has mode 755" test "$(stat -c '%a' "$runtime_root_test/sshd")" = 755
assert_true "created sshd runtime directory has current owner" test "$(stat -c '%u' "$runtime_root_test/sshd")" = "$EUID"
assert_true "runtime helper is idempotent" ssh_config_editor_ensure_runtime_dir "$runtime_root_test"
runtime_link_root="$TEST_ROOT/runtime-link-root"
mkdir -m 700 "$runtime_link_root"
runtime_link_target="$TEST_ROOT/runtime-link-target"
mkdir -m 700 "$runtime_link_target"
ln -s "$runtime_link_target" "$runtime_link_root/sshd"
assert_false "runtime helper rejects sshd runtime symlink" ssh_config_editor_ensure_runtime_dir "$runtime_link_root"

runtime_preflight_root="$TEST_ROOT/runtime-preflight-root"
mkdir -m 700 "$runtime_preflight_root"
SSH_TEST_RUNTIME_REQUIRED=yes SSH_TEST_RUNTIME_ROOT="$runtime_preflight_root" \
    PATH="$guard_bin:$PATH" \
    assert_true "shared preflight repairs only missing OpenSSH runtime directory" \
    ssh_config_editor_preflight "$openssh_root/valid.conf" "$openssh_root/not-present-dropins" "$guard_bin/sshd" "$guard_bin/systemctl" "$runtime_preflight_root"
assert_true "preflight runtime directory created with expected mode" test "$(stat -c '%a' "$runtime_preflight_root/sshd")" = 755
assert_true "preflight records runtime directory creation" test "$SSH_EDITOR_RUNTIME_DIR_CREATED" = yes

# An unrelated sshd -t failure must not create /run/sshd.
runtime_invalid_root="$TEST_ROOT/runtime-invalid-root"
mkdir -m 700 "$runtime_invalid_root"
if SSH_TEST_RUNTIME_REQUIRED=no SSH_TEST_RUNTIME_ROOT="$runtime_invalid_root" \
    PATH="$guard_bin:$PATH" \
    ssh_config_editor_preflight "$openssh_root/invalid.conf" "$openssh_root/not-present-dropins" "$guard_bin/sshd" "$guard_bin/systemctl" "$runtime_invalid_root"; then
    printf 'FAIL: unrelated sshd validation error remains blocked\\n'; ((fail+=1))
else
    printf 'PASS: unrelated sshd validation error remains blocked\\n'; ((pass+=1))
fi
assert_true "unrelated validation failure does not create runtime directory" test ! -e "$runtime_invalid_root/sshd"


# Socket mode must use a non-starting reload operation; regular service mode keeps reload.
reload_mode_bin="$TEST_ROOT/reload-mode-bin"
mkdir -p "$reload_mode_bin"
cat > "$reload_mode_bin/systemctl" <<'RELOAD_MODE_SYSTEMCTL'
#!/usr/bin/env bash
if [[ "$1" == show ]]; then
    if [[ "${3:-}" == NeedDaemonReload ]]; then
        case "${5:-}" in
            ssh.socket) printf '%s\n' "${SSH_TEST_SOCKET_NEED_DAEMON_RELOAD:-no}" ;;
            *) printf '%s\n' "${SSH_TEST_NEED_DAEMON_RELOAD:-no}" ;;
        esac
    else
        printf 'loaded\n'
    fi
    exit 0
fi
printf '%s %s\n' "$1" "${2:-}" >> "$SSH_RELOAD_MODE_LOG"
exit 0
RELOAD_MODE_SYSTEMCTL
chmod 700 "$reload_mode_bin/systemctl"
reload_mode_log="$TEST_ROOT/reload-mode.log"
SSH_RELOAD_MODE_LOG="$reload_mode_log" ssh_config_editor_reload_service ssh active "$reload_mode_bin/systemctl"
assert_contains "socket activation uses try-reload-or-restart" "try-reload-or-restart ssh" "$reload_mode_log"
: > "$reload_mode_log"
SSH_RELOAD_MODE_LOG="$reload_mode_log" ssh_config_editor_reload_service ssh inactive "$reload_mode_bin/systemctl"
assert_contains "service-only mode uses reload" "reload ssh" "$reload_mode_log"
: > "$reload_mode_log"
SSH_TEST_NEED_DAEMON_RELOAD=yes SSH_RELOAD_MODE_LOG="$reload_mode_log" ssh_config_editor_reload_service ssh active "$reload_mode_bin/systemctl"
assert_contains "daemon-reload runs when systemd reports stale unit metadata" "daemon-reload " "$reload_mode_log"
assert_contains "socket service reload follows daemon-reload" "try-reload-or-restart ssh" "$reload_mode_log"
: > "$reload_mode_log"
SSH_TEST_SOCKET_NEED_DAEMON_RELOAD=yes SSH_RELOAD_MODE_LOG="$reload_mode_log" ssh_config_editor_reload_service ssh active "$reload_mode_bin/systemctl"
assert_contains "socket daemon-reload runs when its generated unit is stale" "daemon-reload " "$reload_mode_log"
assert_contains "socket action runs after socket daemon-reload" "try-reload-or-restart ssh" "$reload_mode_log"

# Socket-mode Port changes: require the packaged generator and KillMode=process.
socket_port_test_root="$TEST_ROOT/socket-port"
mkdir -p "$socket_port_test_root/bin"
socket_generator_test="$socket_port_test_root/sshd-socket-generator"
: > "$socket_generator_test"
chmod 700 "$socket_generator_test"
cat > "$socket_port_test_root/bin/systemctl" <<'SOCKET_PORT_SYSTEMCTL'
#!/usr/bin/env bash
case "$1" in
    show)
        [[ "${3:-}" == KillMode ]] || exit 1
        printf '%s\n' "${SSH_TEST_SOCKET_KILL_MODE:-process}"
        ;;
    daemon-reload|restart)
        printf '%s %s\n' "$1" "${2:-}" >> "$SSH_TEST_SOCKET_LOG"
        ;;
    is-active)
        [[ "${2:-}" == --quiet && "${3:-}" == ssh.socket ]]
        ;;
    *) exit 1 ;;
esac
SOCKET_PORT_SYSTEMCTL
cat > "$socket_port_test_root/bin/ss" <<'SOCKET_PORT_SS'
#!/usr/bin/env bash
printf 'LISTEN 0 128 0.0.0.0:%s 0.0.0.0:*\n' "$SSH_TEST_SOCKET_LISTEN_PORT"
SOCKET_PORT_SS
chmod 700 "$socket_port_test_root/bin/systemctl" "$socket_port_test_root/bin/ss"
socket_port_log="$socket_port_test_root/systemctl.log"
SSH_TEST_SOCKET_KILL_MODE=process assert_true "socket port support accepts Ubuntu generator and KillMode=process" ssh_config_editor_socket_port_supported "$socket_port_test_root/bin/systemctl" ssh "$socket_generator_test"
SSH_TEST_SOCKET_KILL_MODE=control-group assert_false "socket port support rejects KillMode=control-group" ssh_config_editor_socket_port_supported "$socket_port_test_root/bin/systemctl" ssh "$socket_generator_test"
SSH_TEST_SOCKET_KILL_MODE=process SSH_TEST_SOCKET_LOG="$socket_port_log" SSH_TEST_SOCKET_LISTEN_PORT=2224 PATH="$socket_port_test_root/bin:$PATH" assert_true "socket port apply reloads generator, restarts socket and confirms listener" ssh_config_editor_socket_apply_port 2224 ssh "$socket_port_test_root/bin/systemctl" "$socket_generator_test"
assert_contains "socket port apply performs systemd daemon-reload" "daemon-reload" "$socket_port_log"
assert_contains "socket port apply restarts only ssh.socket" "restart ssh.socket" "$socket_port_log"
assert_not_contains "socket port apply does not explicitly restart ssh.service" "restart ssh.service" "$socket_port_log"
# UFW helper tests: active rules, inactive persistent rules, scope, idempotence and failures.
ufw_test_root="$TEST_ROOT/ufw-helper"
mkdir -p "$ufw_test_root/bin"
cat > "$ufw_test_root/bin/ufw" <<'UFW_HELPER_STUB'
#!/usr/bin/env bash
case "$1" in
    status)
        printf 'Status: %s\n' "${SSH_TEST_UFW_STATE:-active}"
        if [[ "${SSH_TEST_UFW_STATE:-active}" == active ]]; then
            rule="${SSH_TEST_UFW_RULE:-}"
            if [[ -z "$rule" && -f "${SSH_TEST_UFW_RULE_FILE:-}" ]]; then
                rule=$(cat "$SSH_TEST_UFW_RULE_FILE")
            fi
            if [[ -n "$rule" ]]; then
                if [[ "${SSH_TEST_UFW_STATUS_FORMAT:-verbose}" == standard ]]; then
                    printf '%s ALLOW %s\n' "$rule" "${SSH_TEST_UFW_SCOPE:-Anywhere}"
                else
                    printf '%s ALLOW IN %s\n' "$rule" "${SSH_TEST_UFW_SCOPE:-Anywhere}"
                fi
            fi
        fi
        ;;
    show)
        [[ "${2:-}" == added ]] || exit 1
        printf 'Added user rules:\n'
        if [[ -n "${SSH_TEST_UFW_RULE:-}" ]]; then printf 'ufw allow %s\n' "$SSH_TEST_UFW_RULE"; fi
        ;;
    allow)
        [[ "$2" == "${SSH_TEST_UFW_EXPECTED_PORT}/tcp" ]] || exit 1
        [[ "${SSH_TEST_UFW_ALLOW_FAIL:-no}" != yes ]] || exit 1
        printf '%s\n' "$2" > "$SSH_TEST_UFW_RULE_FILE"
        printf '%s %s\n' "$1" "$2" >> "$SSH_TEST_UFW_LOG"
        ;;
    *) exit 1 ;;
esac
UFW_HELPER_STUB
chmod 700 "$ufw_test_root/bin/ufw"
ufw_test_log="$ufw_test_root/ufw.log"
ufw_rule_file="$ufw_test_root/allow-rule"
: > "$ufw_rule_file"

SSH_TEST_UFW_STATE=active SSH_TEST_UFW_RULE=2225/tcp SSH_TEST_UFW_SCOPE=Anywhere SSH_TEST_UFW_EXPECTED_PORT=2225 SSH_TEST_UFW_RULE_FILE="$ufw_rule_file" SSH_TEST_UFW_LOG="$ufw_test_log" PATH="$ufw_test_root/bin:$PATH" assert_true "active verbose UFW recognises a global TCP allow rule" ssh_config_editor_ufw_rule_present 2225
SSH_TEST_UFW_STATE=active SSH_TEST_UFW_STATUS_FORMAT=standard SSH_TEST_UFW_RULE=2225/tcp SSH_TEST_UFW_SCOPE=Anywhere SSH_TEST_UFW_EXPECTED_PORT=2225 SSH_TEST_UFW_RULE_FILE="$ufw_rule_file" SSH_TEST_UFW_LOG="$ufw_test_log" PATH="$ufw_test_root/bin:$PATH" assert_true "active standard UFW status recognises ALLOW Anywhere without an IN column" ssh_config_editor_ufw_rule_present 2225
SSH_TEST_UFW_STATE=active SSH_TEST_UFW_RULE=2225/tcp SSH_TEST_UFW_SCOPE=192.0.2.0/24 PATH="$ufw_test_root/bin:$PATH" assert_false "active UFW does not accept a source-restricted rule as global" ssh_config_editor_ufw_rule_present 2225
SSH_TEST_UFW_STATE=active SSH_TEST_UFW_RULE=22/tcp SSH_TEST_UFW_SCOPE=Anywhere PATH="$ufw_test_root/bin:$PATH" assert_false "active UFW does not mistake a different port for the requested rule" ssh_config_editor_ufw_rule_present 2225
SSH_TEST_UFW_STATE=inactive SSH_TEST_UFW_RULE=2226/tcp PATH="$ufw_test_root/bin:$PATH" assert_true "inactive UFW verifies a persistent TCP allow rule with show added" ssh_config_editor_ufw_rule_present 2226
SSH_TEST_UFW_STATE=inactive SSH_TEST_UFW_RULE=2226/tcp PATH="$ufw_test_root/bin:$PATH" assert_false "inactive UFW does not mistake another port for the requested rule" ssh_config_editor_ufw_rule_present 2227
SSH_TEST_UFW_STATE=inactive SSH_TEST_UFW_RULE=2228 PATH="$ufw_test_root/bin:$PATH" assert_true "inactive UFW accepts normalized bare-port TCP allow command" ssh_config_editor_ufw_rule_present 2228
SSH_TEST_UFW_STATE=inactive SSH_TEST_UFW_RULE=2229/udp PATH="$ufw_test_root/bin:$PATH" assert_false "inactive UFW rejects an UDP-only rule for a TCP request" ssh_config_editor_ufw_rule_present 2229
SSH_TEST_UFW_STATE=unknown PATH="$ufw_test_root/bin:$PATH" assert_status 2 "UFW rule probe rejects an unknown firewall state" ssh_config_editor_ufw_rule_present 2225

SSH_TEST_UFW_STATE=active SSH_TEST_UFW_RULE= SSH_TEST_UFW_EXPECTED_PORT=2228 SSH_TEST_UFW_RULE_FILE="$ufw_rule_file" SSH_TEST_UFW_LOG="$ufw_test_log" PATH="$ufw_test_root/bin:$PATH" assert_true "UFW helper creates a new allow rule" ssh_config_editor_ufw_ensure_port 2228
assert_true "new UFW allow rule is marked as script-added" test "$SSH_EDITOR_UFW_RULE_ADDED" = yes
SSH_TEST_UFW_STATE=active SSH_TEST_UFW_RULE=2225/tcp SSH_TEST_UFW_SCOPE=Anywhere SSH_TEST_UFW_EXPECTED_PORT=2225 SSH_TEST_UFW_RULE_FILE="$ufw_rule_file" SSH_TEST_UFW_LOG="$ufw_test_log" PATH="$ufw_test_root/bin:$PATH" assert_true "UFW helper reuses an existing global allow rule" ssh_config_editor_ufw_ensure_port 2225
assert_true "existing UFW rule is marked as pre-existing" test "$SSH_EDITOR_UFW_RULE_EXISTS" = yes
assert_true "UFW helper does not add a duplicate allow command" test "$(grep -c '^allow 2228/tcp$' "$ufw_test_log")" -eq 1
SSH_TEST_UFW_STATE=active SSH_TEST_UFW_RULE= SSH_TEST_UFW_EXPECTED_PORT=2229 SSH_TEST_UFW_RULE_FILE="$ufw_rule_file" SSH_TEST_UFW_LOG="$ufw_test_log" SSH_TEST_UFW_ALLOW_FAIL=yes PATH="$ufw_test_root/bin:$PATH" assert_false "UFW helper reports allow-command failures" ssh_config_editor_ufw_ensure_port 2229
assert_true "failed UFW add remains marked for recovery reporting" test "$SSH_EDITOR_UFW_RULE_ADDED" = yes

ufw_empty_path="$TEST_ROOT/no-ufw-command"
mkdir -p "$ufw_empty_path"
assert_status 2 "UFW helper reports missing ufw binary distinctly" /bin/bash -c 'source "$1"; PATH="$2"; ssh_config_editor_ufw_ensure_port 2230' _ "$SCRIPT" "$ufw_empty_path"
# UTF-8 table regression: Russian labels stay complete and long result text wraps, not truncates.
LANGUAGE=ru
AUDIT_ROWS=("INFO|TCP listening endpoints|198.51.100.1:8080, 198.51.100.2:9090, all monitored TCP endpoints are displayed")
COLUMNS=90 audit_print > "$TEST_ROOT/audit-table.txt"
assert_contains "UTF-8 audit label is not byte-truncated" "TCP-точки прослушивания" "$TEST_ROOT/audit-table.txt"
assert_contains "audit result heading is printed" "РЕЗУЛЬТАТ" "$TEST_ROOT/audit-table.txt"
assert_contains "long audit result wraps without losing trailing text" "displayed" "$TEST_ROOT/audit-table.txt"
assert_not_contains "audit table does not print escaped newline sequences" '\\n' "$TEST_ROOT/audit-table.txt"

# Backups live in a single private directory. Symlink destinations must be refused.
backup_helper_dir="$TEST_ROOT/private-backups"
assert_true "backup helper creates private directory" ssh_config_prepare_backup_dir "$backup_helper_dir"
assert_true "backup helper creates mode-700 directory" test "$(stat -c '%a' "$backup_helper_dir")" = 700
assert_true "backup helper directory owner is current user" test "$(stat -c '%u' "$backup_helper_dir")" = "$EUID"
backup_helper_link="$TEST_ROOT/backup-link"
ln -s "$backup_helper_dir" "$backup_helper_link"
assert_false "backup helper refuses symlink directory" ssh_config_prepare_backup_dir "$backup_helper_link"

timestamp_test_dir="$TEST_ROOT/timestamp-backups"
mkdir -p "$timestamp_test_dir"
chmod 700 "$timestamp_test_dir"
timestamp_stub_dir="$TEST_ROOT/timestamp-date-bin"
mkdir -p "$timestamp_stub_dir"
cat > "$timestamp_stub_dir/date" <<'FIXED_BACKUP_DATE'
#!/usr/bin/env bash
printf '%s\n' '2026-12-21_23-59-59'
FIXED_BACKUP_DATE
chmod 700 "$timestamp_stub_dir/date"
timestamp_saved_path="$PATH"
PATH="$timestamp_stub_dir:$PATH"
timestamp_backup_one=$(ssh_config_reserve_timestamped_path "$timestamp_test_dir" "sshd_config.backup." "")
timestamp_backup_two=$(ssh_config_reserve_timestamped_path "$timestamp_test_dir" "sshd_config.backup." "")
PATH="$timestamp_saved_path"
assert_true "backup filename contains a readable timestamp" test "$(basename "$timestamp_backup_one")" = "sshd_config.backup.2026-12-21_23-59-59"
assert_true "same-second backup collision gets a numeric suffix" test "$(basename "$timestamp_backup_two")" = "sshd_config.backup.2026-12-21_23-59-59-1"
assert_true "timestamped backup path creates a private placeholder" test -f "$timestamp_backup_one" -a "$(stat -c '%a' "$timestamp_backup_one")" = 600



# SSH Editor rows use display-column alignment for both ASCII and UTF-8 labels.
ssh_editor_print_setting "MaxAuthTries" "4" > "$TEST_ROOT/ssh-editor-setting.txt"
assert_contains "SSH editor renderer prints clean value" ": 4" "$TEST_ROOT/ssh-editor-setting.txt"
assert_not_contains "SSH editor renderer does not print diff markers" "@@" "$TEST_ROOT/ssh-editor-setting.txt"

ssh_editor_print_setting "Вход root" "Разрешён" > "$TEST_ROOT/ssh-editor-setting-ru-short.txt"
ssh_editor_print_setting "Максимум попыток входа" "6" > "$TEST_ROOT/ssh-editor-setting-ru-long.txt"
ssh_editor_print_setting "Время на авторизацию" "120 сек." > "$TEST_ROOT/ssh-editor-setting-ru-time.txt"
ssh_editor_print_setting "Порт SSH" "22" > "$TEST_ROOT/ssh-editor-setting-ru-port.txt"
ru_short_col=$(LC_ALL=C.UTF-8 awk '{ print index($0, ":") }' "$TEST_ROOT/ssh-editor-setting-ru-short.txt")
ru_long_col=$(LC_ALL=C.UTF-8 awk '{ print index($0, ":") }' "$TEST_ROOT/ssh-editor-setting-ru-long.txt")
ru_time_col=$(LC_ALL=C.UTF-8 awk '{ print index($0, ":") }' "$TEST_ROOT/ssh-editor-setting-ru-time.txt")
ru_port_col=$(LC_ALL=C.UTF-8 awk '{ print index($0, ":") }' "$TEST_ROOT/ssh-editor-setting-ru-port.txt")
assert_true "Russian SSH setting labels align by display columns" test "$ru_short_col" = "$ru_long_col" -a "$ru_short_col" = "$ru_time_col" -a "$ru_short_col" = "$ru_port_col"
assert_not_contains "legacy byte-based effective settings formatter is removed" "printf '%-34s" "$SCRIPT"

ssh_editor_print_setting "Root login" "Allowed" > "$TEST_ROOT/ssh-editor-setting-en-short.txt"
ssh_editor_print_setting "Maximum authentication attempts" "6" > "$TEST_ROOT/ssh-editor-setting-en-long.txt"
en_short_col=$(LC_ALL=C.UTF-8 awk '{ print index($0, ":") }' "$TEST_ROOT/ssh-editor-setting-en-short.txt")
en_long_col=$(LC_ALL=C.UTF-8 awk '{ print index($0, ":") }' "$TEST_ROOT/ssh-editor-setting-en-long.txt")
assert_true "English SSH setting labels remain aligned" test "$en_short_col" = "$en_long_col"

ssh_editor_prompt_prefix "Выберите параметр" > "$TEST_ROOT/ssh-editor-prompt-short.txt"
ssh_editor_prompt_prefix "Значение (3 / 4 / 5)" > "$TEST_ROOT/ssh-editor-prompt-long.txt"
prompt_short_col=$(LC_ALL=C.UTF-8 awk '{ print index($0, ":") }' "$TEST_ROOT/ssh-editor-prompt-short.txt")
prompt_long_col=$(LC_ALL=C.UTF-8 awk '{ print index($0, ":") }' "$TEST_ROOT/ssh-editor-prompt-long.txt")
assert_true "SSH editor typed values align across different prompts" test "$prompt_short_col" = "$prompt_long_col"
assert_true "SSH editor prompt and setting columns are consistent" test "$prompt_short_col" = "$ru_short_col"


# The two interactive input rows in the main SSH editor intentionally stay compact.
assert_contains "main SSH editor parameter-choice prompt stays left-aligned" \
    'read -r -p "$(ui editor_prompt_choice): "' "$SCRIPT"
assert_contains "main SSH editor value prompt stays left-aligned" \
    'read -r -p "$(ui editor_value_tries): " value' "$SCRIPT"
assert_contains "main SSH editor password prompt stays left-aligned" \
    'read -r -p "$(ui editor_value_yesno): " value' "$SCRIPT"

# Root access policy: prohibit-password also requires a confirmed alternate admin.
root_prohibit_candidate="$openssh_root/root-prohibit.conf"
cp -a -- "$openssh_root/valid.conf" "$root_prohibit_candidate"
printf 'PermitRootLogin prohibit-password\n' >> "$root_prohibit_candidate"
assert_false "prohibit-password requires alternate-admin confirmation" \
    run_ssh_guard "$guard_bin:$PATH" "$root_prohibit_candidate" PermitRootLogin prohibit-password yes no yes sshd nobody
assert_true "prohibit-password allowed after alternate-admin confirmation" \
    run_ssh_guard "$guard_bin:$PATH" "$root_prohibit_candidate" PermitRootLogin prohibit-password yes yes yes sshd nobody


# Include-tree race: mutate a referenced drop-in after candidate validation but before rename.
include_race_root="$openssh_root/include-race"
mkdir -p "$include_race_root"
include_race_config="$include_race_root/sshd_config"
include_race_dropin="$include_race_root/10-hardening.conf"
printf 'HostKey %s\nInclude %s\nPasswordAuthentication yes\n' "$openssh_root/host_ed25519" "$include_race_root/*.conf" > "$include_race_config"
printf "PasswordAuthentication yes\n" > "$include_race_dropin"
SSH_EDITOR_CONFIG_PATH="$include_race_config"
SSH_EDITOR_TREE_FINGERPRINT=$(_ssh_config_tree_fingerprint "$include_race_config")
include_race_before=$(sha256sum "$include_race_config")
validator_mutates_include() {
    printf "MaxAuthTries 4\n" >> "$include_race_dropin"
    ssh_config_validate_openssh_candidate "$1" "$(command -v sshd)"
}
assert_false "transaction aborts when Include tree changes after candidate validation" \
    ssh_config_editor_transaction "$include_race_config" PasswordAuthentication no validator_mutates_include "" ssh_config_editor_stage no "$include_race_config" "$SSH_EDITOR_TREE_FINGERPRINT"
assert_true "Include-tree race leaves main config unchanged" test "$(sha256sum "$include_race_config")" = "$include_race_before"
assert_contains "Include-tree race preserves external drop-in edit" "MaxAuthTries 4" "$include_race_dropin"
assert_false "Include-tree race does not commit a backup" compgen -G "$SSH_BACKUP_DIR/sshd_config.backup.*"

# Include-source edge cases: OpenSSH parse order, duplicate active directives,
# nested commented defaults, nested Match refusal and deep Include-tree races.

# Multiple Include statements are processed in statement order, not by a global
# filename sort. The first active PasswordAuthentication value must win.
include_order_root="$openssh_root/include-order"
mkdir -p "$include_order_root"
include_order_config="$include_order_root/sshd_config"
include_order_first="$include_order_root/20-first.conf"
include_order_second="$include_order_root/10-second.conf"
cat > "$include_order_config" <<INCLUDE_ORDER_ROOT
HostKey $openssh_root/host_ed25519
Include $include_order_first
Include $include_order_second
PasswordAuthentication yes
INCLUDE_ORDER_ROOT
printf 'PasswordAuthentication yes\n' > "$include_order_first"
printf 'PasswordAuthentication yes\n' > "$include_order_second"
assert_true "ordered Include config passes real sshd syntax validation" \
    ssh_config_validate_openssh_candidate "$include_order_config"
include_order_effective=$(sshd -T -f "$include_order_config" 2>"$TEST_ROOT/include-order-errors")
assert_contains "first Include statement controls duplicate directive" \
    "passwordauthentication yes" <(printf '%s\n' "$include_order_effective")
assert_true "resolver follows Include statement order rather than filename sort" \
    ssh_config_editor_resolve_directive_source "$include_order_config" PasswordAuthentication
assert_true "first Include statement is selected as source" \
    test "$SSH_EDITOR_RESOLVED_SOURCE" = "$include_order_first"
include_order_second_before=$(sha256sum "$include_order_second")
assert_true "ordered Include transaction edits the first controlling file" \
    run_dropin_matrix_setting "$include_order_config" PasswordAuthentication no yes
assert_contains "first Include source receives the requested value" \
    "PasswordAuthentication no" "$include_order_first"
assert_true "later duplicate Include file remains byte-for-byte unchanged" \
    test "$(sha256sum "$include_order_second")" = "$include_order_second_before"
include_order_after=$(sshd -T -f "$include_order_config" 2>"$TEST_ROOT/include-order-after-errors")
assert_contains "edited first Include remains the effective source after commit" \
    "passwordauthentication no" <(printf '%s\n' "$include_order_after")

# A wildcard Include is expanded in lexical order. Later occurrences in other
# files do not override the first-value-wins SSH directive.
include_glob_root="$openssh_root/include-glob-order"
mkdir -p "$include_glob_root"
include_glob_config="$include_glob_root/sshd_config"
include_glob_first="$include_glob_root/10-first.conf"
include_glob_second="$include_glob_root/20-second.conf"
cat > "$include_glob_config" <<INCLUDE_GLOB_ROOT
HostKey $openssh_root/host_ed25519
Include $include_glob_root/*.conf
INCLUDE_GLOB_ROOT
printf 'PasswordAuthentication yes\n' > "$include_glob_first"
printf 'PasswordAuthentication no\n' > "$include_glob_second"
assert_true "wildcard duplicate Include config passes sshd syntax validation" \
    ssh_config_validate_openssh_candidate "$include_glob_config"
include_glob_effective=$(sshd -T -f "$include_glob_config" 2>"$TEST_ROOT/include-glob-errors")
assert_contains "lexically first wildcard file controls effective directive" \
    "passwordauthentication yes" <(printf '%s\n' "$include_glob_effective")
assert_true "resolver selects lexically first active directive across files" \
    ssh_config_editor_resolve_directive_source "$include_glob_config" PasswordAuthentication
assert_true "wildcard source is the first file" \
    test "$SSH_EDITOR_RESOLVED_SOURCE" = "$include_glob_first"

# Repeated active directives inside the winning file are ambiguous to the
# editor even though OpenSSH itself accepts the first value.
duplicate_active_root="$openssh_root/duplicate-active"
mkdir -p "$duplicate_active_root"
duplicate_active_config="$duplicate_active_root/sshd_config"
duplicate_active_file="$duplicate_active_root/10-duplicate.conf"
cat > "$duplicate_active_config" <<DUPLICATE_ACTIVE_ROOT
HostKey $openssh_root/host_ed25519
Include $duplicate_active_file
DUPLICATE_ACTIVE_ROOT
printf 'PasswordAuthentication yes\nPasswordAuthentication no\n' > "$duplicate_active_file"
assert_true "same-file duplicate config remains valid for OpenSSH" \
    ssh_config_validate_openssh_candidate "$duplicate_active_config"
assert_false "resolver refuses duplicate active directives in the same source file" \
    ssh_config_editor_resolve_directive_source "$duplicate_active_config" PasswordAuthentication

# Port is additive rather than first-value-wins. Multiple Port declarations
# across Include files are therefore refused rather than editing only one.
duplicate_port_root="$openssh_root/duplicate-port"
mkdir -p "$duplicate_port_root"
duplicate_port_config="$duplicate_port_root/sshd_config"
duplicate_port_first="$duplicate_port_root/10-first.conf"
duplicate_port_second="$duplicate_port_root/20-second.conf"
cat > "$duplicate_port_config" <<DUPLICATE_PORT_ROOT
HostKey $openssh_root/host_ed25519
Include $duplicate_port_root/*.conf
DUPLICATE_PORT_ROOT
printf 'Port 2222\n' > "$duplicate_port_first"
printf 'Port 2223\n' > "$duplicate_port_second"
assert_true "multiple Port directives are syntactically valid for OpenSSH" \
    ssh_config_validate_openssh_candidate "$duplicate_port_config"
assert_false "resolver refuses additive Port directives across Include files" \
    ssh_config_editor_resolve_directive_source "$duplicate_port_config" Port

# A single commented default inside a nested Include is discoverable. More than
# one commented candidate in one file or across nested sources must be refused.
comment_nested_root="$openssh_root/comment-nested"
mkdir -p "$comment_nested_root/top" "$comment_nested_root/nested"
comment_nested_config="$comment_nested_root/sshd_config"
comment_nested_parent="$comment_nested_root/top/00-parent.conf"
comment_nested_file="$comment_nested_root/nested/10-defaults.conf"
cat > "$comment_nested_config" <<COMMENT_NESTED_ROOT
HostKey $openssh_root/host_ed25519
Include $comment_nested_root/top/*.conf
COMMENT_NESTED_ROOT
printf 'Include %s/nested/*.conf\n' "$comment_nested_root" > "$comment_nested_parent"
printf '# MaxAuthTries 6\n' > "$comment_nested_file"
assert_true "unique commented directive in nested Include is resolved" \
    ssh_config_editor_resolve_directive_source "$comment_nested_config" MaxAuthTries
assert_true "nested commented source path is selected" \
    test "$SSH_EDITOR_RESOLVED_SOURCE" = "$comment_nested_file"
assert_true "nested commented source kind is reported" \
    test "$SSH_EDITOR_SOURCE_KIND" = commented
printf '# MaxAuthTries 5\n' >> "$comment_nested_file"
assert_false "multiple commented defaults in one nested file are refused" \
    ssh_config_editor_resolve_directive_source "$comment_nested_config" MaxAuthTries
sed -i '$d' "$comment_nested_file"
printf '# MaxAuthTries 5\n' >> "$comment_nested_parent"
assert_false "multiple commented defaults across nested Include files are refused" \
    ssh_config_editor_resolve_directive_source "$comment_nested_config" MaxAuthTries

# Match blocks nested in Include files remain strictly read-only. The main file
# must not be editable merely because its own text contains no Match keyword.
nested_match_root="$openssh_root/nested-match"
mkdir -p "$nested_match_root/sshd_config.d"
nested_match_config="$nested_match_root/sshd_config"
nested_match_file="$nested_match_root/sshd_config.d/10-match.conf"
cat > "$nested_match_config" <<NESTED_MATCH_ROOT
HostKey $openssh_root/host_ed25519
Include $nested_match_root/sshd_config.d/*.conf
PasswordAuthentication yes
NESTED_MATCH_ROOT
cat > "$nested_match_file" <<'NESTED_MATCH_FILE'
Match User alice
    PasswordAuthentication no
NESTED_MATCH_FILE
assert_true "nested Match config passes real sshd syntax validation" \
    ssh_config_validate_openssh_candidate "$nested_match_config"
nested_match_before=$(sha256sum "$nested_match_file")
assert_false "editor support check rejects Match found in nested Include" \
    ssh_config_editor_supported "$nested_match_config" "$nested_match_root/sshd_config.d"
assert_false "source resolver refuses a directive in a tree containing nested Match" \
    ssh_config_editor_resolve_directive_source "$nested_match_config" PasswordAuthentication
assert_true "nested Match refusal leaves included file unchanged" \
    test "$(sha256sum "$nested_match_file")" = "$nested_match_before"

# Mutate a leaf file two Include levels below the root during candidate
# validation. The transaction must catch the changed full-tree fingerprint
# before it creates a backup or replaces the leaf.
nested_race_root="$openssh_root/nested-include-race"
mkdir -p "$nested_race_root/top" "$nested_race_root/nested"
nested_race_config="$nested_race_root/sshd_config"
nested_race_parent="$nested_race_root/top/00-parent.conf"
nested_race_leaf="$nested_race_root/nested/10-hardening.conf"
cat > "$nested_race_config" <<NESTED_RACE_ROOT
HostKey $openssh_root/host_ed25519
Include $nested_race_root/top/*.conf
NESTED_RACE_ROOT
printf 'Include %s/nested/*.conf\n' "$nested_race_root" > "$nested_race_parent"
printf 'PasswordAuthentication yes\n' > "$nested_race_leaf"
nested_race_before=$(_ssh_config_file_fingerprint "$nested_race_leaf")
nested_race_tree_before=$(_ssh_config_tree_fingerprint "$nested_race_config")
nested_race_main_before=$(sha256sum "$nested_race_config")
validator_mutates_nested_include() {
    printf 'MaxAuthTries 4\n' >> "$nested_race_leaf"
    ssh_config_validate_openssh_candidate "$1" "$(command -v sshd)"
}
nested_race_saved_backup_dir="$SSH_BACKUP_DIR"
SSH_BACKUP_DIR="$nested_race_root/backups"
mkdir -p "$SSH_BACKUP_DIR"
assert_false "transaction aborts when a deeply nested Include changes after candidate validation" \
    ssh_config_editor_transaction "$nested_race_leaf" PasswordAuthentication no \
    validator_mutates_nested_include "$nested_race_before" ssh_config_editor_stage no \
    "$nested_race_config" "$nested_race_tree_before"
assert_true "nested Include race leaves main config unchanged" \
    test "$(sha256sum "$nested_race_config")" = "$nested_race_main_before"
assert_contains "nested Include race preserves external leaf edit" "MaxAuthTries 4" "$nested_race_leaf"
assert_false "nested Include race does not create a backup" \
    compgen -G "$SSH_BACKUP_DIR/10-hardening.conf.backup.*"
SSH_BACKUP_DIR="$nested_race_saved_backup_dir"

# TERM while reloading is deferred until the apply transaction finishes.
signal_root="$openssh_root/signal-defer"
mkdir -p "$signal_root/bin"
signal_config="$signal_root/sshd_config"
signal_backup="$signal_root/original.backup"
cp -a -- "$openssh_root/valid.conf" "$signal_config"
cp -a -- "$signal_config" "$signal_backup"
signal_reload_marker="$signal_root/reload-started"
signal_reload_release="$signal_root/reload-release"
cat > "$signal_root/bin/systemctl" <<'SIGNAL_SYSTEMCTL'
#!/usr/bin/env bash
case "$1" in
  show) printf "loaded\n" ;;
  reload)
    : > "$SSH_SIGNAL_RELOAD_MARKER"
    while [[ ! -e "$SSH_SIGNAL_RELOAD_RELEASE" ]]; do sleep 0.05; done
    exit 0
    ;;
  *) exit 1 ;;
esac
SIGNAL_SYSTEMCTL
chmod 700 "$signal_root/bin/systemctl"
(
    source "$SCRIPT"
    SSH_EDITOR_SSHD_BIN="$(command -v sshd)"
    validator_signal_apply() { ssh_config_validate_openssh_candidate "$1" "$(command -v sshd)" && grep -q "^PasswordAuthentication no$" "$1"; }
    declare -F ssh_config_editor_apply_transaction >/dev/null || { printf 'ERROR: apply wrapper function is unavailable\\n'; exit 90; }
    printf 'DEBUG: starting signal-safe transaction\\n'
    export SSH_SIGNAL_RELOAD_MARKER="$signal_reload_marker"
    export SSH_SIGNAL_RELOAD_RELEASE="$signal_reload_release"
    PATH="$signal_root/bin:$PATH"
    if ssh_config_editor_apply_transaction "$signal_config" PasswordAuthentication no validator_signal_apply; then
        printf 'DEBUG: apply wrapper returned success\\n'
    else
        signal_apply_rc=$?
        printf 'DEBUG: apply wrapper returned %s\\n' "$signal_apply_rc"
        exit "$signal_apply_rc"
    fi
) > "$signal_root/signal-process.log" 2>&1 &
signal_pid=$!
for _ in {1..200}; do
    [[ -e "$signal_reload_marker" ]] && break
    kill -0 "$signal_pid" 2>/dev/null || break
    sleep 0.05
done
assert_true "signal test reaches mocked service reload" test -f "$signal_reload_marker"
kill -TERM "$signal_pid" 2>/dev/null || true
: > "$signal_reload_release"
if wait "$signal_pid"; then signal_status=0; else signal_status=$?; fi
printf 'SIGNAL TEST SUBPROCESS LOG BEGIN\\n'
cat "$signal_root/signal-process.log"
printf 'SIGNAL TEST SUBPROCESS LOG END\\n'
assert_true "TERM is processed after finalization with exit 130" test "$signal_status" -eq 130
assert_contains "deferred signal leaves new setting applied" "PasswordAuthentication no" "$signal_config"
assert_true "deferred signal preserves original backup" test -f "$(find "$SSH_BACKUP_DIR" -maxdepth 1 -name "sshd_config.backup.*" -type f -print -quit)"
assert_true "deferred signal releases editor lock on process exit" flock -n "$signal_config.lock" true


# UFW ICMP echo-request management tests.
ufw_icmp_test_root="$TEST_ROOT/ufw-icmp"
mkdir -p "$ufw_icmp_test_root/bin"
cat > "$ufw_icmp_test_root/bin/ufw" <<'UFW_ICMP_TEST_STUB'
#!/usr/bin/env bash
case "$1" in
    status)
        printf 'Status: %s\n' "$UFW_TEST_STATUS"
        ;;
    reload)
        printf 'reload\n' >> "$UFW_TEST_RELOAD_LOG"
        if [[ "$UFW_TEST_RELOAD_FAIL" == yes && ! -e "$UFW_TEST_FAIL_MARKER" ]]; then
            : > "$UFW_TEST_FAIL_MARKER"
            exit 1
        fi
        ;;
    *)
        exit 2
        ;;
esac
UFW_ICMP_TEST_STUB
chmod 700 "$ufw_icmp_test_root/bin/ufw"
UFW_BIN="$ufw_icmp_test_root/bin/ufw"
export UFW_TEST_STATUS=active
export UFW_TEST_RELOAD_FAIL=no
export UFW_TEST_RELOAD_LOG="$ufw_icmp_test_root/reloads.log"
export UFW_TEST_FAIL_MARKER="$ufw_icmp_test_root/reload-failed-once"
: > "$UFW_TEST_RELOAD_LOG"

icmp_active="$ufw_icmp_test_root/before-active.rules"
printf '%s\n' '*filter' '-A ufw-before-input -p icmp --icmp-type echo-request -j ACCEPT' 'COMMIT' > "$icmp_active"
icmp_commented="$ufw_icmp_test_root/before-commented.rules"
printf '%s\n' '*filter' '# -A ufw-before-input -p icmp --icmp-type echo-request -j ACCEPT' 'COMMIT' > "$icmp_commented"
assert_true "active UFW echo-request rule is detected as enabled" test "$(ufw_icmp_rule_state "$icmp_active")" = enabled
assert_true "commented UFW echo-request rule is detected as disabled" test "$(ufw_icmp_rule_state "$icmp_commented")" = disabled

icmp_ambiguous="$ufw_icmp_test_root/before-ambiguous.rules"
printf '%s\n' '-A ufw-before-input -p icmp --icmp-type echo-request -j ACCEPT' '# -A ufw-before-input -p icmp --icmp-type echo-request -j ACCEPT' > "$icmp_ambiguous"
assert_false "duplicate active/commented ICMP rules are rejected" ufw_icmp_rule_state "$icmp_ambiguous"
icmp_missing="$ufw_icmp_test_root/before-missing.rules"
printf '%s\n' '*filter' 'COMMIT' > "$icmp_missing"
assert_false "missing ICMP echo-request rule is rejected" ufw_icmp_rule_state "$icmp_missing"

icmp_stage="$ufw_icmp_test_root/staged.rules"
assert_true "ICMP disable candidate can be staged" ufw_icmp_stage_candidate "$icmp_active" disabled "$icmp_stage"
assert_true "staged disable candidate has the rule commented" grep -Fxq '# -A ufw-before-input -p icmp --icmp-type echo-request -j ACCEPT' "$icmp_stage"
assert_true "staging leaves the source configuration unchanged" grep -Fxq -- '-A ufw-before-input -p icmp --icmp-type echo-request -j ACCEPT' "$icmp_active"
assert_true "ICMP enable candidate can be staged" ufw_icmp_stage_candidate "$icmp_commented" enabled "$icmp_stage"
assert_true "staged enable candidate has the active rule" grep -Fxq -- '-A ufw-before-input -p icmp --icmp-type echo-request -j ACCEPT' "$icmp_stage"

icmp_apply_cfg="$ufw_icmp_test_root/before-apply.rules"
cp -- "$icmp_active" "$icmp_apply_cfg"
icmp_backup_dir="$ufw_icmp_test_root/backups"
assert_true "active UFW ICMP change applies successfully" ufw_icmp_apply_state disabled "$icmp_apply_cfg" "$icmp_backup_dir"
assert_true "applied ICMP rule is now disabled" test "$(ufw_icmp_rule_state "$icmp_apply_cfg")" = disabled
assert_true "successful ICMP change retains a backup" test -n "$(find "$icmp_backup_dir" -maxdepth 1 -type f -name 'before.rules.backup.*' -print -quit)"
assert_true "active UFW is reloaded once after the change" test "$(wc -l < "$UFW_TEST_RELOAD_LOG")" -eq 1
assert_true "successful change is reported to caller" test "$UFW_ICMP_CHANGED" = yes

assert_true "reapplying the current ICMP state is a no-op" ufw_icmp_apply_state disabled "$icmp_apply_cfg" "$icmp_backup_dir"
assert_true "no-op does not reload UFW again" test "$(wc -l < "$UFW_TEST_RELOAD_LOG")" -eq 1

icmp_inactive_cfg="$ufw_icmp_test_root/before-inactive.rules"
cp -- "$icmp_active" "$icmp_inactive_cfg"
export UFW_TEST_STATUS=inactive
assert_true "ICMP config can be staged while UFW is inactive" ufw_icmp_apply_state disabled "$icmp_inactive_cfg" "$icmp_backup_dir"
assert_true "inactive UFW change is marked as not reloaded" test "$UFW_ICMP_RELOAD_SKIPPED" = yes
assert_true "inactive UFW change does not call reload" test "$(wc -l < "$UFW_TEST_RELOAD_LOG")" -eq 1

icmp_rollback_cfg="$ufw_icmp_test_root/before-rollback.rules"
cp -- "$icmp_active" "$icmp_rollback_cfg"
icmp_rollback_before=$(cksum < "$icmp_rollback_cfg")
export UFW_TEST_STATUS=active
export UFW_TEST_RELOAD_FAIL=yes
rm -f -- "$UFW_TEST_FAIL_MARKER"
assert_status 3 "UFW reload failure is reported after rollback" ufw_icmp_apply_state disabled "$icmp_rollback_cfg" "$icmp_backup_dir"
assert_true "failed UFW reload restores original ICMP file bytes" test "$(cksum < "$icmp_rollback_cfg")" = "$icmp_rollback_before"
assert_true "rollback reload success is reported" test "$UFW_ICMP_ROLLBACK_RELOAD_OK" = yes
assert_true "failed apply retains its recovery backup" test -f "$UFW_ICMP_BACKUP_PATH"
export UFW_TEST_RELOAD_FAIL=no


# User and authorized_keys management: isolated fake accounts and command stubs.
ssh_user_test_root="$TEST_ROOT/ssh-user-management"
ssh_user_test_bin="$ssh_user_test_root/bin"
ssh_user_test_homes="$ssh_user_test_root/homes"
mkdir -p "$ssh_user_test_bin" "$ssh_user_test_homes"
chmod 0700 "$ssh_user_test_root"
ssh_user_test_passwd="$ssh_user_test_root/passwd"
ssh_user_test_groups="$ssh_user_test_root/groups"
: > "$ssh_user_test_passwd"
printf 'sudo:x:27:\nusers:x:100:\n' > "$ssh_user_test_groups"

test_uid=$(stat -c '%u' -- "$TEST_ROOT")
test_gid=$(stat -c '%g' -- "$TEST_ROOT")
for test_user in alice source; do
    test_home="$ssh_user_test_homes/$test_user"
    mkdir -p "$test_home"
    printf '%s:x:%s:%s::%s:/bin/bash\n' "$test_user" "$test_uid" "$test_gid" "$test_home" >> "$ssh_user_test_passwd"
    printf '%s:users\n' "$test_user" >> "$ssh_user_test_root/user-groups"
done
mkdir -p "$ssh_user_test_homes/source/.ssh"
chmod 0700 "$ssh_user_test_homes/source/.ssh"
printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyOne first-key\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyTwo second-key\n' > "$ssh_user_test_homes/source/.ssh/authorized_keys"
chmod 0600 "$ssh_user_test_homes/source/.ssh/authorized_keys"

cat > "$ssh_user_test_bin/getent" <<'GETENT_USER_TEST_STUB'
#!/usr/bin/env bash
case "$1" in
    passwd)
        if [[ $# -ge 2 ]]; then
            awk -F: -v name="$2" '$1 == name {print; found=1} END {exit(found ? 0 : 2)}' "$SSH_USER_TEST_PASSWD"
        else
            cat "$SSH_USER_TEST_PASSWD"
        fi
        ;;
    group)
        awk -F: -v name="$2" '$1 == name {print; found=1} END {exit(found ? 0 : 2)}' "$SSH_USER_TEST_GROUPS"
        ;;
    *) exit 2 ;;
esac
GETENT_USER_TEST_STUB
cat > "$ssh_user_test_bin/sshd" <<'SSHD_USER_TEST_STUB'
#!/usr/bin/env bash
[[ "$1" == -T && "$2" == -C ]] || exit 2
printf 'authorizedkeysfile %s\n' "${SSH_USER_TEST_AUTHORIZED_KEYS:-.ssh/authorized_keys .ssh/authorized_keys2}"
SSHD_USER_TEST_STUB
cat > "$ssh_user_test_bin/ssh-keygen" <<'SSH_KEYGEN_USER_TEST_STUB'
#!/usr/bin/env bash
[[ "$1" == -lf && -r "$2" ]] || exit 2
line=$(cat "$2")
read -r -a fields <<< "$line"
type_index=-1
for i in "${!fields[@]}"; do
    case "${fields[$i]}" in
        ssh-*|ecdsa-sha2-*|sk-ssh-*|sk-ecdsa-*)
            type_index=$i
            break
            ;;
    esac
done
(( type_index >= 0 && type_index + 1 < ${#fields[@]} )) || exit 1
blob="${fields[$((type_index + 1))]}"
[[ "$blob" == AAAAC3* ]] || exit 1
fingerprint=$(printf '%s' "$blob" | sha256sum | awk '{print substr($1,1,24)}')
printf '256 SHA256:%s test (ED25519)\n' "$fingerprint"
SSH_KEYGEN_USER_TEST_STUB
cat > "$ssh_user_test_bin/adduser" <<'ADDUSER_USER_TEST_STUB'
#!/usr/bin/env bash
[[ "$1" == --gecos && "$2" == "" && -n "$3" ]] || exit 2
[[ "$SSH_USER_ADDUSER_FAIL" != yes ]] || exit 1
username="$3"
if awk -F: -v name="$username" '$1 == name {found=1} END {exit(found ? 0 : 1)}' "$SSH_USER_TEST_PASSWD"; then exit 1; fi
uid="$SSH_USER_TEST_NEXT_UID"
gid="$SSH_USER_TEST_NEXT_GID"
home="$SSH_USER_TEST_HOME_ROOT/$username"
mkdir -p "$home"
printf '%s:x:%s:%s::%s:/bin/bash\n' "$username" "$uid" "$gid" "$home" >> "$SSH_USER_TEST_PASSWD"
printf '%s:users\n' "$username" >> "$SSH_USER_TEST_USER_GROUPS"
ADDUSER_USER_TEST_STUB
cat > "$ssh_user_test_bin/usermod" <<'USERMOD_USER_TEST_STUB'
#!/usr/bin/env bash
[[ "$1" == -aG && "$2" == sudo && -n "$3" ]] || exit 2
[[ "$SSH_USER_USERMOD_FAIL" != yes ]] || exit 1
awk -F: -v name="$3" '$1 == name {found=1} END {exit(found ? 0 : 1)}' "$SSH_USER_TEST_PASSWD" || exit 1
sed -i "s/^$3:.*/$3:users sudo/" "$SSH_USER_TEST_USER_GROUPS"
USERMOD_USER_TEST_STUB
cat > "$ssh_user_test_bin/id" <<'ID_USER_TEST_STUB'
#!/usr/bin/env bash
[[ "$1" == -nG && -n "$2" ]] || exit 2
awk -F: -v name="$2" '$1 == name {print $2; found=1} END {exit(found ? 0 : 1)}' "$SSH_USER_TEST_USER_GROUPS"
ID_USER_TEST_STUB
cat > "$ssh_user_test_bin/userdel" <<'USERDEL_USER_TEST_STUB'
#!/usr/bin/env bash
mode=keep_home
if [[ "$1" == --remove ]]; then
    mode=remove_home
    shift
fi
[[ "$#" == 1 && "$SSH_USER_USERDEL_FAIL" != yes ]] || exit 1
username="$1"
record=$(awk -F: -v name="$username" '$1 == name {print; found=1} END {exit(found ? 0 : 1)}' "$SSH_USER_TEST_PASSWD") || exit 6
home=$(cut -d: -f6 <<< "$record")
if [[ "$mode" == remove_home ]]; then
    [[ "$home" == "$SSH_USER_TEST_HOME_ROOT/$username" ]] || exit 12
    rm -rf -- "$home" || exit 12
fi
awk -F: -v name="$username" '$1 != name' "$SSH_USER_TEST_PASSWD" > "$SSH_USER_TEST_PASSWD.tmp" || exit 1
mv -f -- "$SSH_USER_TEST_PASSWD.tmp" "$SSH_USER_TEST_PASSWD" || exit 1
USERDEL_USER_TEST_STUB
chmod 0700 "$ssh_user_test_bin/"*
SSH_USER_SAVED_PATH="$PATH"
SSH_USER_SAVED_BACKUP_DIR="$SSH_BACKUP_DIR"
PATH="$ssh_user_test_bin:$PATH"
export SSH_USER_TEST_PASSWD="$ssh_user_test_passwd"
export SSH_USER_TEST_GROUPS="$ssh_user_test_groups"
export SSH_USER_TEST_USER_GROUPS="$ssh_user_test_root/user-groups"
export SSH_USER_TEST_HOME_ROOT="$ssh_user_test_homes"
export SSH_USER_TEST_NEXT_UID="$test_uid"
export SSH_USER_TEST_NEXT_GID="$test_gid"
export SSH_USER_ADDUSER_FAIL=no
export SSH_USER_USERMOD_FAIL=no
export SSH_USER_USERDEL_FAIL=no
export SSH_USER_TEST_MODE=yes
export SSH_USER_TEST_UID_MIN=1000
export SSH_USER_TEST_SKIP_PROCESS_CHECK=yes
SSH_BACKUP_DIR="$ssh_user_test_root/backups"
mkdir -p "$SSH_BACKUP_DIR"
chmod 0700 "$SSH_BACKUP_DIR"

assert_true "user management accepts a standard lowercase username" ssh_user_name_valid alice
assert_false "user management rejects uppercase username" ssh_user_name_valid Alice
assert_false "user management rejects shell metacharacters" ssh_user_name_valid 'alice;id'
assert_true "user lookup resolves a real account and home directory" ssh_user_lookup_account alice
assert_true "user lookup resolves the actual home path" test "$SSH_USER_HOME" = "$ssh_user_test_homes/alice"
assert_status 1 "user lookup rejects a missing account" ssh_user_lookup_account absent

assert_status 0 "user account creation succeeds through adduser" ssh_user_create_account bob
assert_true "new user receives a home directory" test -d "$ssh_user_test_homes/bob"
assert_status 2 "duplicate user creation is refused" ssh_user_create_account bob
export SSH_USER_TEST_NEXT_UID="$test_uid"
export SSH_USER_ADDUSER_FAIL=yes
assert_status 3 "adduser failure is propagated" ssh_user_create_account charlie
export SSH_USER_ADDUSER_FAIL=no
export SSH_USER_TEST_NEXT_UID="$test_uid"

assert_status 0 "sudo group membership can be granted" ssh_user_add_sudo alice
assert_true "sudo membership is verified after usermod" grep -Fxq 'alice:users sudo' "$SSH_USER_TEST_USER_GROUPS"
assert_status 2 "existing sudo membership is detected" ssh_user_add_sudo alice
assert_status 1 "sudo helper rejects a missing user" ssh_user_add_sudo missing
export SSH_USER_USERMOD_FAIL=yes
assert_status 4 "usermod failure is reported" ssh_user_add_sudo source
export SSH_USER_USERMOD_FAIL=no

assert_true "authorized_keys resolver supports the OpenSSH default file" ssh_user_resolve_authorized_keys alice create
assert_true "authorized_keys resolver returns the default target path" test "$SSH_USER_AUTHORIZED_KEYS" = "$ssh_user_test_homes/alice/.ssh/authorized_keys"
mv -- "$ssh_user_test_homes/source/.ssh/authorized_keys" "$ssh_user_test_homes/source/.ssh/authorized_keys2"
assert_true "read mode falls back to the second configured standard key file" ssh_user_resolve_authorized_keys source read
assert_true "read mode resolves the existing authorized_keys2 path" test "$SSH_USER_AUTHORIZED_KEYS" = "$ssh_user_test_homes/source/.ssh/authorized_keys2"
mv -- "$ssh_user_test_homes/source/.ssh/authorized_keys2" "$ssh_user_test_homes/source/.ssh/authorized_keys"
export SSH_USER_TEST_AUTHORIZED_KEYS='.ssh/custom_keys'
assert_status 4 "custom authorized keys paths are refused safely" ssh_user_resolve_authorized_keys alice create
export SSH_USER_TEST_AUTHORIZED_KEYS='.ssh/authorized_keys .ssh/authorized_keys2'

key_one='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyOne first-key'
key_one_renamed='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyOne renamed-comment'
key_two='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyTwo second-key'
assert_status 0 "manual public key add succeeds" ssh_user_add_public_key alice "$key_one"
assert_true "manual add creates .ssh with mode 700" test "$(stat -c '%a' "$ssh_user_test_homes/alice/.ssh")" = 700
assert_true "manual add creates authorized_keys with mode 600" test "$(stat -c '%a' "$ssh_user_test_homes/alice/.ssh/authorized_keys")" = 600
assert_true "authorized_keys is owned by target user" test "$(stat -c '%u:%g' "$ssh_user_test_homes/alice/.ssh/authorized_keys")" = "$test_uid:$test_gid"
assert_status 2 "same key is detected as duplicate even if its comment changes" ssh_user_add_public_key alice "$key_one_renamed"
assert_status 3 "invalid public key is rejected" ssh_user_add_public_key alice 'not-a-public-key'
assert_true "invalid key leaves authorized_keys unchanged" test "$(wc -l < "$ssh_user_test_homes/alice/.ssh/authorized_keys")" -eq 1

assert_status 2 "importing an existing key by fingerprint detects duplicates" ssh_user_import_public_key alice source 1
assert_status 0 "selected key can be imported from another account" ssh_user_import_public_key alice source 2
assert_true "import appends selected key without displaying its content" test "$(wc -l < "$ssh_user_test_homes/alice/.ssh/authorized_keys")" -eq 2
assert_true "adding a key to an existing file creates a backup" find "$SSH_BACKUP_DIR/authorized-keys" -maxdepth 1 -type f -name 'alice-authorized_keys-*.bak'
assert_true "backup permissions are 600" test "$(stat -c '%a' "$SSH_USER_BACKUP_PATH")" = 600
assert_status 3 "import rejects an out-of-range key selection" ssh_user_import_public_key alice source 9
assert_status 4 "import refuses a source user without authorized_keys" ssh_user_import_public_key alice bob 1

# Unsafe .ssh and authorized_keys symlinks must never be followed.
unsafe_home="$ssh_user_test_homes/unsafe"
mkdir -p "$unsafe_home" "$ssh_user_test_root/outside"
printf 'unsafe:x:%s:%s::%s:/bin/bash\n' "$test_uid" "$test_gid" "$unsafe_home" >> "$ssh_user_test_passwd"
ln -s "$ssh_user_test_root/outside" "$unsafe_home/.ssh"
assert_status 5 "a symlinked .ssh directory is rejected" ssh_user_resolve_authorized_keys unsafe create

link_home="$ssh_user_test_homes/linkuser"
mkdir -p "$link_home/.ssh"
printf 'linkuser:x:%s:%s::%s:/bin/bash\n' "$test_uid" "$test_gid" "$link_home" >> "$ssh_user_test_passwd"
ln -s "$ssh_user_test_root/outside/keys" "$link_home/.ssh/authorized_keys"
assert_status 5 "a symlinked authorized_keys file is rejected" ssh_user_resolve_authorized_keys linkuser create

# Safe user deletion: regular accounts only, no force, explicit home choice.
assert_status 0 "user account can be deleted while preserving the home directory" ssh_user_delete_account bob keep_home
assert_status 2 "deleted account is absent from passwd database" ssh_user_delete_lookup_account bob
assert_true "home directory remains after account-only deletion" test -d "$ssh_user_test_homes/bob"

carol_home="$ssh_user_test_homes/carol"
mkdir -p "$carol_home"
printf 'carol:x:%s:%s::%s:/bin/bash\n' "$test_uid" "$test_gid" "$carol_home" >> "$ssh_user_test_passwd"
assert_status 0 "user account and standard home directory can be deleted together" ssh_user_delete_account carol remove_home
assert_false "home directory is removed in remove-home mode" test -e "$carol_home"
assert_status 2 "account is absent after remove-home operation" ssh_user_delete_lookup_account carol

printf 'root:x:0:0:root:/root:/bin/bash\n' >> "$ssh_user_test_passwd"
assert_status 3 "UID 0 account cannot pass the deletion target check" ssh_user_delete_lookup_account root
assert_status 3 "root account deletion is refused" ssh_user_delete_account root keep_home

printf 'systemsvc:x:999:999::/var/lib/systemsvc:/usr/sbin/nologin\n' >> "$ssh_user_test_passwd"
assert_status 3 "system UID below UID_MIN is protected" ssh_user_delete_account systemsvc keep_home

admin_home="$ssh_user_test_homes/admin"
mkdir -p "$admin_home"
printf 'admin:x:%s:%s::%s:/bin/bash\n' "$test_uid" "$test_gid" "$admin_home" >> "$ssh_user_test_passwd"
export SUDO_USER=admin
assert_status 5 "current sudo administrator cannot be deleted" ssh_user_delete_account admin keep_home
unset SUDO_USER

active_home="$ssh_user_test_homes/activeuser"
mkdir -p "$active_home"
printf 'activeuser:x:%s:%s::%s:/bin/bash\n' "$test_uid" "$test_gid" "$active_home" >> "$ssh_user_test_passwd"
export SSH_USER_TEST_HAS_PROCESSES=yes
assert_status 6 "user with running processes cannot be deleted" ssh_user_delete_account activeuser keep_home
unset SSH_USER_TEST_HAS_PROCESSES

failed_home="$ssh_user_test_homes/delfail"
mkdir -p "$failed_home"
printf 'delfail:x:%s:%s::%s:/bin/bash\n' "$test_uid" "$test_gid" "$failed_home" >> "$ssh_user_test_passwd"
export SSH_USER_USERDEL_FAIL=yes
assert_status 10 "userdel failures are reported without claiming success" ssh_user_delete_account delfail keep_home
assert_true "account remains after userdel failure" grep -Fxq "delfail:x:$test_uid:$test_gid::$failed_home:/bin/bash" "$ssh_user_test_passwd"
export SSH_USER_USERDEL_FAIL=no

custom_home="$ssh_user_test_root/custom-home"
mkdir -p "$custom_home"
printf 'customhome:x:%s:%s::%s:/bin/bash\n' "$test_uid" "$test_gid" "$custom_home" >> "$ssh_user_test_passwd"
assert_status 8 "custom home outside the standard home root is not recursively removed" ssh_user_delete_account customhome remove_home
assert_true "custom home remains after unsafe remove-home request" test -d "$custom_home"

assert_status 1 "invalid deletion mode is refused" ssh_user_delete_account delfail force

PATH="$SSH_USER_SAVED_PATH"
SSH_BACKUP_DIR="$SSH_USER_SAVED_BACKUP_DIR"
unset SSH_USER_TEST_PASSWD SSH_USER_TEST_GROUPS SSH_USER_TEST_USER_GROUPS SSH_USER_TEST_HOME_ROOT
unset SSH_USER_TEST_NEXT_UID SSH_USER_TEST_NEXT_GID SSH_USER_ADDUSER_FAIL SSH_USER_USERMOD_FAIL SSH_USER_USERDEL_FAIL SSH_USER_TEST_AUTHORIZED_KEYS SSH_USER_TEST_MODE SSH_USER_TEST_UID_MIN SSH_USER_TEST_SKIP_PROCESS_CHECK

# Automatic APT security updates: xPROMSx-compatible policy and timer regression tests.
apt_updates_test_root="$TEST_ROOT/apt-updates"
apt_updates_test_bin="$apt_updates_test_root/bin"
apt_updates_test_config="$apt_updates_test_root/etc/apt/apt.conf.d"
apt_updates_test_backup="$apt_updates_test_root/var/backups/apt"
apt_updates_test_locks="$apt_updates_test_root/locks"
apt_updates_test_state="$apt_updates_test_root/systemd-state"
mkdir -p "$apt_updates_test_bin" "$apt_updates_test_config" "$apt_updates_test_backup" "$apt_updates_test_locks" "$apt_updates_test_state"
chmod 0700 "$apt_updates_test_root" "$apt_updates_test_root/etc" "$apt_updates_test_root/etc/apt" "$apt_updates_test_config" "$apt_updates_test_root/var" "$apt_updates_test_root/var/backups" "$apt_updates_test_backup" "$apt_updates_test_locks" "$apt_updates_test_state"

# Lower-priority Ubuntu defaults, plus the real xPROMSx-managed APT policy.
printf 'APT::Periodic::Enable "1";\nAPT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' > "$apt_updates_test_config/20auto-upgrades.conf"
printf 'APT::Periodic::Enable "1";\nAPT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\nUnattended-Upgrade::Automatic-Reboot "true";\nUnattended-Upgrade::Automatic-Reboot-WithUsers "true";\nUnattended-Upgrade::Automatic-Reboot-Time "04:38";\nUnattended-Upgrade::Origins-Pattern { "origin=Ubuntu,archive=\${distro_codename}-security"; };\n' > "$apt_updates_test_config/99zz-3x-ui-auto-nginx"
xprom_policy_before=$(sha256sum "$apt_updates_test_config/99zz-3x-ui-auto-nginx")

for lock_name in dpkg.lock-frontend dpkg.lock apt-lists.lock apt-archives.lock; do : > "$apt_updates_test_locks/$lock_name"; done
touch "$apt_updates_test_root/package.installed"
cat > "$apt_updates_test_state/units" <<'APT_UNITS_STATE'
apt-daily.timer disabled inactive
apt-daily-upgrade.timer disabled inactive
apt-daily.service static inactive
apt-daily-upgrade.service static inactive
unattended-upgrades.service static inactive
APT_UNITS_STATE

cat > "$apt_updates_test_bin/dpkg-query" <<'DPKG_QUERY_UPDATES_TEST'
#!/usr/bin/env bash
[[ "$1" == -W && "$3" == unattended-upgrades ]] || exit 2
[[ -f "$APT_UPDATES_TEST_PACKAGE_FILE" ]] || exit 1
printf 'install ok installed\n'
DPKG_QUERY_UPDATES_TEST

cat > "$apt_updates_test_bin/apt-config" <<'APT_CONFIG_UPDATES_TEST'
#!/usr/bin/env bash
[[ "$1" == dump ]] || exit 2
for file in "$APT_UPDATES_TEST_CONFIG_DIR"/*; do
    [[ -f "$file" && ! -L "$file" ]] || continue
    cat -- "$file"
done
APT_CONFIG_UPDATES_TEST

cat > "$apt_updates_test_bin/apt-get" <<'APT_GET_UPDATES_TEST'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$APT_UPDATES_TEST_APTGET_LOG"
[[ "$APT_UPDATES_TEST_APTGET_FAIL" != yes ]] || exit 1
case "$1" in
    update) exit 0 ;;
    install)
        [[ " $* " == *" unattended-upgrades "* ]] || exit 2
        touch "$APT_UPDATES_TEST_PACKAGE_FILE"
        ;;
    *) exit 2 ;;
esac
APT_GET_UPDATES_TEST

cat > "$apt_updates_test_bin/fuser" <<'FUSER_UPDATES_TEST'
#!/usr/bin/env bash
[[ "$APT_UPDATES_TEST_LOCK_BUSY" == yes ]] && exit 0
exit 1
FUSER_UPDATES_TEST

cat > "$apt_updates_test_bin/timedatectl" <<'TIMEDATECTL_UPDATES_TEST'
#!/usr/bin/env bash
[[ "$*" == 'show -p Timezone --value' ]] || exit 2
printf 'Europe/Amsterdam\n'
TIMEDATECTL_UPDATES_TEST

cat > "$apt_updates_test_bin/systemctl" <<'SYSTEMCTL_UPDATES_TEST'
#!/usr/bin/env bash
state_file="$APT_UPDATES_TEST_SYSTEMD_STATE/units"
[[ -f "$state_file" ]] || exit 2
known_unit() { awk -v unit="$1" '$1 == unit {found=1} END {exit !found}' "$state_file"; }
get_field() { awk -v unit="$1" -v column="$2" '$1 == unit {print $column}' "$state_file"; }
set_fields() {
    unit="$1" new_enabled="$2" new_active="$3"
    awk -v unit="$unit" -v enabled="$new_enabled" -v active="$new_active" '
        $1 == unit {$2=enabled; $3=active}
        {print $1, $2, $3}
    ' "$state_file" > "$state_file.tmp" && mv -f "$state_file.tmp" "$state_file"
}
case "$1" in
    cat)
        known_unit "$2" || exit 1
        printf '[Unit]\n'
        ;;
    is-enabled)
        known_unit "$2" || { printf 'not-found\n'; exit 1; }
        value=$(get_field "$2" 2)
        printf '%s\n' "$value"
        [[ "$value" != not-found ]]
        ;;
    is-active)
        known_unit "$2" || { printf 'unknown\n'; exit 1; }
        value=$(get_field "$2" 3)
        printf '%s\n' "$value"
        [[ "$value" == active ]]
        ;;
    show)
        unit="$2"
        known_unit "$unit" || exit 1
        if [[ " $* " == *" LoadState "* ]]; then
            printf 'loaded\n'
        else
            if [[ "$unit" == apt-daily.timer ]]; then time='*-*-* 02:30:00'
            elif [[ "$unit" == apt-daily-upgrade.timer ]]; then time='*-*-* 02:50:00'
            else time=''; fi
            printf 'TimersCalendar={ OnCalendar=%s; next_elapse=2026-12-30 02:30:00; };\nRandomizedDelayUSec=0\nAccuracyUSec=1min\nPersistent=yes\n' "$time"
        fi
        ;;
    unmask)
        if [[ "$2" == --runtime ]]; then unit="$3"; else unit="$2"; fi
        known_unit "$unit" || exit 1
        value=$(get_field "$unit" 2)
        case "$value" in
            masked) [[ "$2" == --runtime ]] && exit 1 ;;
            masked-runtime) [[ "$2" != --runtime ]] && exit 1 ;;
            *) exit 0 ;;
        esac
        if [[ "$unit" == *.timer ]]; then enabled=disabled; else enabled=static; fi
        set_fields "$unit" "$enabled" inactive
        ;;
    mask)
        if [[ "$2" == --runtime ]]; then unit="$3"; mode=masked-runtime; else unit="$2"; mode=masked; fi
        known_unit "$unit" || exit 1
        set_fields "$unit" "$mode" inactive
        ;;
    enable)
        if [[ "$2" == --now ]]; then
            [[ "$APT_UPDATES_TEST_SYSTEMCTL_FAIL" != yes ]] || exit 1
            set_fields apt-daily.timer enabled active
            set_fields apt-daily-upgrade.timer enabled active
        else
            unit="$2"
            known_unit "$unit" || exit 1
            set_fields "$unit" enabled "$(get_field "$unit" 3)"
        fi
        ;;
    disable)
        if [[ "$2" == --now ]]; then
            unit="$3"
            [[ "$APT_UPDATES_TEST_SYSTEMCTL_FAIL_DISABLE" != yes ]] || exit 1
            set_fields "$unit" disabled inactive
        else
            unit="$2"
            known_unit "$unit" || exit 1
            set_fields "$unit" disabled "$(get_field "$unit" 3)"
        fi
        ;;
    start)
        known_unit "$2" || exit 1
        set_fields "$2" "$(get_field "$2" 2)" active
        ;;
    stop)
        known_unit "$2" || exit 1
        set_fields "$2" "$(get_field "$2" 2)" inactive
        ;;
    *)
        exit 2
        ;;
esac
SYSTEMCTL_UPDATES_TEST

cat > "$apt_updates_test_bin/unattended-upgrade" <<'UNATTENDED_UPGRADE_TEST'
#!/usr/bin/env bash
[[ "$1" == --dry-run ]] || exit 2
printf '%s\n' "$*" >> "$APT_UPDATES_TEST_DRYRUN_LOG"
[[ "$APT_UPDATES_TEST_DRYRUN_FAIL" != yes ]]
UNATTENDED_UPGRADE_TEST

chmod 0700 "$apt_updates_test_bin/"*
APT_UPDATES_SAVED_PATH="$PATH"
PATH="$apt_updates_test_bin:$PATH"
APT_UPDATES_TEST_MODE=yes
APT_UPDATES_TEST_CONFIG_DIR="$apt_updates_test_config"
APT_UPDATES_TEST_BACKUP_DIR="$apt_updates_test_backup"
APT_UPDATES_TEST_LOCK_DIR="$apt_updates_test_locks"
APT_UPDATES_TEST_PACKAGE_FILE="$apt_updates_test_root/package.installed"
APT_UPDATES_TEST_SYSTEMD_STATE="$apt_updates_test_state"
APT_UPDATES_TEST_APTGET_LOG="$apt_updates_test_root/apt-get.log"
APT_UPDATES_TEST_DRYRUN_LOG="$apt_updates_test_root/dry-run.log"
APT_UPDATES_TEST_LOCK_BUSY=no
APT_UPDATES_TEST_APTGET_FAIL=no
APT_UPDATES_TEST_SYSTEMCTL_FAIL=no
APT_UPDATES_TEST_SYSTEMCTL_FAIL_DISABLE=no
APT_UPDATES_TEST_DRYRUN_FAIL=no
export APT_UPDATES_TEST_CONFIG_DIR APT_UPDATES_TEST_PACKAGE_FILE APT_UPDATES_TEST_SYSTEMD_STATE
export APT_UPDATES_TEST_APTGET_LOG APT_UPDATES_TEST_DRYRUN_LOG APT_UPDATES_TEST_LOCK_BUSY
export APT_UPDATES_TEST_APTGET_FAIL APT_UPDATES_TEST_SYSTEMCTL_FAIL APT_UPDATES_TEST_SYSTEMCTL_FAIL_DISABLE APT_UPDATES_TEST_DRYRUN_FAIL

assert_true "APT update package detection recognizes installed package" apt_updates_package_installed
assert_true "APT update config reader reads xPROMSx periodic enable" test "$(apt_updates_read_config_value APT::Periodic::Enable unset)" = 1
assert_true "APT update config reader reads xPROMSx daily list setting" test "$(apt_updates_read_config_value APT::Periodic::Update-Package-Lists unset)" = 1
assert_true "APT update config reader reads xPROMSx unattended upgrade setting" test "$(apt_updates_read_config_value APT::Periodic::Unattended-Upgrade unset)" = 1
assert_true "APT update config reader reads xPROMSx automatic reboot" test "$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot unset)" = true
assert_true "APT update config reader reads xPROMSx reboot time" test "$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-Time unset)" = 04:38
assert_true "APT update lock preflight accepts unused lock files" apt_updates_locks_clear
APT_UPDATES_TEST_LOCK_BUSY=yes
assert_status 1 "APT update lock preflight blocks a busy package manager" apt_updates_locks_clear
assert_status 2 "APT update disable is blocked while package manager is busy" apt_updates_disable
APT_UPDATES_TEST_LOCK_BUSY=no

# Enabling updates must override the later xPROMSx APT policy without changing it.
assert_status 0 "APT update enable writes later-priority policy and activates timers" apt_updates_enable
assert_true "APT policy uses a drop-in after xPROMSx 99zz configuration" test "$APT_UPDATES_MANAGED_FILENAME" = 99zzz-server-security-script-auto-upgrades.conf
assert_true "APT update policy has its ownership marker" grep -Fqx "$APT_UPDATES_MANAGED_MARKER" "$apt_updates_test_config/$APT_UPDATES_MANAGED_FILENAME"
assert_true "APT update enable sets APT::Periodic::Enable to daily" grep -Fqx 'APT::Periodic::Enable "1";' "$apt_updates_test_config/$APT_UPDATES_MANAGED_FILENAME"
assert_true "APT update enable sets package lists to daily" grep -Fqx 'APT::Periodic::Update-Package-Lists "1";' "$apt_updates_test_config/$APT_UPDATES_MANAGED_FILENAME"
assert_true "APT update enable sets unattended installation daily" grep -Fqx 'APT::Periodic::Unattended-Upgrade "1";' "$apt_updates_test_config/$APT_UPDATES_MANAGED_FILENAME"
assert_true "APT update enable preserves xPROMSx auto-reboot policy" test "$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot unset)" = true
assert_true "APT update enable preserves xPROMSx reboot time" test "$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-Time unset)" = 04:38
assert_true "APT update enable leaves xPROMSx policy file byte-identical" test "$(sha256sum "$apt_updates_test_config/99zz-3x-ui-auto-nginx")" = "$xprom_policy_before"
assert_true "APT update enable verifies both timers active" grep -Fq 'apt-daily-upgrade.timer enabled active' "$apt_updates_test_state/units"
assert_true "APT update enable retains the xPROMSx update schedule" grep -Fq '02:50:00' <(apt_updates_timer_details apt-daily-upgrade.timer)
assert_true "APT update enable confirms effective periodic configuration" apt_updates_periodic_config_is 1

# Reboot is independent: toggle it without changing package-update policy or schedule.
assert_status 0 "APT reboot toggle can be disabled independently" apt_updates_set_reboot disable
assert_true "APT reboot disable changes only the effective reboot switch" test "$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot unset)" = false
assert_true "APT reboot disable preserves WithUsers policy" test "$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-WithUsers unset)" = true
assert_true "APT reboot disable preserves reboot time" test "$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-Time unset)" = 04:38
assert_true "APT reboot disable leaves periodic updates enabled" apt_updates_periodic_config_is 1
assert_status 0 "APT reboot toggle can be re-enabled independently" apt_updates_set_reboot enable
assert_true "APT reboot enable uses xPROMSx WithUsers behavior" test "$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-WithUsers unset)" = true
assert_true "APT reboot enable retains 04:38 schedule" test "$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-Time unset)" = 04:38
assert_true "APT reboot enable leaves periodic updates enabled" apt_updates_periodic_config_is 1

# Dry-run must not invoke apt-get or change packages.
assert_true "APT update dry-run executes only the dry-run command" apt_updates_dry_run
assert_true "APT update dry-run does not call apt-get" test ! -s "$APT_UPDATES_TEST_APTGET_LOG"
assert_true "APT update dry-run command is logged" grep -Fq -- '--dry-run -v' "$APT_UPDATES_TEST_DRYRUN_LOG"

# Disabling must stop both APT timers but keep the separate reboot preference.
assert_status 0 "APT update disable writes disabled policy and stops timers" apt_updates_disable
assert_true "APT update disable sets APT periodic enable to zero" grep -Fqx 'APT::Periodic::Enable "0";' "$apt_updates_test_config/$APT_UPDATES_MANAGED_FILENAME"
assert_true "APT update disable sets package-list refresh to zero" grep -Fqx 'APT::Periodic::Update-Package-Lists "0";' "$apt_updates_test_config/$APT_UPDATES_MANAGED_FILENAME"
assert_true "APT update disable sets unattended installation to zero" grep -Fqx 'APT::Periodic::Unattended-Upgrade "0";' "$apt_updates_test_config/$APT_UPDATES_MANAGED_FILENAME"
assert_true "APT update disable leaves timers disabled/inactive" grep -Fq 'apt-daily.timer disabled inactive' "$apt_updates_test_state/units"
assert_true "APT update disable preserves independent reboot preference" test "$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot unset)" = true
assert_true "APT update disable retains a backup of the previous managed policy" test -f "$APT_UPDATES_LAST_BACKUP"
assert_true "APT update backup is mode 600" test "$(stat -c '%a' "$APT_UPDATES_LAST_BACKUP")" = 600
assert_true "APT update backup directory is mode 700" test "$(stat -c '%a' "$apt_updates_test_backup")" = 700
assert_true "APT update disable confirms effective configuration" apt_updates_periodic_config_is 0
assert_true "APT update disable does not modify xPROMSx policy file" test "$(sha256sum "$apt_updates_test_config/99zz-3x-ui-auto-nginx")" = "$xprom_policy_before"

# A masked xPROMSx-style unit is unmasked on enable and masked again on rollback.
printf 'apt-daily.timer masked inactive\napt-daily-upgrade.timer masked-runtime inactive\napt-daily.service masked inactive\napt-daily-upgrade.service masked-runtime inactive\nunattended-upgrades.service static inactive\n' > "$apt_updates_test_state/units"
APT_UPDATES_TEST_SYSTEMCTL_FAIL=yes
assert_status 30 "APT timer activation failure triggers a verified rollback" apt_updates_enable
assert_true "APT timer activation rollback restores the persistent timer mask" grep -Fq 'apt-daily.timer masked inactive' "$apt_updates_test_state/units"
assert_true "APT timer activation rollback restores the runtime timer mask" grep -Fq 'apt-daily-upgrade.timer masked-runtime inactive' "$apt_updates_test_state/units"
assert_true "APT timer activation rollback restores masked worker units" grep -Fq 'apt-daily.service masked inactive' "$apt_updates_test_state/units"
assert_true "APT timer activation rollback restores previous disabled periodic policy" apt_updates_periodic_config_is 0
APT_UPDATES_TEST_SYSTEMCTL_FAIL=no

# Unmanaged target collisions must never be overwritten.
unmanaged_dir="$apt_updates_test_root/unmanaged/apt.conf.d"
mkdir -p "$unmanaged_dir"
chmod 0700 "$apt_updates_test_root/unmanaged" "$unmanaged_dir"
printf 'APT::Periodic::Enable "1";\n' > "$unmanaged_dir/$APT_UPDATES_MANAGED_FILENAME"
APT_UPDATES_TEST_CONFIG_DIR="$unmanaged_dir"
unmanaged_before=$(sha256sum "$unmanaged_dir/$APT_UPDATES_MANAGED_FILENAME")
assert_status 2 "APT update writer refuses an unmarked collision" apt_updates_write_policy disable keep
assert_true "unmanaged APT file remains byte-identical" test "$(sha256sum "$unmanaged_dir/$APT_UPDATES_MANAGED_FILENAME")" = "$unmanaged_before"
APT_UPDATES_TEST_CONFIG_DIR="$apt_updates_test_config"

# Missing package is installed only through apt-get update/install, never upgrade.
rm -f -- "$APT_UPDATES_TEST_PACKAGE_FILE"
: > "$APT_UPDATES_TEST_APTGET_LOG"
assert_status 0 "APT update installer installs missing unattended-upgrades" apt_updates_install_package
assert_contains "APT update installer refreshes package metadata" "update" "$APT_UPDATES_TEST_APTGET_LOG"
assert_contains "APT update installer installs only unattended-upgrades" "install -y --no-install-recommends unattended-upgrades" "$APT_UPDATES_TEST_APTGET_LOG"
assert_not_contains "APT update installer never runs dist-upgrade" "dist-upgrade" "$APT_UPDATES_TEST_APTGET_LOG"
assert_not_contains "APT update installer never runs full-upgrade" "full-upgrade" "$APT_UPDATES_TEST_APTGET_LOG"

assert_contains "xPROMSx APT origin pattern remains untouched" 'Unattended-Upgrade::Origins-Pattern' "$apt_updates_test_config/99zz-3x-ui-auto-nginx"
assert_contains "xPROMSx automatic-reboot-with-users policy remains untouched" 'Automatic-Reboot-WithUsers "true";' "$apt_updates_test_config/99zz-3x-ui-auto-nginx"
assert_true "APT schedule summary reads the actual xPROMSx list timer" grep -Fq '02:30:00' <(apt_updates_timer_details apt-daily.timer)
assert_true "APT schedule summary reads the actual xPROMSx upgrade timer" grep -Fq '02:50:00' <(apt_updates_timer_details apt-daily-upgrade.timer)
assert_true "APT schedule summary reports the randomized delay" grep -Fq 'Случайная задержка: нет' <(apt_updates_timer_details apt-daily-upgrade.timer)
assert_true "APT schedule summary reports timer accuracy" grep -Fq 'Точность расписания: 1 минута' <(apt_updates_timer_details apt-daily-upgrade.timer)
assert_true "APT schedule summary reports persistent catch-up" grep -Fq 'Пропущенный запуск: будет запущен после включения VPS' <(apt_updates_timer_details apt-daily-upgrade.timer)
assert_true "APT time-zone summary reads VPS timezone" test "$(apt_updates_timezone)" = Europe/Amsterdam
apt_updates_screen="$apt_updates_test_root/status-screen.txt"
apt_updates_show_status > "$apt_updates_screen"
assert_contains "APT updates status uses the shared audit table header" "$(ui audit_status)" "$apt_updates_screen"
assert_contains "APT updates status includes the reboot section" "$(ui updates_section_reboot)" "$apt_updates_screen"
assert_contains "APT updates status includes the schedule and VPS timezone" "Europe/Amsterdam" "$apt_updates_screen"

PATH="$APT_UPDATES_SAVED_PATH"
APT_UPDATES_TEST_MODE=no
unset APT_UPDATES_TEST_CONFIG_DIR APT_UPDATES_TEST_BACKUP_DIR APT_UPDATES_TEST_LOCK_DIR
unset APT_UPDATES_TEST_PACKAGE_FILE APT_UPDATES_TEST_SYSTEMD_STATE APT_UPDATES_TEST_APTGET_LOG APT_UPDATES_TEST_DRYRUN_LOG
unset APT_UPDATES_TEST_LOCK_BUSY APT_UPDATES_TEST_APTGET_FAIL APT_UPDATES_TEST_SYSTEMCTL_FAIL APT_UPDATES_TEST_SYSTEMCTL_FAIL_DISABLE APT_UPDATES_TEST_DRYRUN_FAIL
unset APT_UPDATES_SAVED_PATH

# Interactive Firewall module: port validation, UFW rules, and SSH safety.
assert_true "port validator accepts port 1" firewall_valid_port 1
assert_true "port validator accepts port 65535" firewall_valid_port 65535
assert_true "port validator accepts leading zeroes" firewall_valid_port 0080
assert_false "port validator rejects zero" firewall_valid_port 0
assert_false "port validator rejects 65536" firewall_valid_port 65536
assert_false "port validator rejects non-numeric input" firewall_valid_port '22/tcp'

assert_true "SSH port parser reads multiple effective Port directives" \
    test "$(firewall_parse_ssh_ports $'port 22\nport 2225' '')" = $'22\n2225'
assert_true "SSH socket parser uses actual Stream listeners" \
    test "$(firewall_parse_ssh_ports $'port 22' $'[::]:2225 (Stream) 0.0.0.0:2200 (Stream)')" = $'2200\n2225'
assert_status 2 "SSH socket parser rejects unrecognized listener data" \
    firewall_parse_ssh_ports $'port 22' 'unknown listener'

assert_true "listener scope classifies IPv4 loopback as local" test "$(firewall_listener_scope '127.0.0.1:443')" = local
assert_true "listener scope classifies systemd-resolved loopback zone as local" test "$(firewall_listener_scope '127.0.0.53%lo:53')" = local
assert_true "listener scope classifies IPv6 loopback as local" test "$(firewall_listener_scope '[::1]:53')" = local
assert_true "listener scope classifies wildcard IPv4 as all interfaces" test "$(firewall_listener_scope '0.0.0.0:443')" = all
assert_true "listener scope classifies wildcard hostname as all interfaces" test "$(firewall_listener_scope '*:443')" = all
assert_true "listener scope classifies wildcard IPv6 as all interfaces" test "$(firewall_listener_scope '[::]:443')" = all
assert_true "listener scope classifies explicit non-loopback address as network" test "$(firewall_listener_scope '192.0.2.10:443')" = network

ufw_port_test_root="$TEST_ROOT/ufw-ports"
mkdir -p "$ufw_port_test_root/bin"
ufw_port_rules="$ufw_port_test_root/added.rules"
: > "$ufw_port_rules"
cat > "$ufw_port_test_root/bin/ufw" <<'UFW_PORT_TEST_STUB'
#!/usr/bin/env bash
[[ -z "$UFW_PORT_COMMAND_LOG" ]] || printf '%s\n' "$*" >> "$UFW_PORT_COMMAND_LOG"
case "$1" in
    status)
        status_value="$UFW_PORT_STATUS"
        if [[ -n "$UFW_PORT_STATUS_FILE" && -f "$UFW_PORT_STATUS_FILE" ]]; then
            IFS= read -r status_value < "$UFW_PORT_STATUS_FILE"
        fi
        if [[ "$#" -ge 2 && "$2" == numbered ]]; then
            [[ -z "$UFW_PORT_STATUS_LOG" ]] || printf 'numbered\n' >> "$UFW_PORT_STATUS_LOG"
        fi
        printf 'Status: %s\n' "$status_value"
        if [[ "$#" -ge 2 && "$2" == numbered && "$status_value" == active ]]; then
            index=1
            while IFS= read -r rule; do
                [[ "$rule" == "ufw allow "* ]] || continue
                target=$(printf '%s\n' "$rule" | sed 's/^ufw allow //')
                printf '[%2d] %-26s ALLOW IN    Anywhere\n' "$index" "$target"
                index=$((index + 1))
                printf '[%2d] %-26s ALLOW IN    Anywhere (v6)\n' "$index" "$target (v6)"
                index=$((index + 1))
            done < "$UFW_PORT_RULES"
        fi
        ;;
    --force)
        [[ "$2" == enable ]] || exit 2
        [[ "$UFW_PORT_FAIL_ENABLE" != yes ]] || exit 1
        [[ -n "$UFW_PORT_STATUS_FILE" ]] || exit 2
        printf 'active\n' > "$UFW_PORT_STATUS_FILE"
        ;;
    disable)
        [[ -n "$UFW_PORT_STATUS_FILE" ]] || exit 2
        printf 'inactive\n' > "$UFW_PORT_STATUS_FILE"
        ;;
    show)
        [[ "$2" == added ]] || exit 2
        cat "$UFW_PORT_RULES"
        ;;
    allow)
        printf 'ufw allow %s\n' "$2" >> "$UFW_PORT_RULES"
        ;;
    delete)
        [[ "$2" == allow ]] || exit 2
        grep -Fvx -- "ufw allow $3" "$UFW_PORT_RULES" > "$UFW_PORT_RULES.tmp" || true
        mv -f -- "$UFW_PORT_RULES.tmp" "$UFW_PORT_RULES"
        ;;
    *)
        exit 2
        ;;
esac
UFW_PORT_TEST_STUB
cat > "$ufw_port_test_root/bin/hostnamectl" <<'HOSTNAME_TEST_STUB'
#!/usr/bin/env bash
[[ "$1" == --static ]] || exit 2
printf 'test-vps\n'
HOSTNAME_TEST_STUB
cat > "$ufw_port_test_root/bin/ip" <<'IP_TEST_STUB'
#!/usr/bin/env bash
case "$*" in
    "-o -4 addr show up scope global") printf '2: eth0 inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0\n' ;;
    "-o -6 addr show up scope global") printf '2: eth0 inet6 2001:db8::10/64 scope global\n' ;;
    "-4 route show default") printf 'default via 192.0.2.1 dev eth0 proto static\n' ;;
    "-6 route show default") : ;;
    *) exit 2 ;;
esac
IP_TEST_STUB
cat > "$ufw_port_test_root/bin/resolvectl" <<'RESOLVECTL_TEST_STUB'
#!/usr/bin/env bash
[[ "$1" == dns ]] || exit 2
printf 'Global: 1.1.1.1#one.one.one.one 1.0.0.1#one.one.one.one 8.8.8.8#dns.google\n'
printf 'Link 2 (eth0): 8.8.8.8\n'
RESOLVECTL_TEST_STUB
cat > "$ufw_port_test_root/bin/ss" <<'SS_TEST_STUB'
#!/usr/bin/env bash
if [[ " $* " == *" -ltn "* ]]; then
    # Match the real ss -H -ltn output: no protocol field, Local Address:Port is $4.
    printf 'LISTEN 0 4096 0.0.0.0:443 0.0.0.0:*\n'
    if [[ "$SS_NO_SSH" != yes ]]; then
        printf 'LISTEN 0 128 0.0.0.0:%s 0.0.0.0:*\n' "$SSH_TEST_PORT"
        printf 'LISTEN 0 128 [::]:%s [::]:*\n' "$SSH_TEST_PORT"
    fi
else
    # Match the real ss -H -lntup output: netid is present for mixed TCP/UDP.
    printf 'tcp LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=123,fd=4))\n'
    printf 'udp UNCONN 0 0 *:443 *:* users:(("xray",pid=456,fd=7))\n'
    printf 'udp UNCONN 0 0 127.0.0.53%%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=789,fd=8))\n'
    if [[ "$SS_NO_SSH" != yes ]]; then
        printf 'tcp LISTEN 0 128 0.0.0.0:%s 0.0.0.0:* users:(("sshd",pid=222,fd=3))\n' "$SSH_TEST_PORT"
    fi
fi
SS_TEST_STUB
cat > "$ufw_port_test_root/bin/sshd" <<'SSHD_PORT_TEST_STUB'
#!/usr/bin/env bash
[[ "$1" == -T ]] || exit 2
printf 'port %s\n' "$SSH_TEST_PORT"
SSHD_PORT_TEST_STUB
cat > "$ufw_port_test_root/bin/systemctl" <<'SYSTEMCTL_PORT_TEST_STUB'
#!/usr/bin/env bash
if [[ "$1" == is-active && "$2" == --quiet && "$3" == ssh.socket ]]; then
    [[ "$SSH_SOCKET_ACTIVE" == yes ]]
    exit $?
fi
if [[ "$1" == show && "$2" == -p && "$3" == Listen && "$4" == --value && "$5" == ssh.socket ]]; then
    [[ "$SSH_SOCKET_ACTIVE" == yes ]] || exit 2
    printf '%s\n' "$SSH_SOCKET_LISTEN"
    exit 0
fi
exit 2
SYSTEMCTL_PORT_TEST_STUB
chmod 700 "$ufw_port_test_root/bin/"*
OLD_PATH="$PATH"
PATH="$ufw_port_test_root/bin:$PATH"
UFW_BIN="$ufw_port_test_root/bin/ufw"
export UFW_PORT_RULES="$ufw_port_rules"
export UFW_PORT_STATUS=active
export SSH_TEST_PORT=2225
export SSH_CONNECTION=""
export SSH_SOCKET_ACTIVE=no
export SSH_SOCKET_LISTEN=""
export SS_NO_SSH=no
export UFW_PORT_FAIL_ENABLE=no
ufw_port_status_file="$ufw_port_test_root/status.txt"
ufw_port_command_log="$ufw_port_test_root/ufw-commands.log"
export UFW_PORT_STATUS_FILE="$ufw_port_status_file"
export UFW_PORT_COMMAND_LOG="$ufw_port_command_log"
ufw_port_status_log="$ufw_port_test_root/status-calls.log"
export UFW_PORT_STATUS_LOG="$ufw_port_status_log"
: > "$ufw_port_status_log"
printf 'ufw allow 443/tcp\n' > "$ufw_port_rules"
assert_true "UFW rule parser detects a global TCP allow rule" firewall_ufw_rule_present 443 tcp
assert_false "UFW rule parser does not match the wrong protocol" firewall_ufw_rule_present 443 udp
assert_true "UFW add operation reports an existing rule without duplicating it" firewall_ufw_add_port 443 tcp
assert_true "existing allow rule is marked as already present" test "$FIREWALL_RULE_ALREADY_PRESENT" = yes
assert_true "UFW add operation creates a UDP allow rule" firewall_ufw_add_port 8443 udp
assert_true "new UDP rule is present in UFW added rules" firewall_ufw_rule_present 8443 udp
assert_true "new rule is marked as added" test "$FIREWALL_RULE_ADDED" = yes

export UFW_PORT_STATUS=inactive
assert_true "UFW add operation stores a rule while firewall is inactive" firewall_ufw_add_port 8444 tcp
assert_true "inactive UFW state is reported to caller" test "$FIREWALL_UFW_INACTIVE" = yes

export UFW_PORT_STATUS=active
printf 'ufw allow 2225/tcp\n' >> "$ufw_port_rules"
assert_status 4 "removing the effective SSH port is refused" firewall_ufw_delete_port 2225 tcp
assert_true "SSH allow rule remains after protected deletion" firewall_ufw_rule_present 2225 tcp

assert_true "non-SSH UDP port rule can be removed" firewall_ufw_delete_port 8443 udp
assert_false "removed UDP rule is no longer present" firewall_ufw_rule_present 8443 udp
assert_true "successful removal is reported" test "$FIREWALL_RULE_REMOVED" = yes
assert_status 2 "non-existent allow rule cannot be removed" firewall_ufw_delete_port 65000 tcp

assert_true "SSH preflight parses ss -H -ltn IPv4 listening output" test "$(firewall_collect_ssh_ports)" = 2225
assert_true "SSH preflight accepts an IPv6 listener on the same port" grep -Fxq 2225 <<< "$(firewall_collect_ssh_ports)"
export SSH_SOCKET_ACTIVE=yes
export SSH_SOCKET_LISTEN='[::]:2225 (Stream)'
assert_true "SSH preflight uses the active systemd socket listener" test "$(firewall_collect_ssh_ports)" = 2225
export SSH_SOCKET_ACTIVE=no
export SSH_SOCKET_LISTEN=""
export SS_NO_SSH=yes
assert_status 3 "SSH preflight refuses to proceed without a listening SSH socket" firewall_collect_ssh_ports
export SS_NO_SSH=no

# Enabling UFW must first preserve an actually listening SSH port.
printf 'inactive\n' > "$ufw_port_status_file"
grep -Fvx -- 'ufw allow 2225/tcp' "$ufw_port_rules" > "$ufw_port_rules.tmp" || true
mv -f -- "$ufw_port_rules.tmp" "$ufw_port_rules"
: > "$ufw_port_command_log"
assert_true "UFW can be enabled after verifying the SSH listener" firewall_ufw_enable
assert_true "UFW enable adds a missing global SSH TCP allow rule" grep -Fxq 'ufw allow 2225/tcp' "$ufw_port_rules"
assert_true "UFW enable reports the SSH port it added" test "$FIREWALL_UFW_SSH_RULES_ADDED" = 2225
assert_true "UFW enable verifies active state" test "$(cat "$ufw_port_status_file")" = active
assert_true "UFW enable uses the explicit force flag after confirmation" grep -Fxq -- '--force enable' "$ufw_port_command_log"

assert_true "UFW can be disabled and verified" firewall_ufw_disable
assert_true "UFW disable verifies inactive state" test "$(cat "$ufw_port_status_file")" = inactive

# If the SSH listener is missing, never issue the UFW enable command.
export SS_NO_SSH=yes
: > "$ufw_port_command_log"
assert_status 2 "UFW refuses activation when SSH listening state cannot be verified" firewall_ufw_enable
assert_false "UFW is not enabled after SSH preflight failure" grep -Fxq -- '--force enable' "$ufw_port_command_log"
assert_true "UFW remains inactive after SSH preflight failure" test "$(cat "$ufw_port_status_file")" = inactive
export SS_NO_SSH=no

# A failed enable command leaves UFW inactive; saved SSH allow rules are retained.
export UFW_PORT_FAIL_ENABLE=yes
assert_status 4 "UFW enable command failures are reported" firewall_ufw_enable
assert_true "UFW remains inactive after enable command failure" test "$(cat "$ufw_port_status_file")" = inactive
export UFW_PORT_FAIL_ENABLE=no
rm -f -- "$ufw_port_status_file"
export UFW_PORT_STATUS=active

: > "$ufw_port_status_log"
ufw_rules_output="$TEST_ROOT/ufw-numbered-output.txt"
audit_reset
firewall_audit_ufw
assert_true "firewall audit requests numbered status exactly once" test "$(wc -l < "$ufw_port_status_log")" -eq 1
audit_print > "$ufw_rules_output"
assert_contains "firewall audit shows active TCP rule" "443/tcp" "$ufw_rules_output"
assert_contains "firewall audit shows active UFW status" "$(ui firewall_ufw_active)" "$ufw_rules_output"
assert_not_contains "firewall audit omits duplicate raw status line" "Status: active" "$ufw_rules_output"

printf 'ufw allow 8443/udp\n' >> "$ufw_port_rules"
export UFW_PORT_STATUS=inactive
: > "$ufw_port_status_log"
audit_reset
firewall_audit_ufw
assert_true "inactive firewall audit requests numbered status once" test "$(wc -l < "$ufw_port_status_log")" -eq 1
audit_print > "$ufw_rules_output"
assert_contains "inactive firewall audit shows saved TCP rules" "ufw allow 443/tcp" "$ufw_rules_output"
assert_contains "inactive firewall audit shows saved UDP rules" "ufw allow 8443/udp" "$ufw_rules_output"
assert_contains "inactive firewall audit warns that rules are not active" "Неактивен:" "$ufw_rules_output"
export UFW_PORT_STATUS=active

network_output="$TEST_ROOT/network-overview.txt"
audit_reset
section_count_before=$AUDIT_INFO
audit_add_section "TEST SECTION"
assert_true "audit section headings do not alter INFO count" test "$AUDIT_INFO" -eq "$section_count_before"
audit_reset
firewall_audit_network
audit_print > "$network_output"
assert_contains "network audit includes the network section heading" "СЕТЕВАЯ ИНФОРМАЦИЯ" "$network_output"
assert_contains "network audit separates the listener section" "СЛУШАЮЩИЕ СОКЕТЫ" "$network_output"
assert_true "listener section starts after a blank line" awk '/СЛУШАЮЩИЕ СОКЕТЫ/ { if (previous != "") bad=1; found=1 } { previous=$0 } END { exit (found && !bad ? 0 : 1) }' "$network_output"
assert_contains "network audit displays global IPv4 address" "192.0.2.10/24" "$network_output"
assert_contains "network audit displays global IPv6 address" "2001:db8::10/64" "$network_output"
assert_contains "network audit displays concise gateway" "192.0.2.1 (eth0)" "$network_output"
assert_not_contains "network audit omits routing protocol metadata" "proto static" "$network_output"
assert_contains "network audit deduplicates and cleans DNS addresses" "1.1.1.1, 1.0.0.1, 8.8.8.8" "$network_output"
assert_not_contains "network audit omits DNS provider annotations" "#dns.google" "$network_output"
assert_contains "listener audit retains useful process names" "nginx" "$network_output"
assert_contains "listener audit preserves ss interface suffix" "127.0.0.53%lo:53" "$network_output"
assert_contains "listener audit marks loopback binding as local" "$(ui firewall_listener_local_detail)" "$network_output"
assert_contains "listener audit marks all-interface binding for review" "Все интерфейсы" "$network_output"
assert_contains "listener audit labels a network-bound listener as warning" "[WARN]" "$network_output"
assert_not_contains "listener audit omits process identifiers" "pid=" "$network_output"
assert_not_contains "network audit omits a separate loopback interface row" "Интерфейс lo" "$network_output"
assert_not_contains "network audit omits unknown placeholders for present addresses" "UNKNOWN" "$network_output"
assert_contains "Firewall screen invokes shared audit renderer" "audit_print" "$SCRIPT"
assert_true "Firewall menu puts the dynamic UFW action first when active" grep -Fq 'menu_item 1 firewall_disable_ufw' "$SCRIPT"
assert_true "Firewall menu puts the dynamic UFW action first when inactive" grep -Fq 'menu_item 1 firewall_enable_ufw' "$SCRIPT"
assert_true "Firewall menu routes item 1 to UFW toggle" grep -Fq '1) firewall_toggle_ufw_interactive ;;' "$SCRIPT"
assert_true "Firewall menu routes item 2 to add-port action" grep -Fq '2) firewall_add_port_interactive ;;' "$SCRIPT"
assert_true "Firewall menu routes item 3 to remove-port action" grep -Fq '3) firewall_remove_port_interactive ;;' "$SCRIPT"
assert_true "Firewall menu routes item 4 to ping toggle" grep -Fq '4) firewall_toggle_ping_interactive ;;' "$SCRIPT"

assert_true "enabled ping state offers a disable action at item 4" grep -Fq 'menu_item 4 firewall_disable_ping' "$SCRIPT"
assert_true "disabled ping state offers an enable action at item 4" grep -Fq 'menu_item 4 firewall_enable_ping' "$SCRIPT"

assert_true "SSH menu offers the user and key management module" grep -Fq 'menu_item 6 ssh_6' "$SCRIPT"
assert_true "SSH menu routes item 6 to user/key management" grep -Fq '6) ssh_user_management_menu ;;' "$SCRIPT"
assert_true "user/key submenu contains import at item 5" grep -Fq '5) ssh_user_import_key_interactive ;;' "$SCRIPT"
assert_true "user/key submenu routes view-keys to item 6" grep -Fq '6) ssh_keys_audit_screen ;;' "$SCRIPT"
assert_true "user/key submenu routes delete-user to item 2" grep -Fq '2) ssh_user_delete_interactive ;;' "$SCRIPT"
assert_true "user/key submenu places create at item 1" grep -Fq '1) ssh_user_create_interactive ;;' "$SCRIPT"
assert_true "user/key submenu places sudo at item 3" grep -Fq '3) ssh_user_sudo_interactive ;;' "$SCRIPT"
assert_true "user/key submenu places manual key at item 4" grep -Fq '4) ssh_user_add_key_interactive ;;' "$SCRIPT"
assert_true "SSH root prompt displays yes as an allowed option" grep -Fq 'editor_value_root) printf '\''Значение (yes / no / prohibit-password)'\'' ;;' "$SCRIPT"
assert_true "user deletion supports keep-home and remove-home modes" grep -Fq 'userdel --remove "$username"' "$SCRIPT"
assert_true "main menu fourth option opens automatic security updates" grep -Fq '4) apt_updates_menu ;;' "$SCRIPT"
assert_true "main menu fifth option opens Fail2Ban" grep -Fq '5) fail2ban_menu ;;' "$SCRIPT"
assert_true "Fail2Ban menu uses shared audit renderer" grep -Fq 'audit_fail2ban' "$SCRIPT"
assert_true "Fail2Ban menu shows dynamic install action at item 1" grep -Fq 'menu_item 1 fail2ban_menu_install' "$SCRIPT"
assert_true "Fail2Ban menu shows dynamic removal action at item 1" grep -Fq 'menu_item 1 fail2ban_menu_remove' "$SCRIPT"
assert_true "Fail2Ban menu routes dynamic install/remove to item 1" grep -Fq '1) fail2ban_install_remove_interactive ;;' "$SCRIPT"
assert_true "Fail2Ban menu routes settings to item 2" grep -Fq '2) fail2ban_settings_screen ;;' "$SCRIPT"
assert_true "Fail2Ban menu routes email settings to item 3" grep -Fq '3) fail2ban_email_screen ;;' "$SCRIPT"
assert_true "Fail2Ban package removal preserves configuration" grep -Fq 'apt-get remove -y fail2ban' "$SCRIPT"
assert_true "Fail2Ban deletion requires DELETE confirmation" grep -Fq '[[ "$answer" != DELETE ]]' "$SCRIPT"
assert_false "Fail2Ban menu does not duplicate the audit screen" grep -Fq 'fail2ban_audit_screen' "$SCRIPT"
assert_true "Fail2Ban dynamic install/remove is the first menu item" grep -Fq 'menu_item 1 fail2ban_menu_remove' "$SCRIPT"
assert_true "Fail2Ban settings is the second menu item" grep -Fq 'menu_item 2 fail2ban_menu_settings' "$SCRIPT"
assert_true "Fail2Ban email notifications is the third menu item" grep -Fq 'menu_item 3 fail2ban_menu_email' "$SCRIPT"

assert_false "Fail2Ban installer does not purge existing configuration" grep -Fq 'apt-get purge' "$SCRIPT"
assert_true "Fail2Ban configuration is validated with fail2ban-client" grep -Fq 'fail2ban-client -t' "$SCRIPT"
assert_true "Fail2Ban audit checks the SSH jail" grep -Fq 'fail2ban-client status sshd' "$SCRIPT"
assert_true "Fail2Ban editor uses a dedicated jail.d drop-in" grep -Fq 'FAIL2BAN_MANAGED_CONFIG="/etc/fail2ban/jail.d/99-server-security-script.local"' "$SCRIPT"
assert_true "Fail2Ban editor validates numeric and backend values" grep -Fq 'fail2ban_validate_editor_values' "$SCRIPT"
assert_true "Fail2Ban editor reads backend from merged config dump" grep -Fq "fail2ban-client -d" "$SCRIPT"
assert_false "Fail2Ban editor does not query unsupported backend property" grep -Eq 'fail2ban-client get sshd (backend|port)' "$SCRIPT"
assert_true "Fail2Ban audit translates configuration label" grep -Fq 'ui fail2ban_label_config' "$SCRIPT"
assert_true "Fail2Ban audit translates configured jails label" grep -Fq 'ui fail2ban_label_jails' "$SCRIPT"
assert_true "Fail2Ban editor limits maxretry" grep -Fq '(( maxretry <= 100 ))' "$SCRIPT"
assert_true "Fail2Ban editor creates timestamped backups" grep -Fq 'jail.local.$(date' "$SCRIPT"
assert_true "Fail2Ban editor handles chmod failure explicitly" grep -Fq 'if ! chmod 0644 "$temp_file"; then' "$SCRIPT"
assert_true "Fail2Ban editor handles chown failure explicitly" grep -Fq 'if ! chown root:root "$temp_file"; then' "$SCRIPT"
assert_true "Fail2Ban editor validates before applying" grep -Fq 'if ! fail2ban-client -t' "$SCRIPT"
assert_true "Fail2Ban editor rolls back invalid configuration" grep -Fq 'cp -a -- "$backup_file" "$target"' "$SCRIPT"
assert_true "Fail2Ban editor restarts only an active service" grep -Fq 'if fail2ban_service_active; then' "$SCRIPT"
assert_true "Fail2Ban editor configures SSH jail parameters" grep -Fq 'maxretry = $maxretry' "$SCRIPT"
assert_true "Fail2Ban editor prints real newlines" grep -Fq "printf '%s\\n'" "$SCRIPT"
assert_true "Fail2Ban settings menu has independent bantime item" grep -Fq 'menu_item 1 fail2ban_edit_bantime' "$SCRIPT"
assert_true "Fail2Ban settings menu has independent findtime item" grep -Fq 'menu_item 2 fail2ban_edit_findtime' "$SCRIPT"
assert_true "Fail2Ban settings menu has independent maxretry item" grep -Fq 'menu_item 3 fail2ban_edit_maxretry' "$SCRIPT"
assert_true "Fail2Ban settings menu has independent backend item" grep -Fq 'menu_item 4 fail2ban_edit_backend' "$SCRIPT"
assert_true "Fail2Ban settings menu has independent port item" grep -Fq 'menu_item 5 fail2ban_edit_port' "$SCRIPT"
assert_true "Fail2Ban settings editor routes selected setting" grep -Fq 'fail2ban_edit_setting_interactive' "$SCRIPT"

assert_true "main menu contains automatic update item 4" grep -Fq 'menu_item 4 main_4' "$SCRIPT"
assert_true "automatic update module uses a marker-owned drop-in" grep -Fq 'APT_UPDATES_MANAGED_FILENAME="99zzz-server-security-script-auto-upgrades.conf"' "$SCRIPT"
assert_false "automatic update module never enables automatic reboot" grep -Eq 'Automatic-Reboot[[:space:]]+"true"' "$SCRIPT"
assert_true "automatic update module uses a later-priority managed drop-in" grep -Fq 'APT_UPDATES_MANAGED_FILENAME="99zzz-server-security-script-auto-upgrades.conf"' "$SCRIPT"
assert_true "automatic updates menu has an independent reboot toggle" grep -Fq '2) apt_updates_toggle_reboot_interactive ;;' "$SCRIPT"
assert_true "automatic updates menu displays the disable action when updates are enabled" grep -Fq 'menu_item 1 updates_menu_updates_disable' "$SCRIPT"
assert_true "automatic updates menu displays the enable action when updates are disabled" grep -Fq 'menu_item 1 updates_menu_updates_enable' "$SCRIPT"
assert_true "automatic reboot menu displays both state-dependent actions" grep -Fq 'menu_item 2 updates_menu_reboot_disable' "$SCRIPT" && grep -Fq 'menu_item 2 updates_menu_reboot_enable' "$SCRIPT"
assert_true "automatic updates menu places dry-run at item 3" grep -Fq '3) apt_updates_dry_run_interactive ;;' "$SCRIPT"
assert_true "automatic updates status uses the shared audit renderer" grep -Fq 'apt_updates_add_audit_rows' "$SCRIPT"
assert_true "automatic updates module does not overwrite xPROMSx files" grep -Fq 'xPROMSx 99zz-3x-ui-auto-nginx' "$SCRIPT"
assert_true "automatic reboot enablement is applied through a separate explicit mode" grep -Fq 'apt_updates_write_policy keep "$mode"' "$SCRIPT"
assert_true "main menu third option opens Firewall" grep -Fq '3) firewall_settings_menu ;;' "$SCRIPT"
assert_false "main menu no longer offers runtime language switching" grep -Fq '3) select_language ;;' "$SCRIPT"

# Generic SMTP setup uses msmtp without replacing the system MTA.
assert_true "Fail2Ban email uses msmtp, not postfix" grep -Fq 'apt-get install -y msmtp' "$SCRIPT"
assert_false "Fail2Ban email setup does not install postfix" grep -Fq 'apt-get install -y postfix' "$SCRIPT"
assert_true "Fail2Ban SMTP password is read without terminal echo" grep -Fq 'read -r -s -p "$(ui fail2ban_email_password)' "$SCRIPT"
assert_true "Fail2Ban SMTP password is stored separately" grep -Fq 'passwordeval "cat %s"' "$SCRIPT"
assert_true "Fail2Ban SMTP config is restricted to owner" grep -Fq 'chmod 0600 "$config_tmp"' "$SCRIPT"
assert_true "Fail2Ban SMTP secret permissions are restricted to owner" grep -Fq 'chmod 0600 "$secret_tmp" || exit 1' "$SCRIPT"
assert_true "Fail2Ban SMTP config is validated with msmtp" grep -Fq -- '--pretend </dev/null' "$SCRIPT"
assert_true "Fail2Ban SMTP validation has a timeout" grep -Fq 'FAIL2BAN_EMAIL_VALIDATE_TIMEOUT:-10' "$SCRIPT"
assert_true "Fail2Ban SMTP test sending has a timeout" grep -Fq 'FAIL2BAN_EMAIL_SEND_TIMEOUT:-30' "$SCRIPT"
assert_true "Fail2Ban SMTP domain is optional and prompted" grep -Fq 'fail2ban_email_domain) printf' "$SCRIPT" && grep -Fq '"$password" "$domain"' "$SCRIPT"
assert_true "Fail2Ban email sends a test message through msmtp" grep -Fq 'msmtp --file="$FAIL2BAN_EMAIL_CONFIG" --account=fail2ban "$recipient"' "$SCRIPT"
assert_true "Fail2Ban email supports STARTTLS, implicit TLS and no TLS" grep -Fq 'starttls) printf' "$SCRIPT" && grep -Fq 'tls) printf' "$SCRIPT" && grep -Fq 'none) printf' "$SCRIPT"
assert_true "Fail2Ban email settings support generic SMTP hosts" fail2ban_email_validate_values smtp.example.net 587 starttls sender@example.net recipient@example.org yes sender@example.net 'test-app-password'
assert_true "Fail2Ban email accepts optional EHLO domain" fail2ban_email_validate_values smtp.example.net 587 starttls sender@example.net recipient@example.org yes sender@example.net 'test-app-password' mail.example.net
assert_false "Fail2Ban email rejects malformed EHLO domain" fail2ban_email_validate_values smtp.example.net 587 starttls sender@example.net recipient@example.org yes sender@example.net 'test-app-password' 'bad..domain'
assert_true "Fail2Ban email settings accept implicit TLS" fail2ban_email_validate_values mail.example.net 465 tls sender@example.net recipient@example.org yes sender@example.net 'test-app-password'
assert_true "Fail2Ban email settings accept unauthenticated SMTP" fail2ban_email_validate_values relay.example.net 25 none sender@example.net recipient@example.org no '' ''
assert_false "Fail2Ban email settings reject invalid SMTP host" fail2ban_email_validate_values 'bad host' 587 starttls sender@example.net recipient@example.org yes sender@example.net 'secret'
assert_false "Fail2Ban email settings reject invalid SMTP port" fail2ban_email_validate_values smtp.example.net 70000 starttls sender@example.net recipient@example.org yes sender@example.net 'secret'
assert_false "Fail2Ban email settings reject invalid email address" fail2ban_email_validate_values smtp.example.net 587 starttls invalid-address recipient@example.org yes sender@example.net 'secret'
bad_password=$'bad\npassword'
assert_false "Fail2Ban email settings reject newline in SMTP password" fail2ban_email_validate_values smtp.example.net 587 starttls sender@example.net recipient@example.org yes sender@example.net "$bad_password"

smtp_stub_dir="$TEST_ROOT/smtp-bin"
mkdir -p "$smtp_stub_dir"
printf '#!/usr/bin/env bash\nif [[ "$*" == *--pretend* ]]; then cat >/dev/null; [[ "${SMTP_STUB_MODE:-}" == hang ]] && sleep 3; exit 0; fi\ncat >/dev/null\nexit 0\n' > "$smtp_stub_dir/msmtp"
chmod 0700 "$smtp_stub_dir/msmtp"
PATH="$smtp_stub_dir:$PATH"
FAIL2BAN_EMAIL_CONFIG="$TEST_ROOT/msmtp-fail2ban.conf"
FAIL2BAN_EMAIL_SECRET="$TEST_ROOT/msmtp-fail2ban.pass"
FAIL2BAN_EMAIL_BACKUP_DIR="$TEST_ROOT/email-backups"
assert_true "Fail2Ban SMTP config writes successfully" fail2ban_email_write_config smtp.example.net 587 starttls sender@example.net recipient@example.org yes sender@example.net 'unit-test-secret' mail.example.net
assert_true "Fail2Ban SMTP config has mode 600" test "$(stat -c '%a' "$FAIL2BAN_EMAIL_CONFIG")" = 600
assert_true "Fail2Ban SMTP secret has mode 600" test "$(stat -c '%a' "$FAIL2BAN_EMAIL_SECRET")" = 600
assert_contains "Fail2Ban SMTP recipient is retained" '# notification-recipient: recipient@example.org' "$FAIL2BAN_EMAIL_CONFIG"
assert_contains "Optional SMTP EHLO domain is written" 'domain mail.example.net' "$FAIL2BAN_EMAIL_CONFIG"
assert_true "Fail2Ban SMTP configuration is recognized" fail2ban_email_configured
assert_true "Fail2Ban SMTP test email uses configured recipient" fail2ban_email_send_test
assert_true "Updating SMTP settings creates a backup" fail2ban_email_write_config smtp2.example.net 465 tls sender@example.net recipient@example.org yes sender@example.net 'unit-test-secret-2'
assert_true "SMTP backup directory is private" test "$(stat -c '%a' "$FAIL2BAN_EMAIL_BACKUP_DIR")" = 700
assert_true "Updated SMTP host is written" grep -Fq 'host smtp2.example.net' "$FAIL2BAN_EMAIL_CONFIG"
assert_not_contains "Omitted SMTP EHLO domain is not written" 'domain ' "$FAIL2BAN_EMAIL_CONFIG"

SMTP_STUB_MODE=hang
export SMTP_STUB_MODE
FAIL2BAN_EMAIL_VALIDATE_TIMEOUT=1
assert_status 5 "Hanging SMTP validation is stopped by timeout" fail2ban_email_write_config smtp3.example.net 587 starttls sender@example.net recipient@example.org yes sender@example.net 'unit-test-secret-3'
assert_true "SMTP secret is restored after validation timeout" grep -Fxq 'unit-test-secret-2' "$FAIL2BAN_EMAIL_SECRET"
assert_false "SMTP temporary files are cleaned after validation timeout" bash -c 'compgen -G "$1" >/dev/null || compgen -G "$2" >/dev/null' _ "$TEST_ROOT/msmtp-fail2ban.conf.*" "$TEST_ROOT/msmtp-fail2ban.pass.*"
printf '\nTest results: %d passed, %d failed\n' "$pass" "$fail"
(( fail == 0 ))
