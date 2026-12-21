#!/usr/bin/env zsh

# Offline integration tests for the executable scanner. The fake curl below
# is the only curl visible to the scanner, so these checks cannot reach the
# network even if a test scenario is incomplete.

setopt ERR_EXIT NO_UNSET PIPE_FAIL

REPO_ROOT=${0:A:h:h}
TEST_TMP=$(mktemp -d)
trap 'rm -rf "$TEST_TMP"' EXIT INT TERM

tests=0
failures=0

pass() {
    (( tests++ )) || true
}

fail() {
    (( tests++ )) || true
    (( failures++ )) || true
    print -u2 -- "FAIL: $1"
}

assert_contains() {
    local name=$1 expected=$2 actual=$3
    if [[ "$actual" == *"$expected"* ]]; then
        pass
    else
        fail "$name: expected output to contain '$expected'"
    fi
}

assert_eq() {
    local name=$1 expected=$2 actual=$3
    if [[ "$actual" == "$expected" ]]; then
        pass
    else
        fail "$name: expected '$expected', got '$actual'"
    fi
}

assert_not_contains() {
    local name=$1 unexpected=$2 actual=$3
    if [[ "$actual" != *"$unexpected"* ]]; then
        pass
    else
        fail "$name: expected output not to contain '$unexpected'"
    fi
}

curl_timeouts() {
    awk '{ for (i = 1; i < NF; i++) if ($i == "--max-time") print $(i + 1) }' "$1"
}

FAKE_BIN="$TEST_TMP/bin"
mkdir "$FAKE_BIN"
zsh_executable=${commands[zsh]}

cat > "$FAKE_BIN/curl" <<'FAKE_CURL'
#!/usr/bin/env zsh

setopt ERR_EXIT NO_UNSET

body_file=""
header_file=""
proxy_user=""
url=""

for (( i = 1; i <= $#; i++ )); do
    case ${argv[$i]} in
        -o)                (( i++ )); body_file=${argv[$i]} ;;
        -D)                (( i++ )); header_file=${argv[$i]} ;;
        --proxy-user)      (( i++ )); proxy_user=${argv[$i]} ;;
        http://*|https://*) url=${argv[$i]} ;;
    esac
done

print -r -- "$*" >> "$CHECK_TOR_FAKE_LOG"

if [[ "$url" == "https://check.torproject.org/api/ip" ]]; then
    response='{"IsTor":true,"IP":"192.0.2.10"}'
    http_code=200
    result=0
    case $CHECK_TOR_FAKE_SCENARIO in
        preflight_timeout)   response='{"IsTor":true'; result=28 ;;
        preflight_partial)   result=18 ;;
        preflight_http_error) http_code=503 ;;
        preflight_no_status) http_code="" ;;
        preflight_fail)      response='{"IsTor":false}' ;;
        preflight_whitespace) response=$'{ "IsTor" : true,\n "IP":"2001:db8::1" }' ;;
        preflight_minimal)   response='{"IsTor":true}' ;;
        preflight_nul)       response=$'{"IsTor":true}\0garbage' ;;
        preflight_nested)    response='{"nested":{"IsTor":true}}' ;;
        preflight_duplicate) response='{"IsTor":true,"IsTor":false}' ;;
        preflight_bad_ip)    response='{"IsTor":true,"IP":"unexpected"}' ;;
    esac
    if [[ -n "$body_file" ]]; then
        exec 3> "$body_file"
        print -r -- "$http_code"
    else
        exec 3>&1
    fi
    print -r -- "$response" >&3
    if [[ "$CHECK_TOR_FAKE_SCENARIO" == preflight_oversized ]]; then
        printf '%*s' 2097152 '' >&3
    fi
    exit "$result"
fi

probe_number=0
[[ -f "$CHECK_TOR_FAKE_STATE" ]] && read -r probe_number < "$CHECK_TOR_FAKE_STATE"
(( probe_number++ )) || true
print -r -- "$probe_number" > "$CHECK_TOR_FAKE_STATE"

code=200
result=0
case $CHECK_TOR_FAKE_SCENARIO in
    all_pass|preflight_*)
        code=200
        ;;
    retry_then_pass|retry_then_cert|retry_then_warn)
        if (( probe_number == 1 )); then
            code=403
        elif [[ $CHECK_TOR_FAKE_SCENARIO == retry_then_cert ]]; then
            printf '000\t0\t0\t%s\t\n' "$url"
            exit 60
        elif [[ $CHECK_TOR_FAKE_SCENARIO == retry_then_warn ]]; then
            code=503
        fi
        ;;
    tor_header_failure|tor_classifier_failure)
        code=200
        ;;
    tor_write_failure)
        (( probe_number == 2 )) && result=23
        ;;
    control_header_failure|control_write_failure)
        if (( probe_number > 1 )) && [[ -n "$proxy_user" ]]; then
            code=403
        elif [[ $CHECK_TOR_FAKE_SCENARIO == control_write_failure && -z "$proxy_user" ]]; then
            result=23
        fi
        ;;
    persistent_tor_block|large_control|control_write_cutoff)
        [[ -n "$proxy_user" ]] && code=403
        ;;
    inconclusive_control)
        [[ -n "$proxy_user" ]] && code=403 || code=503
        ;;
    oversized_body)
        code=403
        ;;
    large_success|tor_write_cutoff)
        code=200
        ;;
    *)
        print -u2 -- "Unknown fake curl scenario: $CHECK_TOR_FAKE_SCENARIO"
        exit 2
        ;;
esac

print -r -- "HTTP/2 $code" > "$header_file"
# A closed body sink makes curl report a write error, not die on SIGPIPE.
trap '' PIPE
if [[ "$CHECK_TOR_FAKE_SCENARIO" == oversized_body ]]; then
    # Simulate a response of unknown length that exceeds the default cap.
    printf '%*s' 11534336 '' > "$body_file" || result=23
elif [[ $CHECK_TOR_FAKE_SCENARIO == tor_write_cutoff ||
        ( $CHECK_TOR_FAKE_SCENARIO == control_write_cutoff && -z "$proxy_user" ) ]]; then
    # Model curl exit 23 with a sink that captured exactly the test's cap.
    printf '%32s' cutoff > "$body_file"
    result=23
elif [[ "$CHECK_TOR_FAKE_SCENARIO" == large_success ||
      ( "$CHECK_TOR_FAKE_SCENARIO" == large_control && -z "$proxy_user" ) ]]; then
    # This response fits the new default but exceeds the historical cap.
    printf '%*s' 2097152 '' > "$body_file" || result=23
elif (( code == 403 )); then
    print -r -- "error code: 1020" > "$body_file"
else
    : > "$body_file"
fi

printf '%s\t0\t0.1\t%s\t\n' "$code" "$url"
exit "$result"
FAKE_CURL
chmod +x "$FAKE_BIN/curl"

cat > "$FAKE_BIN/head" <<'FAKE_HEAD'
#!/usr/bin/env zsh
if [[ $CHECK_TOR_FAKE_SCENARIO == preflight_sink_failure ]]; then
    /usr/bin/head "$@"
    exit 2
fi
exec /usr/bin/head "$@"
FAKE_HEAD

cat > "$FAKE_BIN/awk" <<'FAKE_AWK'
#!/usr/bin/env zsh
if [[ ${1:-} == '/^HTTP\//'* ]]; then
    read -r request < "$CHECK_TOR_FAKE_STATE"
    case "$CHECK_TOR_FAKE_SCENARIO:$request" in
        tor_header_failure:2|control_header_failure:5) exit 2 ;;
    esac
fi
exec /usr/bin/awk "$@"
FAKE_AWK

cat > "$FAKE_BIN/grep" <<'FAKE_GREP'
#!/usr/bin/env zsh
if [[ $CHECK_TOR_FAKE_SCENARIO == tor_classifier_failure ]]; then
    read -r request < "$CHECK_TOR_FAKE_STATE"
    [[ $request == 2 ]] && exit 2
fi
exec /usr/bin/grep "$@"
FAKE_GREP
chmod +x "$FAKE_BIN/head" "$FAKE_BIN/awk" "$FAKE_BIN/grep"

# Sourcing from an unrelated working directory must load definitions without
# treating caller arguments as scanner arguments or installing side effects.
source_case="$TEST_TMP/source"
mkdir "$source_case" "$source_case/scanner-tmp"
: > "$source_case/curl.log"
print -r -- $'\n# source fixture\nalpha.example.test\r\n beta.example.test \n' > "$source_case/targets.txt"
set +e
CHECK_TOR_FAKE_SCENARIO=all_pass \
CHECK_TOR_FAKE_STATE="$source_case/curl.state" \
CHECK_TOR_FAKE_LOG="$source_case/curl.log" \
CHECK_TOR_SOURCE_TRAP="$source_case/caller-trap" \
CHECK_TOR_SOURCE_INPUT="$source_case/targets.txt" \
CHECK_TOR_SOURCE_RESULT="$source_case/function-result" \
TMPDIR="$source_case/scanner-tmp" \
PATH="$FAKE_BIN:/usr/bin:/bin" \
    "$zsh_executable" -c '
        script_path=$1 source_workdir=$2
        cd "$source_workdir"
        set -- caller-argument second-argument
        trap '\''print -r -- "$#:$1:$2" > "$CHECK_TOR_SOURCE_TRAP"'\'' EXIT
        source "$script_path"
        [[ $# == 2 && $1 == caller-argument && $2 == second-argument ]] || exit 10
        (( $+functions[configure_output] && $+functions[usage] &&
           $+functions[parse_bounded_integer] && $+functions[validate_proxy] &&
           $+functions[parse_args] && $+functions[load_targets] &&
           $+functions[check_dependencies] && $+functions[warn_tracked_input] &&
           $+functions[json_quote] && $+functions[print_json_target] &&
           $+functions[print_json_summary] && $+functions[probe] && $+functions[tor_preflight] &&
           $+functions[scan_target] && $+functions[print_summary] &&
           $+functions[run_scan] && $+functions[main] )) || exit 11
        parse_args --format jsonl --timeout-preflight=24 "$CHECK_TOR_SOURCE_INPUT" || exit 12
        parsed_input=$REPLY
        parsed_settings="${(j:,:)reply[2,-1]}"
        [[ $reply_timeout_preflight == 24 ]] || exit 15
        parse_args --timeout-preflight=0 "$parsed_input" 2>/dev/null && exit 16
        [[ -z $reply_timeout_preflight ]] || exit 17
        parse_args "$parsed_input" && [[ $reply_timeout_preflight == 20 ]] || exit 18
        json_quote $'"'"'quote" slash\\ tab\t line\n'"'"'
        quoted_value=$REPLY
        load_targets "$parsed_input" || exit 13
        check_dependencies || exit 14
        print -r -- "$parsed_input:$parsed_settings:$quoted_value:${(j:,:)reply}" > "$CHECK_TOR_SOURCE_RESULT"
    ' zsh "$REPO_ROOT/check_tor.zsh" "$source_case" \
    > "$source_case/stdout" 2> "$source_case/stderr"
source_status=$?
set -e
assert_eq "source status" 0 "$source_status"
assert_eq "source stdout" "" "$(< "$source_case/stdout")"
assert_eq "source stderr" "" "$(< "$source_case/stderr")"
assert_eq "source preserves caller arguments and trap" \
    "2:caller-argument:second-argument" "$(< "$source_case/caller-trap")"
assert_eq "source callable boundaries" \
    "$source_case/targets.txt:jsonl,localhost:9050,3,180,180,20,1,10,10485760:\"quote\\\" slash\\\\ tab\\u0009 line\\u000a\":alpha.example.test,beta.example.test" \
    "$(< "$source_case/function-result")"
assert_eq "source curl calls" "" "$(< "$source_case/curl.log")"
assert_eq "source temporary files" 0 "$(find "$source_case/scanner-tmp" -type f | wc -l | tr -d ' ')"

# Calling main after sourcing owns its temporary files and restores the
# caller's EXIT trap when it returns.
sourced_main_case="$TEST_TMP/sourced-main"
mkdir "$sourced_main_case" "$sourced_main_case/scanner-tmp"
print -r -- "sourced-main.example.test" > "$sourced_main_case/targets.txt"
: > "$sourced_main_case/curl.log"
set +e
CHECK_TOR_FAKE_SCENARIO=all_pass \
CHECK_TOR_FAKE_STATE="$sourced_main_case/curl.state" \
CHECK_TOR_FAKE_LOG="$sourced_main_case/curl.log" \
CHECK_TOR_SOURCE_TRAP="$sourced_main_case/caller-trap" \
TMPDIR="$sourced_main_case/scanner-tmp" \
PATH="$FAKE_BIN:/usr/bin:/bin" \
    "$zsh_executable" -c '
        source "$1"
        trap '\''print -r -- preserved > "$CHECK_TOR_SOURCE_TRAP"'\'' EXIT
        reply_timeout_preflight=caller-value
        main --timeout-preflight 00001 "$2" || exit 20
        [[ $PREFLIGHT_TIMEOUT == 20 && $reply_timeout_preflight == caller-value ]] || exit 21
        main "$2"
    ' zsh "$REPO_ROOT/check_tor.zsh" "$sourced_main_case/targets.txt" \
    > "$sourced_main_case/stdout" 2> "$sourced_main_case/stderr"
sourced_main_status=$?
set -e
assert_eq "sourced main status" 0 "$sourced_main_status"
assert_eq "sourced main stderr" "" "$(< "$sourced_main_case/stderr")"
assert_eq "sourced main uses the override only for the first invocation" \
    $'1\n180\n20\n180' "$(curl_timeouts "$sourced_main_case/curl.log")"
assert_eq "sourced main preserves caller trap" "preserved" "$(< "$sourced_main_case/caller-trap")"
assert_eq "sourced main temporary cleanup" 0 "$(find "$sourced_main_case/scanner-tmp" -type f | wc -l | tr -d ' ')"

# Capture streams separately because their separation is part of the command's
# public contract. Keep scanner temporary files apart from harness state so an
# empty directory proves its EXIT trap removed every file it created.
run_scanner() {
    local scenario=$1 input=$2 case_dir=$3 output_format=${4:-default}
    shift $(( $# < 4 ? $# : 4 ))
    local -a scanner_args=("$input")
    [[ "$output_format" != default ]] && scanner_args=(--format "$output_format" "$input")
    (( $# > 0 )) && scanner_args=("$@" "${scanner_args[@]}")
    mkdir -p "$case_dir/scanner-tmp"
    : > "$case_dir/curl.log"
    set +e
    CHECK_TOR_FAKE_SCENARIO=$scenario \
    CHECK_TOR_FAKE_STATE="$case_dir/curl.state" \
    CHECK_TOR_FAKE_LOG="$case_dir/curl.log" \
    TMPDIR="$case_dir/scanner-tmp" \
    PATH="$FAKE_BIN:/usr/bin:/bin" \
        "$REPO_ROOT/check_tor.zsh" "${scanner_args[@]}" \
        > "$case_dir/stdout" 2> "$case_dir/stderr"
    scanner_status=$?
    set -e
    scanner_stdout=$(< "$case_dir/stdout")
    scanner_stderr=$(< "$case_dir/stderr")
}

# Help and invalid invocation fail or return before curl (real or fake) can run.
cli_case="$TEST_TMP/cli"
mkdir "$cli_case"
: > "$cli_case/curl.log"
set +e
CHECK_TOR_FAKE_LOG="$cli_case/curl.log" PATH="$FAKE_BIN:/usr/bin:/bin" \
    "$REPO_ROOT/check_tor.zsh" --help > "$cli_case/help.out" 2> "$cli_case/help.err"
help_status=$?
CHECK_TOR_FAKE_LOG="$cli_case/curl.log" PATH="$FAKE_BIN:/usr/bin:/bin" \
    "$REPO_ROOT/check_tor.zsh" > "$cli_case/missing.out" 2> "$cli_case/missing.err"
missing_status=$?
CHECK_TOR_FAKE_LOG="$cli_case/curl.log" PATH="$FAKE_BIN:/usr/bin:/bin" \
    "$REPO_ROOT/check_tor.zsh" one.txt two.txt > "$cli_case/extra.out" 2> "$cli_case/extra.err"
extra_status=$?
CHECK_TOR_FAKE_LOG="$cli_case/curl.log" PATH="$FAKE_BIN:/usr/bin:/bin" \
    "$REPO_ROOT/check_tor.zsh" "$TEST_TMP/absent.txt" > "$cli_case/invalid.out" 2> "$cli_case/invalid.err"
invalid_status=$?
CHECK_TOR_FAKE_LOG="$cli_case/curl.log" PATH="$FAKE_BIN:/usr/bin:/bin" \
    "$REPO_ROOT/check_tor.zsh" --format xml "$TEST_TMP/absent.txt" > "$cli_case/format.out" 2> "$cli_case/format.err"
format_status=$?
set -e
assert_eq "help status" 0 "$help_status"
assert_contains "help usage" "Usage:" "$(< "$cli_case/help.out")"
assert_contains "help documents NO_COLOR" "NO_COLOR" "$(< "$cli_case/help.out")"
assert_contains "help documents JSONL format" "--format text|jsonl" "$(< "$cli_case/help.out")"
assert_contains "help documents proxy setting" "--proxy HOST:PORT" "$(< "$cli_case/help.out")"
assert_contains "help documents preflight timeout" "--timeout-preflight SECONDS" "$(< "$cli_case/help.out")"
assert_contains "help documents target body default" "1 byte–10 MiB (default: 10 MiB)" "$(< "$cli_case/help.out")"
assert_contains "help documents no-clearnet setting" "--no-clearnet" "$(< "$cli_case/help.out")"
assert_contains "help documents incomplete scans" "local processing failure" "$(< "$cli_case/help.out")"
assert_contains "help warns about partial results" "earlier results without a summary" "$(< "$cli_case/help.out")"
assert_eq "help stderr" "" "$(< "$cli_case/help.err")"
assert_eq "missing argument status" 1 "$missing_status"
assert_eq "missing argument stdout" "" "$(< "$cli_case/missing.out")"
assert_contains "missing argument usage" "Usage:" "$(< "$cli_case/missing.err")"
assert_eq "extra argument status" 1 "$extra_status"
assert_contains "extra argument diagnostic" "exactly one target file" "$(< "$cli_case/extra.err")"
assert_eq "missing file status" 1 "$invalid_status"
assert_eq "missing file stdout" "" "$(< "$cli_case/invalid.out")"
assert_contains "missing file diagnostic" "not found" "$(< "$cli_case/invalid.err")"
assert_eq "invalid format status" 1 "$format_status"
assert_eq "invalid format stdout" "" "$(< "$cli_case/format.out")"
assert_contains "invalid format diagnostic" "unsupported format 'xml'" "$(< "$cli_case/format.err")"
assert_eq "invalid invocation curl calls" "" "$(< "$cli_case/curl.log")"

# Invalid settings are rejected before the target file or network is touched.
for invalid_setting in \
    '--proxy=http://localhost:9050' \
    '--proxy=localhost:0' \
    '--proxy=localhost:65536' \
    '--circuits=0' \
    '--circuits=101' \
    '--circuits=three' \
    '--max-body-bytes' \
    '--max-body-bytes=' \
    '--max-body-bytes=0' \
    '--max-body-bytes=-1' \
    '--max-body-bytes=1MB' \
    '--max-body-bytes=1.5MiB' \
    '--max-body-bytes=10485761' \
    '--max-body-bytes=11MiB' \
    '--max-body-bytes=99999999999999999999MiB' \
    '--timeout-first=0' \
    '--timeout-retry=3601' \
    '--timeout-clearnet=slow' \
    '--timeout-preflight' \
    '--timeout-preflight=' \
    '--timeout-preflight=0' \
    '--timeout-preflight=-1' \
    '--timeout-preflight=1.5' \
    '--timeout-preflight=3601' \
    '--timeout-preflight=99999999999999999999'
do
    setting_name=${invalid_setting%%=*}
    setting_value=${invalid_setting#*=}
    setting_args=("$invalid_setting")
    [[ $invalid_setting == *=* ]] && setting_args+=("$TEST_TMP/absent.txt")
    set +e
    CHECK_TOR_FAKE_LOG="$cli_case/curl.log" PATH="$FAKE_BIN:/usr/bin:/bin" \
        "$REPO_ROOT/check_tor.zsh" "${setting_args[@]}" \
        > "$cli_case/setting.out" 2> "$cli_case/setting.err"
    setting_status=$?
    set -e
    assert_eq "invalid $setting_name value $setting_value status" 1 "$setting_status"
    assert_contains "invalid $setting_name value $setting_value diagnostic" \
        "$setting_name" "$(< "$cli_case/setting.err")"
done
assert_eq "invalid settings curl calls" "" "$(< "$cli_case/curl.log")"

# Empty and comment-only files are rejected before dependency or Tor checks.
empty_case="$TEST_TMP/empty"
mkdir "$empty_case"
print -r -- $'\n  # no targets\n  \n' > "$empty_case/targets.txt"
run_scanner all_pass "$empty_case/targets.txt" "$empty_case"
assert_eq "empty input status" 1 "$scanner_status"
assert_eq "empty input stdout" "" "$scanner_stdout"
assert_contains "empty input diagnostic" "contains no targets" "$scanner_stderr"
assert_eq "empty input curl calls" "" "$(< "$empty_case/curl.log")"

# A missing runtime command is diagnosed before temporary files or Tor access.
dependency_case="$TEST_TMP/dependency"
mkdir "$dependency_case" "$dependency_case/bin"
ln -s "$FAKE_BIN/curl" "$dependency_case/bin/curl"
print -r -- "dependency.example.test" > "$dependency_case/targets.txt"
: > "$dependency_case/curl.log"
set +e
CHECK_TOR_FAKE_LOG="$dependency_case/curl.log" PATH="$dependency_case/bin" \
    "$zsh_executable" "$REPO_ROOT/check_tor.zsh" "$dependency_case/targets.txt" \
    > "$dependency_case/stdout" 2> "$dependency_case/stderr"
dependency_status=$?
set -e
assert_eq "missing dependency status" 1 "$dependency_status"
assert_eq "missing dependency stdout" "" "$(< "$dependency_case/stdout")"
assert_contains "missing dependency diagnostic" "missing required command(s)" "$(< "$dependency_case/stderr")"
assert_contains "missing awk diagnostic" "awk" "$(< "$dependency_case/stderr")"
assert_eq "missing dependency curl calls" "" "$(< "$dependency_case/curl.log")"

# Parsing and normalization: blank/comment lines disappear, http is upgraded,
# and a bare hostname receives an https scheme.
parse_case="$TEST_TMP/parse"
mkdir "$parse_case"
print -r -- $'\n  # synthetic targets only\nhttp://alpha.example.test\n  beta.example.test  \n' > "$parse_case/targets.txt"
run_scanner all_pass "$parse_case/targets.txt" "$parse_case"
assert_eq "successful scan status" 0 "$scanner_status"
assert_eq "successful scan stderr" "" "$scanner_stderr"
assert_contains "http upgraded" "https://alpha.example.test" "$scanner_stdout"
assert_contains "scheme added" "https://beta.example.test" "$scanner_stdout"
assert_contains "parse summary total" "Scanned 2 domain(s):" "$scanner_stdout"
assert_contains "parse summary passes" "2 PASS" "$scanner_stdout"
assert_not_contains "redirected output has no ANSI" $'\033[' "$scanner_stdout"
assert_eq "parse probe count" 2 "$(< "$parse_case/curl.state")"
assert_eq "every request ignores ambient curlrc" 0 \
    "$(awk 'index($0, "-q ") != 1 { count++ } END { print count + 0 }' "$parse_case/curl.log")"
assert_eq "parse temporary cleanup" 0 "$(find "$parse_case/scanner-tmp" -type f | wc -l | tr -d ' ')"

explicit_text_case="$TEST_TMP/explicit-text"
mkdir "$explicit_text_case"
print -r -- "explicit-text.example.test" > "$explicit_text_case/targets.txt"
run_scanner all_pass "$explicit_text_case/targets.txt" "$explicit_text_case" text
assert_eq "explicit text status" 0 "$scanner_status"
assert_contains "explicit text verdict" "[PASS]" "$scanner_stdout"
assert_contains "explicit text summary" "Scanned 1 domain(s):" "$scanner_stdout"
assert_not_contains "explicit text is not JSONL" '"schema_version"' "$scanner_stdout"

# JSONL mode emits exactly one versioned object per target and one final
# summary object, with no banner, progress, ANSI styling, or text summary.
json_case="$TEST_TMP/json"
mkdir "$json_case"
print -r -- "json.example.test" > "$json_case/targets.txt"
run_scanner all_pass "$json_case/targets.txt" "$json_case" jsonl
json_target='{"schema_version":1,"type":"target","target":"https://json.example.test","verdict":"PASS","detail":"HTTP 200","tor_attempts":1,"tor_attempt_limit":3,"clearnet_control":{"enabled":true,"performed":false,"verdict":null},"tor_specific":null,"body_limited":false}'
json_summary='{"schema_version":1,"type":"summary","complete":true,"total":1,"counts":{"PASS":1,"CHALLENGE":0,"RATELIMIT":0,"FAIL":0,"DROP":0,"TIMEOUT":0,"CERT":0,"SOCKS":0,"WARN":0},"tor_specific_findings":0}'
assert_eq "JSONL scan status" 0 "$scanner_status"
assert_eq "JSONL stderr" "" "$scanner_stderr"
assert_eq "JSONL target and summary" "$json_target"$'\n'"$json_summary" "$scanner_stdout"
assert_not_contains "JSONL has no banner" "check_tor ·" "$scanner_stdout"
assert_not_contains "JSONL has no ANSI" $'\033[' "$scanner_stdout"
assert_eq "JSONL temporary cleanup" 0 \
    "$(find "$json_case/scanner-tmp" -type f | wc -l | tr -d ' ')"

# Retry counts describe requests made. A terminal CERT or WARN ends retries
# just as PASS does, without triggering a clearnet control.
retry_case="$TEST_TMP/retry"
mkdir "$retry_case"
print -r -- "retry.example.test" > "$retry_case/targets.txt"
for retry_verdict in PASS CERT WARN; do
    retry_scenario="retry_then_${(L)retry_verdict}"
    run_scanner "$retry_scenario" "$retry_case/targets.txt" "$retry_case/$retry_verdict-text" text
    assert_eq "text $retry_verdict after retry completes" 0 "$scanner_status"
    assert_contains "text $retry_verdict after retry" "1 $retry_verdict" "$scanner_stdout"
    assert_contains "text $retry_verdict detail uses actual attempts" "after 2 Tor attempts" "$scanner_stdout"
    run_scanner "$retry_scenario" "$retry_case/targets.txt" "$retry_case/$retry_verdict-jsonl" jsonl
    assert_eq "JSONL $retry_verdict after retry completes" 0 "$scanner_status"
    assert_contains "JSONL $retry_verdict final verdict" '"verdict":"'$retry_verdict'"' "$scanner_stdout"
    assert_contains "JSONL $retry_verdict detail uses actual attempts" "after 2 Tor attempts" "$scanner_stdout"
    assert_not_contains "JSONL $retry_verdict detail avoids attribution" "circuit-dependent" "$scanner_stdout"
    assert_contains "JSONL $retry_verdict actual attempts and limit" '"tor_attempts":2,"tor_attempt_limit":3' "$scanner_stdout"
    assert_contains "JSONL $retry_verdict completed verdict count" '"'${retry_verdict}'":1' "$scanner_stdout"
    assert_contains "JSONL $retry_verdict has no direct comparison" '"performed":false,"verdict":null},"tor_specific":null' "$scanner_stdout"
    for retry_format in text jsonl; do
        retry_log="$retry_case/$retry_verdict-$retry_format/curl.log"
        assert_eq "$retry_format $retry_verdict request count" 3 "$(wc -l < "$retry_log" | tr -d ' ')"
        assert_eq "$retry_format $retry_verdict Tor attempts" 2 "$(grep -c -- '--proxy-user' "$retry_log")"
    done
done

# A persistent Tor block is retried three times, compared with clearnet, and
# represented in both the per-target output and final summary.
block_case="$TEST_TMP/block"
mkdir "$block_case"
print -r -- "blocked.example.test" > "$block_case/targets.txt"
run_scanner persistent_tor_block "$block_case/targets.txt" "$block_case"
assert_contains "persistent verdict" "[FAIL]" "$scanner_stdout"
assert_contains "persistent retry detail" "after 3 Tor attempts" "$scanner_stdout"
assert_not_contains "persistent detail avoids distinct-circuit claim" "different circuits" "$scanner_stdout"
assert_contains "clearnet comparison" "clearnet OK → Tor-specific" "$scanner_stdout"
assert_contains "blocked summary count" "1 FAIL" "$scanner_stdout"
assert_contains "blocked target list" "blocked.example.test (FAIL)" "$scanner_stdout"
assert_eq "persistent probe count" 4 "$(< "$block_case/curl.state")"
assert_eq "three Tor probes" 3 "$(grep -c -- '--proxy-user' "$block_case/curl.log")"
assert_eq "text timeouts for preflight, three Tor attempts, and control" \
    $'20\n180\n180\n180\n20' "$(curl_timeouts "$block_case/curl.log")"

# Structured block results expose retry and clearnet-control semantics without
# requiring consumers to interpret the human detail string.
json_block_case="$TEST_TMP/json-block"
mkdir "$json_block_case"
print -r -- "json-blocked.example.test" > "$json_block_case/targets.txt"
run_scanner persistent_tor_block "$json_block_case/targets.txt" "$json_block_case" jsonl
assert_contains "JSONL retry count" '"tor_attempts":3' "$scanner_stdout"
assert_contains "JSONL control verdict" \
    '"clearnet_control":{"enabled":true,"performed":true,"verdict":"PASS"}' "$scanner_stdout"
assert_contains "JSONL Tor-specific result" '"tor_specific":true' "$scanner_stdout"
assert_contains "JSONL Tor-specific summary" '"tor_specific_findings":1' "$scanner_stdout"
assert_eq "JSONL v1 timeouts for preflight, three Tor attempts, and control" \
    $'20\n180\n180\n180\n20' "$(curl_timeouts "$json_block_case/curl.log")"

json_inconclusive_case="$TEST_TMP/json-inconclusive"
mkdir "$json_inconclusive_case"
print -r -- "json-inconclusive.example.test" > "$json_inconclusive_case/targets.txt"
run_scanner inconclusive_control "$json_inconclusive_case/targets.txt" "$json_inconclusive_case" jsonl
assert_contains "JSONL inconclusive control verdict" \
    '"clearnet_control":{"enabled":true,"performed":true,"verdict":"WARN"}' "$scanner_stdout"
assert_contains "JSONL inconclusive Tor specificity" '"tor_specific":null' "$scanner_stdout"
assert_contains "JSONL inconclusive summary count" '"tor_specific_findings":0' "$scanner_stdout"
assert_eq "JSONL inconclusive probe count" 4 "$(< "$json_inconclusive_case/curl.state")"

# Explicit settings flow to the relevant curl calls and structured output.
configured_case="$TEST_TMP/configured"
mkdir "$configured_case"
print -r -- "configured.example.test" > "$configured_case/targets.txt"
run_scanner persistent_tor_block "$configured_case/targets.txt" "$configured_case" jsonl \
    --proxy proxy.example.test:19050 --circuits 2 --timeout-first=11 \
    --timeout-retry 12 --timeout-clearnet=13 --timeout-preflight=3600
assert_eq "configured scan status" 0 "$scanner_status"
assert_contains "configured attempt limit" '"tor_attempt_limit":2' "$scanner_stdout"
assert_contains "configured control remains enabled" \
    '"clearnet_control":{"enabled":true,"performed":true,"verdict":"PASS"}' "$scanner_stdout"
assert_eq "configured probe count" 3 "$(< "$configured_case/curl.state")"
assert_eq "configured proxy reaches preflight and Tor probes" 3 \
    "$(grep -c -- '--socks5-hostname proxy.example.test:19050' "$configured_case/curl.log")"
assert_eq "configured timeouts for preflight, first Tor attempt, retry, and control" \
    $'3600\n11\n12\n13' "$(curl_timeouts "$configured_case/curl.log")"

# Disabling clearnet leaves a persistent automated-Tor block observable, but
# deliberately withholds the Tor-specific inference that needs a control.
no_clearnet_case="$TEST_TMP/no-clearnet"
mkdir "$no_clearnet_case"
print -r -- "no-clearnet.example.test" > "$no_clearnet_case/targets.txt"
run_scanner persistent_tor_block "$no_clearnet_case/targets.txt" "$no_clearnet_case" jsonl \
    --circuits=2 --no-clearnet
assert_eq "no-clearnet scan status" 0 "$scanner_status"
assert_contains "no-clearnet attempt limit" '"tor_attempt_limit":2' "$scanner_stdout"
assert_contains "no-clearnet detail" "clearnet control disabled" "$scanner_stdout"
assert_contains "no-clearnet control state" \
    '"clearnet_control":{"enabled":false,"performed":false,"verdict":null}' "$scanner_stdout"
assert_contains "no-clearnet specificity unknown" '"tor_specific":null' "$scanner_stdout"
assert_contains "no-clearnet summary has no inferred finding" \
    '"tor_specific_findings":0' "$scanner_stdout"
assert_eq "no-clearnet probe count" 2 "$(< "$no_clearnet_case/curl.state")"
assert_eq "no-clearnet uses Tor for every target probe" 2 \
    "$(grep -c -- '--proxy-user' "$no_clearnet_case/curl.log")"

# Crossing the response-body cap is an intentional, inconclusive cutoff. It
# must not be retried, compared with clearnet, or reported as a Tor block.
oversized_case="$TEST_TMP/oversized"
mkdir "$oversized_case"
print -r -- "oversized.example.test" > "$oversized_case/targets.txt"
run_scanner oversized_body "$oversized_case/targets.txt" "$oversized_case"
assert_eq "oversized response status" 0 "$scanner_status"
assert_contains "oversized response verdict" "[WARNING]" "$scanner_stdout"
assert_contains "oversized response detail" "10 MiB inspection limit" "$scanner_stdout"
assert_eq "oversized response probe count" 1 "$(< "$oversized_case/curl.state")"
assert_not_contains "oversized response blocked list" \
    "Likely blocking or challenging Tor" "$scanner_stdout"
assert_eq "oversized response temporary cleanup" 0 \
    "$(find "$oversized_case/scanner-tmp" -type f | wc -l | tr -d ' ')"

json_oversized_case="$TEST_TMP/json-oversized"
mkdir "$json_oversized_case"
print -r -- "json-oversized.example.test" > "$json_oversized_case/targets.txt"
run_scanner oversized_body "$json_oversized_case/targets.txt" "$json_oversized_case" jsonl
assert_contains "JSONL body cutoff verdict" '"verdict":"WARN"' "$scanner_stdout"
assert_contains "JSONL explicit body cutoff" '"body_limited":true' "$scanner_stdout"
assert_contains "JSONL cutoff has no control" \
    '"clearnet_control":{"enabled":true,"performed":false,"verdict":null}' "$scanner_stdout"
assert_contains "JSONL cutoff is not Tor-specific" '"tor_specific":null' "$scanner_stdout"

for cutoff_format in text jsonl; do
    run_scanner tor_write_cutoff "$oversized_case/targets.txt" "$oversized_case/$cutoff_format-tor" \
        "$cutoff_format" --max-body-bytes 32
    assert_eq "$cutoff_format bounded Tor write cutoff completes" 0 "$scanner_status"
    assert_contains "$cutoff_format bounded Tor write cutoff detail" "32 byte inspection limit" "$scanner_stdout"
    assert_eq "$cutoff_format bounded Tor write cutoff uses one probe" 1 \
        "$(< "$oversized_case/$cutoff_format-tor/curl.state")"
done
assert_contains "JSONL bounded Tor write cutoff is WARN" '"verdict":"WARN"' "$scanner_stdout"
assert_contains "JSONL bounded Tor write cutoff flag" '"body_limited":true' "$scanner_stdout"

run_scanner control_write_cutoff "$oversized_case/targets.txt" "$oversized_case/control" \
    jsonl --max-body-bytes 32
assert_eq "bounded control write cutoff completes" 0 "$scanner_status"
assert_contains "bounded control write cutoff is inconclusive" \
    '"clearnet_control":{"enabled":true,"performed":true,"verdict":"WARN"},"tor_specific":null' "$scanner_stdout"
assert_eq "bounded control write cutoff uses three Tor probes and one control" 4 \
    "$(< "$oversized_case/control/curl.state")"

run_scanner large_success "$oversized_case/targets.txt" "$oversized_case" jsonl
assert_eq "default cap permits a 2 MiB response" 0 "$scanner_status"
assert_contains "large complete response passes" '"verdict":"PASS"' "$scanner_stdout"
assert_contains "large complete response is not capped" '"body_limited":false' "$scanner_stdout"
run_scanner large_success "$oversized_case/targets.txt" "$oversized_case" jsonl --max-body-bytes 1MiB
assert_contains "historical cap makes large Tor response inconclusive" '"verdict":"WARN"' "$scanner_stdout"
assert_contains "historical cap detail" "1 MiB inspection limit" "$scanner_stdout"
assert_contains "historical cap limits large Tor response" '"body_limited":true' "$scanner_stdout"
run_scanner large_control "$oversized_case/targets.txt" "$oversized_case" jsonl --circuits=1
assert_contains "large direct control passes under default cap" \
    '"clearnet_control":{"enabled":true,"performed":true,"verdict":"PASS"}' "$scanner_stdout"
run_scanner large_control "$oversized_case/targets.txt" "$oversized_case" jsonl --circuits=1 --max-body-bytes 1MiB
assert_contains "historical cap makes large direct control inconclusive" \
    '"clearnet_control":{"enabled":true,"performed":true,"verdict":"WARN"}' "$scanner_stdout"
run_scanner large_success "$oversized_case/targets.txt" "$oversized_case" jsonl --max-body-bytes=512kib
assert_eq "512 KiB scan succeeds with cutoff" 0 "$scanner_status"
assert_contains "512 KiB response is capped" '"body_limited":true' "$scanner_stdout"
assert_contains "custom cap detail reports bytes" "524288 byte inspection limit" "$scanner_stdout"
run_scanner all_pass "$oversized_case/targets.txt" "$oversized_case" jsonl --max-body-bytes=1
assert_eq "one-byte target cap leaves normal preflight alone" 0 "$scanner_status"
assert_contains "one-byte setting reaches target" '"verdict":"PASS"' "$scanner_stdout"
assert_eq "configured limit temporary cleanup" 0 \
    "$(find "$oversized_case/scanner-tmp" -type f | wc -l | tr -d ' ')"

preflight_case="$TEST_TMP/preflight"
mkdir "$preflight_case"
print -r -- "preflight.example.test" > "$preflight_case/targets.txt"
for preflight_format in text jsonl; do
    for preflight_scenario in preflight_{fail,timeout,partial,http_error,no_status,sink_failure,oversized,nested,duplicate,bad_ip,nul}; do
        case_dir="$preflight_case/$preflight_format/$preflight_scenario"
        run_scanner "$preflight_scenario" "$preflight_case/targets.txt" "$case_dir" "$preflight_format" \
            --timeout-preflight 31
        assert_eq "$preflight_format $preflight_scenario status" 1 "$scanner_status"
        assert_eq "$preflight_format $preflight_scenario makes only the startup call" 31 \
            "$(curl_timeouts "$case_dir/curl.log")"
        if [[ $preflight_format == jsonl ]]; then
            assert_eq "JSONL $preflight_scenario stdout" "" "$scanner_stdout"
        else
            assert_contains "text $preflight_scenario startup progress" "Performing pre-flight check" "$scanner_stdout"
            assert_not_contains "text $preflight_scenario emits no target" "preflight.example.test" "$scanner_stdout"
            assert_not_contains "text $preflight_scenario does not complete" "Scan complete." "$scanner_stdout"
        fi
        if [[ $preflight_scenario == preflight_timeout ]]; then
            assert_contains "$preflight_format timeout diagnostic" \
                "Tor startup check timed out after 31 seconds." "$scanner_stderr"
        else
            assert_contains "$preflight_format $preflight_scenario diagnostic" "Tor startup check failed" "$scanner_stderr"
            assert_contains "$preflight_format $preflight_scenario proxy guidance" "--proxy" "$scanner_stderr"
        fi
    done
done

run_scanner preflight_whitespace "$preflight_case/targets.txt" "$preflight_case/whitespace" text
assert_eq "startup accepts supported object with JSON whitespace" 0 "$scanner_status"
assert_contains "startup extracts IPv6 exit display" "current exit: 2001:db8::1" "$scanner_stdout"
run_scanner preflight_minimal "$preflight_case/targets.txt" "$preflight_case/minimal" text
assert_eq "startup accepts the affirmative object without IP" 0 "$scanner_status"
assert_contains "startup reports unavailable IP" "current exit: unknown" "$scanner_stdout"

# Keep the first complete result and stop while processing the next target.
# The control fault is injected only after the second target's three Tor refusals.
fault_case="$TEST_TMP/local-fault"
mkdir "$fault_case"
print -r -- $'prior.example.test\ninterrupted.example.test\nunattempted.example.test' > "$fault_case/targets.txt"
for fault_format in text jsonl; do
    for fault_scenario in tor_header_failure tor_classifier_failure tor_write_failure \
                          control_header_failure control_write_failure; do
        case_dir="$fault_case/$fault_format/$fault_scenario"
        run_scanner "$fault_scenario" "$fault_case/targets.txt" "$case_dir" "$fault_format"
        assert_eq "$fault_format $fault_scenario status" 1 "$scanner_status"
        assert_eq "$fault_format $fault_scenario diagnostic" \
            "[ERROR] Local response processing failed for target 2 of 3. Scan stopped." "$scanner_stderr"
        fault_calls=3
        [[ $fault_scenario == control_* ]] && fault_calls=6
        assert_eq "$fault_format $fault_scenario stops issuing requests" "$fault_calls" \
            "$(wc -l < "$case_dir/curl.log" | tr -d ' ')"
        assert_contains "$fault_format $fault_scenario retains earlier record" "prior.example.test" "$scanner_stdout"
        assert_not_contains "$fault_format $fault_scenario omits failed record" "interrupted.example.test" "$scanner_stdout"
        assert_not_contains "$fault_format $fault_scenario omits later record" "unattempted.example.test" "$scanner_stdout"
        assert_not_contains "$fault_format $fault_scenario omits completion" "Scan complete." "$scanner_stdout"
        assert_not_contains "$fault_format $fault_scenario omits summary" '"type":"summary"' "$scanner_stdout"
        assert_not_contains "$fault_format $fault_scenario omits positive comparison" '"tor_specific":true' "$scanner_stdout"
    done
done

if (( failures > 0 )); then
    print -u2 -- "$failures of $tests checks failed"
    exit 1
fi

print -- "All $tests offline integration checks passed."
