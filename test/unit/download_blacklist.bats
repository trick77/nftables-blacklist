#!/usr/bin/env bats
#
# Unit tests for download_blacklist() function
#

load '../helpers/test_helper'

setup() {
  mkdir -p "${BATS_TMPDIR}/work"
  load_script_functions
  OUT="${BATS_TMPDIR}/work/download.txt"
}

teardown() {
  rm -rf "${BATS_TMPDIR}/work"
}

# Replace curl: writes MOCK_BODY to the -o file, prints MOCK_CODE, returns MOCK_EXIT
curl() {
  while [[ $# -gt 0 ]]; do
    if [[ "$1" == "-o" ]]; then
      printf '%s' "$MOCK_BODY" > "$2"
    fi
    shift
  done
  echo "$MOCK_CODE"
  return "$MOCK_EXIT"
}

@test "download_blacklist: accepts a complete download" {
  MOCK_BODY=$'185.12.64.0/18\n' MOCK_CODE=200 MOCK_EXIT=0

  run download_blacklist "https://example.com/list" "$OUT"

  [ "$status" -eq 0 ]
  [ -z "$output" ]
}

@test "download_blacklist: rejects a body cut off by the timeout" {
  MOCK_BODY='185.12.64.0/1' MOCK_CODE=200 MOCK_EXIT=28

  run download_blacklist "https://example.com/list" "$OUT"

  [ "$status" -eq 1 ]
  [[ "$output" == *"Incomplete download (curl exit 28): https://example.com/list"* ]]
}

@test "download_blacklist: rejects a body cut off by a dropped connection" {
  MOCK_BODY='185.12.64.0/1' MOCK_CODE=200 MOCK_EXIT=18

  run download_blacklist "https://example.com/list" "$OUT"

  [ "$status" -eq 1 ]
  [[ "$output" == *"Incomplete download (curl exit 18)"* ]]
}

@test "download_blacklist: reports a missing file:// list as empty" {
  MOCK_BODY='' MOCK_CODE=000 MOCK_EXIT=37

  run download_blacklist "file:///nonexistent.list" "$OUT"

  [ "$status" -eq 1 ]
  [[ "$output" == *"Empty response (HTTP 000)"* ]]
}

@test "download_blacklist: never uses --retry without --retry-all-errors" {
  curl() { echo "$*" > "${BATS_TMPDIR}/work/curl_args"; echo 200; }

  run download_blacklist "https://example.com/list" "$OUT"

  grep -q -- '--retry 3' "${BATS_TMPDIR}/work/curl_args"
  grep -q -- '--retry-all-errors' "${BATS_TMPDIR}/work/curl_args"
}

@test "download_blacklist: rejects an HTTP error" {
  MOCK_BODY='not found' MOCK_CODE=404 MOCK_EXIT=0

  run download_blacklist "https://example.com/list" "$OUT"

  [ "$status" -eq 1 ]
  [[ "$output" == *"HTTP 404"* ]]
}
