#!/usr/bin/env bash
# --------------------------------------------------------------------
# Copyright (c) 2026, Choreo Labs LLC. (https://choreolabs.com).
#
# Choreo Labs licenses this file to you under the Apache License,
# Version 2.0 (the "License"); you may not use this file except
# in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.
# --------------------------------------------------------------------
# Turns the coverage counters the integration suites collected into one Go coverage profile in
# which every policy is covered by its own integration suite only.
#
# A run with `make it IT_COVERAGE_DIR=<raw>` leaves, for every gateway runtime a suite started, its
# counters (covmeta.* and covcounters.* files) under <raw>/<policy>/<n>/, <policy> being the policy
# whose suite started the runtime (a slash in its name is written "__"). Every suite runs on a
# gateway that carries all the policies, so a policy's code also runs in other suites, as a
# companion policy or at start-up. Crediting that would report coverage that no test of the policy
# earns, so the profile takes each policy's counters from its own suite's runs alone
# (own-suite-profile.py). A policy with no suite, or whose suite left no counters, is reported at 0%.
#
# The Python policies run in the Python executor, which writes coverage.py JSON reports beside the
# counters (<raw>/<policy>/<n>/.../python/coverage-*.json). python-coverage-profile.py turns them into
# profile lines of the policies' source, which join the Go profiles below, so a Python policy is
# credited from its own suite in the same way.
#
# Output, under <out>:
#   coverage.txt   the profile of the policies' code, the report Codecov uploads
#
# Usage:
#   scripts/coverage/it-coverage-report.sh <raw-dir> <out-dir>
set -euo pipefail

raw="${1:?usage: it-coverage-report.sh <raw-dir> <out-dir>}"
out="${2:?usage: it-coverage-report.sh <raw-dir> <out-dir>}"
here="$(cd "$(dirname "$0")" && pwd)"
policies='github.com/wso2/gateway-controllers/policies/...'

[ -d "$raw" ] || { echo "it-coverage-report: no coverage output at $raw; run the suites with IT_COVERAGE_DIR set" >&2; exit 1; }
case "$raw" in
  *,*) echo "it-coverage-report: $raw must not contain a comma: go tool covdata reads -i as a comma-separated list" >&2; exit 1 ;;
esac
raw="$(cd "$raw" && pwd)"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/suite" "$out"

# A counter directory is found by the files it holds, not by its depth. Its first component beneath
# <raw> names the policy whose suite started it. The lists are kept in files, one per policy.
mkdir -p "$work/inputs"
all=""
while IFS= read -r meta; do
  dir="$(dirname "$meta")"
  ls "$dir"/covcounters.* >/dev/null 2>&1 || continue
  rel="${dir#"$raw"/}"
  policy="${rel%%/*}"
  if [ "$policy" = "$rel" ]; then
    echo "it-coverage-report: $dir is not under a policy folder; the counters must be collected by run-suites -coverage-out" >&2
    exit 1
  fi
  echo "$dir" >>"$work/inputs/$policy"
  all="${all:+$all,}$dir"
  # The coverage build puts the Python baseline beside the counters, listing no file when the gateway
  # has no Python policies. A run without it does not say which Python policies it carries, so the
  # report would leave them out without a sign.
  [ -f "$dir/python/baseline.json" ] || echo "  $dir" >>"$work/no-baseline"
done < <(find "$raw" -type f -name 'covmeta.*' | sort -u)

[ -n "$all" ] || { echo "it-coverage-report: no coverage counters under $raw. A block writes them when its gateway stops, so a run that ended early leaves none." >&2; exit 1; }
if [ -s "$work/no-baseline" ]; then
  echo "it-coverage-report: these gateway runs left no Python baseline (python/baseline.json), so the Python policies' coverage is incomplete; the runtime image must come from the coverage build (build-gateway -coverage):" >&2
  cat "$work/no-baseline" >&2
  exit 1
fi
echo "merging coverage of $(echo "$all" | tr ',' '\n' | wc -l | tr -d ' ') gateway runs of $(ls "$work/inputs" | wc -l | tr -d ' ') suites"

# The profile of every run, which lists every block of every policy, then the profile of each suite.
profile() { # <comma-separated counter dirs> <output profile>
  local merged="$work/merged.$$"
  rm -rf "$merged" && mkdir -p "$merged"
  go tool covdata merge -i="$1" -o="$merged"
  go tool covdata textfmt -i="$merged" -pkg="$policies" -o="$2"
  rm -rf "$merged"
}
profile "$all" "$work/all.txt"
for list in "$work"/inputs/*; do
  profile "$(paste -sd, "$list")" "$work/suite/$(basename "$list").txt"
done

# The Python policies: every report lists every Python policy's statements, and so does the baseline
# the coverage build puts in each runtime's /coverage, as the Go counters list every Go policy built in.
# The reports of all the runs go into the profile that lists every block, and each suite's own into its
# profile. As for a suite that left no Go counters of its own, a Python policy's suite whose runs left no
# executor report gets a warning, and the policy stays in the report at 0% (own-suite-profile.py). A
# gateway built without Python policies has a baseline that lists no file, and they are left out, as
# any policy not built; a run with no baseline at all fails the report (above).
for policy in $(python3 "$here/python-coverage-profile.py" --names); do
  if [ -d "$raw/$policy" ] && [ -z "$(find "$raw/$policy" -path '*/python/coverage-*.json' -print -quit)" ]; then
    echo "it-coverage-report: the suite of $policy left no Python executor report for its own code" >&2
  fi
done
python3 "$here/python-coverage-profile.py" "$raw" >"$work/python-all.txt"
if [ -s "$work/python-all.txt" ]; then
  echo "adding the Python executor reports of $(find "$raw" -path '*/python/coverage-*.json' -exec dirname {} \; | sort -u | wc -l | tr -d ' ') gateway runs"
  cat "$work/python-all.txt" >>"$work/all.txt"
  for dir in "$raw"/*/; do
    python3 "$here/python-coverage-profile.py" "$dir" >"$work/python-suite.txt"
    if [ -s "$work/python-suite.txt" ]; then
      cat "$work/python-suite.txt" >>"$work/suite/$(basename "$dir").txt"
    fi
  done
fi

python3 "$here/own-suite-profile.py" "$work" "$out/coverage.txt"
echo "wrote $out/coverage.txt ($(($(wc -l <"$out/coverage.txt") - 1)) blocks)"
