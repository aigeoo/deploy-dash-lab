#!/usr/bin/env bash
# Before/after demo scoreboard: runs the PoC suite against the vulnerable
# build, then the hardened build, prints one comparison table, then runs the
# detection engine against the hardened build's audit trail.
#
# Requires docker compose; leaves the hardened lab running.
set -uo pipefail
cd "$(dirname "$0")/.."

ORDER=(a07_auth a02_crypto a01_access_control a08_integrity a06_component a05_misconfig a03_injection a04_design a10_ssrf a09_logging)
OWASP=(A07 A02 A01 A08 A06 A05 A03 A04 A10 A09)

run_poc() {
    if [ -f "poc/poc_${1}.sh" ]; then
        bash "poc/poc_${1}.sh" >/dev/null 2>&1
    else
        python3 "poc/poc_${1}.py" >/dev/null 2>&1
    fi
}

run_profile() {
    local profile=$1 results=""
    if [ "$profile" = vulnerable ]; then
        make -s lab-reset >/dev/null 2>&1
    else
        make -s lab-reset-hardened >/dev/null 2>&1
    fi
    for poc in "${ORDER[@]}"; do
        if run_poc "$poc"; then results+="EXPLOITED "; else results+="BLOCKED "; fi
    done
    echo "$results"
}

echo "Running vulnerable profile..."
VULN=$(run_profile vulnerable)
echo "Running hardened profile..."
HARD=$(run_profile hardened)

echo
printf '%-8s %-5s %-12s %-10s\n' "Finding" "OWASP" "Vulnerable" "Hardened"
printf '%-8s %-5s %-12s %-10s\n' "-------" "-----" "----------" "--------"
i=0
for poc in "${ORDER[@]}"; do
    v=$(echo $VULN | cut -d' ' -f$((i+1)))
    h=$(echo $HARD | cut -d' ' -f$((i+1)))
    printf '%-8s %-5s %-12s %-10s\n' "F-$(printf '%02d' $((i+1)))" "${OWASP[$i]}" "$v" "$h"
    i=$((i+1))
done

echo
echo "Detection engine (hardened build audit trail):"
python3 scripts/detect.py
echo
echo "Benign replay on the hardened build is asserted inside the verify runs above"
echo "(a FAIL line there means legitimate behaviour broke - see evidence/*/verify_output.txt)."
