#!/usr/bin/env bash
#
# 30-second, 100% offline Boab quickstart.
# Requires only a built `boab` binary (on PATH, or pass its path as $1).
# Does NOT require internet access or OpenSSL.

set -euo pipefail

BOAB="${1:-boab}"
DIR="$(cd "$(dirname "$0")" && pwd)"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

echo "Using temporary workspace: $WORK_DIR"
echo

echo "[1/7] Initialise air-gapped workspace"
"$BOAB" --workspace "$WORK_DIR" init

echo
echo "[2/7] Register a business system"
"$BOAB" --workspace "$WORK_DIR" system add \
  --name "Quickstart API" \
  --classification protected \
  --criticality essential \
  --lifetime-years 15

echo
echo "[3/7] Run all targets from boab.toml, save a baseline snapshot, and write reports"
"$BOAB" --workspace "$WORK_DIR" scan run \
  --file "$DIR/boab.toml" \
  --snapshot baseline \
  --report

echo
echo "[4/7] Show workspace posture summary"
"$BOAB" --workspace "$WORK_DIR" status

echo
echo "[5/7] Verify snapshot SHA-256 integrity and run a clean regression check"
"$BOAB" --workspace "$WORK_DIR" snapshot verify baseline
"$BOAB" --workspace "$WORK_DIR" diff baseline --fail-on-regression

echo
echo "[6/7] Generate a 2028 transition plan"
"$BOAB" --workspace "$WORK_DIR" plan generate --milestone 2028

echo
echo "[7/7] Check high-value assets against the NSA PQC immediate actions"
"$BOAB" --workspace "$WORK_DIR" check --limit 3

echo
echo "Quickstart complete! Temporary workspace cleaned up automatically."
echo "To keep reports on disk, run these commands directly in your own repo,"
echo "or do it all in one go with: boab quickstart --system \"My System\" --criticality mission_critical"
