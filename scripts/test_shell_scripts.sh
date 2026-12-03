#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo "==> Running bash -n syntax checks..."
SCRIPTS_TO_CHECK=(
  "fixtures/m0-probe.sh"
  "scripts/probe_agy_auth.sh"
  "scripts/probe_agy_fallback.sh"
  "scripts/check_protocol_sync.sh"
  "scripts/resource_doctor.sh"
  "scripts/test_shell_scripts.sh"
)

for rel_path in "${SCRIPTS_TO_CHECK[@]}"; do
  bash -n "$ROOT_DIR/$rel_path"
  echo "  [OK] bash -n $rel_path"
done

echo "==> Running fixtures/m0-probe.sh functional tests..."
PROBE_SCRIPT="$ROOT_DIR/fixtures/m0-probe.sh"
TARGET_FILE="$tmp/probe_payload.txt"
PAYLOAD="atomium-exact-bytes-123"

# 1. write creates file with exact bytes (no trailing newline)
bash "$PROBE_SCRIPT" write "$TARGET_FILE" "$PAYLOAD"
if [[ ! -f "$TARGET_FILE" ]]; then
  echo "[FAIL] write did not create $TARGET_FILE" >&2
  exit 1
fi

ACTUAL_BYTES="$(wc -c < "$TARGET_FILE" | tr -d '[:space:]')"
EXPECTED_BYTES="${#PAYLOAD}"
if [[ "$ACTUAL_BYTES" -ne "$EXPECTED_BYTES" ]]; then
  echo "[FAIL] byte count mismatch: expected $EXPECTED_BYTES, got $ACTUAL_BYTES" >&2
  exit 1
fi
echo "  [OK] m0-probe.sh write created exact $EXPECTED_BYTES bytes without trailing newline"

# 2. read prints exact bytes back (preserve raw bytes via printf/cmp)
READ_FILE="$tmp/read_back.txt"
bash "$PROBE_SCRIPT" read "$TARGET_FILE" > "$READ_FILE"
if ! cmp -s "$TARGET_FILE" "$READ_FILE"; then
  echo "[FAIL] read output bytes did not match written file" >&2
  exit 1
fi
echo "  [OK] m0-probe.sh read printed exact bytes back"

# 3. Invalid subcommand and missing subcommand exit with code 2
rc_invalid=0
bash "$PROBE_SCRIPT" invalid-subcommand >/dev/null 2>&1 || rc_invalid=$?
if [[ "$rc_invalid" -ne 2 ]]; then
  echo "[FAIL] expected exit code 2 for invalid subcommand, got $rc_invalid" >&2
  exit 1
fi
echo "  [OK] m0-probe.sh invalid subcommand exited with 2"

rc_missing=0
bash "$PROBE_SCRIPT" >/dev/null 2>&1 || rc_missing=$?
if [[ "$rc_missing" -ne 2 ]]; then
  echo "[FAIL] expected exit code 2 for missing subcommand, got $rc_missing" >&2
  exit 1
fi
echo "  [OK] m0-probe.sh missing subcommand exited with 2"

echo "==> Running scripts/resource_doctor.sh functional and negative tests..."
DOCTOR_SCRIPT="$ROOT_DIR/scripts/resource_doctor.sh"

# 1. Invalid subcommand and missing/conflicting reclaim mode exit with code 2
rc_doc_invalid=0
bash "$DOCTOR_SCRIPT" unknown-subcommand >/dev/null 2>&1 || rc_doc_invalid=$?
if [[ "$rc_doc_invalid" -ne 2 ]]; then
  echo "[FAIL] resource_doctor invalid subcommand exited with $rc_doc_invalid, expected 2" >&2
  exit 1
fi
echo "  [OK] resource_doctor invalid subcommand exited with 2"

rc_reclaim_nomode=0
bash "$DOCTOR_SCRIPT" reclaim-caches --repo "$ROOT_DIR" >/dev/null 2>&1 || rc_reclaim_nomode=$?
if [[ "$rc_reclaim_nomode" -ne 2 ]]; then
  echo "[FAIL] resource_doctor reclaim-caches without mode exited with $rc_reclaim_nomode, expected 2" >&2
  exit 1
fi
echo "  [OK] resource_doctor reclaim-caches without mode exited with 2"

rc_reclaim_both=0
bash "$DOCTOR_SCRIPT" reclaim-caches --dry-run --apply --repo "$ROOT_DIR" >/dev/null 2>&1 || rc_reclaim_both=$?
if [[ "$rc_reclaim_both" -ne 2 ]]; then
  echo "[FAIL] resource_doctor reclaim-caches with both modes exited with $rc_reclaim_both, expected 2" >&2
  exit 1
fi
echo "  [OK] resource_doctor reclaim-caches with conflicting modes exited with 2"

# 2. Isolated git repo + worktree fixture
DOC_REPO="$tmp/repo"
mkdir -p "$DOC_REPO"
git -C "$DOC_REPO" init >/dev/null 2>&1
git -C "$DOC_REPO" checkout -B main >/dev/null 2>&1
git -C "$DOC_REPO" config user.name "Atomium Test"
git -C "$DOC_REPO" config user.email "test@example.invalid"
cat > "$DOC_REPO/.gitignore" <<'GITIGNORE'
/target/
**/target/
.build/
**/.build/
GITIGNORE
echo "base" > "$DOC_REPO/README.md"
git -C "$DOC_REPO" add .gitignore README.md
git -C "$DOC_REPO" commit -m "init" >/dev/null 2>&1

# Create merged, unmerged, launchagent-pinned, dirty, and prunable-broken worktrees
git -C "$DOC_REPO" branch feat-merged main
git -C "$DOC_REPO" branch feat-pinned main
git -C "$DOC_REPO" branch feat-unmerged main
git -C "$DOC_REPO" branch feat-dirty main
git -C "$DOC_REPO" branch feat-broken main

git -C "$DOC_REPO" worktree add "$tmp/wt_merged" feat-merged >/dev/null 2>&1
git -C "$DOC_REPO" worktree add "$tmp/wt_pinned" feat-pinned >/dev/null 2>&1
git -C "$DOC_REPO" worktree add "$tmp/wt_unmerged" feat-unmerged >/dev/null 2>&1
git -C "$DOC_REPO" worktree add "$tmp/wt_dirty" feat-dirty >/dev/null 2>&1
git -C "$DOC_REPO" worktree add "$tmp/wt_broken" feat-broken >/dev/null 2>&1

echo "unmerged change" > "$tmp/wt_unmerged/feature.txt"
git -C "$tmp/wt_unmerged" add feature.txt
git -C "$tmp/wt_unmerged" commit -m "unmerged work" >/dev/null 2>&1

mkdir -p "$DOC_REPO/target"
echo "main cache" > "$DOC_REPO/target/main_keep.o"
mkdir -p "$tmp/wt_merged/target" "$tmp/wt_merged/native-helpers/foo/.build"
echo "merged rust" > "$tmp/wt_merged/target/dummy.o"
echo "merged swift" > "$tmp/wt_merged/native-helpers/foo/.build/bar.o"
mkdir -p "$tmp/wt_unmerged/target"
echo "unmerged rust" > "$tmp/wt_unmerged/target/keep.o"
mkdir -p "$tmp/wt_pinned/target"
echo "pinned binary" > "$tmp/wt_pinned/target/atomiumd"
mkdir -p "$tmp/wt_dirty/target"
echo "dirty cache" > "$tmp/wt_dirty/target/keep_dirty.o"
echo "uncommitted source" > "$tmp/wt_dirty/wip.txt"
mkdir -p "$tmp/wt_broken/target"
echo "broken cache" > "$tmp/wt_broken/target/keep_broken.o"
rm -f "$tmp/wt_broken/.git"

FAKE_PLIST="$tmp/fake.plist"
cat > "$FAKE_PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>io.atomium.daemon</string>
<key>ProgramArguments</key><array><string>$tmp/wt_pinned/target/atomiumd</string></array>
</dict></plist>
PLIST

# 3. Watermark & throttling tests
green_env="$(
  ATOMIUM_DOCTOR_FREE_GIB_OVERRIDE=24 \
  ATOMIUM_DOCTOR_SWAP_USED_MIB_OVERRIDE=1024 \
  ATOMIUM_DOCTOR_PRESSURE_OVERRIDE=normal \
  ATOMIUM_DOCTOR_PLIST_PATH="$FAKE_PLIST" \
  bash "$DOCTOR_SCRIPT" env --repo "$DOC_REPO"
)"
if ! printf '%s\n' "$green_env" | grep -qx 'export CARGO_BUILD_JOBS=6'; then
  echo "[FAIL] expected CARGO_BUILD_JOBS=6 in Green env, got:" >&2
  printf '%s\n' "$green_env" >&2
  exit 1
fi
if ! printf '%s\n' "$green_env" | grep -qx 'export RUST_TEST_THREADS=4'; then
  echo "[FAIL] expected RUST_TEST_THREADS=4 in Green env" >&2
  exit 1
fi
echo "  [OK] resource_doctor env Green emitted CARGO_BUILD_JOBS=6 RUST_TEST_THREADS=4"

rc_red=0
ATOMIUM_DOCTOR_FREE_GIB_OVERRIDE=4 \
ATOMIUM_DOCTOR_SWAP_USED_MIB_OVERRIDE=1024 \
ATOMIUM_DOCTOR_PRESSURE_OVERRIDE=normal \
ATOMIUM_DOCTOR_PLIST_PATH="$FAKE_PLIST" \
bash "$DOCTOR_SCRIPT" env --repo "$DOC_REPO" >/dev/null 2>&1 || rc_red=$?
if [[ "$rc_red" -ne 75 ]]; then
  echo "[FAIL] expected exit code 75 on Red watermark, got $rc_red" >&2
  exit 1
fi
echo "  [OK] resource_doctor env blocked Red watermark with exit 75"

# 4. Audit + Dry-run preserve all cache artifacts
ATOMIUM_DOCTOR_FREE_GIB_OVERRIDE=24 \
ATOMIUM_DOCTOR_SWAP_USED_MIB_OVERRIDE=1024 \
ATOMIUM_DOCTOR_PRESSURE_OVERRIDE=normal \
ATOMIUM_DOCTOR_PLIST_PATH="$FAKE_PLIST" \
bash "$DOCTOR_SCRIPT" audit --repo "$DOC_REPO" >/dev/null
echo "  [OK] resource_doctor audit succeeded even with prunable/broken worktree"

dry_out="$(
  ATOMIUM_DOCTOR_FREE_GIB_OVERRIDE=24 \
  ATOMIUM_DOCTOR_SWAP_USED_MIB_OVERRIDE=1024 \
  ATOMIUM_DOCTOR_PRESSURE_OVERRIDE=normal \
  ATOMIUM_DOCTOR_PLIST_PATH="$FAKE_PLIST" \
  bash "$DOCTOR_SCRIPT" reclaim-caches --dry-run --repo "$DOC_REPO"
)"
for keep_file in \
  "$DOC_REPO/target/main_keep.o" \
  "$tmp/wt_merged/target/dummy.o" \
  "$tmp/wt_merged/native-helpers/foo/.build/bar.o" \
  "$tmp/wt_unmerged/target/keep.o" \
  "$tmp/wt_pinned/target/atomiumd" \
  "$tmp/wt_dirty/target/keep_dirty.o" \
  "$tmp/wt_broken/target/keep_broken.o"; do
  if [[ ! -f "$keep_file" ]]; then
    echo "[FAIL] dry-run modified $keep_file" >&2
    exit 1
  fi
done
echo "  [OK] resource_doctor reclaim-caches --dry-run left all files untouched"

# 5. Apply reclaims only eligible merged clean unpinned worktree caches
apply_out="$(
  ATOMIUM_DOCTOR_FREE_GIB_OVERRIDE=24 \
  ATOMIUM_DOCTOR_SWAP_USED_MIB_OVERRIDE=1024 \
  ATOMIUM_DOCTOR_PRESSURE_OVERRIDE=normal \
  ATOMIUM_DOCTOR_PLIST_PATH="$FAKE_PLIST" \
  bash "$DOCTOR_SCRIPT" reclaim-caches --apply --repo "$DOC_REPO"
)"
if [[ -e "$tmp/wt_merged/target" || -e "$tmp/wt_merged/native-helpers/foo/.build" ]]; then
  echo "[FAIL] merged eligible worktree caches were not reclaimed" >&2
  printf '%s\n' "$apply_out" >&2
  exit 1
fi
for protected_file in \
  "$DOC_REPO/target/main_keep.o" \
  "$tmp/wt_unmerged/target/keep.o" \
  "$tmp/wt_pinned/target/atomiumd" \
  "$tmp/wt_dirty/target/keep_dirty.o" \
  "$tmp/wt_broken/target/keep_broken.o"; do
  if [[ ! -f "$protected_file" ]]; then
    echo "[FAIL] protected cache was unexpectedly deleted: $protected_file" >&2
    printf '%s\n' "$apply_out" >&2
    exit 1
  fi
done
echo "  [OK] resource_doctor reclaim-caches --apply reclaimed wt_merged and protected main/unmerged/pinned/dirty/broken caches"

echo "All shell script checks passed."
