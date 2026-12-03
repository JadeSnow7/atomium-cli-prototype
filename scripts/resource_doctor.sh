#!/usr/bin/env bash
set -euo pipefail

export LC_ALL=C

SCRIPT_NAME="$(basename "${BASH_SOURCE[0]}")"
DEFAULT_REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

usage() {
  cat <<EOF
Usage:
  $SCRIPT_NAME [audit] [--repo <dir>]
  $SCRIPT_NAME env [--repo <dir>] [--allow-red]
  $SCRIPT_NAME reclaim-caches (--dry-run | --apply) [--repo <dir>] [--include-unmerged] [--include-main]
  $SCRIPT_NAME --help

Subcommands:
  audit           Read-only host disk/swap/memory pressure and git worktree audit (default).
  env             Emit throttled CARGO_BUILD_JOBS / RUST_TEST_THREADS exports; exits 75 on Red unless --allow-red.
  reclaim-caches  Safely reclaim reproducible Rust target and Swift .build caches under eligible worktrees.

Test/Override environment variables (non-secret):
  ATOMIUM_DOCTOR_FREE_GIB_OVERRIDE
  ATOMIUM_DOCTOR_SWAP_USED_MIB_OVERRIDE
  ATOMIUM_DOCTOR_PRESSURE_OVERRIDE (normal|warn|critical)
  ATOMIUM_DOCTOR_PLIST_PATH
EOF
}

is_uint() {
  [[ "$1" =~ ^[0-9]+$ ]]
}

resolve_repo_root() {
  local candidate="$1"
  if [[ ! -d "$candidate" ]]; then
    echo "[ERROR] repository directory does not exist: $candidate" >&2
    exit 2
  fi
  local root
  if ! root="$(git -C "$candidate" rev-parse --show-toplevel 2>/dev/null)"; then
    echo "[ERROR] not a git repository: $candidate" >&2
    exit 2
  fi
  printf '%s\n' "$root"
}

plist_path_default() {
  if [[ -n "${ATOMIUM_DOCTOR_PLIST_PATH:-}" ]]; then
    printf '%s\n' "$ATOMIUM_DOCTOR_PLIST_PATH"
  elif [[ -n "${HOME:-}" ]]; then
    printf '%s\n' "$HOME/Library/LaunchAgents/io.atomium.daemon.plist"
  else
    printf '%s\n' ""
  fi
}

extract_plist_program() {
  local plist="$1"
  if [[ -z "$plist" || ! -f "$plist" ]]; then
    printf 'none\n'
    return
  fi
  local flat prog
  flat="$(tr '\r\n' '  ' < "$plist")"
  prog="$(printf '%s' "$flat" | sed -n 's/.*<key>ProgramArguments<\/key>[[:space:]]*<array>[[:space:]]*<string>\([^<]*\)<\/string>.*/\1/p' | head -n 1)"
  if [[ -z "$prog" ]]; then
    prog="$(printf '%s' "$flat" | sed -n 's/.*<key>Program<\/key>[[:space:]]*<string>\([^<]*\)<\/string>.*/\1/p' | head -n 1)"
  fi
  if [[ -n "$prog" ]]; then
    printf '%s\n' "$prog"
  else
    printf 'unknown\n'
  fi
}

is_plist_pinned() {
  local wt="$1"
  local plist="$2"
  [[ -n "$plist" && -f "$plist" ]] || return 1

  local wt_clean="${wt%/}"
  if grep -Fq "${wt_clean}/" "$plist" 2>/dev/null || grep -Fq ">${wt_clean}<" "$plist" 2>/dev/null; then
    return 0
  fi

  if [[ -d "$wt_clean" ]]; then
    local wt_canon
    wt_canon="$(cd "$wt_clean" 2>/dev/null && pwd -P || true)"
    if [[ -n "$wt_canon" ]]; then
      if grep -Fq "${wt_canon}/" "$plist" 2>/dev/null || grep -Fq ">${wt_canon}<" "$plist" 2>/dev/null; then
        return 0
      fi
      case "$wt_canon" in
        /private/*)
          local alias_path="${wt_canon#/private}"
          if grep -Fq "${alias_path}/" "$plist" 2>/dev/null || grep -Fq ">${alias_path}<" "$plist" 2>/dev/null; then
            return 0
          fi
          ;;
      esac
    fi
  fi
  return 1
}

read_host_metrics() {
  local repo="$1"

  # 1. Available disk space (MiB / GiB)
  if [[ -n "${ATOMIUM_DOCTOR_FREE_GIB_OVERRIDE:-}" ]]; then
    if ! is_uint "$ATOMIUM_DOCTOR_FREE_GIB_OVERRIDE"; then
      echo "[ERROR] ATOMIUM_DOCTOR_FREE_GIB_OVERRIDE must be a non-negative integer" >&2
      exit 2
    fi
    DISK_AVAIL_MIB=$((ATOMIUM_DOCTOR_FREE_GIB_OVERRIDE * 1024))
    DISK_AVAIL_GIB="${ATOMIUM_DOCTOR_FREE_GIB_OVERRIDE}.0"
    DISK_SOURCE="override"
  else
    local avail_kib
    avail_kib="$(df -Pk "$repo" | awk 'NR==2 {print $4}')"
    if ! is_uint "$avail_kib"; then
      echo "[ERROR] failed to parse df -Pk output for $repo" >&2
      exit 1
    fi
    DISK_AVAIL_MIB=$((avail_kib / 1024))
    DISK_AVAIL_GIB="$(awk -v k="$avail_kib" 'BEGIN { printf "%.1f", k / 1048576 }')"
    DISK_SOURCE="df"
  fi

  # 2. Swap used (MiB)
  if [[ -n "${ATOMIUM_DOCTOR_SWAP_USED_MIB_OVERRIDE:-}" ]]; then
    if ! is_uint "$ATOMIUM_DOCTOR_SWAP_USED_MIB_OVERRIDE"; then
      echo "[ERROR] ATOMIUM_DOCTOR_SWAP_USED_MIB_OVERRIDE must be a non-negative integer" >&2
      exit 2
    fi
    SWAP_USED_MIB="$ATOMIUM_DOCTOR_SWAP_USED_MIB_OVERRIDE"
    SWAP_DISPLAY="${SWAP_USED_MIB} MiB (override)"
  elif command -v sysctl >/dev/null 2>&1; then
    local swap_line swap_parsed
    swap_line="$(sysctl vm.swapusage 2>/dev/null || true)"
    swap_parsed="$(printf '%s' "$swap_line" | awk '{for (i=1; i<=NF; i++) if ($i == "used" && $(i+1) == "=") {val=$(i+2); gsub(/[^0-9.]/, "", val); printf "%d", int(val); exit}}')"
    if [[ -n "$swap_parsed" ]] && is_uint "$swap_parsed"; then
      SWAP_USED_MIB="$swap_parsed"
      SWAP_DISPLAY="${SWAP_USED_MIB} MiB"
    else
      SWAP_USED_MIB=0
      SWAP_DISPLAY="n/a (0 MiB)"
    fi
  else
    SWAP_USED_MIB=0
    SWAP_DISPLAY="n/a (0 MiB)"
  fi

  # 3. Memory pressure (normal | warn | critical)
  if [[ -n "${ATOMIUM_DOCTOR_PRESSURE_OVERRIDE:-}" ]]; then
    case "$ATOMIUM_DOCTOR_PRESSURE_OVERRIDE" in
      normal|warn|critical)
        MEM_PRESSURE="$ATOMIUM_DOCTOR_PRESSURE_OVERRIDE"
        PRESSURE_SOURCE="override"
        ;;
      *)
        echo "[ERROR] ATOMIUM_DOCTOR_PRESSURE_OVERRIDE must be normal, warn, or critical" >&2
        exit 2
        ;;
    esac
  elif command -v sysctl >/dev/null 2>&1; then
    local level
    level="$(sysctl -n kern.memorystatus_vm_pressure_level 2>/dev/null || true)"
    case "$level" in
      1) MEM_PRESSURE="normal"; PRESSURE_SOURCE="sysctl" ;;
      2) MEM_PRESSURE="warn"; PRESSURE_SOURCE="sysctl" ;;
      4) MEM_PRESSURE="critical"; PRESSURE_SOURCE="sysctl" ;;
      *) MEM_PRESSURE="normal"; PRESSURE_SOURCE="fallback" ;;
    esac
  else
    MEM_PRESSURE="normal"
    PRESSURE_SOURCE="fallback"
  fi

  # 4. Watermark classification (strictest condition wins)
  # Thresholds (MiB): 8 GiB = 8192, 12 GiB = 12288, 20 GiB = 20480; Swap: 6 GiB = 6144, 8 GiB = 8192
  if (( DISK_AVAIL_MIB < 8192 )) || [[ "$MEM_PRESSURE" == "critical" ]]; then
    WATERMARK="Red"
  elif (( DISK_AVAIL_MIB < 12288 )) || (( SWAP_USED_MIB >= 8192 )) || [[ "$MEM_PRESSURE" == "warn" ]]; then
    WATERMARK="Orange"
  elif (( DISK_AVAIL_MIB < 20480 )) || (( SWAP_USED_MIB >= 6144 )); then
    WATERMARK="Yellow"
  else
    WATERMARK="Green"
  fi
}

dir_size_kib() {
  local path="$1"
  if [[ -d "$path" ]]; then
    du -sk "$path" 2>/dev/null | awk '{print $1}' || echo 0
  else
    echo 0
  fi
}

format_kib() {
  local kib="$1"
  if (( kib == 0 )); then
    printf '0B'
  elif (( kib >= 1048576 )); then
    awk -v k="$kib" 'BEGIN { printf "%.1fGiB", k / 1048576 }'
  elif (( kib >= 1024 )); then
    awk -v k="$kib" 'BEGIN { printf "%.1fMiB", k / 1024 }'
  else
    printf '%dKiB' "$kib"
  fi
}

count_open_procs_for_dir() {
  local dir="$1"
  if ! command -v lsof >/dev/null 2>&1 || [[ ! -d "$dir" ]]; then
    echo 0
    return
  fi
  local pids
  pids="$(lsof -n -P -F p +D "$dir" 2>/dev/null | grep '^p' | sort -u | wc -l | tr -d ' ' || true)"
  if is_uint "${pids:-0}"; then
    echo "${pids:-0}"
  else
    echo 0
  fi
}

collect_cache_dirs_for_worktree() {
  local wt="$1"
  CACHE_DIRS=()
  if [[ -d "$wt/target" ]]; then
    CACHE_DIRS+=("$wt/target")
  fi
  if [[ -d "$wt/native-helpers" ]]; then
    local build_dir
    while IFS= read -r build_dir; do
      [[ -n "$build_dir" && -d "$build_dir" ]] && CACHE_DIRS+=("$build_dir")
    done < <(find "$wt/native-helpers" -maxdepth 2 -type d -name ".build" 2>/dev/null | sort)
  fi
}

has_main_branch() {
  local repo="$1"
  git -C "$repo" rev-parse --verify -q refs/heads/main >/dev/null 2>&1
}

is_commit_in_main() {
  local repo="$1"
  local sha="$2"
  if [[ -z "$sha" ]] || ! has_main_branch "$repo"; then
    echo "unknown"
    return
  fi
  if ! git -C "$repo" cat-file -e "${sha}^{commit}" 2>/dev/null; then
    echo "unknown"
    return
  fi
  if git -C "$repo" merge-base --is-ancestor "$sha" main 2>/dev/null; then
    echo "yes"
  else
    echo "no"
  fi
}

worktree_dirty_count() {
  local wt="$1"
  if ! git -C "$wt" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    return 1
  fi
  local dirty_out
  if ! dirty_out="$(git -C "$wt" status --porcelain --untracked-files=all 2>/dev/null)"; then
    return 1
  fi
  if [[ -n "$dirty_out" ]]; then
    printf '%s\n' "$dirty_out" | wc -l | tr -d ' '
  else
    echo 0
  fi
}

walk_worktrees() {
  local repo="$1"
  local callback="$2"
  local cur_wt="" cur_head="" cur_branch="" cur_prunable=0 cur_idx=0
  local line
  while IFS= read -r line || [[ -n "$line" ]]; do
    if [[ -z "$line" ]]; then
      if [[ -n "$cur_wt" ]]; then
        "$callback" "$cur_wt" "$cur_head" "$cur_branch" "$cur_prunable" "$cur_idx"
        cur_idx=$((cur_idx + 1))
        cur_wt="" cur_head="" cur_branch="" cur_prunable=0
      fi
      continue
    fi
    case "$line" in
      worktree\ *) cur_wt="${line#worktree }" ;;
      HEAD\ *) cur_head="${line#HEAD }" ;;
      branch\ *)
        cur_branch="${line#branch }"
        cur_branch="${cur_branch#refs/heads/}"
        ;;
      detached) cur_branch="DETACHED" ;;
      prunable*) cur_prunable=1 ;;
    esac
  done < <(git -C "$repo" worktree list --porcelain)

  if [[ -n "$cur_wt" ]]; then
    "$callback" "$cur_wt" "$cur_head" "$cur_branch" "$cur_prunable" "$cur_idx"
  fi
}

run_audit() {
  local repo="$1"
  local plist
  plist="$(plist_path_default)"
  read_host_metrics "$repo"

  local plist_exists="false"
  [[ -n "$plist" && -f "$plist" ]] && plist_exists="true"
  local plist_prog
  plist_prog="$(extract_plist_program "$plist")"

  echo "=== Atomium Resource Doctor (audit) ==="
  echo "repo=$repo"
  echo "disk_avail_gib=${DISK_AVAIL_GIB} disk_avail_mib=${DISK_AVAIL_MIB} disk_source=${DISK_SOURCE}"
  echo "swap_used=${SWAP_DISPLAY} memory_pressure=${MEM_PRESSURE}(${PRESSURE_SOURCE})"
  echo "watermark=${WATERMARK}"
  echo "plist_path=${plist:-none} plist_exists=${plist_exists} plist_program=${plist_prog}"
  echo "--- worktrees ---"

  local total_cache_kib=0 reclaimable_kib=0

  emit_audit_worktree() {
    local wt="$1" head_sha="$2" branch="$3" is_prunable="$4" idx="$5"
    local is_main="no"
    (( idx == 0 )) && is_main="yes"
    local short_sha="unknown"
    [[ -n "$head_sha" ]] && short_sha="${head_sha:0:7}"
    local in_main
    in_main="$(is_commit_in_main "$repo" "$head_sha")"

    local pinned="no"
    if is_plist_pinned "$wt" "$plist"; then
      pinned="yes"
    fi

    if [[ ! -d "$wt" ]]; then
      echo "worktree=$wt status=prunable is_main=$is_main branch=${branch:-DETACHED} sha=$short_sha in_main=$in_main dirty_files=0 target=none nh_build=none open_procs=0 plist_pinned=$pinned action=git_worktree_prune"
      return
    fi

    local tgt_kib nh_kib=0
    tgt_kib="$(dir_size_kib "$wt/target")"
    if [[ -d "$wt/native-helpers" ]]; then
      local bdir bk
      while IFS= read -r bdir; do
        bk="$(dir_size_kib "$bdir")"
        nh_kib=$((nh_kib + bk))
      done < <(find "$wt/native-helpers" -maxdepth 2 -type d -name ".build" 2>/dev/null | sort)
    fi

    local wt_cache_kib=$((tgt_kib + nh_kib))
    total_cache_kib=$((total_cache_kib + wt_cache_kib))

    local tgt_disp nh_disp
    tgt_disp="$([[ "$tgt_kib" -gt 0 ]] && format_kib "$tgt_kib" || echo "none")"
    nh_disp="$([[ "$nh_kib" -gt 0 ]] && format_kib "$nh_kib" || echo "none")"

    local dirty_cnt=""
    if (( is_prunable == 1 )) || ! dirty_cnt="$(worktree_dirty_count "$wt")"; then
      echo "worktree=$wt status=prunable is_main=$is_main branch=${branch:-DETACHED} sha=$short_sha in_main=$in_main dirty_files=unknown target=$tgt_disp nh_build=$nh_disp open_procs=0 plist_pinned=$pinned action=rm_broken_dir_and_git_worktree_prune"
      return
    fi

    local open_procs=0
    collect_cache_dirs_for_worktree "$wt"
    local cdir cprocs
    for cdir in "${CACHE_DIRS[@]+"${CACHE_DIRS[@]}"}"; do
      cprocs="$(count_open_procs_for_dir "$cdir")"
      open_procs=$((open_procs + cprocs))
    done

    local action="keep"
    if [[ "$pinned" == "yes" ]]; then
      action="skip_pinned_by_launchagent"
    elif [[ "$is_main" == "yes" ]]; then
      if (( nh_kib > 0 )); then
        action="keep_main_or_clean_archived_nh"
      else
        action="keep_main"
      fi
    elif [[ "$dirty_cnt" != "0" ]]; then
      action="skip_dirty_worktree"
    elif (( open_procs > 0 )); then
      action="skip_open_processes"
    elif [[ "$in_main" == "yes" ]] && (( wt_cache_kib > 0 )); then
      action="reclaim_caches"
      reclaimable_kib=$((reclaimable_kib + wt_cache_kib))
    elif [[ "$in_main" == "yes" ]]; then
      action="already_clean_merged"
    elif (( wt_cache_kib > 0 )); then
      action="warm_unmerged_keep_or_opt_in"
    fi

    echo "worktree=$wt status=exists is_main=$is_main branch=${branch:-DETACHED} sha=$short_sha in_main=$in_main dirty_files=$dirty_cnt target=$tgt_disp nh_build=$nh_disp open_procs=$open_procs plist_pinned=$pinned action=$action"
  }

  walk_worktrees "$repo" emit_audit_worktree

  echo "--- summary ---"
  echo "total_worktree_caches=$(format_kib "$total_cache_kib") (${total_cache_kib} KiB)"
  echo "auto_reclaimable_merged_caches=$(format_kib "$reclaimable_kib") (${reclaimable_kib} KiB)"
}

run_env() {
  local repo="$1"
  local allow_red="$2"
  read_host_metrics "$repo"

  local jobs threads
  case "$WATERMARK" in
    Green)  jobs=6; threads=4 ;;
    Yellow) jobs=4; threads=2 ;;
    Orange) jobs=2; threads=1 ;;
    Red)
      if [[ "$allow_red" != "1" ]]; then
        echo "[BLOCKED:Red] refusing build env: watermark=Red (disk_avail=${DISK_AVAIL_GIB}GiB, swap=${SWAP_DISPLAY}, pressure=${MEM_PRESSURE}). Reclaim caches first or pass --allow-red." >&2
        exit 75
      fi
      jobs=1
      threads=1
      ;;
  esac

  echo "# watermark=$WATERMARK disk_avail_gib=$DISK_AVAIL_GIB swap_used_mib=$SWAP_USED_MIB memory_pressure=$MEM_PRESSURE"
  echo "export CARGO_BUILD_JOBS=$jobs"
  echo "export RUST_TEST_THREADS=$threads"
}

run_reclaim_caches() {
  local repo="$1"
  local mode="$2"
  local include_unmerged="$3"
  local include_main="$4"

  local plist
  plist="$(plist_path_default)"

  local total_kib=0

  process_reclaim_worktree() {
    local wt="$1" head_sha="$2" _branch="$3" is_prunable="$4" idx="$5"
    local is_main=0
    (( idx == 0 )) && is_main=1

    # Gate 1: missing directory
    if [[ ! -d "$wt" ]]; then
      echo "[SKIP:missing_dir] $wt"
      return
    fi

    # Gate 2: main worktree protection
    if (( is_main == 1 && include_main == 0 )); then
      echo "[SKIP:main_worktree] $wt"
      return
    fi

    # Gate 3: LaunchAgent plist pinning (never bypassed)
    if is_plist_pinned "$wt" "$plist"; then
      echo "[SKIP:pinned_by_launchagent] $wt"
      return
    fi

    # Gate 4: prunable / broken git or dirty worktree protection
    local dirty_cnt=""
    if (( is_prunable == 1 )) || ! dirty_cnt="$(worktree_dirty_count "$wt")"; then
      echo "[SKIP:prunable_or_invalid_git] $wt"
      return
    fi
    if [[ "$dirty_cnt" != "0" ]]; then
      echo "[SKIP:dirty_worktree] $wt (dirty_files=$dirty_cnt)"
      return
    fi

    # Gate 5: unmerged branch protection
    local in_main
    in_main="$(is_commit_in_main "$repo" "$head_sha")"
    if [[ "$in_main" != "yes" ]] && (( include_unmerged == 0 )); then
      echo "[SKIP:unmerged_branch] $wt (in_main=$in_main)"
      return
    fi

    collect_cache_dirs_for_worktree "$wt"
    if (( ${#CACHE_DIRS[@]} == 0 )); then
      echo "[CLEAN:no_caches] $wt"
      return
    fi

    # Gate 6: open process protection
    local cdir cprocs
    for cdir in "${CACHE_DIRS[@]}"; do
      cprocs="$(count_open_procs_for_dir "$cdir")"
      if (( cprocs > 0 )); then
        echo "[SKIP:open_processes] $wt ($cdir has $cprocs open process(es))"
        return
      fi
    done

    for cdir in "${CACHE_DIRS[@]}"; do
      local kib
      kib="$(dir_size_kib "$cdir")"
      total_kib=$((total_kib + kib))
      if [[ "$mode" == "dry-run" ]]; then
        echo "[DRY-RUN] would remove $cdir (${kib} KiB / $(format_kib "$kib"))"
      else
        rm -rf "$cdir"
        echo "[REMOVED] $cdir (${kib} KiB / $(format_kib "$kib"))"
      fi
    done
  }

  walk_worktrees "$repo" process_reclaim_worktree

  if [[ "$mode" == "dry-run" ]]; then
    echo "Summary: mode=dry-run reclaimable_kib=${total_kib} reclaimable_human=$(format_kib "$total_kib")"
  else
    echo "Summary: mode=apply reclaimed_kib=${total_kib} reclaimed_human=$(format_kib "$total_kib")"
  fi
}

main() {
  local subcmd=""
  if (( $# == 0 )); then
    subcmd="audit"
  else
    case "$1" in
      -h|--help)
        usage
        exit 0
        ;;
      audit|env|reclaim-caches)
        subcmd="$1"
        shift
        ;;
      *)
        echo "[ERROR] unknown subcommand: $1" >&2
        usage >&2
        exit 2
        ;;
    esac
  fi

  local repo_arg="$DEFAULT_REPO"
  local allow_red=0
  local dry_run=0
  local apply=0
  local include_unmerged=0
  local include_main=0

  while (( $# > 0 )); do
    case "$1" in
      -h|--help)
        usage
        exit 0
        ;;
      --repo)
        if (( $# < 2 )) || [[ -z "${2:-}" ]]; then
          echo "[ERROR] --repo requires a directory argument" >&2
          exit 2
        fi
        repo_arg="$2"
        shift 2
        ;;
      --allow-red)
        if [[ "$subcmd" != "env" ]]; then
          echo "[ERROR] --allow-red is only valid with 'env'" >&2
          exit 2
        fi
        allow_red=1
        shift
        ;;
      --dry-run)
        if [[ "$subcmd" != "reclaim-caches" ]]; then
          echo "[ERROR] --dry-run is only valid with 'reclaim-caches'" >&2
          exit 2
        fi
        dry_run=1
        shift
        ;;
      --apply)
        if [[ "$subcmd" != "reclaim-caches" ]]; then
          echo "[ERROR] --apply is only valid with 'reclaim-caches'" >&2
          exit 2
        fi
        apply=1
        shift
        ;;
      --include-unmerged)
        if [[ "$subcmd" != "reclaim-caches" ]]; then
          echo "[ERROR] --include-unmerged is only valid with 'reclaim-caches'" >&2
          exit 2
        fi
        include_unmerged=1
        shift
        ;;
      --include-main)
        if [[ "$subcmd" != "reclaim-caches" ]]; then
          echo "[ERROR] --include-main is only valid with 'reclaim-caches'" >&2
          exit 2
        fi
        include_main=1
        shift
        ;;
      *)
        echo "[ERROR] unknown option for '$subcmd': $1" >&2
        exit 2
        ;;
    esac
  done

  local repo
  repo="$(resolve_repo_root "$repo_arg")"

  case "$subcmd" in
    audit)
      run_audit "$repo"
      ;;
    env)
      run_env "$repo" "$allow_red"
      ;;
    reclaim-caches)
      if (( dry_run + apply != 1 )); then
        echo "[ERROR] reclaim-caches requires exactly one of --dry-run or --apply" >&2
        exit 2
      fi
      local mode="dry-run"
      (( apply == 1 )) && mode="apply"
      run_reclaim_caches "$repo" "$mode" "$include_unmerged" "$include_main"
      ;;
  esac
}

main "$@"
