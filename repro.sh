#!/usr/bin/env bash
###############################################################################
# repro.sh — demonstrate that macOS first-exec Gatekeeper/syspolicyd code
#            assessment cost scales ~linearly with the SIZE (entry count) of
#            the executable's ENCLOSING directory.
#
# THEORY (what we are demonstrating):
#   First exec of a fresh Mach-O triggers a synchronous code assessment:
#     SecStaticCodeCreateWithPath
#       -> Security::CodeSigning::DiskRep::bestGuess
#         -> _CFBundleCreateWithExecutableURLIfMightBeBundle / _CFBundleCreate
#           -> _CFBundleGetBundleVersionForURL
#             -> _CFIterateDirectory -> readdir -> getdirentries64
#   i.e. to decide whether the binary is the main executable of a *bundle*,
#   CoreFoundation ENUMERATES THE WHOLE ENCLOSING DIRECTORY. So assessment
#   wall-time grows ~O(N) in the number of sibling files N.
#   (Confirmed against Apple's open-source Security: OSX/libsecurity_codesigning
#    /lib/diskrep.cpp, DiskRep::bestGuess.)
#
# WHAT THIS SCRIPT MEASURES, per N in {0,100,1000,10000,50000,100000,200000}:
#   Path A (real-world exec):  first-exec ms  vs  cached-exec ms  of a
#           freshly-linked (fresh-cdhash) trivial Mach-O placed inside a dir
#           holding N junk siblings. assess_ms = first - cached.
#   Path B (deterministic):    time of `spctl --assess -t execute
#           --ignore-cache -v` on a CONSTANT binary in the same dir. spctl
#           always runs SecAssessment -> SecStaticCode -> DiskRep::bestGuess,
#           and --ignore-cache defeats the per-cdhash cache, so any scaling is
#           purely the O(N) directory enumeration. This is the robust fallback
#           if plain exec of a non-quarantined local binary does not assess.
#
# SAFETY: exactly 2 execs (Path A) + a few assessments (Path B) PER N — a
#   couple dozen total, NOT thousands. This measures O(N) WITHOUT triggering
#   the syspolicyd FD/CPU wedge (that wedge needs thousands of denied execs/s).
#   syspolicyd CPU is sampled before/after each N and the run ABORTS if it
#   keeps climbing while we are idle.
#
# DESIGN NOTE: this is intended to be run once, under monitoring. It is
#   read-mostly except for its own scratch WORKDIR, which it removes at the end.
###############################################################################

set -euo pipefail

# ------------------------------- config --------------------------------------
N_LIST=(0 100 1000 10000 50000 100000 200000)   # sibling-file counts to sweep (200k ≈ real deps/)
SPCTL_REPEATS=3                           # median over this many spctl timings
IDLE_GUARD_SLEEP=3                         # seconds of "do nothing" idle probe
IDLE_CPU_ABORT=2.0                         # abort if syspolicyd burns > this CPU
                                          # (seconds) during the idle probe
# Scratch space MUST be on a local, exec-allowed, APFS volume (NOT SMB/NFS,
# NOT a `noexec` mount). $TMPDIR/$HOME are fine.
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/gk_dirscale.XXXXXX")"
BUILD="$WORKDIR/_build"
mkdir -p "$BUILD"

RESULTS="$WORKDIR/results.tsv"
printf 'N\tmkfiles_s\tfirstA_ms\tcachedA_ms\tassessA_ms\tspctlB_ms\tsp_dCPU_s\n' > "$RESULTS"

# ------------------------------- helpers -------------------------------------

log() { printf '[%(%H:%M:%S)T] %s\n' -1 "$*" >&2; }

cleanup() { rm -rf "$WORKDIR" 2>/dev/null || true; }
trap cleanup EXIT

# --- syspolicyd health -------------------------------------------------------
SP_PID="$(pgrep -x syspolicyd | head -n1 || true)"

# cumulative CPU seconds of a pid, parsing ps `time` (dd-hh:mm:ss / hh:mm:ss / mm:ss)
sp_cpu_secs() {
  local pid="$1" t
  t="$(ps -o time= -p "$pid" 2>/dev/null | tr -d ' ')" || return 1
  [ -n "$t" ] || return 1
  awk -v s="$t" 'BEGIN{
    d=0; split(s,a,"-");
    if (length(a)==2){ d=a[1]; s=a[2] } else { s=a[1] }
    n=split(s,b,":"); v=0; for(i=1;i<=n;i++) v=v*60+b[i];
    print v + d*86400
  }'
}

# abort if syspolicyd keeps eating CPU while we sit idle (early wedge signal)
syspolicyd_idle_guard() {
  [ -n "$SP_PID" ] || { log "WARN: syspolicyd pid not found; skipping idle guard"; return 0; }
  local c0 c1 d
  c0="$(sp_cpu_secs "$SP_PID" || echo 0)"
  sleep "$IDLE_GUARD_SLEEP"
  c1="$(sp_cpu_secs "$SP_PID" || echo 0)"
  d="$(awk -v a="$c0" -v b="$c1" 'BEGIN{printf "%.2f", b-a}')"
  log "idle-guard: syspolicyd burned ${d}s CPU while idle (${IDLE_GUARD_SLEEP}s)"
  awk -v d="$d" -v lim="$IDLE_CPU_ABORT" 'BEGIN{exit !(d>lim)}' && {
    log "ABORT: syspolicyd appears to be running away (idle CPU ${d}s > ${IDLE_CPU_ABORT}s)."
    log "       Recover with: sudo launchctl bootout system/com.apple.security.syspolicy"
    exit 3
  }
  return 0
}

# --- fast creation of N sibling files (single process; no per-file fork) -----
make_siblings() {  # $1=dir  $2=N
  python3 - "$1" "$2" <<'PY'
import os, sys
d, n = sys.argv[1], int(sys.argv[2])
# NOTE: neutral names ONLY. Never create Info.plist / Contents / Resources /
# Versions here, or CFBundle might treat the dir as a real bundle and change
# the code path we are measuring.
for i in range(n):
    open(os.path.join(d, "pad_%08d" % i), "wb").close()
PY
}

# --- build a trivial arm64 Mach-O --------------------------------------------
# $1=output path  $2=unique build token (embed to force a fresh cdhash)
build_binary() {
  local out="$1" token="$2" src="$BUILD/probe_$$.c"
  cat > "$src" <<EOF
/* Unique token lands in __TEXT/__const so every build hashes to a distinct
   cdhash -> guarantees an UNCACHED assessment for Path A. */
__attribute__((used)) static volatile const char build_id[] = "$token";
int main(void){ return 0; }
EOF
  # -arch arm64: force native Apple-Silicon path (avoid Rosetta AOT confound).
  # ld ad-hoc/linker-signs the output automatically on arm64, so it runs.
  cc -arch arm64 -O0 -o "$out" "$src"
  rm -f "$src"
}

# --- timing (NO 1s polling floor: python perf_counter around a BLOCKING run) --
# timer.py <repeats> <exec|spctl> <target>  -> prints median wall-time in ms
cat > "$BUILD/timer.py" <<'PY'
import subprocess, sys, time, statistics
repeats = int(sys.argv[1]); mode = sys.argv[2]; target = sys.argv[3]
def once():
    if mode == "exec":
        cmd = [target]
    else:  # spctl: synchronous SecAssessment; --ignore-cache forces re-eval
        cmd = ["/usr/sbin/spctl","--assess","--type","execute","--ignore-cache","-v",target]
    t0 = time.perf_counter()
    subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)  # WAITS
    return (time.perf_counter() - t0) * 1000.0
xs = [once() for _ in range(repeats)]
print("%.3f" % statistics.median(xs))
PY
timer() { python3 "$BUILD/timer.py" "$@"; }

# ------------------------------- preflight -----------------------------------
log "WORKDIR=$WORKDIR"
[ "$(uname -m)" = "arm64" ] || log "WARN: not arm64 ($(uname -m)); results reflect a different exec path"
log "macOS: $(sw_vers -productVersion 2>/dev/null || echo '?')  syspolicyd pid: ${SP_PID:-none}"
log "spctl status: $(spctl --status 2>&1 || true)"
command -v cc >/dev/null       || { log "FATAL: no cc/clang"; exit 1; }
command -v python3 >/dev/null   || { log "FATAL: no python3"; exit 1; }

# One CONSTANT binary for Path B (content held fixed -> any scaling is pure N).
BIN0="$BUILD/probe_const"
build_binary "$BIN0" "const-baseline"

# ------------------------------- main sweep ----------------------------------
for N in "${N_LIST[@]}"; do
  DIR="$WORKDIR/d_$N"; mkdir -p "$DIR"

  # 1) populate N neutral siblings, timed
  t0="$(python3 -c 'import time;print(time.perf_counter())')"
  make_siblings "$DIR" "$N"
  t1="$(python3 -c 'import time;print(time.perf_counter())')"
  MKS="$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.2f", b-a}')"

  sp_before="$(sp_cpu_secs "${SP_PID:-0}" 2>/dev/null || echo 0)"

  # 2) Path B — CONSTANT binary, forced re-assessment, median of SPCTL_REPEATS
  cp "$BIN0" "$DIR/probeB"
  SPCTLB="$(timer "$SPCTL_REPEATS" spctl "$DIR/probeB")"

  # 3) Path A — FRESH-cdhash binary; first exec (uncached) then second (cached)
  build_binary "$DIR/probeA" "n=${N}-t=$(date +%s%N)-$RANDOM"
  FIRSTA="$(timer 1 exec "$DIR/probeA")"    # first exec  -> may assess (slow)
  CACHEDA="$(timer 1 exec "$DIR/probeA")"   # second exec -> cached  (fast)
  ASSESSA="$(awk -v f="$FIRSTA" -v c="$CACHEDA" 'BEGIN{printf "%.3f", f-c}')"

  sp_after="$(sp_cpu_secs "${SP_PID:-0}" 2>/dev/null || echo 0)"
  SPD="$(awk -v a="$sp_before" -v b="$sp_after" 'BEGIN{printf "%.2f", b-a}')"

  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$N" "$MKS" "$FIRSTA" "$CACHEDA" "$ASSESSA" "$SPCTLB" "$SPD" | tee -a "$RESULTS"

  # 4) cleanup this N's dir BEFORE the next (keeps peak disk/inodes bounded)
  rm -rf "$DIR"

  # 5) safety: make sure syspolicyd settles and is not running away
  syspolicyd_idle_guard
done

# ------------------------------- report --------------------------------------
echo
echo "==== N vs assessment wall-time (ms) ===="
column -t -s $'\t' "$RESULTS"
echo
echo "Interpretation:"
echo "  * firstA_ms and spctlB_ms should climb ~linearly with N."
echo "  * cachedA_ms should stay flat (≈ python+fork+tiny-main baseline)."
echo "  * assessA_ms (= firstA-cachedA) isolates the first-exec assessment cost."
echo "  * If firstA/assessA are flat but spctlB climbs: plain exec of a"
echo "    non-quarantined local binary is NOT triggering the assessment on this"
echo "    system — Path B (spctl) is then the demonstration of the O(N) cost."
