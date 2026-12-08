#!/bin/sh
# Read-only metrics sampler for the split view spike (docs/split/SPIKE.md).
# Usage: ssh root@<device> 'sh -s -- [interval_s] [duration_s]' < tools/spike/split-metrics.sh > split-metrics.csv
#   interval_s  seconds between samples (default 10)
#   duration_s  total seconds to sample (default 1800, the 30 minute session)
# It only reads /proc and /etc/os-release: it writes no files and changes no settings. Output on stdout is CSV, with
# the firmware version as a "#" comment line first; problems go to stderr. It samples xochitl's resident memory (RSS)
# and CPU, and the free system memory. It never reads addresses, hostnames, serial numbers, Wi-Fi or document data,
# and the time column is seconds since start (no clock time), so the output is safe to paste into an issue.
# cpu_pct is the share of ONE core, so a multi-threaded xochitl can exceed 100.
# Exits non-zero if xochitl is not running, or if it exits or restarts during the run (a no-go signal in SPIKE.md).
# Elapsed time and the CPU share use /proc/uptime, so they stay right even if a sample runs late. The last sample falls
# on duration_s exactly (the final sleep is shortened). PROC_NAME and CLK_TCK can be overridden to dry-run the script
# against another local process.
set -u

interval="${1:-10}"
duration="${2:-1800}"
proc_name="${PROC_NAME:-xochitl}"
clk_tck="${CLK_TCK:-$(getconf CLK_TCK 2>/dev/null || echo 100)}"

# Leading zeros are rejected: the shell's arithmetic would read 010 as octal while sleep reads it as decimal.
for v in "$interval" "$duration" "$clk_tck"; do
  case "$v" in
    '' | *[!0-9]* | 0*)
      echo "split-metrics: interval, duration and CLK_TCK must be positive whole numbers without leading zeros (got '$v')" >&2
      exit 64
      ;;
  esac
done

# /proc/<pid>/comm is cut to 15 characters, so compare against the cut name. Computed once, not per scan.
want=$(printf '%.15s' "$proc_name")

# First pid whose comm equals the name, skipping this script's own shell. Only used at startup.
find_pid() {
  for d in /proc/[0-9]*; do
    p="${d#/proc/}"
    [ "$p" = "$$" ] && continue
    c=""
    { read -r c < "$d/comm"; } 2>/dev/null
    [ "$c" = "$want" ] && {
      echo "$p"
      return 0
    }
  done
  return 1
}

# "<utime+stime ticks> <starttime ticks>" of a pid. comm may hold spaces, so cut everything up to the closing
# parenthesis first (the next field is then field 3 of proc(5)). Empty output if the process is gone.
proc_stat() {
  sed 's/.*) //' "/proc/$1/stat" 2>/dev/null | awk '{ print $12 + $13, $20 }'
}

meminfo() { awk -v k="$1" '$1 == k":" { print $2 }' /proc/meminfo; }
uptime_cs() { awk '{ printf "%d\n", $1 * 100 }' /proc/uptime; }

gone() {
  echo "split-metrics: $proc_name exited or restarted after about ${1}s: a no-go result. Check journalctl -u xochitl." >&2
  exit 4
}

pid=$(find_pid) || {
  echo "split-metrics: $proc_name is not running, so there is nothing to sample. Start it (for the spike: xovi/start) and run again." >&2
  exit 3
}

fw=$(sed -n 's/^IMG_VERSION="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' /etc/os-release 2>/dev/null | head -n 1)
echo "# firmware=${fw:-unknown} process=$proc_name interval_s=$interval duration_s=$duration"
echo "elapsed_s,rss_kb,cpu_pct,mem_available_kb,mem_total_kb,mem_available_pct"

# The start time identifies this exact process, so a restart is caught even if the pid is reused.
set -- $(proc_stat "$pid")
[ -n "${2:-}" ] || gone 0
prev_ticks="$1"
start_ticks="$2"
t0=$(uptime_cs)
prev_t="$t0"
elapsed=0
while [ "$elapsed" -lt "$duration" ]; do
  step=$((duration - elapsed))
  [ "$step" -gt "$interval" ] && step="$interval"
  sleep "$step"

  now_t=$(uptime_cs)
  elapsed=$(((now_t - t0) / 100))

  set -- $(proc_stat "$pid")
  [ -n "${2:-}" ] && [ "$2" = "$start_ticks" ] || gone "$elapsed"
  cur_ticks="$1"
  rss=$(awk '$1 == "VmRSS:" { print $2 }' "/proc/$pid/status" 2>/dev/null)
  avail=$(meminfo MemAvailable)
  total=$(meminfo MemTotal)
  if [ -z "$rss" ] || [ -z "$avail" ] || [ -z "$total" ]; then
    echo "split-metrics: could not read /proc values after ${elapsed}s ($proc_name may have exited)" >&2
    exit 4
  fi

  awk -v t="$elapsed" -v rss="$rss" -v c0="$prev_ticks" -v c1="$cur_ticks" -v hz="$clk_tck" \
    -v dt="$((now_t - prev_t))" -v av="$avail" -v tot="$total" \
    'BEGIN { printf "%d,%d,%.1f,%d,%d,%.1f\n", t, rss, (c1 - c0) * 10000 / (hz * dt), av, tot, av * 100 / tot }'
  prev_ticks="$cur_ticks"
  prev_t="$now_t"
done
