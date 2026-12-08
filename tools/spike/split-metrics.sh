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
# PROC_NAME and CLK_TCK can be overridden to dry-run the script against another local process.
set -u

interval="${1:-10}"
duration="${2:-1800}"
proc_name="${PROC_NAME:-xochitl}"
clk_tck="${CLK_TCK:-100}"

for v in "$interval" "$duration" "$clk_tck"; do
  case "$v" in
    '' | *[!0-9]*)
      echo "split-metrics: interval, duration and CLK_TCK must be positive whole numbers (got '$v')" >&2
      exit 64
      ;;
  esac
done
if [ "$interval" -lt 1 ] || [ "$duration" -lt 1 ] || [ "$clk_tck" -lt 1 ]; then
  echo "split-metrics: interval, duration and CLK_TCK must be at least 1" >&2
  exit 64
fi

# Matches /proc/<pid>/comm exactly (comm is cut to 15 characters) and skips this script's own shell.
find_pid() {
  for d in /proc/[0-9]*; do
    p="${d#/proc/}"
    [ "$p" = "$$" ] && continue
    [ "$(cat "$d/comm" 2>/dev/null)" = "$(printf '%.15s' "$proc_name")" ] && {
      echo "$p"
      return 0
    }
  done
  return 1
}

# utime + stime in clock ticks. comm may hold spaces, so cut everything up to the closing parenthesis first.
cpu_ticks() {
  sed 's/.*) //' "/proc/$1/stat" 2>/dev/null | awk '{ print $12 + $13 }'
}

meminfo() { awk -v k="$1" '$1 == k":" { print $2 }' /proc/meminfo; }

pid=$(find_pid) || {
  echo "split-metrics: $proc_name is not running, so there is nothing to sample. Start it (for the spike: xovi/start) and run again." >&2
  exit 3
}

fw=$(sed -n 's/^IMG_VERSION="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' /etc/os-release 2>/dev/null | head -n 1)
echo "# firmware=${fw:-unknown} process=$proc_name interval_s=$interval duration_s=$duration"
echo "elapsed_s,rss_kb,cpu_pct,mem_available_kb,mem_total_kb,mem_available_pct"

prev=$(cpu_ticks "$pid")
elapsed=0
while [ "$elapsed" -lt "$duration" ]; do
  sleep "$interval"
  elapsed=$((elapsed + interval))

  now_pid=$(find_pid) || now_pid=""
  if [ "$now_pid" != "$pid" ]; then
    echo "split-metrics: $proc_name exited or restarted after about ${elapsed}s (pid changed): a no-go result. Check journalctl -u xochitl." >&2
    exit 4
  fi

  cur=$(cpu_ticks "$pid")
  rss=$(awk '$1 == "VmRSS:" { print $2 }' "/proc/$pid/status" 2>/dev/null)
  avail=$(meminfo MemAvailable)
  total=$(meminfo MemTotal)
  if [ -z "$cur" ] || [ -z "$rss" ] || [ -z "$avail" ] || [ -z "$total" ]; then
    echo "split-metrics: could not read /proc values after ${elapsed}s ($proc_name may have exited)" >&2
    exit 4
  fi

  awk -v t="$elapsed" -v rss="$rss" -v c0="$prev" -v c1="$cur" -v hz="$clk_tck" -v iv="$interval" \
    -v av="$avail" -v tot="$total" \
    'BEGIN { printf "%d,%d,%.1f,%d,%d,%.1f\n", t, rss, (c1 - c0) * 100 / (hz * iv), av, tot, av * 100 / tot }'
  prev="$cur"
done
