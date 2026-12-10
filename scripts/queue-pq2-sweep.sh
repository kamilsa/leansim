#!/bin/bash
# Stale-N sweep, announce and pull, EIP-8529 rule on: N x announce interval x seed.
# Four workers on 24 CPUs each take jobs from a shared list; each run is gated when it ends.
#   queue-sweep.sh          write the job list (timing probe first) and start the workers
set -uo pipefail
cd "$(dirname "$0")/.."
export XDG_RUNTIME_DIR=/run/user/$(id -u)
OUT=output-pq2
JOBS=$OUT/sweep-jobs.txt
LOCK=$OUT/sweep-jobs.lock

worker() { local cpus=$1
  while true; do
    local job
    job=$(flock "$LOCK" bash -c "head -1 $JOBS; sed -i 1d $JOBS")
    [ -z "$job" ] && break
    read -r n ms seed <<< "$job"
    local name=ap-s$n-i$ms-$seed
    ./run-pq2.sh one "$name" "$cpus" --seeds "$seed" --parallelism 24 \
      --waggle-push-window-ms 0 --waggle-request-delay-ms 0 --waggle-skip-complete-peers \
      --waggle-announce-mode stale --waggle-announce-peers "$n" --waggle-announce-interval-ms "$ms"
    { echo "== $name"; python3 scripts/check-pq2-run.py "$OUT/$name" --expect-skips 2>&1 | tail -4; } >> $OUT/sweep-gate.txt
  done
  echo "worker $cpus done" >> $OUT/status
}

if [ "${1:-}" = worker ]; then worker "$2"; exit; fi

{
  # Timing probe: one N at every interval.
  for ms in 25 50 100 200; do echo "6 $ms 42"; done
  for seed in 42 43 44; do
    for ms in 25 50 100 200; do
      for n in 1 2 3 4 6 8 12 16 24 32 64 181; do
        [ "$seed" = 42 ] && [ "$n" = 6 ] && continue
        echo "$n $ms $seed"
      done
    done
  done
} > $JOBS
echo "jobs $(wc -l < $JOBS)"
for cpus in 0-23 24-47 48-71 72-95; do
  setsid nohup "$0" worker $cpus > /dev/null 2>&1 < /dev/null &
  sleep 2
done
