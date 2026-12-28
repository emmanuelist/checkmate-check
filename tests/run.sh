#!/bin/sh
# Runs the tests in three containers at once, with no network access.
set -eu
cd "$(dirname "$0")/.."
python3 build.py --check
docker build -q -t detonate-tests tests >/dev/null
pids=""
for shard in 0 1 2; do
  docker run --rm --network none -v "$PWD:/repo:ro" detonate-tests python3.13 /repo/tests/run_tests.py "$shard/3" &
  pids="$pids $!"
done
status=0
for pid in $pids; do wait "$pid" || status=1; done
exit $status
