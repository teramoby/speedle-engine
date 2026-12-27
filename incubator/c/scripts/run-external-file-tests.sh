#!/usr/bin/env bash
# Build C binaries, install them where the existing Go runtime tests look,
# then run the file-store external suites that start PMS/ADS and talk HTTP/CLI.
set -euo pipefail
root=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$root/incubator/c"
make all test
gopath=${GOPATH:-$(go env GOPATH)}
mkdir -p "$gopath/bin"
cp speedle-pms speedle-ads spctl "$gopath/bin/"
export GOPATH="$gopath"
export PATH="$gopath/bin:$PATH"
export TEST_OPTS="${TEST_OPTS:--count=1}"
# pmsrest TestMain otherwise starts an in-process Go server and ignores the C PMS.
export SPEEDLE_TEST_EXTERNAL_SERVICES=1
cd "$root"
# Existing scripts source setTestEnv.sh via GOPATH/src/github.com/teramoby/speedle-plus
mkdir -p "$gopath/src/github.com/teramoby"
if [[ ! -e "$gopath/src/github.com/teramoby/speedle-plus" ]]; then
  ln -s "$root" "$gopath/src/github.com/teramoby/speedle-plus"
fi
echo "=== PMS REST file ==="
pkg/svcs/pmsrest/run_file_test.sh
echo "=== ADS REST file ==="
pkg/svcs/adsrest/run_file_test.sh
echo "=== spctl file ==="
cmd/spctl/command/run_file_test.sh
