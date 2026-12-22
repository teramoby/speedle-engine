#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
printf '%s\n' 'Running Speedle expenses authorization and host callbacks locally...'
exec cargo run --manifest-path rust/Cargo.toml -p speedle-integrations --example embedded_spdl
