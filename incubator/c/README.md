# Speedle engine C rewrite

This directory is a C reimplementation of the Speedle product binaries:

- `speedle-pms`
- `speedle-ads`
- `spctl`

The current pass implements the file store, SPDL parsing, condition evaluation,
policy evaluation, REST PMS/ADS, and the CLI commands used by the file-store
external tests. The C servers currently require `--insecure=true`, bind only to
loopback addresses (`127.0.0.1` by default), and refuse to start when TLS or
authentication would otherwise be expected.

## Build

Requires `libjansson-dev`, `libmicrohttpd-dev`, `libcurl4-openssl-dev`,
`libssl-dev`, and `libpcre2-dev`.

```
cd incubator/c
make all test
```

## Verify with existing external tests

```
incubator/c/scripts/run-external-file-tests.sh
```

That script installs the C binaries into `$GOPATH/bin` and runs the existing
file-store PMS REST, ADS REST, and `spctl` suites.

## Not in this pass

etcd, MongoDB, and MySQL stores; gRPC; TLS; custom HTTP/WASM functions;
discover persistence; full diagnose payloads; log rotation; assertion webhook.
