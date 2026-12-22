# Speedle Rust Engine — CLI Reference

All four binaries live in workspace crate `speedle-bins` (`rust/crates/speedle-bins`):
- `cargo build --manifest-path rust/Cargo.toml -p speedle-bins`

---

## 1. `speedle-pms` & `speedle-ads` Server Flags

Precedence: **CLI flag > `SPDL_<UPPER_SNAKE_FLAG>` env var > `--config-file` JSON**.

### Core Server & TLS Flags
| Flag | Env Var | Default (`pms` / `ads`) | Description |
|---|---|---|---|
| `-k, --config-file` | `SPDL_CONFIG_FILE` | `""` | Path to JSON config file (`pkg/cfg` schema) |
| `--endpoint` | `SPDL_ENDPOINT` | `0.0.0.0:6733` / `0.0.0.0:6734` | REST HTTP(S) listen address |
| `--grpc-endpoint` | `SPDL_GRPC_ENDPOINT` | `""` | Optional gRPC listen address (CLI/env only; disabled when empty) |
| `--insecure` | `SPDL_INSECURE` | `false` | String-valued bool (`--insecure=true`) disabling TLS (if `false`, `--cert` and `--key` are required) |
| `--enable-authz` | `SPDL_ENABLE_AUTHZ` | `false` | Enable self-authorization check on server |
| `--cert` / `--key` | `SPDL_CERT` / `SPDL_KEY` | `""` | Server TLS certificate & private key PEM |
| `-c, --client-cert` | `SPDL_CLIENT_CERT` | `""` | Client CA cert PEM for mTLS |
| `-f, --force-client-cert` | `SPDL_FORCE_CLIENT_CERT` | `false` | Require and verify client certificates |
| `--version` / `-h, --help` | — | — | Print version or usage |

### Store & Evaluator Flags
| Flag | Env Var | Default | Description |
|---|---|---|---|
| `--store-type` | `SPDL_STORE_TYPE` | `file` | `file`, `etcd`, `mongodb`, or `mysql` |
| `--enable-watch` | `SPDL_ENABLE_WATCH` | `true` | Enable store watch invalidations (forced `true` on `mysql`) |
| `--store-failure-grace-period` | `SPDL_STORE_FAILURE_GRACE_PERIOD` | `0s` | Grace duration before failing closed on store failure (must be `0s` on `mysql`) |
| `--drop-condition-tokens` | `SPDL_DROP_CONDITION_TOKENS` | `false` | Release condition token slices after planning |
| `--filestore-loc` | `SPDL_FILESTORE_LOC` | `/tmp/speedle-test-file-store.json` | File store JSON or read-only `.spdl` path |
| `--etcdstore-endpoint` | `SPDL_ETCDSTORE_ENDPOINT` | `localhost:2379` | etcd v3 endpoint |
| `--etcdstore-keyprefix` | `SPDL_ETCDSTORE_KEYPREFIX` | `/speedle_ps/` | Key prefix in etcd |
| `--etcdstore-isembedded` | `SPDL_ETCDSTORE_ISEMBEDDED` | `false` | Launch embedded `etcd` subprocess |
| `--etcdstore-embeddedDataDir` | `SPDL_ETCDSTORE_EMBEDDEDDATADIR` | `""` | Data dir for embedded `etcd` |
| `--etcdstore-tls-{cert,key,ca,allowedCN,serverName,crlFile,insecureSkipVerify}` | `SPDL_ETCDSTORE_TLS_*` | `""` / `false` | etcd TLS/mTLS & CRL settings |
| `--mongostore_uri` | `SPDL_MONGOSTORE_URI` | `mongodb://localhost:27017` | MongoDB URI (note underscores!) |
| `--mongostore_database` | `SPDL_MONGOSTORE_DATABASE` | `speedleplus` | MongoDB database name (note underscores!) |
| `--mysqlstore-dsn` | `SPDL_MYSQLSTORE_DSN` | `""` | MySQL DSN (including existing database) |
| `--mysqlstore-init-schema` | `SPDL_MYSQLSTORE_INIT_SCHEMA` | `true` | Create MySQL InnoDB v2 tables if absent |
| `--mysqlstore-poll-interval` | `SPDL_MYSQLSTORE_POLL_INTERVAL` | `1s` | Revision polling interval |
| `--mysqlstore-query-timeout` | `SPDL_MYSQLSTORE_QUERY_TIMEOUT` | `10s` | SQL operation timeout |

### Logging & Token Asserter Flags
- `--log-level`, `--log-formatter` (`text`|`json`), `--log-reportcaller`, `--log-filename`, `--log-maxsize`, `--log-maxbackups`, `--log-maxage`, `--log-localtime`, `--log-compress`
- `--auditlog-level`, `--auditlog-formatter` (default `json`), `--auditlog-reportcaller`, `--auditlog-filename`, `--auditlog-maxsize` (default `10`), `--auditlog-maxbackups` (default `5`), `--auditlog-maxage` (default `0`), `--auditlog-localtime`, `--auditlog-compress`
- `--asserter-endpoint`, `--asserter-client-key`, `--asserter-client-cert`, `--asserter-ca-cert`, `--asserter-client-timeout` (default `5`s)

---

## 2. `spctl` CLI

Precedence: **CLI flag > `SPCTL_<UPPER_SNAKE_FLAG>` env > `~/.speedle` (tokens, mode `0600`) > `~/.spctlconfig`**.

### Global Flags
- `--pms-endpoint` (default `http://127.0.0.1:6733/policy-mgmt/v1/`)
- `--token` (bearer token; refused with `--skipverify` over HTTPS or plain HTTP to non-loopback hosts)
- `--timeout` (default `5s`)
- `--cert`, `--key`, `--cacert`, `--skipverify`

### Subcommands
- **Create**:
  - `spctl create service <name> [--service-type application|k8s-cluster] [--pdl-file <file>]`
  - `spctl create service --json-file <file> | --pdl-file <file>`
  - `spctl create policy [name] --service-name <svc> --pdl-command "<spdl>"`
  - `spctl create policy --service-name <svc> --json-file <file>` (omit positional name when using `--json-file`)
  - `spctl create rolepolicy [name] --service-name <svc> --pdl-command "<spdl>"`
  - `spctl create rolepolicy --service-name <svc> --json-file <file>` (omit positional name when using `--json-file`)
  - `spctl create function <name> --func-url <url> [--cachable] [--cache-ttl <sec>]` or `--json-file <file>`
- **Get**:
  - `spctl get service (--all | <name>...)`
  - `spctl get policy --service-name <svc> (--all | <id>...)`
  - `spctl get rolepolicy --service-name <svc> (--all | <id>...)`
  - `spctl get function (--all | <name>...)`
- **Delete**:
  - `spctl delete service (--all | <name>...)`
  - `spctl delete policy --service-name <svc> (--all | <id>...)`
  - `spctl delete rolepolicy --service-name <svc> (--all | <id>...)`
  - `spctl delete function (--all | <name>...)`
- **Discover** (`file` / `etcd` stores):
  - `spctl discover request [--service-name <svc>] [--last] [-f|--force]`
  - `spctl discover policy --service-name <svc> [--principal-type user|group|entity] [--principal-name <name>] [--principal-IDD <idd>]`
  - `spctl discover reset [--service-name <svc>]`
- **Offline SPDL/JSON Check**:
  - `spctl check policy "<spdl>"`
  - `spctl check rolepolicy "<spdl>"`
  - `spctl check -f <file.spdl|file.json> [-f ...]`
- **Config & Version**:
  - `spctl config --list`
  - `spctl config <key> <val> ...`
  - `printf '%s\n' "$SPCTL_TOKEN" | spctl config token --stdin`
  - `spctl version`

---

## 3. `speedle-dispatch`

Container entrypoint dispatcher (`deployment/container/dispatch`):
- `speedle-dispatch` (no args) → prints `speedle-pms`, `speedle-ads`, `spctl`
- `speedle-dispatch <speedle-pms|speedle-ads|spctl> [args...]` → `exec`s `/<name>` with `args`
