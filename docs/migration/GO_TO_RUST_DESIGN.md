# Speedle-Engine Go-to-Rust Migration Design (`GO_TO_RUST_DESIGN.md`)

> **Target**: Production-equivalent Rust rewrite of `speedle-engine` under `rust/` (coexisting cleanly with the Go module at repository root).  
> **Clean-Room Principle**: Zero third-party authorization, policy, or expression-engine crates (`casbin`, `oso`, `cedar-policy`, `regorus`, `evalexpr`, etc.). All SPDL parsing, condition lexing/parsing/planning/evaluation, RBAC role-graph resolution, and ABAC policy evaluation are implemented from scratch in Rust.  
> **Agent Discovery**: Coding agents should start from [`AGENTS.md`](../../AGENTS.md) and [`ai/CAPABILITIES.json`](../../ai/CAPABILITIES.json), then consult [`ai/API_REFERENCE.md`](../../ai/API_REFERENCE.md), [`ai/CLI_REFERENCE.md`](../../ai/CLI_REFERENCE.md), and [`ai/SPDL_REFERENCE.md`](../../ai/SPDL_REFERENCE.md).

---

## 1. Coexistence & Workspace Architecture

The Rust Cargo workspace lives entirely under `rust/` so root Go tooling (`go test ./...`, `Makefile`, `scripts/ci/*`, `website/`) remains untouched and continues to pass for Go-vs-Rust differential verification and head-to-head benchmarking.

### 1.1 Crate Dependency Graph & WASM Boundary

```
                 +-------------------+
                 |    speedle-api    |  (WASM-safe: traits, types, errors, SUID, Gate)
                 +---------+---------+
                           |
          +----------------+----------------+
          |                                 |
          v                                 v
+-------------------+             +-------------------+
|  speedle-condexpr |             |    speedle-pdl    |  (WASM-safe: SPDL parser/checker)
+---------+---------+             +---------+---------+
          |                                 |
          +----------------+----------------+
                           |
                           v
                 +-------------------+
                 |   speedle-eval    |  (WASM-safe with --no-default-features --features wasm)
                 +---------+---------+
                           |
          +----------------+---------------------------------+
          |                |                |                |
          v                v                v                v
   speedle-runtime   speedle-store-*   speedle-svcs     speedle-integrations
   (cfg, flags,      (file, etcd,      (REST/gRPC       (SDK, middleware,
    log, asserter,    mongodb, mysql)   axum/tonic/TLS)  Docker, K8s, WASM)
    limits)                |                |
          +----------------+----------------+
                           |
                           v
                     speedle-bins (speedle-pms, speedle-ads, spctl, speedle-dispatch)
                           |
                           v
                     speedle-bench (differential Go-vs-Rust harness & Criterion benchmarks)
```

Core crates (`speedle-api`, `speedle-condexpr`, `speedle-pdl`, and `speedle-eval` with `--no-default-features --features wasm`) avoid `tokio`, `reqwest`, `rustls`, and OS-specific filesystem/networking dependencies so they compile cleanly to `wasm32-unknown-unknown` and run in browser/WASM embedders via host-provided custom-function callbacks.

### 1.2 Go Package → Rust Crate & Module Mapping

| Go Package / Path | Rust Crate | Rust Module(s) | Notes |
|---|---|---|---|
| `api/pms` | `speedle-api` | `pms::{types, traits, function, health}` | Exact JSON serde tags (`omitempty`, camelCase), `PolicyStoreManager` async trait |
| `api/ads` | `speedle-api` | `ads::{types, traits, reason}` | `Reason` enum (`0..6`), built-in role/attribute constants |
| `api/ext` | `speedle-api` | `ext` | `CustomerFunctionRequest` / `CustomerFunctionResponse` |
| `pkg/errors` | `speedle-api` | `error` | `ErrorCode` (`SPDL-0000..SPDL-2005`), `SpeedleError` with `code`, `message`, `source` |
| `pkg/suid` | `speedle-api` | `suid` | SHA-1(nanos + hostname + pid + atomic seq) → 13 bytes → lowercase base32[:20] |
| `pkg/subjectutils` | `speedle-api` | `subject` | `encode_principal` (`[idd=<IDD>:]<type>:<name>`) |
| `pkg/svcs/gate` | `speedle-api` | `gate` | Transport-free `Gate`, `Operation`, `RouteKind::{Local, Fallback, Unavailable}`, `dispatch`, `filter_metadata` |
| `pkg/condexpr` | `speedle-condexpr` | `lexer`, `token`, `operator`, `complexity`, `parser`, `planner`, `eval`, `functions`, `diagnostics`, `sql` | Clean-room expression engine; `MaxExpressionTokens=32768`, `MaxExpressionNesting=128` |
| `pkg/eval/condition` | `speedle-condexpr` | `condition::{check, names}` | Compile-time syntax check + referenced variable/operator inspection |
| `pkg/eval/function` | `speedle-condexpr` | `builtins` | `Sqrt`, `Max`, `Min`, `Sum`, `Avg`, `IsSubSet` |
| `pkg/pdl` | `speedle-pdl` | `parser`, `reserved` | `parse_policy`, `parse_role_policy`, `is_reserved`, indicator error formatting |
| `pkg/store/file/spdl.go`, `check.go` | `speedle-pdl` | `spdl_file`, `checker` | Multi-section `.spdl` parser & `check_spdl` / `check_json` multi-error collector |
| `pkg/eval` | `speedle-eval` | `evaluator`, `factory`, `cache::{runtime, policy, role_policy, regex_cache}`, `rbac`, `abac`, `custom_func`, `func_cache`, `assertion_attrs`, `health_watch`, `discover` | Full RBAC/ABAC engine, radix prefix/suffix trees, `FuncResultCache`, fail-closed watch/health |
| `pkg/cfg` | `speedle-runtime` | `cfg` | JSON `Config`, `StoreConfig`, `ServerConfig`, `LogConfig`, `AsserterConfig` |
| `pkg/cmd/flags` | `speedle-runtime` | `flags`, `tls` | `SPDL_*` env + CLI + `--config-file` precedence, TLS/mTLS server builder |
| `pkg/logging` | `speedle-runtime` | `logging` | `tracing` text/JSON formatters, `[AUDIT]` structured events, umask/symlink-safe rotation + gzip |
| `pkg/assertion` | `speedle-runtime` | `assertion` | `WebHookAsserter` (`x-token`, `x-idp`, `x-allowedIDD`, `x-ecid`), TLS/mTLS client |
| `pkg/svcs/pmsimpl` | `speedle-runtime` | `limits` | `MaxServiceNum`, `MaxPolicyNum`, `MaxFunctionNum`, `MaxPolicySize`, `global` policy rejection |
| `pkg/store` | `speedle-runtime` / `speedle-api` | `store_registry`, `discover` | Store builder registry, `DiscoverRequestManager` policy synthesis (50,000 cap, delete 100) |
| `pkg/store/file` | `speedle-store-file` | `store`, `atomic_write`, `watch`, `health`, `discover` | JSON + read-only `.spdl`, `O_NOFOLLOW` temp+fsync+rename, `notify` watcher |
| `pkg/store/etcd` | `speedle-store-etcd` | `store`, `snapshot`, `watch`, `health`, `discover`, `tls`, `embedded` | `/speedle_ps/` prefix, txns, revision-pinned reads, CRL/AllowedCN TLS, embedded `etcd` |
| `pkg/store/mongodb` | `speedle-store-mongodb` | `store`, `bson_model`, `watch`, `health` | Exact lowercase BSON fields, replica-set txns, aggregation counts/filters, change stream |
| `pkg/store/mysql` | `speedle-store-mysql` | `store`, `schema`, `watch`, `health`, `redact` | InnoDB schema v2 (`schema.sql`), `FOR UPDATE` revision locking, DSN/password redaction, poll watch |
| `pkg/svcs/constants.go`, `pkg/httputils` | `speedle-svcs` | `constants`, `http_utils` | `/policy-mgmt/v1/`, `/authz-check/v1/`, `Speedle-Principals`, status mapping, `{"error": ...}` |
| `pkg/svcs/pmsrest` | `speedle-svcs` | `pms_rest` | `axum` PMS REST handlers, `?filter=` evaluator, metadata stamping |
| `pkg/svcs/pmsgrpc` | `speedle-svcs` | `pms_grpc`, `pb::pms` | `tonic` `PolicyManager` service compiled from `pkg/svcs/pmsgrpc/pb/*.proto` |
| `pkg/svcs/adsrest` | `speedle-svcs` | `ads_rest` | `axum` ADS REST handlers, `/healthz`, `/readyz`, 1 MiB body limit, `503` gate handling |
| `pkg/svcs/adsgrpc` | `speedle-svcs` | `ads_grpc`, `pb::ads` | `tonic` `Evaluator` service compiled from `pkg/svcs/adsgrpc/pb/*.proto`, audit record mapping |
| `cmd/speedle-pms` | `speedle-bins` | `bin/speedle_pms` | PMS binary (`0.0.0.0:6733`, optional `--grpc-endpoint`) |
| `cmd/speedle-ads` | `speedle-bins` | `bin/speedle_ads` | ADS binary (`0.0.0.0:6734`, optional `--grpc-endpoint`) |
| `cmd/spctl` | `speedle-bins` | `bin/spctl`, `spctl::{client, config, commands}` | Full `spctl` CLI (`create`, `get`, `delete`, `discover`, `config`, `check`, `version`) |
| `deployment/container/dispatch` | `speedle-bins` | `bin/speedle_dispatch` | Scratch container command dispatcher (`exec` into `/speedle-pms`, `/speedle-ads`, `/spctl`) |
| `samples/*` | `speedle-integrations` | `ads_client`, `middleware`, `docker_authz`, `k8s_webhook`, `wasm_host` | Rust ADS SDK, Axum/Tower middleware, Docker AuthZ adapter, K8s SubjectAccessReview webhook, WASM bridge |
| `benchmarks/eval_b_test.go` + `testutil/*` | `speedle-bench` | `diff_runner`, `benches/*` | Go-vs-Rust differential parity suite & Criterion benchmarks |

---

## 2. Data Models & Serialization Compatibility

### 2.1 JSON Wire Compatibility (`api/pms`, `api/ads`, `pmsrest`, `adsrest`)
All Rust structs use `#[serde(rename_all = "camelCase")]` or explicit `#[serde(rename = "...")]` with `#[serde(default, skip_serializing_if = "...")]` matching Go struct tags:
- **`pms::Policy`**: `id`, `name`, `effect`, `permissions` (`resource`, `resourceExpression`, `actions`), `principals` (`Vec<Vec<String>>` in DNF: outer OR, inner AND), `condition`, `metadata`.
- **`pms::RolePolicy`**: `id`, `name`, `effect`, `roles`, `principals`, `resources`, `resourceExpressions`, `condition`, `metadata`.
- **`pms::Function`**: `name`, `description`, `funcURL` (note uppercase `URL`), `localFuncURL`, `ca`, `resultCachable`, `resultTTL` (note uppercase `TTL`), `params`, `result`, `metadata`.
- **`pms::Service`**: `name`, `type`, `policies`, `rolePolicies`, `metadata`.
- **`pms::PolicyStore`**: `functions`, `services`.
- **`adsrest::JsonContext`**: `subject` (`principals`, `tokenType`, `token`), `serviceName`, `resource`, `action`, `attributes` (`Vec<{ name, type, value }>`).
  - Note: REST `EvaluatedRolePolicy` uses `"resourceExpressions"` (plural) in `adsrest/check.go:88`, whereas `api/ads/types.go:61` uses `"resourceExpression"` (singular). Rust preserves both exact wire structures (`ads::EvaluatedRolePolicy` vs `adsrest::RolePolicyResponse`)!
- **HTTP Error Envelope**: `{"error": "SPDL-xxxx ..."}` with `Content-Type: application/json; charset=UTF-8`.
- **Empty slice serialization**: Go `nil` slices serialize as `null` in some internal fields, while REST list endpoints (`ListServices`, `ListPolicies`, `ListRolePolicies`, `ListFunctions`) explicitly return `[]` when empty (`Vec::new()` in Rust).

### 2.2 Protobuf / gRPC Compatibility
`speedle-svcs/build.rs` compiles the exact existing `.proto` definitions via `tonic-build`:
- `pkg/svcs/pmsgrpc/pb/messages.proto` & `service.proto` (`package pb` / `speedle.pms`)
- `pkg/svcs/adsgrpc/pb/messages.proto` & `service.proto` (`package pb` / `speedle.ads`)

Key Go-parity gRPC quirks preserved in Rust:
1. `pmsgrpc`: `pb.Function` omits `params` and `result`; `QueryPolicies` with a specific `policyID` returns raw `codes.Unknown` on `EntityNotFound` rather than `toGRPCStatus` `codes.NotFound`.
2. `adsgrpc`: `Diagnose` maps `pb.EvaluatedPolicy.principals` (`repeated string`) from `policy.principals[0]` when non-empty and omits `attributes` in `EvaluationDebugResponse`; evaluator errors return `codes.Unknown` (while `Gate::Dispatch` errors map to `codes.Unavailable` / `codes.Internal`).

### 2.3 Store Persistence Schemas
| Backend | ID Generation on `Create*` | `DiscoverRequestManager` | Persisted Format |
|---|---|---|---|
| `file` | Always generates fresh `suid` | Yes (`speedle_discover_requests.json`) | `PolicyStore` JSON or read-only `.spdl`; atomic same-dir temp + `fsync` + `rename` |
| `etcd` | Preserves caller-supplied non-empty ID; `EntityAlreadyExists` on collision | Yes (`/isAllowedRequests/<svc>/<ts>`) | Keys under `/speedle_ps/`: `services/<svc>/` (marker written last), `type`, `policies/<id>`, `role_policies/<id>`, `functions/<name>` |
| `mongodb` | Always generates fresh `suid` | No (`400 InvalidRequest` REST / `Unimplemented` gRPC) | Collections `services` & `functions`; lowercase BSON (`_id`, `funcurl`, `localfuncurl`, `resultcachable`, `resultttl`, `rolepolicies`, `resourceexpressions`) |
| `mysql` | Always generates fresh `suid` | No (`400 InvalidRequest` REST / `Unimplemented` gRPC) | InnoDB schema v2 (`utf8mb4_0900_bin`), `speedle_store_meta`, `speedle_services`, `speedle_policies`, `speedle_role_policies`, `speedle_functions` |

---

## 3. Clean-Room SPDL & Condition Expression Engine

### 3.1 SPDL Parser (`speedle-pdl`)
- **Sections**: `[service.<name>]` (merges repeated sections for the same service), `[policy]`, `[rolepolicy]`. Policies/rolepolicies before the first `[service.*]` fail.
- **Line comments**: `#` outside quoted names/strings starts a comment; in `.spdl` files, once a valid policy/rolepolicy prefix reaches `if`, `#` inside condition string literals (`'...'` / `"..."`) is preserved while unquoted `#` ends the line.
- **Reserved keywords** (case-insensitive, forbidden even when quoted in all name & condition identifier positions): `grant`, `deny`, `user`, `group`, `entity`, `role`, `from`, `on`, `if`, `in`.
- **Quoted names**: `"` or `'` strips outer quotes with literal backslashes (no unescaping in SPDL names).
- **Resource expression prefix**: `expr:<regex>` sets `ResourceExpression` (stripping `expr:`); otherwise sets exact `Resource`.
- **Errors**: Preserves exact indicator format (`<msg>\n<cmd>\n<spaces>^`) and legacy messages (`"No permission found"`, `"No role found"`).

### 3.2 Condition Expression Engine (`speedle-condexpr`)
Clean-room lexer → complexity validator → Pratt/shunting-yard parser → stage tree planner → evaluator:
- **Types (`Value`)**: `Numeric(f64)`, `Bool(bool)`, `String(String)`, `Time(f64)` (Unix seconds), `Array(Vec<Value>)`, `Nil`.
- **Date/Time Parsing**: All 14 Go `condexpr/parsing.go` date/time layouts (`RFC3339`, `2006-01-02 15:04:05`, `2006-01-02`, etc.) parsed in local timezone when no offset is present.
- **Operator Precedence (12 levels, lowest → highest)**:
  1. `,` (tuple/array construction inside parens)
  2. `?`, `:`, `??` (ternary / null-coalesce)
  3. `||` (short-circuit OR)
  4. `&&` (short-circuit AND)
  5. `==`, `!=`, `>`, `>=`, `<`, `<=`, `=~`, `!~`, `in` (`IN` case-insensitive)
  6. `&`, `|`, `^` (`f64 as i64`)
  7. `<<`, `>>` (`f64 as u64`)
  8. `+` (string concatenation if either operand is `String`, else numeric addition), `-`
  9. `*`, `/`, `%`
  10. `**` (`f64::powf`)
  11. Prefix `-`, `!`, `~`
  12. Call `fn(args...)`, field `a.b`, parens/literals/`[bracketed ident]`
- **Complexity Limits**: `MaxExpressionTokens = 32768`, `MaxExpressionNesting = 128` → `EvalEngineError` (`SPDL-2001`).
- **Built-in Functions (case-sensitive)**: `Sqrt`, `Max`, `Min`, `Sum`, `Avg`, `IsSubSet`.
- **Error Semantics**:
  - Missing attribute or non-bool condition result → logged as error, condition evaluates to `false` (policy ignored; fail-closed for grants).
  - `CustomFunctionError` (`SPDL-2004`) → aborts entire `IsAllowed` / `Diagnose` / `GetAll*` call so a failing custom function in a `deny` policy can never be bypassed.

---

## 4. RBAC/ABAC Evaluation Algorithm (`speedle-eval`)

1. **Service lookup & empty fast-path**: If `ctx.service_name` is missing in `RuntimePolicyStore`, return `(false, SERVICE_NOT_FOUND, err)`. If the service's policy cache is empty, return `(false, NO_APPLICABLE_POLICIES, None)` immediately.
2. **Subject normalization & IDD expansion**: For every principal with non-empty `idd`, retain both `idd=<IDD>:<type>:<name>` and `<type>:<name>` in the evaluation principal set. Add built-in roles: `role:everyone_role` (always), `role:anonymous_role` (0 user/group/entity principals), or `role:authenticated_role` (≥1 user/group/entity principals).
3. **Built-in attributes**: Inject `request_time`, `request_year`, `request_month`, `request_day`, `request_weekday`, `request_hour`, `request_user`, `request_groups`, `request_entity`, `request_resource`, `request_action`, then overlay `ctx.attributes` (so caller attributes win on name collision).
4. **Role-graph resolution (`resolve_granted_roles`)**:
   - Merge role policies from `ctx.service_name` and `"global"` (when `ctx.service_name != "global"`).
   - Evaluate direct role grants/denies matching subject principals, resource, and condition. Record `direct_denied_role_map` for direct non-role denies.
   - Transitive BFS over `role:<parent>` → child roles.
   - Iteratively resolve role-sourced denies (`deny_role_and_descendants` / `self_or_ancestors_be_denied`): if a closed deny cycle exists with no independent subject grant, fail with `ERROR_IN_EVALUATION` (`SPDL-2001`); otherwise prune invalidated descendants and delete remaining denied roles.
5. **Policy candidate indexing (`PolicyCacheData`)**:
   - Index by principal (`NilPrincipalToPolicies` + `PrincipalToPolicies[p]`), then by resource: `NilResourceToPolicies`, exact `ResourceToPolicies[res]`, `PrefixResourceExpressionTree` (radix trie for `^\^[\w/]+\.\*\$?$`), `SuffixResourceExpressionTree` (reversed radix trie for `^\^?\.\*[\w/]+\$$`), and fallback compiled regex list.
6. **Combiner (`deny_overwrite_combiner`)**:
   - Any matching `deny` policy → `(false, DENY_POLICY_FOUND)`.
   - Zero matching `grant` policies → `(false, NO_APPLICABLE_POLICIES)`.
   - ≥1 matching `grant` policy and 0 `deny` → `(true, GRANT_POLICY_FOUND)`.
7. **`GetAllGrantedPermissions`**: Evaluates all non-resource-filtered policies, ignores `grant` policies with empty `permissions` or `resource_expression`-only permissions, and subtracts denied `(resource, action)` pairs.

---

## 5. Custom Functions, Store Watch, Health & Concurrency

### 5.1 Custom Functions & `FuncResultCache`
- Bounded cache: max `10,000` entries, keyed by `<name>(<json_args>)`, TTL `0` = persistent or `now + result_ttl`, swept every 30 minutes.
- HTTP transport: 5s request timeout, 1 MiB response body cap, optional `CA` PEM added to root store. Posts `{"params": [...]}` to `FuncURL` (direct) or `{"function": ..., "request": {"params": [...]}}` to `funcsvcEndpoint` (delegator).
- Type validation: `string | numeric | bool | datetime` (and `[]` list variants) checked on both args and response.
- WASM embedders disable `http-funcs` and supply an implementation of `CustomFunctionCaller` trait.

### 5.2 Watch, Health & Fail-Closed Concurrency
- **Lock-free hot reads**: `RuntimePolicyStore` is stored behind `arc_swap::ArcSwap<RuntimeSnapshot>` so `IsAllowed` / `Diagnose` / `GetAll*` acquire **zero write locks** on the hot path.
- **Incremental & coalesced updates**: Store watch events feed an async background reconciler that coalesces burst invalidations over a **5ms window** and triggers a consistent snapshot `FULL_RELOAD` when needed.
- **Health & Grace Period**: `CheckHealth` is rate-limited to at most once per **1s**. On health failure or `STORE_UNAVAILABLE` watch event, `store_failure_since` is recorded; once `elapsed >= store_failure_grace_period` (default `0s`), evaluations fail closed with `ERROR_IN_EVALUATION` (`SPDL-2002`). Stores with `require_watch() == true` (MySQL) force `enable_watch = true` and reject non-zero `store_failure_grace_period`.

---

## 6. Performance Architecture

- **Zero-allocation hot path**: Pre-interned principal keys, precompiled `regex::Regex` instances in ref-counted `ExpressionCache`, and prefix/suffix radix tries eliminate per-request regex compilation and linear policy scans.
- **Condition optimization**: `DropConditionTokens` (`--drop-condition-tokens`) drops raw token vectors after stage planning, mirroring Go's memory-reduction mode.
- **Unified Go-vs-Rust Benchmarks (`speedle-bench`)**: Mirrors all 10 `benchmarks/eval_b_test.go` workloads (`One`..`Giant`) plus SPDL parsing throughput, ADS REST/gRPC p50/p95/p99 latency, and store CRUD throughput across File, etcd, MongoDB, and MySQL.
