# Speedle Rust Engine — REST & gRPC API Reference

Default endpoints (TLS is enabled by default; pass `--insecure=true` for plain HTTP):
- **PMS REST**: `http://127.0.0.1:6733/policy-mgmt/v1/` (with `--insecure=true`, or `https://...` with TLS; gRPC optional via `--grpc-endpoint`)
- **ADS REST**: `http://127.0.0.1:6734/authz-check/v1/` (with `--insecure=true`, or `https://...` with TLS; gRPC optional via `--grpc-endpoint`)
- **Error Envelope**: `{"error": "SPDL-xxxx <message>"}` (`Content-Type: application/json; charset=UTF-8`)

---

## 1. PMS REST API (`/policy-mgmt/v1/`)

### Services
- `POST /policy-mgmt/v1/service` → `201 Created`
  ```json
  {
    "name": "orders",
    "type": "application",
    "policies": [],
    "rolePolicies": []
  }
  ```
  - Note: Returns `400` if service already exists in REST handler (or `409` on store conflict). Stamps `metadata.createtime` (RFC3339) and `metadata.createby` (from `Speedle-Principals` header).
- `GET /policy-mgmt/v1/service` → `200 OK` (`[]` if empty)
- `GET /policy-mgmt/v1/service/{serviceName}` → `200 OK` / `404`
- `DELETE /policy-mgmt/v1/service` → `204 No Content`
- `DELETE /policy-mgmt/v1/service/{serviceName}` → `204 No Content`
- `GET /policy-mgmt/v1/policy-counts` → `200 OK` (`{"orders":{"policycount":2,"rolePolicycount":1}}`)

### Policies & Role Policies
- `POST /policy-mgmt/v1/service/{serviceName}/policy` → `201 Created` (rejected with `400` if `serviceName == "global"`)
  ```json
  {
    "name": "approve-order",
    "effect": "grant",
    "permissions": [
      { "resource": "/orders/1", "actions": ["approve"] }
    ],
    "principals": [["role:Manager"]],
    "condition": "amount <= 5000 && owner != request_user"
  }
  ```
  - Use `"resourceExpression": "^/orders/.*$"` instead of `"resource"` for regex permissions.
  - `principals` is disjunctive normal form (DNF): outer array = OR, inner array = AND (e.g. `[["role:designer", "role:dba"]]`).
- `GET /policy-mgmt/v1/service/{serviceName}/policy[/{policyID}]` (supports `?filter=name <eq|co|sw|pr|gt|ge|lt|le> <val>`)
- `DELETE /policy-mgmt/v1/service/{serviceName}/policy[/{policyID}]` → `204 No Content`
- `POST /policy-mgmt/v1/service/{serviceName}/role-policy` → `201 Created`
  ```json
  {
    "name": "alice-manager",
    "effect": "grant",
    "roles": ["Manager"],
    "principals": ["user:alice"],
    "resources": ["/orders/1"],
    "resourceExpressions": [],
    "condition": ""
  }
  ```
- `GET /policy-mgmt/v1/service/{serviceName}/role-policy[/{rolePolicyID}]` (supports `?filter=...`)
- `DELETE /policy-mgmt/v1/service/{serviceName}/role-policy[/{rolePolicyID}]` → `204 No Content`

### Custom Functions
- `POST /policy-mgmt/v1/function` → `201 Created`
  ```json
  {
    "name": "riskScore",
    "description": "Compute order risk score",
    "funcURL": "https://risk.internal/score",
    "resultCachable": true,
    "resultTTL": 60,
    "params": ["string", "numeric"],
    "result": "numeric"
  }
  ```
  - Allowed param/result scalar types: `string`, `numeric`, `bool`, `datetime`, or list form `<type>[]`.
- `GET /policy-mgmt/v1/function[/{functionName}]`
- `DELETE /policy-mgmt/v1/function[/{functionName}]` → `204 No Content`

### Discover (supported on `file` and `etcd`; returns `400 InvalidRequest` on `mongodb`/`mysql`)
- `GET /policy-mgmt/v1/discover-request[/{serviceName}]` (`?last=true`, `?revision=N`)
- `DELETE /policy-mgmt/v1/discover-request[/{serviceName}]` → `204 No Content`
- `GET /policy-mgmt/v1/discover-policy[/{serviceName}]` (`?principalType=user&principalName=alice&principalIDD=`)

---

## 2. ADS REST API (`/authz-check/v1/` & Probes)

### Probes
- `GET /healthz` → `200 {"status":"ok"}` (`Cache-Control: no-store`)
- `GET /readyz` → `200 {"ready":true,"servicesTotal":1,"servicesUsable":1}` (`Cache-Control: no-store`)

### Authorization Check Payload (`POST`)
All 5 ADS endpoints accept `JsonContext` (max body `1 MiB`):
```json
{
  "subject": {
    "principals": [
      { "type": "user", "name": "alice", "idd": "" },
      { "type": "group", "name": "Finance" }
    ],
    "tokenType": "",
    "token": ""
  },
  "serviceName": "orders",
  "resource": "/orders/1",
  "action": "approve",
  "attributes": [
    { "name": "amount", "type": "numeric", "value": 3000 },
    { "name": "owner", "type": "string", "value": "bob" }
  ]
}
```
Note: REST `attributes` is an **array** of `{name, type, value}` (`type` in `string|numeric|bool|datetime`), whereas internal/gRPC uses a map.

### Endpoints & Responses
1. `POST /authz-check/v1/is-allowed` → `200 OK`
   ```json
   { "allowed": true, "reason": 0 }
   ```
   - `reason` enum: `0=GRANT_POLICY_FOUND`, `1=DENY_POLICY_FOUND`, `2=SERVICE_NOT_FOUND`, `3=NO_APPLICABLE_POLICIES`, `4=ERROR_IN_EVALUATION`, `5=DISCOVER_MODE`, `6=REASON_NOT_AVAILABLE`.
   - Sets response header `Speedle-Principals` when a `user` principal is present.
   - Returns `500` on `CustomFunctionError` (`SPDL-2004`); returns `503` + `Retry-After: 30` when gate is `Unavailable`.
2. `POST /authz-check/v1/all-granted-roles` → `200 OK` (`["Manager","everyone_role","authenticated_role"]`)
3. `POST /authz-check/v1/all-granted-permissions` → `200 OK` (`[{"resource":"/orders/1","actions":["read","approve"]}]`)
4. `POST /authz-check/v1/diagnose` → `200 OK` (`EvaluationDebugResponse` with `allowed`, `reason` string, `grantedRoles`, `rolePolicies`, `policies`, `attributes`)
5. `POST /authz-check/v1/discover` → `200 OK` (`{"allowed":true,"reason":5}`)

---

## 3. gRPC Services

- **PMS (`pb.PolicyManager`)**: `pkg/svcs/pmsgrpc/pb/{messages,service}.proto`
  - RPCs: `CreateFunction`, `QueryFunctions`, `DeleteFunctions`, `CreateService`, `QueryServices`, `DeleteServices`, `CreatePolicy`, `QueryPolicies`, `DeletePolicies`, `CreateRolePolicy`, `QueryRolePolicies`, `DeleteRolePolicies`, `ListPolicyCounts`, `GetDiscoverRequests`, `ResetDiscoverRequests`, `GetDiscoverPolicies`.
- **ADS (`pb.Evaluator`)**: `pkg/svcs/adsgrpc/pb/{messages,service}.proto`
  - RPCs: `IsAllowed`, `GetAllGrantedRoles`, `GetAllPermissions`, `Discover`, `Diagnose`.
  - gRPC `ContextRequest.attributes` is `map<string, string>`.

---

## 4. Custom Function Webhook Contract (`api/ext`)

ADS invokes custom functions via HTTP `POST`:
- **Direct (`FuncURL`)**: body `{"params": [<arg1>, ...]}`
- **Delegator (`funcsvcEndpoint`)**: body `{"function": <Function>, "request": {"params": [...]}}`
- **Response (`200 OK`, max 1 MiB)**: `{"result": <value>}` or `{"error": "<msg>"}` (error fails the entire authorization request with `SPDL-2004`).

---

## 5. Quick Curl Example

```bash
# 1. Create service
curl -s -X POST http://127.0.0.1:6733/policy-mgmt/v1/service \
  -H 'Content-Type: application/json' \
  -d '{"name":"orders","type":"application"}'

# 2. Create policy
curl -s -X POST http://127.0.0.1:6733/policy-mgmt/v1/service/orders/policy \
  -H 'Content-Type: application/json' \
  -d '{"name":"p1","effect":"grant","permissions":[{"resource":"/orders/1","actions":["read"]}],"principals":[["user:alice"]]}'

# 3. Check authorization
curl -s -X POST http://127.0.0.1:6734/authz-check/v1/is-allowed \
  -H 'Content-Type: application/json' \
  -d '{"subject":{"principals":[{"type":"user","name":"alice"}]},"serviceName":"orders","resource":"/orders/1","action":"read"}'
```
