# Speedle Policy Definition Language (SPDL) & Condition Reference

## 1. `.spdl` File Structure

```spdl
[service.expense]
[policy]
grant role Employee create expr:^/expense/[^/]+$ if request_resource == '/expense/' + requester_dept
grant role DeptManager approve expr:^/expense/[^/]+/[^/]+$ if amount <= 5000 && owner != request_user
deny group Contractors pay expr:^/expense/.*$

[rolepolicy]
grant group AllStaff Employee
grant role DeptManager Employee
grant user zhangsan DeptManager on expr:^/expense/sales/.*$
```

- `[service.<name>]` enters service context (repeated `[service.x]` sections merge into the same service).
- `[policy]` and `[rolepolicy]` must appear after a `[service.<name>]` header.
- `#` outside quoted names and condition string literals starts a line comment.
- Reserved keywords (case-insensitive, forbidden unquoted or quoted in all name positions & condition identifiers): `grant`, `deny`, `user`, `group`, `entity`, `role`, `from`, `on`, `if`, `in`.

---

## 2. Policy & RolePolicy Grammar

### Authorization Policy
```
EFFECT SUBJECT ACTION[,ACTION]* RESOURCE[, ACTION[,ACTION]* RESOURCE]* [if CONDITION]

EFFECT        = grant | deny
SUBJECT       = AND_PRINCIPALS [, AND_PRINCIPALS]*   # comma = OR
AND_PRINCIPALS= PRINCIPAL | (PRINCIPAL [, PRINCIPAL]*) # parens = AND
PRINCIPAL     = (user|group|entity|role) <name> [from <idd>]
```
- Encoded principal string: `<type>:<name>` or `idd=<IDD>:<type>:<name>` (type lowercased).
- `RESOURCE` starting with `expr:` becomes a regex `resourceExpression`; otherwise exact `resource`.
- `"` or `'` quotes strip outer quotes literally (backslashes in SPDL names are literal).

### Role Policy
```
EFFECT PRINCIPAL[,PRINCIPAL]* [role] ROLE[,[role] ROLE]* [on RESOURCE[,RESOURCE]*] [if CONDITION]
```
- Omitting `on ...` applies the role across all resources in the service.
- Policies in service `global` share their `[rolepolicy]` rules with all other services, while `[policy]` rules in `global` are disallowed.

---

## 3. Built-in Roles & Attributes

- **Built-in roles**:
  - `everyone_role` (assigned to every subject)
  - `anonymous_role` (assigned when subject has 0 `user`/`group`/`entity` principals)
  - `authenticated_role` (assigned when subject has ≥1 `user`/`group`/`entity` principals)
- **Built-in condition attributes** (injected before request `attributes`, so request attributes win on name collision):
  - `request_time` (numeric unix seconds), `request_year`, `request_month` (1..12), `request_day`, `request_hour` (0..23), `request_weekday` (`'Sunday'`..`'Saturday'`)
  - `request_user` (first user principal name, omitted if none)
  - `request_groups` (string array of group principal names)
  - `request_entity` (first entity principal name, omitted if none)
  - `request_resource`, `request_action`

---

## 4. Condition Expression Language (`if`)

- **Literals**: numbers (`42`, `3.14`, `0xff`), booleans (`true`, `false`), strings (`'alice'` or `"alice"` with `\` escapes), date/times (`'2026-01-02T15:04:05Z'`, `'2026-01-02 15:04:05'`, etc.), arrays (`('a', 'b', 'c')`), bracketed identifiers (`[custom-attr]`).
- **Operators (lowest → highest precedence)**:
  1. `,` (array construction in parens)
  2. `? :`, `??` (ternary & null-coalesce)
  3. `||` (logical OR)
  4. `&&` (logical AND)
  5. `==`, `!=`, `>`, `>=`, `<`, `<=`, `=~`, `!~`, `in` / `IN`
  6. `&`, `|`, `^`
  7. `<<`, `>>`
  8. `+` (numeric add or string concat), `-`
  9. `*`, `/`, `%`
  10. `**`
  11. Unary `-`, `!`, `~`
  12. Function calls `fn(a, b)`, field access `obj.field`, parens
- **Built-in functions (case-sensitive)**:
  - `Sqrt(x)`, `Max(x...)`, `Min(x...)`, `Sum(x...)`, `Avg(x...)`
  - `IsSubSet(sub, sup)` (homogeneous scalar sets: string, bool, or numeric; empty either side → `false`)
- **Complexity limits**: max `32768` tokens, max `128` nesting depth.
- **Evaluation semantics**:
  - **Deny overrides grant**; if no grant matches, result is `false` (`NO_APPLICABLE_POLICIES`).
  - Missing attribute or non-bool result logs an error and treats the condition as `false` (policy does not apply — prefer putting attribute checks in `grant` conditions rather than `deny` conditions).
  - Custom function failure (`SPDL-2004`) fails the whole evaluation rather than skipping the policy.
