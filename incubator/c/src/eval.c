#define _GNU_SOURCE
#include "speedle.h"

#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

struct evaluator {
    file_store *store;
};

evaluator *evaluator_new(file_store *store) {
    evaluator *e = calloc(1, sizeof(*e));
    e->store = store;
    return e;
}

void evaluator_free(evaluator *e) {
    free(e);
}

int evaluator_reload(evaluator *e, spdl_error *err) {
    return file_store_reload(e->store, err);
}

#define SPDL_PCRE2_MATCH_LIMIT 100000u
#define SPDL_PCRE2_DEPTH_LIMIT 1000u

static int regex_match(const char *expr, const char *s) {
    int errcode;
    PCRE2_SIZE erroff;
    pcre2_code *re = pcre2_compile((PCRE2_SPTR)expr, PCRE2_ZERO_TERMINATED, 0, &errcode, &erroff, NULL);
    if (!re) {
        return 0;
    }
    pcre2_match_data *md = pcre2_match_data_create_from_pattern(re, NULL);
    if (!md) {
        pcre2_code_free(re);
        return 0;
    }
    pcre2_match_context *mctx = pcre2_match_context_create(NULL);
    if (!mctx) {
        pcre2_match_data_free(md);
        pcre2_code_free(re);
        return 0;
    }
    pcre2_set_match_limit(mctx, SPDL_PCRE2_MATCH_LIMIT);
    pcre2_set_depth_limit(mctx, SPDL_PCRE2_DEPTH_LIMIT);
    int rc = pcre2_match(re, (PCRE2_SPTR)s, PCRE2_ZERO_TERMINATED, 0, 0, md, mctx);
    pcre2_match_context_free(mctx);
    pcre2_match_data_free(md);
    pcre2_code_free(re);
    return rc >= 0;
}

static int str_in(char **arr, int n, const char *s) {
    for (int i = 0; i < n; i++) {
        if (arr[i] && strcmp(arr[i], s) == 0) {
            return 1;
        }
    }
    return 0;
}

static int match_policy_principals(char **subject, int ns, spdl_policy *p) {
    if (ns == 0) {
        return 0;
    }
    if (p->nprincipal_groups == 0) {
        return 1;
    }
    for (int g = 0; g < p->nprincipal_groups; g++) {
        int matched = 1;
        for (int i = 0; i < p->nprincipals[g]; i++) {
            if (!str_in(subject, ns, p->principals[g][i])) {
                matched = 0;
                break;
            }
        }
        if (matched) {
            return 1;
        }
    }
    return 0;
}

static int match_role_principals(char **subject, int ns, spdl_role_policy *p) {
    if (ns == 0) {
        return 0;
    }
    if (p->nprincipals == 0) {
        return 1;
    }
    for (int i = 0; i < p->nprincipals; i++) {
        if (str_in(subject, ns, p->principals[i])) {
            return 1;
        }
    }
    return 0;
}

static int match_resource_action(spdl_policy *p, const char *resource, const char *action) {
    if (p->npermissions == 0) {
        return 1;
    }
    for (int i = 0; i < p->npermissions; i++) {
        spdl_permission *perm = p->permissions[i];
        if (!perm) {
            continue;
        }
        int res_ok = 0;
        if ((!perm->resource || !perm->resource[0]) && (!perm->resource_expression || !perm->resource_expression[0])) {
            res_ok = 1;
        } else if (perm->resource && resource && strcmp(perm->resource, resource) == 0) {
            res_ok = 1;
        } else if (perm->resource_expression && resource && regex_match(perm->resource_expression, resource)) {
            res_ok = 1;
        }
        if (!res_ok) {
            continue;
        }
        if (perm->nactions == 0) {
            return 1;
        }
        for (int a = 0; a < perm->nactions; a++) {
            if (action && perm->actions[a] && strcmp(perm->actions[a], action) == 0) {
                return 1;
            }
        }
    }
    return 0;
}

static int match_role_resource(spdl_role_policy *p, const char *resource) {
    if (p->nresources == 0 && p->nresource_expressions == 0) {
        return 1;
    }
    for (int i = 0; i < p->nresources; i++) {
        if (resource && p->resources[i] && strcmp(p->resources[i], resource) == 0) {
            return 1;
        }
    }
    for (int i = 0; i < p->nresource_expressions; i++) {
        if (resource && regex_match(p->resource_expressions[i], resource)) {
            return 1;
        }
    }
    return 0;
}

static int cond_ok(const char *cond, json_t *attrs) {
    if (!cond || !cond[0]) {
        return 1;
    }
    int result = 0;
    spdl_error err = {0};
    if (condexpr_eval_bool(cond, attrs, &result, &err) != 0) {
        return 0;
    }
    return result;
}

static void add_principal(char ***arr, int *n, const char *s) {
    if (str_in(*arr, *n, s)) {
        return;
    }
    *arr = realloc(*arr, (size_t)(*n + 1) * sizeof(char *));
    (*arr)[*n] = spdl_strdup(s);
    (*n)++;
}

static json_t *build_attrs(ads_request *req) {
    json_t *attrs = json_object();
    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    json_object_set_new(attrs, "request_time", json_integer((json_int_t)now));
    json_object_set_new(attrs, "request_year", json_integer(tm.tm_year + 1900));
    json_object_set_new(attrs, "request_month", json_integer(tm.tm_mon + 1));
    json_object_set_new(attrs, "request_day", json_integer(tm.tm_mday));
    json_object_set_new(attrs, "request_hour", json_integer(tm.tm_hour));
    static const char *wd[] = {"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"};
    json_object_set_new(attrs, "request_weekday", json_string(wd[tm.tm_wday]));
    if (req->resource) {
        json_object_set_new(attrs, "request_resource", json_string(req->resource));
    }
    if (req->action) {
        json_object_set_new(attrs, "request_action", json_string(req->action));
    }
    json_t *groups = json_array();
    if (req->subject) {
        for (int i = 0; i < req->subject->nprincipals; i++) {
            ads_principal *p = req->subject->principals[i];
            if (!p || !p->type) {
                continue;
            }
            if (strcmp(p->type, "user") == 0 && p->name && !json_object_get(attrs, "request_user")) {
                json_object_set_new(attrs, "request_user", json_string(p->name));
            }
            if (strcmp(p->type, "entity") == 0 && p->name && !json_object_get(attrs, "request_entity")) {
                json_object_set_new(attrs, "request_entity", json_string(p->name));
            }
            if (strcmp(p->type, "group") == 0 && p->name) {
                json_array_append_new(groups, json_string(p->name));
            }
        }
    }
    json_object_set_new(attrs, "request_groups", groups);
    if (req->attributes) {
        const char *k;
        json_t *v;
        json_object_foreach(req->attributes, k, v) {
            json_object_set(attrs, k, v);
        }
    }
    return attrs;
}

static void collect_subject(ads_request *req, char ***out, int *n) {
    *out = NULL;
    *n = 0;
    add_principal(out, n, "role:everyone_role");
    int count = 0;
    if (req->subject) {
        for (int i = 0; i < req->subject->nprincipals; i++) {
            ads_principal *p = req->subject->principals[i];
            if (!p) {
                continue;
            }
            char enc[512], noidd[512];
            encode_principal(p, enc, sizeof(enc));
            ads_principal tmp = *p;
            tmp.idd = NULL;
            encode_principal(&tmp, noidd, sizeof(noidd));
            if (p->type && (strcmp(p->type, "user") == 0 || strcmp(p->type, "group") == 0 || strcmp(p->type, "entity") == 0)) {
                add_principal(out, n, enc);
                if (p->idd && p->idd[0]) {
                    add_principal(out, n, noidd);
                }
                count++;
            }
        }
    }
    if (count == 0) {
        add_principal(out, n, "role:anonymous_role");
    } else {
        add_principal(out, n, "role:authenticated_role");
    }
}

static spdl_service *find_svc(spdl_store *st, const char *name) {
    if (!st || !name) {
        return NULL;
    }
    for (int i = 0; i < st->nservices; i++) {
        if (st->services[i] && st->services[i]->name && strcmp(st->services[i]->name, name) == 0) {
            return st->services[i];
        }
    }
    return NULL;
}

static void grant_roles_from_service(spdl_service *svc, char **subject, int ns, const char *resource, json_t *attrs,
                                     char ***roles, int *nroles, char ***denied, int *ndenied) {
    if (!svc) {
        return;
    }
    for (int i = 0; i < svc->nrole_policies; i++) {
        spdl_role_policy *rp = svc->role_policies[i];
        if (!rp || !match_role_principals(subject, ns, rp) || !match_role_resource(rp, resource) || !cond_ok(rp->condition, attrs)) {
            continue;
        }
        for (int r = 0; r < rp->nroles; r++) {
            if (rp->effect && strcmp(rp->effect, "deny") == 0) {
                add_principal(denied, ndenied, rp->roles[r]);
            } else if (rp->effect && strcmp(rp->effect, "grant") == 0) {
                add_principal(roles, nroles, rp->roles[r]);
            }
        }
    }
}

static void resolve_roles(spdl_store *st, ads_request *req, char ***subject, int *ns, json_t *attrs, char ***roles_out, int *nroles_out) {
    char **roles = NULL, **denied = NULL;
    int nroles = 0, ndenied = 0;
    spdl_service *svc = find_svc(st, req->service_name);
    spdl_service *global = NULL;
    if (!req->service_name || strcmp(req->service_name, "global") != 0) {
        global = find_svc(st, "global");
    }
    grant_roles_from_service(svc, *subject, *ns, req->resource, attrs, &roles, &nroles, &denied, &ndenied);
    grant_roles_from_service(global, *subject, *ns, req->resource, attrs, &roles, &nroles, &denied, &ndenied);

    /* Denied roles must not participate in inheritance. */
    int kept = 0;
    for (int i = 0; i < nroles; i++) {
        if (str_in(denied, ndenied, roles[i])) {
            free(roles[i]);
        } else {
            roles[kept++] = roles[i];
        }
    }
    nroles = kept;

    /* role inheritance: roles granted to already granted roles */
    int changed = 1;
    while (changed) {
        changed = 0;
        char **extra_subj = NULL;
        int nextra = 0;
        for (int i = 0; i < nroles; i++) {
            char buf[256];
            snprintf(buf, sizeof(buf), "role:%s", roles[i]);
            add_principal(&extra_subj, &nextra, buf);
        }
        int old = nroles;
        grant_roles_from_service(svc, extra_subj, nextra, req->resource, attrs, &roles, &nroles, &denied, &ndenied);
        grant_roles_from_service(global, extra_subj, nextra, req->resource, attrs, &roles, &nroles, &denied, &ndenied);
        kept = 0;
        for (int i = 0; i < nroles; i++) {
            if (str_in(denied, ndenied, roles[i])) {
                free(roles[i]);
            } else {
                roles[kept++] = roles[i];
            }
        }
        nroles = kept;
        if (nroles != old) {
            changed = 1;
        }
        for (int i = 0; i < nextra; i++) {
            free(extra_subj[i]);
        }
        free(extra_subj);
    }

    char **final_roles = NULL;
    int nfinal = 0;
    for (int i = 0; i < nroles; i++) {
        add_principal(&final_roles, &nfinal, roles[i]);
        char buf[256];
        snprintf(buf, sizeof(buf), "role:%s", roles[i]);
        add_principal(subject, ns, buf);
    }
    for (int i = 0; i < nroles; i++) {
        free(roles[i]);
    }
    free(roles);
    for (int i = 0; i < ndenied; i++) {
        free(denied[i]);
    }
    free(denied);
    *roles_out = final_roles;
    *nroles_out = nfinal;
}

int evaluator_is_allowed(evaluator *e, ads_request *req, int *allowed, int *reason, spdl_error *err) {
    spdl_store *st = file_store_snapshot(e->store);
    spdl_service *svc = find_svc(st, req->service_name);
    if (!svc) {
        *allowed = 0;
        *reason = REASON_SERVICE_NOT_FOUND;
        if (err) {
            err->code = ERR_EVAL;
            snprintf(err->message, sizeof(err->message), "Application %s is not found ", req->service_name ? req->service_name : "");
        }
        return 0;
    }
    if (svc->npolicies == 0) {
        *allowed = 0;
        *reason = REASON_NO_APPLICABLE_POLICIES;
        return 0;
    }
    json_t *attrs = build_attrs(req);
    char **subject = NULL;
    int ns = 0;
    collect_subject(req, &subject, &ns);
    char **roles = NULL;
    int nroles = 0;
    resolve_roles(st, req, &subject, &ns, attrs, &roles, &nroles);

    int grant = 0, deny = 0;
    for (int i = 0; i < svc->npolicies; i++) {
        spdl_policy *p = svc->policies[i];
        if (!p) {
            continue;
        }
        if (!match_policy_principals(subject, ns, p)) {
            continue;
        }
        if (!match_resource_action(p, req->resource, req->action)) {
            continue;
        }
        if (!cond_ok(p->condition, attrs)) {
            continue;
        }
        if (p->effect && strcmp(p->effect, "deny") == 0) {
            deny = 1;
        } else if (p->effect && strcmp(p->effect, "grant") == 0) {
            grant = 1;
        }
    }
    json_decref(attrs);
    for (int i = 0; i < ns; i++) {
        free(subject[i]);
    }
    free(subject);
    for (int i = 0; i < nroles; i++) {
        free(roles[i]);
    }
    free(roles);

    if (deny) {
        *allowed = 0;
        *reason = REASON_DENY_POLICY_FOUND;
        return 0;
    }
    if (grant) {
        *allowed = 1;
        *reason = REASON_GRANT_POLICY_FOUND;
        return 0;
    }
    *allowed = 0;
    *reason = REASON_NO_APPLICABLE_POLICIES;
    return 0;
}

json_t *evaluator_diagnose(evaluator *e, ads_request *req, spdl_error *err) {
    int allowed = 0, reason = 0;
    evaluator_is_allowed(e, req, &allowed, &reason, err);
    json_t *j = json_object();
    json_object_set_new(j, "allowed", allowed ? json_true() : json_false());
    static const char *names[] = {
        "GRANT_POLICY_FOUND", "DENY_POLICY_FOUND", "SERVICE_NOT_FOUND",
        "NO_APPLICABLE_POLICIES", "ERROR_IN_EVALUATION", "DISCOVER_MODE", "REASON_NOT_AVAILABLE"
    };
    json_object_set_new(j, "reason", json_string(reason >= 0 && reason < 7 ? names[reason] : "REASON_NOT_AVAILABLE"));
    json_object_set_new(j, "grantedRoles", json_array());
    json_object_set_new(j, "rolePolicies", json_array());
    json_object_set_new(j, "policies", json_array());
    return j;
}

json_t *evaluator_granted_roles(evaluator *e, ads_request *req, spdl_error *err) {
    spdl_store *st = file_store_snapshot(e->store);
    if (!find_svc(st, req->service_name)) {
        if (err) {
            err->code = ERR_EVAL;
            snprintf(err->message, sizeof(err->message), "Application %s is not found ", req->service_name ? req->service_name : "");
        }
        return NULL;
    }
    json_t *attrs = build_attrs(req);
    char **subject = NULL;
    int ns = 0;
    collect_subject(req, &subject, &ns);
    char **roles = NULL;
    int nroles = 0;
    resolve_roles(st, req, &subject, &ns, attrs, &roles, &nroles);
    json_t *arr = json_array();
    for (int i = 0; i < nroles; i++) {
        json_array_append_new(arr, json_string(roles[i]));
        free(roles[i]);
    }
    free(roles);
    for (int i = 0; i < ns; i++) {
        free(subject[i]);
    }
    free(subject);
    json_decref(attrs);
    return arr;
}

typedef struct {
    char *resource;
    char *resource_expression;
    char **actions;
    int nactions;
} perm_item;

static void perm_item_free(perm_item *p) {
    if (!p) {
        return;
    }
    free(p->resource);
    free(p->resource_expression);
    for (int i = 0; i < p->nactions; i++) {
        free(p->actions[i]);
    }
    free(p->actions);
}

static void perm_list_add(perm_item **list, int *n, spdl_permission *perm) {
    *list = realloc(*list, (size_t)(*n + 1) * sizeof(perm_item));
    perm_item *dst = &(*list)[*n];
    memset(dst, 0, sizeof(*dst));
    dst->resource = perm->resource ? spdl_strdup(perm->resource) : NULL;
    dst->resource_expression = perm->resource_expression ? spdl_strdup(perm->resource_expression) : NULL;
    dst->nactions = perm->nactions;
    if (perm->nactions > 0) {
        dst->actions = calloc((size_t)perm->nactions, sizeof(char *));
        for (int i = 0; i < perm->nactions; i++) {
            dst->actions[i] = spdl_strdup(perm->actions[i] ? perm->actions[i] : "");
        }
    }
    (*n)++;
}

static int deny_covers_resource(const perm_item *deny, const char *resource) {
    int has_res = deny->resource && deny->resource[0];
    int has_expr = deny->resource_expression && deny->resource_expression[0];
    if (!has_res && !has_expr) {
        return 1;
    }
    if (has_expr && resource && regex_match(deny->resource_expression, resource)) {
        return 1;
    }
    if (has_res && resource && strcmp(deny->resource, resource) == 0) {
        return 1;
    }
    return 0;
}

json_t *evaluator_granted_permissions(evaluator *e, ads_request *req, spdl_error *err) {
    spdl_store *st = file_store_snapshot(e->store);
    spdl_service *svc = find_svc(st, req->service_name);
    json_t *arr = json_array();
    if (!svc) {
        if (err) {
            err->code = ERR_EVAL;
            snprintf(err->message, sizeof(err->message), "Application %s is not found ", req->service_name ? req->service_name : "");
        }
        json_decref(arr);
        return NULL;
    }
    json_t *attrs = build_attrs(req);
    char **subject = NULL;
    int ns = 0;
    collect_subject(req, &subject, &ns);
    char **roles = NULL;
    int nroles = 0;
    resolve_roles(st, req, &subject, &ns, attrs, &roles, &nroles);

    perm_item *granted = NULL, *denied = NULL;
    int ngranted = 0, ndenied = 0;
    int deny_all = 0;
    for (int i = 0; i < svc->npolicies; i++) {
        spdl_policy *p = svc->policies[i];
        if (!p || !match_policy_principals(subject, ns, p) || !cond_ok(p->condition, attrs)) {
            continue;
        }
        int is_deny = p->effect && strcmp(p->effect, "deny") == 0;
        int is_grant = p->effect && strcmp(p->effect, "grant") == 0;
        if (!is_deny && !is_grant) {
            continue;
        }
        if (is_deny && p->npermissions == 0) {
            deny_all = 1;
            break;
        }
        for (int k = 0; k < p->npermissions; k++) {
            spdl_permission *perm = p->permissions[k];
            if (!perm) {
                continue;
            }
            if (is_deny) {
                perm_list_add(&denied, &ndenied, perm);
            } else if (perm->resource && perm->resource[0]) {
                perm_list_add(&granted, &ngranted, perm);
            }
        }
    }

    if (!deny_all) {
        for (int i = 0; i < ngranted; i++) {
            perm_item cur = granted[i];
            char **kept = NULL;
            int nkept = cur.nactions;
            if (nkept > 0) {
                kept = calloc((size_t)nkept, sizeof(char *));
                for (int a = 0; a < nkept; a++) {
                    kept[a] = spdl_strdup(cur.actions[a]);
                }
            }
            int dropped = 0;
            for (int d = 0; d < ndenied && !dropped; d++) {
                if (!deny_covers_resource(&denied[d], cur.resource)) {
                    continue;
                }
                if (denied[d].nactions == 0) {
                    dropped = 1;
                    break;
                }
                int next_n = 0;
                char **next = NULL;
                for (int a = 0; a < nkept; a++) {
                    int action_denied = 0;
                    for (int da = 0; da < denied[d].nactions; da++) {
                        if (kept[a] && denied[d].actions[da] && strcmp(kept[a], denied[d].actions[da]) == 0) {
                            action_denied = 1;
                            break;
                        }
                    }
                    if (!action_denied) {
                        next = realloc(next, (size_t)(next_n + 1) * sizeof(char *));
                        next[next_n++] = kept[a];
                    } else {
                        free(kept[a]);
                    }
                }
                free(kept);
                kept = next;
                nkept = next_n;
                if (nkept == 0) {
                    dropped = 1;
                }
            }
            if (!dropped) {
                json_t *item = json_object();
                json_object_set_new(item, "resource", json_string(cur.resource ? cur.resource : ""));
                json_t *acts = json_array();
                for (int a = 0; a < nkept; a++) {
                    json_array_append_new(acts, json_string(kept[a]));
                }
                json_object_set_new(item, "actions", acts);
                json_array_append_new(arr, item);
            }
            for (int a = 0; a < nkept; a++) {
                free(kept[a]);
            }
            free(kept);
        }
    }

    for (int i = 0; i < ngranted; i++) {
        perm_item_free(&granted[i]);
    }
    free(granted);
    for (int i = 0; i < ndenied; i++) {
        perm_item_free(&denied[i]);
    }
    free(denied);
    json_decref(attrs);
    for (int i = 0; i < ns; i++) {
        free(subject[i]);
    }
    free(subject);
    for (int i = 0; i < nroles; i++) {
        free(roles[i]);
    }
    free(roles);
    return arr;
}
