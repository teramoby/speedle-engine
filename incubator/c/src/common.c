#define _GNU_SOURCE
#include "speedle.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

char *spdl_strdup(const char *s) {
    if (!s) {
        return NULL;
    }
    return strdup(s);
}

void spdl_free(void *p) {
    free(p);
}

void encode_principal(const ads_principal *p, char *out, size_t n) {
    if (!p || !out || n == 0) {
        return;
    }
    if (p->idd && p->idd[0]) {
        snprintf(out, n, "idd=%s:%s:%s", p->idd, p->type ? p->type : "", p->name ? p->name : "");
    } else {
        snprintf(out, n, "%s:%s", p->type ? p->type : "", p->name ? p->name : "");
    }
}

static int dup_opt_string(json_t *obj, const char *key, char **out) {
    json_t *v = json_object_get(obj, key);
    if (!v || json_is_null(v)) {
        return 0;
    }
    if (!json_is_string(v)) {
        return -1;
    }
    *out = spdl_strdup(json_string_value(v));
    return 0;
}

static void free_strv(char **v, int n);
void permission_free(spdl_permission *p);

static int dup_strv(json_t *arr, char ***out_v, int *out_n) {
    *out_v = NULL;
    *out_n = 0;
    if (!arr || json_is_null(arr)) {
        return 0;
    }
    if (!json_is_array(arr)) {
        return -1;
    }
    int count = (int)json_array_size(arr);
    if (count == 0) {
        return 0;
    }
    char **out = calloc((size_t)count, sizeof(char *));
    if (!out) {
        return -1;
    }
    for (int i = 0; i < count; i++) {
        json_t *v = json_array_get(arr, (size_t)i);
        if (!json_is_string(v)) {
            free_strv(out, i);
            return -1;
        }
        out[i] = spdl_strdup(json_string_value(v));
    }
    *out_v = out;
    *out_n = count;
    return 0;
}

static json_t *strv_to_json(char **v, int n) {
    json_t *a = json_array();
    for (int i = 0; i < n; i++) {
        json_array_append_new(a, json_string(v[i] ? v[i] : ""));
    }
    return a;
}

static void free_strv(char **v, int n) {
    if (!v) {
        return;
    }
    for (int i = 0; i < n; i++) {
        free(v[i]);
    }
    free(v);
}

spdl_permission *permission_from_json(json_t *j) {
    if (!json_is_object(j)) {
        return NULL;
    }
    spdl_permission *p = calloc(1, sizeof(*p));
    if (dup_opt_string(j, "resource", &p->resource) != 0 ||
        dup_opt_string(j, "resourceExpression", &p->resource_expression) != 0 ||
        dup_strv(json_object_get(j, "actions"), &p->actions, &p->nactions) != 0) {
        permission_free(p);
        return NULL;
    }
    return p;
}

json_t *permission_to_json(const spdl_permission *p) {
    json_t *j = json_object();
    if (p->resource && p->resource[0]) {
        json_object_set_new(j, "resource", json_string(p->resource));
    }
    if (p->resource_expression && p->resource_expression[0]) {
        json_object_set_new(j, "resourceExpression", json_string(p->resource_expression));
    }
    if (p->nactions > 0) {
        json_object_set_new(j, "actions", strv_to_json(p->actions, p->nactions));
    }
    return j;
}

void permission_free(spdl_permission *p) {
    if (!p) {
        return;
    }
    free(p->resource);
    free(p->resource_expression);
    free_strv(p->actions, p->nactions);
    free(p);
}

spdl_policy *policy_from_json(json_t *j) {
    if (!json_is_object(j)) {
        return NULL;
    }
    spdl_policy *p = calloc(1, sizeof(*p));
    if (dup_opt_string(j, "id", &p->id) != 0 ||
        dup_opt_string(j, "name", &p->name) != 0 ||
        dup_opt_string(j, "effect", &p->effect) != 0 ||
        dup_opt_string(j, "condition", &p->condition) != 0) {
        policy_free(p);
        return NULL;
    }
    json_t *perms = json_object_get(j, "permissions");
    if (perms && !json_is_null(perms) && !json_is_array(perms)) {
        policy_free(p);
        return NULL;
    }
    if (json_is_array(perms)) {
        p->npermissions = (int)json_array_size(perms);
        p->permissions = calloc((size_t)p->npermissions, sizeof(spdl_permission *));
        for (int i = 0; i < p->npermissions; i++) {
            p->permissions[i] = permission_from_json(json_array_get(perms, (size_t)i));
            if (!p->permissions[i]) {
                policy_free(p);
                return NULL;
            }
        }
    }
    json_t *prs = json_object_get(j, "principals");
    if (prs && !json_is_null(prs) && !json_is_array(prs)) {
        policy_free(p);
        return NULL;
    }
    if (json_is_array(prs)) {
        p->nprincipal_groups = (int)json_array_size(prs);
        p->principals = calloc((size_t)p->nprincipal_groups, sizeof(char **));
        p->nprincipals = calloc((size_t)p->nprincipal_groups, sizeof(int));
        for (int i = 0; i < p->nprincipal_groups; i++) {
            json_t *group = json_array_get(prs, (size_t)i);
            if (!json_is_array(group) || dup_strv(group, &p->principals[i], &p->nprincipals[i]) != 0) {
                policy_free(p);
                return NULL;
            }
        }
    }
    json_t *md = json_object_get(j, "metadata");
    if (md && !json_is_null(md)) {
        if (!json_is_object(md)) {
            policy_free(p);
            return NULL;
        }
        p->metadata = json_incref(md);
    }
    return p;
}

json_t *policy_to_json(const spdl_policy *p) {
    json_t *j = json_object();
    json_object_set_new(j, "id", json_string(p->id ? p->id : ""));
    if (p->name && p->name[0]) {
        json_object_set_new(j, "name", json_string(p->name));
    }
    if (p->effect && p->effect[0]) {
        json_object_set_new(j, "effect", json_string(p->effect));
    }
    if (p->npermissions > 0) {
        json_t *a = json_array();
        for (int i = 0; i < p->npermissions; i++) {
            json_array_append_new(a, permission_to_json(p->permissions[i]));
        }
        json_object_set_new(j, "permissions", a);
    }
    if (p->nprincipal_groups > 0) {
        json_t *a = json_array();
        for (int i = 0; i < p->nprincipal_groups; i++) {
            json_array_append_new(a, strv_to_json(p->principals[i], p->nprincipals[i]));
        }
        json_object_set_new(j, "principals", a);
    }
    if (p->condition && p->condition[0]) {
        json_object_set_new(j, "condition", json_string(p->condition));
    }
    if (p->metadata) {
        json_object_set(j, "metadata", p->metadata);
    }
    return j;
}

void policy_free(spdl_policy *p) {
    if (!p) {
        return;
    }
    free(p->id);
    free(p->name);
    free(p->effect);
    free(p->condition);
    for (int i = 0; i < p->npermissions; i++) {
        permission_free(p->permissions[i]);
    }
    free(p->permissions);
    for (int i = 0; i < p->nprincipal_groups; i++) {
        free_strv(p->principals[i], p->nprincipals[i]);
    }
    free(p->principals);
    free(p->nprincipals);
    if (p->metadata) {
        json_decref(p->metadata);
    }
    free(p);
}

spdl_role_policy *role_policy_from_json(json_t *j) {
    if (!json_is_object(j)) {
        return NULL;
    }
    spdl_role_policy *p = calloc(1, sizeof(*p));
    if (dup_opt_string(j, "id", &p->id) != 0 ||
        dup_opt_string(j, "name", &p->name) != 0 ||
        dup_opt_string(j, "effect", &p->effect) != 0 ||
        dup_opt_string(j, "condition", &p->condition) != 0) {
        role_policy_free(p);
        return NULL;
    }
    json_t *roles = json_object_get(j, "roles");
    json_t *principals = json_object_get(j, "principals");
    json_t *resources = json_object_get(j, "resources");
    json_t *rex = json_object_get(j, "resourceExpressions");
    if (!rex) {
        rex = json_object_get(j, "resourceexpressions");
    }
    if (dup_strv(roles, &p->roles, &p->nroles) != 0 ||
        dup_strv(principals, &p->principals, &p->nprincipals) != 0 ||
        dup_strv(resources, &p->resources, &p->nresources) != 0 ||
        dup_strv(rex, &p->resource_expressions, &p->nresource_expressions) != 0) {
        role_policy_free(p);
        return NULL;
    }
    json_t *md = json_object_get(j, "metadata");
    if (md && !json_is_null(md)) {
        if (!json_is_object(md)) {
            role_policy_free(p);
            return NULL;
        }
        p->metadata = json_incref(md);
    }
    return p;
}

json_t *role_policy_to_json(const spdl_role_policy *p) {
    json_t *j = json_object();
    json_object_set_new(j, "id", json_string(p->id ? p->id : ""));
    if (p->name && p->name[0]) {
        json_object_set_new(j, "name", json_string(p->name));
    }
    if (p->effect && p->effect[0]) {
        json_object_set_new(j, "effect", json_string(p->effect));
    }
    if (p->nroles > 0) {
        json_object_set_new(j, "roles", strv_to_json(p->roles, p->nroles));
    }
    if (p->nprincipals > 0) {
        json_object_set_new(j, "principals", strv_to_json(p->principals, p->nprincipals));
    }
    if (p->nresources > 0) {
        json_object_set_new(j, "resources", strv_to_json(p->resources, p->nresources));
    }
    if (p->nresource_expressions > 0) {
        json_object_set_new(j, "resourceExpressions", strv_to_json(p->resource_expressions, p->nresource_expressions));
    }
    if (p->condition && p->condition[0]) {
        json_object_set_new(j, "condition", json_string(p->condition));
    }
    if (p->metadata) {
        json_object_set(j, "metadata", p->metadata);
    }
    return j;
}

void role_policy_free(spdl_role_policy *p) {
    if (!p) {
        return;
    }
    free(p->id);
    free(p->name);
    free(p->effect);
    free(p->condition);
    free_strv(p->roles, p->nroles);
    free_strv(p->principals, p->nprincipals);
    free_strv(p->resources, p->nresources);
    free_strv(p->resource_expressions, p->nresource_expressions);
    if (p->metadata) {
        json_decref(p->metadata);
    }
    free(p);
}

spdl_function *function_from_json(json_t *j) {
    if (!json_is_object(j)) {
        return NULL;
    }
    spdl_function *f = calloc(1, sizeof(*f));
    if (dup_opt_string(j, "name", &f->name) != 0 ||
        dup_opt_string(j, "description", &f->description) != 0 ||
        dup_opt_string(j, "funcURL", &f->func_url) != 0 ||
        dup_opt_string(j, "localFuncURL", &f->local_func_url) != 0 ||
        dup_opt_string(j, "ca", &f->ca) != 0 ||
        dup_strv(json_object_get(j, "params"), &f->params, &f->nparams) != 0 ||
        dup_opt_string(j, "result", &f->result) != 0) {
        function_free(f);
        return NULL;
    }
    json_t *rc = json_object_get(j, "resultCachable");
    if (rc && !json_is_null(rc)) {
        if (!json_is_boolean(rc)) {
            function_free(f);
            return NULL;
        }
        f->result_cachable = json_is_true(rc) ? 1 : 0;
    }
    json_t *ttl = json_object_get(j, "resultTTL");
    if (ttl && !json_is_null(ttl)) {
        if (!json_is_integer(ttl)) {
            function_free(f);
            return NULL;
        }
        f->result_ttl = json_integer_value(ttl);
    }
    json_t *md = json_object_get(j, "metadata");
    if (md && !json_is_null(md)) {
        if (!json_is_object(md)) {
            function_free(f);
            return NULL;
        }
        f->metadata = json_incref(md);
    }
    return f;
}

json_t *function_to_json(const spdl_function *f) {
    json_t *j = json_object();
    json_object_set_new(j, "name", json_string(f->name ? f->name : ""));
    if (f->description && f->description[0]) {
        json_object_set_new(j, "description", json_string(f->description));
    }
    json_object_set_new(j, "funcURL", json_string(f->func_url ? f->func_url : ""));
    if (f->local_func_url && f->local_func_url[0]) {
        json_object_set_new(j, "localFuncURL", json_string(f->local_func_url));
    }
    if (f->ca && f->ca[0]) {
        json_object_set_new(j, "ca", json_string(f->ca));
    }
    if (f->result_cachable) {
        json_object_set_new(j, "resultCachable", json_true());
    }
    if (f->result_ttl) {
        json_object_set_new(j, "resultTTL", json_integer(f->result_ttl));
    }
    if (f->nparams > 0) {
        json_object_set_new(j, "params", strv_to_json(f->params, f->nparams));
    }
    if (f->result && f->result[0]) {
        json_object_set_new(j, "result", json_string(f->result));
    }
    if (f->metadata) {
        json_object_set(j, "metadata", f->metadata);
    }
    return j;
}

void function_free(spdl_function *f) {
    if (!f) {
        return;
    }
    free(f->name);
    free(f->description);
    free(f->func_url);
    free(f->local_func_url);
    free(f->ca);
    free_strv(f->params, f->nparams);
    free(f->result);
    if (f->metadata) {
        json_decref(f->metadata);
    }
    free(f);
}

spdl_service *service_from_json(json_t *j) {
    if (!json_is_object(j)) {
        return NULL;
    }
    spdl_service *s = calloc(1, sizeof(*s));
    if (dup_opt_string(j, "name", &s->name) != 0 ||
        dup_opt_string(j, "type", &s->type) != 0) {
        service_free(s);
        return NULL;
    }
    json_t *pols = json_object_get(j, "policies");
    if (pols && !json_is_null(pols) && !json_is_array(pols)) {
        service_free(s);
        return NULL;
    }
    if (json_is_array(pols)) {
        s->npolicies = (int)json_array_size(pols);
        s->policies = calloc((size_t)s->npolicies, sizeof(spdl_policy *));
        for (int i = 0; i < s->npolicies; i++) {
            s->policies[i] = policy_from_json(json_array_get(pols, (size_t)i));
            if (!s->policies[i]) {
                service_free(s);
                return NULL;
            }
        }
    }
    json_t *rps = json_object_get(j, "rolePolicies");
    if (!rps) {
        rps = json_object_get(j, "rolepolicies");
    }
    if (rps && !json_is_null(rps) && !json_is_array(rps)) {
        service_free(s);
        return NULL;
    }
    if (json_is_array(rps)) {
        s->nrole_policies = (int)json_array_size(rps);
        s->role_policies = calloc((size_t)s->nrole_policies, sizeof(spdl_role_policy *));
        for (int i = 0; i < s->nrole_policies; i++) {
            s->role_policies[i] = role_policy_from_json(json_array_get(rps, (size_t)i));
            if (!s->role_policies[i]) {
                service_free(s);
                return NULL;
            }
        }
    }
    json_t *md = json_object_get(j, "metadata");
    if (md && !json_is_null(md)) {
        if (!json_is_object(md)) {
            service_free(s);
            return NULL;
        }
        s->metadata = json_incref(md);
    }
    return s;
}

json_t *service_to_json(const spdl_service *s) {
    json_t *j = json_object();
    json_object_set_new(j, "name", json_string(s->name ? s->name : ""));
    if (s->type && s->type[0]) {
        json_object_set_new(j, "type", json_string(s->type));
    }
    if (s->npolicies > 0) {
        json_t *a = json_array();
        for (int i = 0; i < s->npolicies; i++) {
            json_array_append_new(a, policy_to_json(s->policies[i]));
        }
        json_object_set_new(j, "policies", a);
    }
    if (s->nrole_policies > 0) {
        json_t *a = json_array();
        for (int i = 0; i < s->nrole_policies; i++) {
            json_array_append_new(a, role_policy_to_json(s->role_policies[i]));
        }
        json_object_set_new(j, "rolePolicies", a);
    }
    if (s->metadata) {
        json_object_set(j, "metadata", s->metadata);
    }
    return j;
}

void service_free(spdl_service *s) {
    if (!s) {
        return;
    }
    free(s->name);
    free(s->type);
    for (int i = 0; i < s->npolicies; i++) {
        policy_free(s->policies[i]);
    }
    free(s->policies);
    for (int i = 0; i < s->nrole_policies; i++) {
        role_policy_free(s->role_policies[i]);
    }
    free(s->role_policies);
    if (s->metadata) {
        json_decref(s->metadata);
    }
    free(s);
}

spdl_store *store_from_json(json_t *j) {
    if (!json_is_object(j)) {
        return NULL;
    }
    spdl_store *s = calloc(1, sizeof(*s));
    json_t *fns = json_object_get(j, "functions");
    if (fns && !json_is_null(fns) && !json_is_array(fns)) {
        store_free(s);
        return NULL;
    }
    if (json_is_array(fns)) {
        s->nfunctions = (int)json_array_size(fns);
        s->functions = calloc((size_t)s->nfunctions, sizeof(spdl_function *));
        for (int i = 0; i < s->nfunctions; i++) {
            s->functions[i] = function_from_json(json_array_get(fns, (size_t)i));
            if (!s->functions[i]) {
                store_free(s);
                return NULL;
            }
        }
    }
    json_t *svcs = json_object_get(j, "services");
    if (svcs && !json_is_null(svcs) && !json_is_array(svcs)) {
        store_free(s);
        return NULL;
    }
    if (json_is_array(svcs)) {
        s->nservices = (int)json_array_size(svcs);
        s->services = calloc((size_t)s->nservices, sizeof(spdl_service *));
        for (int i = 0; i < s->nservices; i++) {
            s->services[i] = service_from_json(json_array_get(svcs, (size_t)i));
            if (!s->services[i]) {
                store_free(s);
                return NULL;
            }
        }
    }
    return s;
}

json_t *store_to_json(const spdl_store *s) {
    json_t *j = json_object();
    if (s->nfunctions > 0) {
        json_t *a = json_array();
        for (int i = 0; i < s->nfunctions; i++) {
            json_array_append_new(a, function_to_json(s->functions[i]));
        }
        json_object_set_new(j, "functions", a);
    }
    if (s->nservices > 0) {
        json_t *a = json_array();
        for (int i = 0; i < s->nservices; i++) {
            json_array_append_new(a, service_to_json(s->services[i]));
        }
        json_object_set_new(j, "services", a);
    }
    return j;
}

void store_free(spdl_store *s) {
    if (!s) {
        return;
    }
    for (int i = 0; i < s->nfunctions; i++) {
        function_free(s->functions[i]);
    }
    free(s->functions);
    for (int i = 0; i < s->nservices; i++) {
        service_free(s->services[i]);
    }
    free(s->services);
    free(s);
}

ads_request *ads_request_from_json(json_t *j, spdl_error *err) {
    if (!json_is_object(j)) {
        if (err) {
            err->code = ERR_INVALID;
            snprintf(err->message, sizeof(err->message), "unable to decode request");
        }
        return NULL;
    }
    ads_request *r = calloc(1, sizeof(*r));
    json_t *v;
    if (json_is_string(v = json_object_get(j, "serviceName"))) {
        r->service_name = spdl_strdup(json_string_value(v));
    }
    if (json_is_string(v = json_object_get(j, "resource"))) {
        r->resource = spdl_strdup(json_string_value(v));
    }
    if (json_is_string(v = json_object_get(j, "action"))) {
        r->action = spdl_strdup(json_string_value(v));
    }
    json_t *subj = json_object_get(j, "subject");
    r->subject = calloc(1, sizeof(ads_subject));
    if (json_is_object(subj)) {
        if (json_is_string(v = json_object_get(subj, "tokenType"))) {
            r->subject->token_type = spdl_strdup(json_string_value(v));
        }
        if (json_is_string(v = json_object_get(subj, "token"))) {
            r->subject->token = spdl_strdup(json_string_value(v));
        }
        json_t *prs = json_object_get(subj, "principals");
        if (json_is_array(prs)) {
            r->subject->nprincipals = (int)json_array_size(prs);
            r->subject->principals = calloc((size_t)r->subject->nprincipals, sizeof(ads_principal *));
            for (int i = 0; i < r->subject->nprincipals; i++) {
                json_t *pj = json_array_get(prs, (size_t)i);
                if (!json_is_object(pj)) {
                    ads_request_free(r);
                    if (err) {
                        err->code = ERR_INVALID;
                        snprintf(err->message, sizeof(err->message), "unable to decode request");
                    }
                    return NULL;
                }
                ads_principal *p = calloc(1, sizeof(*p));
                if (json_is_string(v = json_object_get(pj, "type"))) {
                    p->type = spdl_strdup(json_string_value(v));
                }
                if (json_is_string(v = json_object_get(pj, "name"))) {
                    p->name = spdl_strdup(json_string_value(v));
                }
                if (json_is_string(v = json_object_get(pj, "idd"))) {
                    p->idd = spdl_strdup(json_string_value(v));
                }
                r->subject->principals[i] = p;
            }
        }
    }
    r->attributes = json_object();
    json_t *attrs = json_object_get(j, "attributes");
    if (json_is_array(attrs)) {
        size_t i;
        json_t *a;
        json_array_foreach(attrs, i, a) {
            json_t *name = json_object_get(a, "name");
            json_t *type = json_object_get(a, "type");
            json_t *value = json_object_get(a, "value");
            if (!json_is_string(name) || !value) {
                continue;
            }
            if (json_is_string(type) && strcmp(json_string_value(type), "datetime") == 0 && json_is_string(value)) {
                /* keep string; evaluator also accepts unix numbers */
                json_object_set(r->attributes, json_string_value(name), value);
            } else {
                json_object_set(r->attributes, json_string_value(name), value);
            }
        }
    }
    return r;
}

void ads_request_free(ads_request *r) {
    if (!r) {
        return;
    }
    free(r->service_name);
    free(r->resource);
    free(r->action);
    if (r->subject) {
        for (int i = 0; i < r->subject->nprincipals; i++) {
            ads_principal *p = r->subject->principals[i];
            if (p) {
                free(p->type);
                free(p->name);
                free(p->idd);
                free(p);
            }
        }
        free(r->subject->principals);
        free(r->subject->token_type);
        free(r->subject->token);
        free(r->subject);
    }
    if (r->attributes) {
        json_decref(r->attributes);
    }
    free(r);
}
