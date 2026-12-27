#define _GNU_SOURCE
#include "speedle.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <microhttpd.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MAX_BODY_SIZE (1024 * 1024)

typedef struct {
    char *data;
    size_t size;
} body_buf;

typedef struct {
    int is_pms;
    file_store *store;
    evaluator *eval;
} server_ctx;

static int http_status(int code) {
    switch (code) {
    case ERR_NOT_FOUND:
        return MHD_HTTP_NOT_FOUND;
    case ERR_EXISTS:
        return MHD_HTTP_CONFLICT;
    case ERR_INVALID:
        return MHD_HTTP_BAD_REQUEST;
    default:
        return MHD_HTTP_INTERNAL_SERVER_ERROR;
    }
}

static void add_cors_headers(struct MHD_Response *resp) {
    MHD_add_response_header(resp, "Access-Control-Allow-Origin", "*");
    MHD_add_response_header(resp, "Access-Control-Allow-Methods", "GET, HEAD, POST, DELETE, OPTIONS");
    MHD_add_response_header(resp, "Access-Control-Allow-Headers", "X-Requested-With, Content-Type");
}

static enum MHD_Result send_json(struct MHD_Connection *conn, int status, json_t *j) {
    char *text = j ? json_dumps(j, JSON_COMPACT) : NULL;
    struct MHD_Response *resp = MHD_create_response_from_buffer(
        text ? strlen(text) : 0, text ? text : (void *)"", MHD_RESPMEM_MUST_COPY);
    MHD_add_response_header(resp, "Content-Type", "application/json; charset=UTF-8");
    add_cors_headers(resp);
    enum MHD_Result ret = MHD_queue_response(conn, (unsigned int)status, resp);
    MHD_destroy_response(resp);
    free(text);
    return ret;
}

static enum MHD_Result send_empty(struct MHD_Connection *conn, int status) {
    struct MHD_Response *resp = MHD_create_response_from_buffer(0, (void *)"", MHD_RESPMEM_PERSISTENT);
    add_cors_headers(resp);
    enum MHD_Result ret = MHD_queue_response(conn, (unsigned int)status, resp);
    MHD_destroy_response(resp);
    return ret;
}

static enum MHD_Result send_empty_array(struct MHD_Connection *conn) {
    struct MHD_Response *resp = MHD_create_response_from_buffer(2, (void *)"[]", MHD_RESPMEM_PERSISTENT);
    MHD_add_response_header(resp, "Content-Type", "application/json; charset=UTF-8");
    add_cors_headers(resp);
    enum MHD_Result ret = MHD_queue_response(conn, MHD_HTTP_OK, resp);
    MHD_destroy_response(resp);
    return ret;
}

static enum MHD_Result send_error(struct MHD_Connection *conn, spdl_error *err) {
    json_t *j = json_object();
    json_object_set_new(j, "error", json_string(err && err->message[0] ? err->message : "error"));
    enum MHD_Result r = send_json(conn, http_status(err ? err->code : ERR_STORE), j);
    json_decref(j);
    return r;
}

static json_t *create_metadata(void) {
    json_t *md = json_object();
    time_t now = time(NULL);
    struct tm tm;
    gmtime_r(&now, &tm);
    char buf[64];
    strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm);
    json_object_set_new(md, "createtime", json_string(buf));
    return md;
}

static int name_filter_match(const char *name, const char *filter) {
    if (!filter || !filter[0]) {
        return 1;
    }
    if (strncmp(filter, "name", 4) != 0) {
        return 1;
    }
    char buf[512];
    snprintf(buf, sizeof(buf), "%s", filter);
    char *field = strtok(buf, " ");
    char *op = strtok(NULL, " ");
    char *target = strtok(NULL, "");
    if (!field || !op) {
        return 1;
    }
    if (target) {
        while (*target == ' ') {
            target++;
        }
        size_t n = strlen(target);
        if (n >= 2 && ((target[0] == '\'' && target[n - 1] == '\'') || (target[0] == '"' && target[n - 1] == '"'))) {
            target[n - 1] = 0;
            target++;
        }
    } else {
        target = "";
    }
    const char *nm = name ? name : "";
    if (strcmp(op, "eq") == 0) {
        return strcmp(nm, target) == 0;
    }
    if (strcmp(op, "co") == 0) {
        return strstr(nm, target) != NULL;
    }
    if (strcmp(op, "sw") == 0) {
        return strncmp(nm, target, strlen(target)) == 0;
    }
    if (strcmp(op, "pr") == 0) {
        return nm[0] != 0;
    }
    if (strcmp(op, "gt") == 0) {
        return strcmp(nm, target) > 0;
    }
    if (strcmp(op, "ge") == 0) {
        return strcmp(nm, target) >= 0;
    }
    if (strcmp(op, "lt") == 0) {
        return strcmp(nm, target) < 0;
    }
    if (strcmp(op, "le") == 0) {
        return strcmp(nm, target) <= 0;
    }
    return 1;
}

static void split_path(const char *url, char parts[][256], int *n) {
    *n = 0;
    const char *p = url;
    while (*p && *n < 12) {
        while (*p == '/') {
            p++;
        }
        if (!*p) {
            break;
        }
        int i = 0;
        while (*p && *p != '/' && i < 255) {
            parts[*n][i++] = *p++;
        }
        parts[*n][i] = 0;
        (*n)++;
    }
}

static json_t *parse_body(body_buf *b, spdl_error *err) {
    if (!b || !b->data) {
        if (err) {
            err->code = ERR_INVALID;
            snprintf(err->message, sizeof(err->message), "failed to decode request body");
        }
        return NULL;
    }
    json_error_t jerr;
    json_t *j = json_loadb(b->data, b->size, 0, &jerr);
    if (!j) {
        if (err) {
            err->code = ERR_INVALID;
            snprintf(err->message, sizeof(err->message), "failed to decode request body");
        }
        return NULL;
    }
    return j;
}

static enum MHD_Result handle_pms(struct MHD_Connection *conn, const char *method, const char *url, body_buf *body, server_ctx *ctx) {
    spdl_error reload_err = {0};
    if (file_store_reload(ctx->store, &reload_err) != 0) {
        return send_error(conn, &reload_err);
    }
    char parts[12][256];
    int n = 0;
    split_path(url, parts, &n);
    /* /policy-mgmt/v1/... */
    if (n < 3 || strcmp(parts[0], "policy-mgmt") != 0 || strcmp(parts[1], "v1") != 0) {
        return send_empty(conn, MHD_HTTP_NOT_FOUND);
    }
    spdl_error err = {0};
    const char *filter = MHD_lookup_connection_value(conn, MHD_GET_ARGUMENT_KIND, "filter");

    if (strcmp(parts[2], "service") == 0) {
        if (n == 3 && strcmp(method, "GET") == 0) {
            spdl_store *st = file_store_snapshot(ctx->store);
            if (st->nservices == 0) {
                return send_empty_array(conn);
            }
            json_t *arr = json_array();
            for (int i = 0; i < st->nservices; i++) {
                json_array_append_new(arr, service_to_json(st->services[i]));
            }
            enum MHD_Result r = send_json(conn, MHD_HTTP_OK, arr);
            json_decref(arr);
            return r;
        }
        if (n == 3 && strcmp(method, "POST") == 0) {
            json_t *j = parse_body(body, &err);
            if (!j) {
                return send_error(conn, &err);
            }
            spdl_service *svc = service_from_json(j);
            json_decref(j);
            if (!svc || !svc->name || !svc->name[0]) {
                service_free(svc);
                err.code = ERR_INVALID;
                snprintf(err.message, sizeof(err.message), "failed to decode request body");
                return send_error(conn, &err);
            }
            if (file_store_get_service(ctx->store, svc->name, NULL)) {
                service_free(svc);
                json_t *e = json_object();
                json_object_set_new(e, "error", json_string("Service already exists."));
                enum MHD_Result r = send_json(conn, MHD_HTTP_BAD_REQUEST, e);
                json_decref(e);
                return r;
            }
            json_t *md = create_metadata();
            if (svc->metadata) {
                json_decref(svc->metadata);
            }
            svc->metadata = md;
            for (int i = 0; i < svc->npolicies; i++) {
                if (!svc->policies[i]) {
                    service_free(svc);
                    err.code = ERR_INVALID;
                    snprintf(err.message, sizeof(err.message), "failed to decode request body");
                    return send_error(conn, &err);
                }
                if (svc->policies[i]->condition && pdl_condition_check(svc->policies[i]->condition, &err) != 0) {
                    service_free(svc);
                    return send_error(conn, &err);
                }
                if (svc->policies[i]->metadata) {
                    json_decref(svc->policies[i]->metadata);
                }
                svc->policies[i]->metadata = json_incref(md);
            }
            for (int i = 0; i < svc->nrole_policies; i++) {
                if (!svc->role_policies[i]) {
                    service_free(svc);
                    err.code = ERR_INVALID;
                    snprintf(err.message, sizeof(err.message), "failed to decode request body");
                    return send_error(conn, &err);
                }
                if (svc->role_policies[i]->condition && pdl_condition_check(svc->role_policies[i]->condition, &err) != 0) {
                    service_free(svc);
                    return send_error(conn, &err);
                }
                if (svc->role_policies[i]->metadata) {
                    json_decref(svc->role_policies[i]->metadata);
                }
                svc->role_policies[i]->metadata = json_incref(md);
            }
            if (file_store_create_service(ctx->store, svc, &err) != 0) {
                service_free(svc);
                return send_error(conn, &err);
            }
            json_t *out = service_to_json(file_store_get_service(ctx->store, svc->name, NULL));
            service_free(svc);
            enum MHD_Result r = send_json(conn, MHD_HTTP_CREATED, out);
            json_decref(out);
            return r;
        }
        if (n == 3 && strcmp(method, "DELETE") == 0) {
            if (file_store_delete_services(ctx->store, &err) != 0) {
                return send_error(conn, &err);
            }
            return send_empty(conn, MHD_HTTP_NO_CONTENT);
        }
        if (n == 4 && strcmp(method, "GET") == 0) {
            spdl_service *svc = file_store_get_service(ctx->store, parts[3], &err);
            if (!svc) {
                return send_error(conn, &err);
            }
            json_t *out = service_to_json(svc);
            enum MHD_Result r = send_json(conn, MHD_HTTP_OK, out);
            json_decref(out);
            return r;
        }
        if (n == 4 && strcmp(method, "DELETE") == 0) {
            if (file_store_delete_service(ctx->store, parts[3], &err) != 0) {
                return send_error(conn, &err);
            }
            return send_empty(conn, MHD_HTTP_NO_CONTENT);
        }
        if (n >= 5 && strcmp(parts[4], "policy") == 0) {
            const char *svc = parts[3];
            if (n == 5 && strcmp(method, "GET") == 0) {
                spdl_service *s = file_store_get_service(ctx->store, svc, &err);
                if (!s) {
                    return send_error(conn, &err);
                }
                if (s->npolicies == 0) {
                    return send_empty_array(conn);
                }
                json_t *arr = json_array();
                for (int i = 0; i < s->npolicies; i++) {
                    if (!name_filter_match(s->policies[i] ? s->policies[i]->name : NULL, filter)) {
                        continue;
                    }
                    json_array_append_new(arr, policy_to_json(s->policies[i]));
                }
                enum MHD_Result r = send_json(conn, MHD_HTTP_OK, arr);
                json_decref(arr);
                return r;
            }
            if (n == 5 && strcmp(method, "POST") == 0) {
                json_t *j = parse_body(body, &err);
                if (!j) {
                    return send_error(conn, &err);
                }
                spdl_policy *p = policy_from_json(j);
                json_decref(j);
                if (!p) {
                    err.code = ERR_INVALID;
                    snprintf(err.message, sizeof(err.message), "failed to decode request body");
                    return send_error(conn, &err);
                }
                if (strcmp(svc, "global") == 0) {
                    policy_free(p);
                    err.code = ERR_INVALID;
                    snprintf(err.message, sizeof(err.message), "global policy doesn't support authorization policies");
                    return send_error(conn, &err);
                }
                if (!p->effect || !p->effect[0]) {
                    policy_free(p);
                    err.code = ERR_INVALID;
                    snprintf(err.message, sizeof(err.message), "no effect provided in policy.");
                    return send_error(conn, &err);
                }
                if (p->condition && pdl_condition_check(p->condition, &err) != 0) {
                    policy_free(p);
                    return send_error(conn, &err);
                }
                if (p->metadata) {
                    json_decref(p->metadata);
                }
                p->metadata = create_metadata();
                spdl_policy *created = NULL;
                if (file_store_create_policy(ctx->store, svc, p, &created, &err) != 0) {
                    policy_free(p);
                    return send_error(conn, &err);
                }
                policy_free(p);
                json_t *out = policy_to_json(created);
                policy_free(created);
                enum MHD_Result r = send_json(conn, MHD_HTTP_CREATED, out);
                json_decref(out);
                return r;
            }
            if (n == 5 && strcmp(method, "DELETE") == 0) {
                if (file_store_delete_policies(ctx->store, svc, &err) != 0) {
                    return send_error(conn, &err);
                }
                return send_empty(conn, MHD_HTTP_NO_CONTENT);
            }
            if (n == 6 && strcmp(method, "GET") == 0) {
                spdl_policy *p = file_store_get_policy(ctx->store, svc, parts[5], &err);
                if (!p) {
                    return send_error(conn, &err);
                }
                json_t *out = policy_to_json(p);
                enum MHD_Result r = send_json(conn, MHD_HTTP_OK, out);
                json_decref(out);
                return r;
            }
            if (n == 6 && strcmp(method, "DELETE") == 0) {
                if (file_store_delete_policy(ctx->store, svc, parts[5], &err) != 0) {
                    return send_error(conn, &err);
                }
                return send_empty(conn, MHD_HTTP_NO_CONTENT);
            }
        }
        if (n >= 5 && strcmp(parts[4], "role-policy") == 0) {
            const char *svc = parts[3];
            if (n == 5 && strcmp(method, "GET") == 0) {
                spdl_service *s = file_store_get_service(ctx->store, svc, &err);
                if (!s) {
                    return send_error(conn, &err);
                }
                if (s->nrole_policies == 0) {
                    return send_empty_array(conn);
                }
                json_t *arr = json_array();
                for (int i = 0; i < s->nrole_policies; i++) {
                    if (!name_filter_match(s->role_policies[i] ? s->role_policies[i]->name : NULL, filter)) {
                        continue;
                    }
                    json_array_append_new(arr, role_policy_to_json(s->role_policies[i]));
                }
                enum MHD_Result r = send_json(conn, MHD_HTTP_OK, arr);
                json_decref(arr);
                return r;
            }
            if (n == 5 && strcmp(method, "POST") == 0) {
                json_t *j = parse_body(body, &err);
                if (!j) {
                    return send_error(conn, &err);
                }
                spdl_role_policy *p = role_policy_from_json(j);
                json_decref(j);
                if (!p) {
                    err.code = ERR_INVALID;
                    snprintf(err.message, sizeof(err.message), "failed to decode request body");
                    return send_error(conn, &err);
                }
                if (!p->effect || !p->effect[0]) {
                    role_policy_free(p);
                    err.code = ERR_INVALID;
                    snprintf(err.message, sizeof(err.message), "no effect provided in role policy.");
                    return send_error(conn, &err);
                }
                if (p->condition && pdl_condition_check(p->condition, &err) != 0) {
                    role_policy_free(p);
                    return send_error(conn, &err);
                }
                if (p->metadata) {
                    json_decref(p->metadata);
                }
                p->metadata = create_metadata();
                spdl_role_policy *created = NULL;
                if (file_store_create_role_policy(ctx->store, svc, p, &created, &err) != 0) {
                    role_policy_free(p);
                    return send_error(conn, &err);
                }
                role_policy_free(p);
                json_t *out = role_policy_to_json(created);
                role_policy_free(created);
                enum MHD_Result r = send_json(conn, MHD_HTTP_CREATED, out);
                json_decref(out);
                return r;
            }
            if (n == 5 && strcmp(method, "DELETE") == 0) {
                if (file_store_delete_role_policies(ctx->store, svc, &err) != 0) {
                    return send_error(conn, &err);
                }
                return send_empty(conn, MHD_HTTP_NO_CONTENT);
            }
            if (n == 6 && strcmp(method, "GET") == 0) {
                spdl_role_policy *p = file_store_get_role_policy(ctx->store, svc, parts[5], &err);
                if (!p) {
                    return send_error(conn, &err);
                }
                json_t *out = role_policy_to_json(p);
                enum MHD_Result r = send_json(conn, MHD_HTTP_OK, out);
                json_decref(out);
                return r;
            }
            if (n == 6 && strcmp(method, "DELETE") == 0) {
                if (file_store_delete_role_policy(ctx->store, svc, parts[5], &err) != 0) {
                    return send_error(conn, &err);
                }
                return send_empty(conn, MHD_HTTP_NO_CONTENT);
            }
        }
    }

    if (strcmp(parts[2], "function") == 0) {
        if (n == 3 && strcmp(method, "GET") == 0) {
            spdl_store *st = file_store_snapshot(ctx->store);
            if (st->nfunctions == 0) {
                return send_empty_array(conn);
            }
            json_t *arr = json_array();
            for (int i = 0; i < st->nfunctions; i++) {
                json_array_append_new(arr, function_to_json(st->functions[i]));
            }
            enum MHD_Result r = send_json(conn, MHD_HTTP_OK, arr);
            json_decref(arr);
            return r;
        }
        if (n == 3 && strcmp(method, "POST") == 0) {
            json_t *j = parse_body(body, &err);
            if (!j) {
                return send_error(conn, &err);
            }
            spdl_function *f = function_from_json(j);
            json_decref(j);
            if (!f) {
                err.code = ERR_INVALID;
                snprintf(err.message, sizeof(err.message), "failed to decode request body");
                return send_error(conn, &err);
            }
            if (!f->name || !f->name[0] || !f->func_url || !f->func_url[0]) {
                function_free(f);
                err.code = ERR_INVALID;
                snprintf(err.message, sizeof(err.message), "\"name\" and \"funcURL\" in function definition can not be empty");
                return send_error(conn, &err);
            }
            if (f->metadata) {
                json_decref(f->metadata);
            }
            f->metadata = create_metadata();
            if (file_store_create_function(ctx->store, f, &err) != 0) {
                function_free(f);
                return send_error(conn, &err);
            }
            spdl_function *created = file_store_get_function(ctx->store, f->name, &err);
            function_free(f);
            if (!created) {
                return send_error(conn, &err);
            }
            json_t *out = function_to_json(created);
            enum MHD_Result r = send_json(conn, MHD_HTTP_CREATED, out);
            json_decref(out);
            return r;
        }
        if (n == 3 && strcmp(method, "DELETE") == 0) {
            if (file_store_delete_functions(ctx->store, &err) != 0) {
                return send_error(conn, &err);
            }
            return send_empty(conn, MHD_HTTP_NO_CONTENT);
        }
        if (n == 4 && strcmp(method, "GET") == 0) {
            spdl_function *f = file_store_get_function(ctx->store, parts[3], &err);
            if (!f) {
                return send_error(conn, &err);
            }
            json_t *out = function_to_json(f);
            enum MHD_Result r = send_json(conn, MHD_HTTP_OK, out);
            json_decref(out);
            return r;
        }
        if (n == 4 && strcmp(method, "DELETE") == 0) {
            if (file_store_delete_function(ctx->store, parts[3], &err) != 0) {
                return send_error(conn, &err);
            }
            return send_empty(conn, MHD_HTTP_NO_CONTENT);
        }
    }

    if (strcmp(parts[2], "policy-counts") == 0 && strcmp(method, "GET") == 0) {
        spdl_store *st = file_store_snapshot(ctx->store);
        json_t *obj = json_object();
        for (int i = 0; i < st->nservices; i++) {
            if (!st->services[i] || !st->services[i]->name) {
                continue;
            }
            json_t *c = json_object();
            json_object_set_new(c, "policycount", json_integer(st->services[i]->npolicies));
            json_object_set_new(c, "rolePolicycount", json_integer(st->services[i]->nrole_policies));
            json_object_set_new(obj, st->services[i]->name, c);
        }
        enum MHD_Result r = send_json(conn, MHD_HTTP_OK, obj);
        json_decref(obj);
        return r;
    }

    if (strcmp(parts[2], "discover-request") == 0 || strcmp(parts[2], "discover-policy") == 0) {
        if (strcmp(method, "GET") == 0) {
            return send_empty_array(conn);
        }
        if (strcmp(method, "DELETE") == 0) {
            return send_empty(conn, MHD_HTTP_NO_CONTENT);
        }
    }

    return send_empty(conn, MHD_HTTP_NOT_FOUND);
}

static enum MHD_Result handle_ads(struct MHD_Connection *conn, const char *method, const char *url, body_buf *body, server_ctx *ctx) {
    if (strcmp(url, "/healthz") == 0 && strcmp(method, "GET") == 0) {
        json_t *j = json_object();
        json_object_set_new(j, "status", json_string("ok"));
        enum MHD_Result r = send_json(conn, MHD_HTTP_OK, j);
        json_decref(j);
        return r;
    }
    spdl_error reload_err = {0};
    if (evaluator_reload(ctx->eval, &reload_err) != 0) {
        return send_error(conn, &reload_err);
    }
    if (strcmp(url, "/readyz") == 0 && strcmp(method, "GET") == 0) {
        json_t *j = json_object();
        json_object_set_new(j, "ready", json_true());
        json_object_set_new(j, "servicesTotal", json_integer(0));
        json_object_set_new(j, "servicesUsable", json_integer(0));
        enum MHD_Result r = send_json(conn, MHD_HTTP_OK, j);
        json_decref(j);
        return r;
    }
    if (strcmp(method, "POST") != 0) {
        return send_empty(conn, MHD_HTTP_NOT_FOUND);
    }
    spdl_error err = {0};
    json_t *j = parse_body(body, &err);
    if (!j) {
        err.code = ERR_INVALID;
        snprintf(err.message, sizeof(err.message), "unable to decode request");
        return send_error(conn, &err);
    }
    ads_request *req = ads_request_from_json(j, &err);
    json_decref(j);
    if (!req) {
        return send_error(conn, &err);
    }
    enum MHD_Result ret;
    if (strcmp(url, "/authz-check/v1/is-allowed") == 0 || strcmp(url, "/authz-check/v1/discover") == 0) {
        int allowed = 0, reason = 0;
        evaluator_is_allowed(ctx->eval, req, &allowed, &reason, &err);
        json_t *out = json_object();
        json_object_set_new(out, "allowed", allowed ? json_true() : json_false());
        json_object_set_new(out, "reason", json_integer(reason));
        ret = send_json(conn, MHD_HTTP_OK, out);
        json_decref(out);
    } else if (strcmp(url, "/authz-check/v1/diagnose") == 0) {
        json_t *out = evaluator_diagnose(ctx->eval, req, &err);
        ret = send_json(conn, MHD_HTTP_OK, out);
        json_decref(out);
    } else if (strcmp(url, "/authz-check/v1/all-granted-roles") == 0) {
        json_t *out = evaluator_granted_roles(ctx->eval, req, &err);
        if (!out) {
            ads_request_free(req);
            return send_error(conn, &err);
        }
        if (json_array_size(out) == 0) {
            json_decref(out);
            ads_request_free(req);
            return send_empty_array(conn);
        }
        ret = send_json(conn, MHD_HTTP_OK, out);
        json_decref(out);
    } else if (strcmp(url, "/authz-check/v1/all-granted-permissions") == 0) {
        json_t *out = evaluator_granted_permissions(ctx->eval, req, &err);
        if (!out) {
            ads_request_free(req);
            return send_error(conn, &err);
        }
        if (json_array_size(out) == 0) {
            json_decref(out);
            ads_request_free(req);
            return send_empty_array(conn);
        }
        ret = send_json(conn, MHD_HTTP_OK, out);
        json_decref(out);
    } else {
        ret = send_empty(conn, MHD_HTTP_NOT_FOUND);
    }
    ads_request_free(req);
    return ret;
}

static enum MHD_Result handler(void *cls, struct MHD_Connection *conn, const char *url, const char *method,
                               const char *version, const char *upload_data, size_t *upload_data_size, void **con_cls) {
    (void)version;
    server_ctx *ctx = cls;
    if (*con_cls == NULL) {
        body_buf *b = calloc(1, sizeof(*b));
        *con_cls = b;
        return MHD_YES;
    }
    body_buf *b = *con_cls;
    if (*upload_data_size) {
        if (b->size > MAX_BODY_SIZE || *upload_data_size > MAX_BODY_SIZE - b->size) {
            *upload_data_size = 0;
            free(b->data);
            free(b);
            *con_cls = NULL;
            return send_empty(conn, MHD_HTTP_CONTENT_TOO_LARGE);
        }
        char *grown = realloc(b->data, b->size + *upload_data_size + 1);
        if (!grown) {
            *upload_data_size = 0;
            free(b->data);
            free(b);
            *con_cls = NULL;
            return send_empty(conn, MHD_HTTP_INTERNAL_SERVER_ERROR);
        }
        b->data = grown;
        memcpy(b->data + b->size, upload_data, *upload_data_size);
        b->size += *upload_data_size;
        b->data[b->size] = 0;
        *upload_data_size = 0;
        return MHD_YES;
    }
    enum MHD_Result r;
    if (strcmp(method, "OPTIONS") == 0) {
        r = send_empty(conn, MHD_HTTP_OK);
    } else if (ctx->is_pms) {
        r = handle_pms(conn, method, url, b, ctx);
    } else {
        r = handle_ads(conn, method, url, b, ctx);
    }
    free(b->data);
    free(b);
    *con_cls = NULL;
    return r;
}

int spdl_parse_bool_str(const char *v, int *out) {
    if (!v || !out) {
        return -1;
    }
    if (strcmp(v, "1") == 0 || strcmp(v, "t") == 0 || strcmp(v, "T") == 0 ||
        strcmp(v, "true") == 0 || strcmp(v, "TRUE") == 0 || strcmp(v, "True") == 0) {
        *out = 1;
        return 0;
    }
    if (strcmp(v, "0") == 0 || strcmp(v, "f") == 0 || strcmp(v, "F") == 0 ||
        strcmp(v, "false") == 0 || strcmp(v, "FALSE") == 0 || strcmp(v, "False") == 0) {
        *out = 0;
        return 0;
    }
    return -1;
}

static int parse_port_str(const char *s, int *out) {
    if (!s || !s[0]) {
        return -1;
    }
    long val = 0;
    for (const char *p = s; *p; p++) {
        if (!isdigit((unsigned char)*p)) {
            return -1;
        }
        val = val * 10 + (*p - '0');
        if (val > 65535) {
            return -1;
        }
    }
    *out = (int)val;
    return 0;
}

int spdl_parse_loopback_endpoint(const char *endpoint, int defport, char *host, size_t host_len, int *port, int *is_ipv6) {
    if (!host || host_len < 16 || !port || !is_ipv6) {
        return -1;
    }
    *port = defport;
    *is_ipv6 = 0;
    snprintf(host, host_len, "127.0.0.1");
    if (!endpoint || !endpoint[0]) {
        return 0;
    }
    if (endpoint[0] == '[') {
        const char *rb = strchr(endpoint + 1, ']');
        if (!rb) {
            return -1;
        }
        size_t n = (size_t)(rb - (endpoint + 1));
        if (n == 0 || n >= host_len) {
            return -1;
        }
        memcpy(host, endpoint + 1, n);
        host[n] = 0;
        if (rb[1] == ':') {
            if (parse_port_str(rb + 2, port) != 0) {
                return -1;
            }
        } else if (rb[1] != 0) {
            return -1;
        }
    } else {
        const char *colon = strrchr(endpoint, ':');
        if (!colon) {
            if (parse_port_str(endpoint, port) != 0) {
                return -1;
            }
        } else {
            if (parse_port_str(colon + 1, port) != 0) {
                return -1;
            }
            if (colon != endpoint) {
                size_t n = (size_t)(colon - endpoint);
                if (n >= host_len) {
                    return -1;
                }
                memcpy(host, endpoint, n);
                host[n] = 0;
            }
        }
    }
    if (strcasecmp(host, "localhost") == 0) {
        snprintf(host, host_len, "127.0.0.1");
        *is_ipv6 = 0;
        return 0;
    }
    struct in_addr a4;
    if (inet_pton(AF_INET, host, &a4) == 1) {
        if ((ntohl(a4.s_addr) & 0xff000000u) != 0x7f000000u) {
            return -1;
        }
        *is_ipv6 = 0;
        return 0;
    }
    struct in6_addr a6;
    if (inet_pton(AF_INET6, host, &a6) == 1) {
        if (!IN6_IS_ADDR_LOOPBACK(&a6)) {
            return -1;
        }
        *is_ipv6 = 1;
        return 0;
    }
    return -1;
}

static int serve(server_ctx *ctx, const char *endpoint, int defport) {
    char host[128];
    int port = defport;
    int is_ipv6 = 0;
    if (spdl_parse_loopback_endpoint(endpoint, defport, host, sizeof(host), &port, &is_ipv6) != 0) {
        fprintf(stderr, "C rewrite insecure mode only allows loopback listen endpoints; refusing %s\n",
                endpoint ? endpoint : "");
        return 1;
    }
    struct MHD_Daemon *d = NULL;
    if (is_ipv6) {
        struct sockaddr_in6 addr6;
        memset(&addr6, 0, sizeof(addr6));
        addr6.sin6_family = AF_INET6;
        addr6.sin6_port = htons((uint16_t)port);
        if (inet_pton(AF_INET6, host, &addr6.sin6_addr) != 1) {
            fprintf(stderr, "invalid listen address %s\n", endpoint);
            return 1;
        }
        d = MHD_start_daemon(MHD_USE_INTERNAL_POLLING_THREAD | MHD_USE_IPv6, (uint16_t)port, NULL, NULL, &handler, ctx,
                             MHD_OPTION_SOCK_ADDR, (struct sockaddr *)&addr6, MHD_OPTION_END);
    } else {
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons((uint16_t)port);
        if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
            fprintf(stderr, "invalid listen address %s\n", endpoint);
            return 1;
        }
        d = MHD_start_daemon(MHD_USE_INTERNAL_POLLING_THREAD, (uint16_t)port, NULL, NULL, &handler, ctx,
                             MHD_OPTION_SOCK_ADDR, (struct sockaddr *)&addr, MHD_OPTION_END);
    }
    if (!d) {
        fprintf(stderr, "failed to listen on %s\n", endpoint);
        return 1;
    }
    fprintf(stderr, "listening on %s:%d\n", host, port);
    for (;;) {
        sleep(3600);
    }
    MHD_stop_daemon(d);
    return 0;
}

int pms_serve(file_store *store, const char *endpoint) {
    server_ctx ctx = {.is_pms = 1, .store = store, .eval = NULL};
    return serve(&ctx, endpoint, 6733);
}

int ads_serve(file_store *store, const char *endpoint) {
    server_ctx ctx = {.is_pms = 0, .store = store, .eval = evaluator_new(store)};
    int rc = serve(&ctx, endpoint, 6734);
    evaluator_free(ctx.eval);
    return rc;
}
