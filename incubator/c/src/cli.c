#define _GNU_SOURCE
#include "speedle.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <curl/curl.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

typedef struct {
    char *data;
    size_t size;
} mem;

static size_t write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
    mem *m = userdata;
    size_t n = size * nmemb;
    m->data = realloc(m->data, m->size + n + 1);
    memcpy(m->data + m->size, ptr, n);
    m->size += n;
    m->data[m->size] = 0;
    return n;
}

static char pms_endpoint[512] = "http://127.0.0.1:6733/policy-mgmt/v1/";
static char ads_endpoint[512] = "http://127.0.0.1:6734/authz-check/v1/";
static char token[512] = "";

static void load_config(void) {
    const char *home = getenv("HOME");
    if (!home) {
        return;
    }
    char path[1024];
    snprintf(path, sizeof(path), "%s/.spctlconfig", home);
    FILE *f = fopen(path, "r");
    if (!f) {
        return;
    }
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        char *eq = strchr(line, '=');
        if (!eq) {
            continue;
        }
        *eq = 0;
        char *k = line;
        char *v = eq + 1;
        while (*k == ' ') {
            k++;
        }
        while (*v == ' ') {
            v++;
        }
        char *nl = strchr(v, '\n');
        if (nl) {
            *nl = 0;
        }
        if (strcmp(k, "pms-endpoint") == 0) {
            snprintf(pms_endpoint, sizeof(pms_endpoint), "%s", v);
        } else if (strcmp(k, "ads-endpoint") == 0) {
            snprintf(ads_endpoint, sizeof(ads_endpoint), "%s", v);
        } else if (strcmp(k, "token") == 0) {
            snprintf(token, sizeof(token), "%s", v);
        }
    }
    fclose(f);
}

static void save_config_kv(const char *key, const char *val) {
    const char *home = getenv("HOME");
    if (!home) {
        return;
    }
    char path[1024];
    snprintf(path, sizeof(path), "%s/.spctlconfig", home);
    /* rewrite simply: read others then write */
    char keys[32][128];
    char vals[32][512];
    int n = 0;
    FILE *f = fopen(path, "r");
    if (f) {
        char line[1024];
        while (fgets(line, sizeof(line), f) && n < 32) {
            char *eq = strchr(line, '=');
            if (!eq) {
                continue;
            }
            *eq = 0;
            snprintf(keys[n], sizeof(keys[n]), "%s", line);
            char *v = eq + 1;
            char *nl = strchr(v, '\n');
            if (nl) {
                *nl = 0;
            }
            snprintf(vals[n], sizeof(vals[n]), "%s", v);
            n++;
        }
        fclose(f);
    }
    int found = 0;
    for (int i = 0; i < n; i++) {
        if (strcmp(keys[i], key) == 0) {
            snprintf(vals[i], sizeof(vals[i]), "%s", val);
            found = 1;
        }
    }
    if (!found && n < 32) {
        snprintf(keys[n], sizeof(keys[n]), "%s", key);
        snprintf(vals[n], sizeof(vals[n]), "%s", val);
        n++;
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        return;
    }
    if (fchmod(fd, 0600) != 0) {
        close(fd);
        return;
    }
    f = fdopen(fd, "w");
    if (!f) {
        close(fd);
        return;
    }
    for (int i = 0; i < n; i++) {
        fprintf(f, "%s=%s\n", keys[i], vals[i]);
    }
    fclose(f);
}

static int is_loopback_host(const char *raw_host) {
    char host[256];
    size_t len = strlen(raw_host);
    if (len >= sizeof(host)) {
        return 0;
    }
    for (size_t i = 0; i < len; i++) {
        host[i] = (char)tolower((unsigned char)raw_host[i]);
    }
    host[len] = 0;
    while (len > 0 && host[len - 1] == '.') {
        host[--len] = 0;
    }
    char *zone = strrchr(host, '%');
    if (zone) {
        *zone = 0;
    }
    if (strcmp(host, "localhost") == 0) {
        return 1;
    }
    struct in_addr addr4;
    if (inet_pton(AF_INET, host, &addr4) == 1) {
        return (ntohl(addr4.s_addr) >> 24) == 127;
    }
    struct in6_addr addr6;
    if (inet_pton(AF_INET6, host, &addr6) == 1) {
        if (IN6_IS_ADDR_LOOPBACK(&addr6)) {
            return 1;
        }
        if (IN6_IS_ADDR_V4MAPPED(&addr6) && addr6.s6_addr[12] == 127) {
            return 1;
        }
    }
    return 0;
}

static int validate_token_transport(const char *url, const char *tok, mem *out) {
    if (!tok || !tok[0]) {
        return 0;
    }
    if (strncasecmp(url, "https://", 8) == 0) {
        return 0;
    }
    if (strncasecmp(url, "http://", 7) == 0) {
        const char *auth = url + 7;
        const char *end = auth;
        while (*end && *end != '/' && *end != '?' && *end != '#') {
            end++;
        }
        const char *at = NULL;
        for (const char *p = auth; p < end; p++) {
            if (*p == '@') {
                at = p;
            }
        }
        if (at) {
            auth = at + 1;
        }
        char raw_host[256] = {0};
        if (auth < end && *auth == '[') {
            const char *rb = memchr(auth + 1, ']', (size_t)(end - (auth + 1)));
            if (rb) {
                size_t hlen = (size_t)(rb - (auth + 1));
                if (hlen >= sizeof(raw_host)) {
                    hlen = sizeof(raw_host) - 1;
                }
                memcpy(raw_host, auth + 1, hlen);
                raw_host[hlen] = 0;
            }
        } else {
            const char *colon = memchr(auth, ':', (size_t)(end - auth));
            const char *hend = colon ? colon : end;
            size_t hlen = (size_t)(hend - auth);
            if (hlen >= sizeof(raw_host)) {
                hlen = sizeof(raw_host) - 1;
            }
            memcpy(raw_host, auth, hlen);
            raw_host[hlen] = 0;
        }
        if (raw_host[0] && is_loopback_host(raw_host)) {
            return 0;
        }
        char msg[512];
        snprintf(msg, sizeof(msg),
                 "refusing to send an API token over insecure HTTP to non-loopback host \"%s\"; use an https:// endpoint",
                 raw_host);
        out->data = spdl_strdup(msg);
        out->size = strlen(msg);
        return -1;
    }
    const char *msg = "API tokens require an https:// endpoint (plain HTTP is allowed only for loopback hosts)";
    out->data = spdl_strdup(msg);
    out->size = strlen(msg);
    return -1;
}

static int http_req(const char *method, const char *url, const char *body, mem *out, long *status) {
    if (validate_token_transport(url, token, out) != 0) {
        return -1;
    }
    CURL *c = curl_easy_init();
    if (!c) {
        return -1;
    }
    struct curl_slist *hdrs = NULL;
    hdrs = curl_slist_append(hdrs, "Content-Type: application/json");
    if (token[0]) {
        char auth[600];
        snprintf(auth, sizeof(auth), "Authorization: Bearer %s", token);
        hdrs = curl_slist_append(hdrs, auth);
    }
    curl_easy_setopt(c, CURLOPT_URL, url);
    curl_easy_setopt(c, CURLOPT_CUSTOMREQUEST, method);
    curl_easy_setopt(c, CURLOPT_HTTPHEADER, hdrs);
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, out);
    curl_easy_setopt(c, CURLOPT_TIMEOUT, 5L);
    if (body) {
        curl_easy_setopt(c, CURLOPT_POSTFIELDS, body);
    }
    CURLcode rc = curl_easy_perform(c);
    curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, status);
    curl_slist_free_all(hdrs);
    curl_easy_cleanup(c);
    return rc == CURLE_OK ? 0 : -1;
}

static void join_url(char *out, size_t n, const char *base, const char *path) {
    size_t blen = strlen(base);
    while (blen > 0 && base[blen - 1] == '/') {
        blen--;
    }
    while (*path == '/') {
        path++;
    }
    if (*path) {
        snprintf(out, n, "%.*s/%s", (int)blen, base, path);
    } else {
        snprintf(out, n, "%.*s", (int)blen, base);
    }
}

static int check_unknown_keys(json_t *obj, const char *const *allowed, const char *file, const char *where) {
    int errs = 0;
    const char *key;
    json_t *val;
    json_object_foreach(obj, key, val) {
        (void)val;
        int ok = 0;
        for (int i = 0; allowed[i]; i++) {
            if (strcasecmp(key, allowed[i]) == 0) {
                ok = 1;
                break;
            }
        }
        if (!ok) {
            fprintf(stderr, "%s: %s: unknown field \"%s\"\n", file, where, key);
            errs++;
        }
    }
    return errs;
}

static json_t *obj_get_ci(json_t *obj, const char *name) {
    json_t *v = json_object_get(obj, name);
    if (v) {
        return v;
    }
    const char *k;
    json_object_foreach(obj, k, v) {
        if (strcasecmp(k, name) == 0) {
            return v;
        }
    }
    return NULL;
}

static int check_json_store(json_t *root, const char *file) {
    if (!json_is_object(root)) {
        fprintf(stderr, "%s: policy store must be a JSON object\n", file);
        return 1;
    }
    static const char *const store_keys[] = {"services", "functions", NULL};
    static const char *const svc_keys[] = {"name", "type", "policies", "rolePolicies", "metadata", NULL};
    static const char *const pol_keys[] = {"id", "name", "effect", "permissions", "principals", "condition", "metadata", NULL};
    static const char *const perm_keys[] = {"resource", "resourceExpression", "actions", NULL};
    static const char *const rp_keys[] = {"id", "name", "effect", "roles", "principals", "resources", "resourceExpressions", "condition", "metadata", NULL};
    static const char *const fn_keys[] = {"name", "description", "funcURL", "localFuncURL", "ca", "resultCachable", "resultTTL", "params", "result", "metadata", NULL};

    int errs = check_unknown_keys(root, store_keys, file, "store");

    json_t *services = obj_get_ci(root, "services");
    if (services && !json_is_null(services)) {
        if (!json_is_array(services)) {
            fprintf(stderr, "%s: services must be an array\n", file);
            errs++;
        } else {
            size_t nsvc = json_array_size(services);
            for (size_t i = 0; i < nsvc; i++) {
                json_t *svc = json_array_get(services, i);
                if (json_is_null(svc)) {
                    fprintf(stderr, "%s: service %zu: null\n", file, i + 1);
                    errs++;
                    continue;
                }
                if (!json_is_object(svc)) {
                    fprintf(stderr, "%s: service %zu: expected object\n", file, i + 1);
                    errs++;
                    continue;
                }
                json_t *sname_j = obj_get_ci(svc, "name");
                const char *sname = json_is_string(sname_j) ? json_string_value(sname_j) : "";
                char where[256];
                if (sname[0]) {
                    snprintf(where, sizeof(where), "service \"%s\"", sname);
                } else {
                    snprintf(where, sizeof(where), "service %zu", i + 1);
                    fprintf(stderr, "%s: %s: no name\n", file, where);
                    errs++;
                }
                errs += check_unknown_keys(svc, svc_keys, file, where);

                json_t *policies = obj_get_ci(svc, "policies");
                if (policies && !json_is_null(policies)) {
                    if (!json_is_array(policies)) {
                        fprintf(stderr, "%s: %s: policies must be an array\n", file, where);
                        errs++;
                    } else {
                        size_t np = json_array_size(policies);
                        for (size_t j = 0; j < np; j++) {
                            json_t *pol = json_array_get(policies, j);
                            if (json_is_null(pol)) {
                                fprintf(stderr, "%s: %s policy %zu: null\n", file, where, j + 1);
                                errs++;
                                continue;
                            }
                            if (!json_is_object(pol)) {
                                fprintf(stderr, "%s: %s policy %zu: expected object\n", file, where, j + 1);
                                errs++;
                                continue;
                            }
                            json_t *pname_j = obj_get_ci(pol, "name");
                            const char *pname = json_is_string(pname_j) ? json_string_value(pname_j) : "";
                            char pwhere[384];
                            if (pname[0]) {
                                snprintf(pwhere, sizeof(pwhere), "%s policy \"%s\"", where, pname);
                            } else {
                                snprintf(pwhere, sizeof(pwhere), "%s policy %zu", where, j + 1);
                            }
                            errs += check_unknown_keys(pol, pol_keys, file, pwhere);
                            json_t *eff_j = obj_get_ci(pol, "effect");
                            const char *eff = json_is_string(eff_j) ? json_string_value(eff_j) : "";
                            if (strcmp(eff, "grant") != 0 && strcmp(eff, "deny") != 0) {
                                fprintf(stderr, "%s: %s: effect \"%s\" is neither \"grant\" nor \"deny\"\n", file, pwhere, eff);
                                errs++;
                            }
                            json_t *perms = obj_get_ci(pol, "permissions");
                            if (!json_is_array(perms) || json_array_size(perms) == 0) {
                                fprintf(stderr, "%s: %s: no permissions\n", file, pwhere);
                                errs++;
                            } else {
                                for (size_t k = 0; k < json_array_size(perms); k++) {
                                    json_t *perm = json_array_get(perms, k);
                                    if (!json_is_object(perm)) {
                                        fprintf(stderr, "%s: %s: permission %zu must be an object\n", file, pwhere, k + 1);
                                        errs++;
                                    } else {
                                        errs += check_unknown_keys(perm, perm_keys, file, pwhere);
                                    }
                                }
                            }
                            json_t *cond_j = obj_get_ci(pol, "condition");
                            if (cond_j && !json_is_null(cond_j)) {
                                if (!json_is_string(cond_j)) {
                                    fprintf(stderr, "%s: %s: condition must be a string\n", file, pwhere);
                                    errs++;
                                } else if (json_string_value(cond_j)[0]) {
                                    spdl_error cerr = {0};
                                    if (pdl_condition_check(json_string_value(cond_j), &cerr) != 0) {
                                        fprintf(stderr, "%s: %s: %s\n", file, pwhere, cerr.message);
                                        errs++;
                                    }
                                }
                            }
                        }
                    }
                }

                json_t *rps = obj_get_ci(svc, "rolePolicies");
                if (rps && !json_is_null(rps)) {
                    if (!json_is_array(rps)) {
                        fprintf(stderr, "%s: %s: rolePolicies must be an array\n", file, where);
                        errs++;
                    } else {
                        size_t nrp = json_array_size(rps);
                        for (size_t j = 0; j < nrp; j++) {
                            json_t *rp = json_array_get(rps, j);
                            if (json_is_null(rp)) {
                                fprintf(stderr, "%s: %s role policy %zu: null\n", file, where, j + 1);
                                errs++;
                                continue;
                            }
                            if (!json_is_object(rp)) {
                                fprintf(stderr, "%s: %s role policy %zu: expected object\n", file, where, j + 1);
                                errs++;
                                continue;
                            }
                            json_t *rpname_j = obj_get_ci(rp, "name");
                            const char *rpname = json_is_string(rpname_j) ? json_string_value(rpname_j) : "";
                            char rwhere[384];
                            if (rpname[0]) {
                                snprintf(rwhere, sizeof(rwhere), "%s role policy \"%s\"", where, rpname);
                            } else {
                                snprintf(rwhere, sizeof(rwhere), "%s role policy %zu", where, j + 1);
                            }
                            errs += check_unknown_keys(rp, rp_keys, file, rwhere);
                            json_t *eff_j = obj_get_ci(rp, "effect");
                            const char *eff = json_is_string(eff_j) ? json_string_value(eff_j) : "";
                            if (strcmp(eff, "grant") != 0 && strcmp(eff, "deny") != 0) {
                                fprintf(stderr, "%s: %s: effect \"%s\" is neither \"grant\" nor \"deny\"\n", file, rwhere, eff);
                                errs++;
                            }
                            json_t *roles = obj_get_ci(rp, "roles");
                            if (!json_is_array(roles) || json_array_size(roles) == 0) {
                                fprintf(stderr, "%s: %s: no roles\n", file, rwhere);
                                errs++;
                            }
                            json_t *cond_j = obj_get_ci(rp, "condition");
                            if (cond_j && !json_is_null(cond_j)) {
                                if (!json_is_string(cond_j)) {
                                    fprintf(stderr, "%s: %s: condition must be a string\n", file, rwhere);
                                    errs++;
                                } else if (json_string_value(cond_j)[0]) {
                                    spdl_error cerr = {0};
                                    if (pdl_condition_check(json_string_value(cond_j), &cerr) != 0) {
                                        fprintf(stderr, "%s: %s: %s\n", file, rwhere, cerr.message);
                                        errs++;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    json_t *fns = obj_get_ci(root, "functions");
    if (fns && !json_is_null(fns)) {
        if (!json_is_array(fns)) {
            fprintf(stderr, "%s: functions must be an array\n", file);
            errs++;
        } else {
            size_t nfn = json_array_size(fns);
            for (size_t i = 0; i < nfn; i++) {
                json_t *fn = json_array_get(fns, i);
                if (json_is_null(fn)) {
                    fprintf(stderr, "%s: function %zu: null\n", file, i + 1);
                    errs++;
                } else if (!json_is_object(fn)) {
                    fprintf(stderr, "%s: function %zu: expected object\n", file, i + 1);
                    errs++;
                } else {
                    char fwhere[64];
                    snprintf(fwhere, sizeof(fwhere), "function %zu", i + 1);
                    errs += check_unknown_keys(fn, fn_keys, file, fwhere);
                }
            }
        }
    }

    return errs;
}

static char *read_file(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) {
        return NULL;
    }
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *buf = malloc((size_t)n + 1);
    fread(buf, 1, (size_t)n, f);
    buf[n] = 0;
    fclose(f);
    return buf;
}

static const char *flag_val(int argc, char **argv, const char *name, const char *shortn) {
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], name) == 0 && i + 1 < argc) {
            return argv[i + 1];
        }
        if (shortn && strcmp(argv[i], shortn) == 0 && i + 1 < argc) {
            return argv[i + 1];
        }
        size_t ln = strlen(name);
        if (strncmp(argv[i], name, ln) == 0 && argv[i][ln] == '=') {
            return argv[i] + ln + 1;
        }
    }
    return NULL;
}

static int has_flag(int argc, char **argv, const char *name, const char *shortn) {
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], name) == 0 || (shortn && strcmp(argv[i], shortn) == 0)) {
            return 1;
        }
    }
    return 0;
}

static void print_json_indent(const char *text) {
    json_error_t err;
    json_t *j = json_loads(text, 0, &err);
    if (!j) {
        printf("%s\n", text);
        return;
    }
    char *pretty = json_dumps(j, JSON_INDENT(4));
    printf("%s\n", pretty ? pretty : text);
    free(pretty);
    json_decref(j);
}

int spctl_main(int argc, char **argv) {
    snprintf(pms_endpoint, sizeof(pms_endpoint), "%s", "http://127.0.0.1:6733/policy-mgmt/v1/");
    snprintf(ads_endpoint, sizeof(ads_endpoint), "%s", "http://127.0.0.1:6734/authz-check/v1/");
    token[0] = 0;
    load_config();
    const char *pe = flag_val(argc, argv, "--pms-endpoint", NULL);
    if (pe) {
        snprintf(pms_endpoint, sizeof(pms_endpoint), "%s", pe);
    }
    const char *tk = flag_val(argc, argv, "--token", NULL);
    if (tk) {
        snprintf(token, sizeof(token), "%s", tk);
    }
    /* skip global flags to find command */
    int i = 1;
    while (i < argc && argv[i][0] == '-') {
        if (strcmp(argv[i], "--pms-endpoint") == 0 || strcmp(argv[i], "--token") == 0 ||
            strcmp(argv[i], "--timeout") == 0 || strcmp(argv[i], "--cert") == 0 ||
            strcmp(argv[i], "--key") == 0 || strcmp(argv[i], "--cacert") == 0) {
            i += 2;
        } else {
            i++;
        }
    }
    if (i >= argc) {
        fprintf(stderr, "spctl: missing command\n");
        return 1;
    }
    const char *cmd = argv[i];
    char url[1024];
    mem out = {0};
    long status = 0;

    if (strcmp(cmd, "config") == 0) {
        if (has_flag(argc, argv, "--list", NULL)) {
            printf("pms-endpoint = %s\n", pms_endpoint);
            printf("ads-endpoint = %s\n", ads_endpoint);
            return 0;
        }
        for (int k = i + 1; k + 1 < argc; k += 2) {
            if (argv[k][0] == '-') {
                continue;
            }
            save_config_kv(argv[k], argv[k + 1]);
        }
        return 0;
    }
    if (strcmp(cmd, "version") == 0) {
        printf("spctl C rewrite\n");
        return 0;
    }
    if (strcmp(cmd, "check") == 0) {
        const char *file = flag_val(argc, argv, "--file", "-f");
        if (file) {
            spdl_store *st = NULL;
            spdl_error err = {0};
            int rc;
            if (strlen(file) > 5 && strcmp(file + strlen(file) - 5, ".spdl") == 0) {
                rc = spdl_read_file(file, &st, &err);
            } else {
                json_error_t jerr;
                json_t *j = json_load_file(file, 0, &jerr);
                if (!j) {
                    fprintf(stderr, "%s\n", jerr.text);
                    return 1;
                }
                int check_errs = check_json_store(j, file);
                st = store_from_json(j);
                json_decref(j);
                if (check_errs > 0) {
                    store_free(st);
                    return 1;
                }
                rc = st ? 0 : -1;
                if (!st) {
                    snprintf(err.message, sizeof(err.message), "unable to parse policy file \"%s\"", file);
                }
            }
            if (rc != 0) {
                fprintf(stderr, "%s\n", err.message);
                return 1;
            }
            store_free(st);
            printf("ok\n");
            return 0;
        }
        if (i + 2 < argc) {
            spdl_error err = {0};
            if (strcmp(argv[i + 1], "policy") == 0) {
                spdl_policy *p = NULL;
                if (pdl_parse_policy(argv[i + 2], "", &p, &err) != 0) {
                    fprintf(stderr, "%s\n", err.message);
                    return 1;
                }
                policy_free(p);
                printf("ok\n");
                return 0;
            }
            if (strcmp(argv[i + 1], "rolepolicy") == 0) {
                spdl_role_policy *p = NULL;
                if (pdl_parse_role_policy(argv[i + 2], "", &p, &err) != 0) {
                    fprintf(stderr, "%s\n", err.message);
                    return 1;
                }
                role_policy_free(p);
                printf("ok\n");
                return 0;
            }
        }
        return 1;
    }

    if (strcmp(cmd, "create") == 0) {
        if (i + 1 >= argc) {
            return 1;
        }
        const char *kind = argv[i + 1];
        const char *name = (i + 2 < argc && argv[i + 2][0] != '-') ? argv[i + 2] : NULL;
        const char *svc = flag_val(argc, argv, "--service-name", "-s");
        const char *stype = flag_val(argc, argv, "--service-type", "-t");
        const char *pdlcmd = flag_val(argc, argv, "--pdl-command", "-c");
        const char *jsonfile = flag_val(argc, argv, "--json-file", "-f");
        const char *pdlfile = flag_val(argc, argv, "--pdl-file", "-l");
        char *body = NULL;
        if (strcmp(kind, "service") == 0) {
            if (jsonfile) {
                body = read_file(jsonfile);
                join_url(url, sizeof(url), pms_endpoint, "service");
            } else if (pdlfile && name) {
                spdl_store *st = NULL;
                spdl_error err = {0};
                if (spdl_read_file(pdlfile, &st, &err) != 0) {
                    fprintf(stderr, "%s\n", err.message);
                    return 1;
                }
                spdl_service *found = NULL;
                for (int s = 0; s < st->nservices; s++) {
                    if (strcmp(st->services[s]->name, name) == 0) {
                        found = st->services[s];
                    }
                }
                if (!found) {
                    store_free(st);
                    return 1;
                }
                json_t *j = service_to_json(found);
                body = json_dumps(j, JSON_COMPACT);
                json_decref(j);
                store_free(st);
                join_url(url, sizeof(url), pms_endpoint, "service");
            } else if (name) {
                json_t *j = json_object();
                json_object_set_new(j, "name", json_string(name));
                json_object_set_new(j, "type", json_string(stype ? stype : "application"));
                body = json_dumps(j, JSON_COMPACT);
                json_decref(j);
                join_url(url, sizeof(url), pms_endpoint, "service");
            } else {
                return 1;
            }
        } else if (strcmp(kind, "policy") == 0 || strcmp(kind, "rolepolicy") == 0) {
            if (!svc) {
                return 1;
            }
            const char *pathkind = strcmp(kind, "policy") == 0 ? "policy" : "role-policy";
            char route[512];
            snprintf(route, sizeof(route), "service/%s/%s", svc, pathkind);
            join_url(url, sizeof(url), pms_endpoint, route);
            if (pdlcmd) {
                spdl_error err = {0};
                if (strcmp(kind, "policy") == 0) {
                    spdl_policy *p = NULL;
                    if (pdl_parse_policy(pdlcmd, name ? name : "", &p, &err) != 0) {
                        fprintf(stderr, "%s\n", err.message);
                        return 1;
                    }
                    json_t *j = policy_to_json(p);
                    body = json_dumps(j, JSON_COMPACT);
                    json_decref(j);
                    policy_free(p);
                } else {
                    spdl_role_policy *p = NULL;
                    if (pdl_parse_role_policy(pdlcmd, name ? name : "", &p, &err) != 0) {
                        fprintf(stderr, "%s\n", err.message);
                        return 1;
                    }
                    json_t *j = role_policy_to_json(p);
                    body = json_dumps(j, JSON_COMPACT);
                    json_decref(j);
                    role_policy_free(p);
                }
            } else if (jsonfile) {
                body = read_file(jsonfile);
            } else {
                return 1;
            }
        } else if (strcmp(kind, "function") == 0) {
            join_url(url, sizeof(url), pms_endpoint, "function");
            if (jsonfile) {
                body = read_file(jsonfile);
            } else if (name) {
                json_t *j = json_object();
                json_object_set_new(j, "name", json_string(name));
                const char *fu = flag_val(argc, argv, "--func-url", NULL);
                json_object_set_new(j, "funcURL", json_string(fu ? fu : ""));
                body = json_dumps(j, JSON_COMPACT);
                json_decref(j);
            }
        }
        if (!body) {
            return 1;
        }
        if (http_req("POST", url, body, &out, &status) != 0 || status >= 400) {
            fprintf(stderr, "%s\n", out.data ? out.data : "request failed");
            free(body);
            free(out.data);
            return 1;
        }
        printf("%s created\n%s\n", kind, out.data ? out.data : "");
        free(body);
        free(out.data);
        return 0;
    }

    if (strcmp(cmd, "get") == 0) {
        if (i + 1 >= argc) {
            return 1;
        }
        const char *kind = argv[i + 1];
        int all = has_flag(argc, argv, "--all", "-a");
        const char *svc = flag_val(argc, argv, "--service-name", NULL);
        const char *name = (i + 2 < argc && argv[i + 2][0] != '-') ? argv[i + 2] : NULL;
        if (strcmp(kind, "service") == 0) {
            if (all) {
                join_url(url, sizeof(url), pms_endpoint, "service");
            } else if (name) {
                char route[512];
                snprintf(route, sizeof(route), "service/%s", name);
                join_url(url, sizeof(url), pms_endpoint, route);
            } else {
                return 1;
            }
        } else if (strcmp(kind, "policy") == 0 || strcmp(kind, "rolepolicy") == 0) {
            if (!svc) {
                return 1;
            }
            const char *pathkind = strcmp(kind, "policy") == 0 ? "policy" : "role-policy";
            char route[512];
            if (all) {
                snprintf(route, sizeof(route), "service/%s/%s", svc, pathkind);
                join_url(url, sizeof(url), pms_endpoint, route);
            } else if (name) {
                snprintf(route, sizeof(route), "service/%s/%s/%s", svc, pathkind, name);
                join_url(url, sizeof(url), pms_endpoint, route);
            } else {
                return 1;
            }
        } else if (strcmp(kind, "function") == 0) {
            if (all) {
                join_url(url, sizeof(url), pms_endpoint, "function");
            } else if (name) {
                char route[512];
                snprintf(route, sizeof(route), "function/%s", name);
                join_url(url, sizeof(url), pms_endpoint, route);
            } else {
                return 1;
            }
        } else {
            return 1;
        }
        if (http_req("GET", url, NULL, &out, &status) != 0 || status >= 400) {
            if (status == 404) {
                if (strcmp(kind, "service") == 0 && name) {
                    fprintf(stderr, "service %s not found\n", name);
                } else if (strcmp(kind, "policy") == 0 && svc && name) {
                    fprintf(stderr, "service %s policy %s not found\n", svc, name);
                } else if (strcmp(kind, "rolepolicy") == 0 && svc && name) {
                    fprintf(stderr, "service %s role-policy %s not found\n", svc, name);
                } else if (strcmp(kind, "function") == 0 && name) {
                    fprintf(stderr, "function %s not found\n", name);
                } else {
                    fprintf(stderr, "%s\n", out.data ? out.data : "not found");
                }
            } else {
                fprintf(stderr, "%s\n", out.data ? out.data : "request failed");
            }
            free(out.data);
            return 1;
        }
        print_json_indent(out.data ? out.data : "null");
        free(out.data);
        return 0;
    }

    if (strcmp(cmd, "delete") == 0) {
        if (i + 1 >= argc) {
            return 1;
        }
        const char *kind = argv[i + 1];
        int all = has_flag(argc, argv, "--all", "-a");
        const char *svc = flag_val(argc, argv, "--service-name", NULL);
        const char *name = (i + 2 < argc && argv[i + 2][0] != '-') ? argv[i + 2] : NULL;
        if (strcmp(kind, "service") == 0) {
            if (all) {
                join_url(url, sizeof(url), pms_endpoint, "service");
            } else if (name) {
                char route[512];
                snprintf(route, sizeof(route), "service/%s", name);
                join_url(url, sizeof(url), pms_endpoint, route);
            } else {
                return 1;
            }
        } else if (strcmp(kind, "policy") == 0 || strcmp(kind, "rolepolicy") == 0) {
            if (!svc) {
                return 1;
            }
            const char *pathkind = strcmp(kind, "policy") == 0 ? "policy" : "role-policy";
            char route[512];
            if (all) {
                snprintf(route, sizeof(route), "service/%s/%s", svc, pathkind);
                join_url(url, sizeof(url), pms_endpoint, route);
            } else if (name) {
                snprintf(route, sizeof(route), "service/%s/%s/%s", svc, pathkind, name);
                join_url(url, sizeof(url), pms_endpoint, route);
            } else {
                return 1;
            }
        } else if (strcmp(kind, "function") == 0) {
            if (all) {
                join_url(url, sizeof(url), pms_endpoint, "function");
            } else if (name) {
                char route[512];
                snprintf(route, sizeof(route), "function/%s", name);
                join_url(url, sizeof(url), pms_endpoint, route);
            } else {
                return 1;
            }
        }
        if (http_req("DELETE", url, NULL, &out, &status) != 0 || status >= 400) {
            fprintf(stderr, "%s\n", out.data ? out.data : "request failed");
            free(out.data);
            return 1;
        }
        printf("%s", kind);
        if (name) {
            printf(" %s", name);
        }
        printf(" deleted.\n");
        free(out.data);
        return 0;
    }

    fprintf(stderr, "unknown command %s\n", cmd);
    return 1;
}
