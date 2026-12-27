#define _GNU_SOURCE
#include "speedle.h"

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

static int http_req(const char *method, const char *url, const char *body, mem *out, long *status) {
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
    snprintf(out, n, "%s%s", base, path);
    /* ensure single slash between */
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
                st = store_from_json(j);
                json_decref(j);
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
            snprintf(url, sizeof(url), "%sservice/%s/%s", pms_endpoint, svc, pathkind);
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
                snprintf(url, sizeof(url), "%sservice/%s", pms_endpoint, name);
            } else {
                return 1;
            }
        } else if (strcmp(kind, "policy") == 0 || strcmp(kind, "rolepolicy") == 0) {
            if (!svc) {
                return 1;
            }
            const char *pathkind = strcmp(kind, "policy") == 0 ? "policy" : "role-policy";
            if (all) {
                snprintf(url, sizeof(url), "%sservice/%s/%s", pms_endpoint, svc, pathkind);
            } else if (name) {
                snprintf(url, sizeof(url), "%sservice/%s/%s/%s", pms_endpoint, svc, pathkind, name);
            } else {
                return 1;
            }
        } else if (strcmp(kind, "function") == 0) {
            if (all) {
                join_url(url, sizeof(url), pms_endpoint, "function");
            } else if (name) {
                snprintf(url, sizeof(url), "%sfunction/%s", pms_endpoint, name);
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
                snprintf(url, sizeof(url), "%sservice/%s", pms_endpoint, name);
            } else {
                return 1;
            }
        } else if (strcmp(kind, "policy") == 0 || strcmp(kind, "rolepolicy") == 0) {
            if (!svc) {
                return 1;
            }
            const char *pathkind = strcmp(kind, "policy") == 0 ? "policy" : "role-policy";
            if (all) {
                snprintf(url, sizeof(url), "%sservice/%s/%s", pms_endpoint, svc, pathkind);
            } else if (name) {
                snprintf(url, sizeof(url), "%sservice/%s/%s/%s", pms_endpoint, svc, pathkind, name);
            } else {
                return 1;
            }
        } else if (strcmp(kind, "function") == 0) {
            if (all) {
                join_url(url, sizeof(url), pms_endpoint, "function");
            } else if (name) {
                snprintf(url, sizeof(url), "%sfunction/%s", pms_endpoint, name);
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
