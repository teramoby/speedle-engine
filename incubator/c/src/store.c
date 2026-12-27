#define _GNU_SOURCE
#include "speedle.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

struct file_store {
    char *path;
    spdl_store *data;
};

static int ends_with(const char *s, const char *suf) {
    size_t n = strlen(s), m = strlen(suf);
    return n >= m && strcmp(s + n - m, suf) == 0;
}

static int write_store_data(const char *path, const spdl_store *data, spdl_error *err) {
    json_t *j = store_to_json(data);
    char *text = json_dumps(j, JSON_INDENT(4) | JSON_PRESERVE_ORDER);
    json_decref(j);
    if (!text) {
        if (err) {
            err->code = ERR_STORE;
            snprintf(err->message, sizeof(err->message), "marshal indent failed");
        }
        return -1;
    }
    char tmp[4096];
    if (snprintf(tmp, sizeof(tmp), "%s.tmp.XXXXXX", path) >= (int)sizeof(tmp)) {
        free(text);
        if (err) {
            err->code = ERR_STORE;
            snprintf(err->message, sizeof(err->message), "create temporary policy file");
        }
        return -1;
    }
    int fd = mkstemp(tmp);
    if (fd < 0) {
        free(text);
        if (err) {
            err->code = ERR_STORE;
            snprintf(err->message, sizeof(err->message), "create temporary policy file");
        }
        return -1;
    }
    FILE *f = fdopen(fd, "w");
    if (!f) {
        close(fd);
        unlink(tmp);
        free(text);
        if (err) {
            err->code = ERR_STORE;
            snprintf(err->message, sizeof(err->message), "create temporary policy file");
        }
        return -1;
    }
    int write_failed = 0;
    if (fputs(text, f) == EOF || fputc('\n', f) == EOF || fflush(f) != 0) {
        write_failed = 1;
    }
    if (fclose(f) != 0) {
        write_failed = 1;
    }
    free(text);
    if (write_failed) {
        unlink(tmp);
        if (err) {
            err->code = ERR_STORE;
            snprintf(err->message, sizeof(err->message), "write temporary policy file");
        }
        return -1;
    }
    if (rename(tmp, path) != 0) {
        unlink(tmp);
        if (err) {
            err->code = ERR_STORE;
            snprintf(err->message, sizeof(err->message), "replace policy file");
        }
        return -1;
    }
    return 0;
}

static spdl_store *clone_store(const spdl_store *src, spdl_error *err) {
    json_t *j = store_to_json(src);
    if (!j) {
        if (err) {
            err->code = ERR_STORE;
            snprintf(err->message, sizeof(err->message), "failed to snapshot policy store");
        }
        return NULL;
    }
    spdl_store *copy = store_from_json(j);
    json_decref(j);
    if (!copy && err) {
        err->code = ERR_STORE;
        snprintf(err->message, sizeof(err->message), "failed to snapshot policy store");
    }
    return copy;
}

static int commit_store(file_store *s, spdl_store *cand, spdl_error *err) {
    if (write_store_data(s->path, cand, err) != 0) {
        store_free(cand);
        return -1;
    }
    store_free(s->data);
    s->data = cand;
    return 0;
}

static spdl_service *find_service(spdl_store *st, const char *name) {
    if (!st) {
        return NULL;
    }
    for (int i = 0; i < st->nservices; i++) {
        if (st->services[i] && st->services[i]->name && strcmp(st->services[i]->name, name) == 0) {
            return st->services[i];
        }
    }
    return NULL;
}

static int spdl_name_boundary(const char *s, size_t pos) {
    if (pos == 0) {
        return 1;
    }
    unsigned char ch = (unsigned char)s[pos - 1];
    return isspace(ch) || ch == ',' || ch == '(';
}

static void spdl_strip_comment(char *line) {
    char quote = 0;
    int in_condition = 0;
    for (size_t i = 0; line[i]; i++) {
        char c = line[i];
        if (quote) {
            if (in_condition && c == '\\' && line[i + 1]) {
                i++;
                continue;
            }
            if (c == quote) {
                quote = 0;
            }
        } else if ((c == '\'' || c == '"') && (in_condition || spdl_name_boundary(line, i))) {
            quote = c;
        } else if (!in_condition && strncasecmp(line + i, "if", 2) == 0 &&
                   spdl_name_boundary(line, i) &&
                   (line[i + 2] == 0 || isspace((unsigned char)line[i + 2]))) {
            char *prefix = malloc(i + 1);
            if (prefix) {
                memcpy(prefix, line, i);
                prefix[i] = 0;
                spdl_policy *pol = NULL;
                spdl_role_policy *rp = NULL;
                int pok = pdl_parse_policy(prefix, "", &pol, NULL) == 0;
                int rpok = !pok && pdl_parse_role_policy(prefix, "", &rp, NULL) == 0;
                policy_free(pol);
                role_policy_free(rp);
                free(prefix);
                if (pok || rpok) {
                    in_condition = 1;
                }
            }
        } else if (c == '#') {
            line[i] = 0;
            break;
        }
    }
}

int spdl_read_file(const char *path, spdl_store **out, spdl_error *err) {
    FILE *f = fopen(path, "r");
    if (!f) {
        if (err) {
            err->code = ERR_STORE;
            snprintf(err->message, sizeof(err->message), "unable to open file \"%s\"", path);
        }
        return -1;
    }
    spdl_store *st = calloc(1, sizeof(*st));
    char line[8192];
    spdl_service *cur = NULL;
    int phase = 0; /* 0 root, 1 service, 2 policy, 3 rolepolicy */
    int lineno = 0;
    while (fgets(line, sizeof(line), f)) {
        lineno++;
        spdl_strip_comment(line);
        char *p = line;
        while (*p == ' ' || *p == '\t') {
            p++;
        }
        size_t len = strlen(p);
        while (len && (p[len - 1] == '\n' || p[len - 1] == '\r' || p[len - 1] == ' ' || p[len - 1] == '\t')) {
            p[--len] = 0;
        }
        if (!p[0] || p[0] == '#') {
            continue;
        }
        if (p[0] == ']') {
            fclose(f);
            store_free(st);
            if (err) {
                err->code = ERR_INVALID;
                snprintf(err->message, sizeof(err->message), "%s:%d: invalid section", path, lineno);
            }
            return -1;
        }
        if (p[0] == '[') {
            if (len <= 2 || p[len - 1] != ']') {
                fclose(f);
                store_free(st);
                if (err) {
                    err->code = ERR_INVALID;
                    snprintf(err->message, sizeof(err->message), "%s:%d: invalid section", path, lineno);
                }
                return -1;
            }
            p[len - 1] = 0;
            char *sec = p + 1;
            if (strncmp(sec, "service.", 8) == 0) {
                const char *name = sec + 8;
                cur = find_service(st, name);
                if (!cur) {
                    cur = calloc(1, sizeof(*cur));
                    cur->name = spdl_strdup(name);
                    st->services = realloc(st->services, (size_t)(st->nservices + 1) * sizeof(spdl_service *));
                    st->services[st->nservices++] = cur;
                }
                phase = 1;
            } else if (strcmp(sec, "policy") == 0) {
                if (phase == 0) {
                    fclose(f);
                    store_free(st);
                    if (err) {
                        err->code = ERR_INVALID;
                        snprintf(err->message, sizeof(err->message), "Policy section %s is in wrong service section", sec);
                    }
                    return -1;
                }
                phase = 2;
            } else if (strcmp(sec, "rolepolicy") == 0) {
                if (phase == 0) {
                    fclose(f);
                    store_free(st);
                    if (err) {
                        err->code = ERR_INVALID;
                        snprintf(err->message, sizeof(err->message), "Policy section %s is in wrong service section", sec);
                    }
                    return -1;
                }
                phase = 3;
            } else {
                fclose(f);
                store_free(st);
                if (err) {
                    err->code = ERR_INVALID;
                    snprintf(err->message, sizeof(err->message), "Unknown section %s", sec);
                }
                return -1;
            }
            continue;
        }
        if (phase == 2) {
            spdl_policy *pol = NULL;
            if (pdl_parse_policy(p, "", &pol, err) != 0) {
                fclose(f);
                store_free(st);
                return -1;
            }
            char id[21];
            suid_new(id);
            pol->id = spdl_strdup(id);
            cur->policies = realloc(cur->policies, (size_t)(cur->npolicies + 1) * sizeof(spdl_policy *));
            cur->policies[cur->npolicies++] = pol;
        } else if (phase == 3) {
            spdl_role_policy *rp = NULL;
            if (pdl_parse_role_policy(p, "", &rp, err) != 0) {
                fclose(f);
                store_free(st);
                return -1;
            }
            char id[21];
            suid_new(id);
            rp->id = spdl_strdup(id);
            cur->role_policies = realloc(cur->role_policies, (size_t)(cur->nrole_policies + 1) * sizeof(spdl_role_policy *));
            cur->role_policies[cur->nrole_policies++] = rp;
        } else {
            fclose(f);
            store_free(st);
            if (err) {
                err->code = ERR_INVALID;
                snprintf(err->message, sizeof(err->message), "Wrong policy definition at line %d", lineno);
            }
            return -1;
        }
    }
    fclose(f);
    *out = st;
    return 0;
}

file_store *file_store_open(const char *path, spdl_error *err) {
    file_store *s = calloc(1, sizeof(*s));
    s->path = spdl_strdup(path);
    struct stat st;
    if (stat(path, &st) != 0) {
        FILE *f = fopen(path, "w");
        if (!f) {
            if (err) {
                err->code = ERR_STORE;
                snprintf(err->message, sizeof(err->message), "error creating policy store file");
            }
            free(s->path);
            free(s);
            return NULL;
        }
        fputs("{}", f);
        fclose(f);
    }
    if (file_store_reload(s, err) != 0) {
        file_store_close(s);
        return NULL;
    }
    return s;
}

void file_store_close(file_store *s) {
    if (!s) {
        return;
    }
    store_free(s->data);
    free(s->path);
    free(s);
}

int file_store_reload(file_store *s, spdl_error *err) {
    spdl_store *loaded = NULL;
    if (ends_with(s->path, ".spdl")) {
        if (spdl_read_file(s->path, &loaded, err) != 0) {
            return -1;
        }
    } else {
        json_error_t jerr;
        json_t *j = json_load_file(s->path, 0, &jerr);
        if (!j) {
            FILE *f = fopen(s->path, "r");
            if (!f) {
                if (err) {
                    err->code = ERR_STORE;
                    snprintf(err->message, sizeof(err->message), "unable to open file \"%s\"", s->path);
                }
                return -1;
            }
            int empty = 1;
            int ch;
            while ((ch = fgetc(f)) != EOF) {
                if (ch != ' ' && ch != '\t' && ch != '\n' && ch != '\r') {
                    empty = 0;
                    break;
                }
            }
            fclose(f);
            if (!empty) {
                if (err) {
                    err->code = ERR_STORE;
                    snprintf(err->message, sizeof(err->message), "unable to parse policy file \"%s\"", s->path);
                }
                return -1;
            }
            loaded = calloc(1, sizeof(*loaded));
        } else {
            loaded = store_from_json(j);
            json_decref(j);
            if (!loaded) {
                if (err) {
                    err->code = ERR_STORE;
                    snprintf(err->message, sizeof(err->message), "unable to parse policy file \"%s\"", s->path);
                }
                return -1;
            }
        }
    }
    store_free(s->data);
    s->data = loaded;
    return 0;
}

spdl_store *file_store_snapshot(file_store *s) {
    return s->data;
}

const char *file_store_path(file_store *s) {
    return s->path;
}

long file_store_mtime(file_store *s) {
    struct stat st;
    if (stat(s->path, &st) != 0) {
        return 0;
    }
    return (long)st.st_mtime;
}

static void assign_ids_service(spdl_service *svc) {
    for (int i = 0; i < svc->npolicies; i++) {
        if (!svc->policies[i]->id || !svc->policies[i]->id[0]) {
            char id[21];
            suid_new(id);
            free(svc->policies[i]->id);
            svc->policies[i]->id = spdl_strdup(id);
        }
    }
    for (int i = 0; i < svc->nrole_policies; i++) {
        if (!svc->role_policies[i]->id || !svc->role_policies[i]->id[0]) {
            char id[21];
            suid_new(id);
            free(svc->role_policies[i]->id);
            svc->role_policies[i]->id = spdl_strdup(id);
        }
    }
}

int file_store_create_service(file_store *s, spdl_service *svc, spdl_error *err) {
    if (find_service(s->data, svc->name)) {
        if (err) {
            err->code = ERR_EXISTS;
            snprintf(err->message, sizeof(err->message), "service \"%s\" already exists", svc->name);
        }
        return -1;
    }
    spdl_store *cand = clone_store(s->data, err);
    if (!cand) {
        return -1;
    }
    json_t *j = service_to_json(svc);
    spdl_service *copy = service_from_json(j);
    json_decref(j);
    if (!copy) {
        store_free(cand);
        if (err) {
            err->code = ERR_STORE;
            snprintf(err->message, sizeof(err->message), "failed to clone service");
        }
        return -1;
    }
    assign_ids_service(copy);
    cand->services = realloc(cand->services, (size_t)(cand->nservices + 1) * sizeof(spdl_service *));
    cand->services[cand->nservices++] = copy;
    return commit_store(s, cand, err);
}

int file_store_delete_service(file_store *s, const char *name, spdl_error *err) {
    if (!find_service(s->data, name)) {
        if (err) {
            err->code = ERR_NOT_FOUND;
            snprintf(err->message, sizeof(err->message), "service \"%s\" is not found", name);
        }
        return -1;
    }
    spdl_store *cand = clone_store(s->data, err);
    if (!cand) {
        return -1;
    }
    int found = -1;
    for (int i = 0; i < cand->nservices; i++) {
        if (cand->services[i]->name && strcmp(cand->services[i]->name, name) == 0) {
            found = i;
            break;
        }
    }
    service_free(cand->services[found]);
    memmove(&cand->services[found], &cand->services[found + 1],
            (size_t)(cand->nservices - found - 1) * sizeof(spdl_service *));
    cand->nservices--;
    return commit_store(s, cand, err);
}

int file_store_delete_services(file_store *s, spdl_error *err) {
    spdl_store *cand = clone_store(s->data, err);
    if (!cand) {
        return -1;
    }
    for (int i = 0; i < cand->nservices; i++) {
        service_free(cand->services[i]);
    }
    free(cand->services);
    cand->services = NULL;
    cand->nservices = 0;
    return commit_store(s, cand, err);
}

spdl_service *file_store_get_service(file_store *s, const char *name, spdl_error *err) {
    spdl_service *svc = find_service(s->data, name);
    if (!svc && err) {
        err->code = ERR_NOT_FOUND;
        snprintf(err->message, sizeof(err->message), "service \"%s\" is not found", name);
    }
    return svc;
}

int file_store_create_policy(file_store *s, const char *svcname, spdl_policy *p, spdl_policy **out, spdl_error *err) {
    if (!find_service(s->data, svcname)) {
        if (err) {
            err->code = ERR_NOT_FOUND;
            snprintf(err->message, sizeof(err->message), "service \"%s\" is not found", svcname);
        }
        return -1;
    }
    spdl_store *cand = clone_store(s->data, err);
    if (!cand) {
        return -1;
    }
    spdl_service *svc = find_service(cand, svcname);
    json_t *j = policy_to_json(p);
    spdl_policy *copy = policy_from_json(j);
    json_decref(j);
    if (!copy) {
        store_free(cand);
        if (err) {
            err->code = ERR_STORE;
            snprintf(err->message, sizeof(err->message), "failed to clone policy");
        }
        return -1;
    }
    char id[21];
    suid_new(id);
    free(copy->id);
    copy->id = spdl_strdup(id);
    svc->policies = realloc(svc->policies, (size_t)(svc->npolicies + 1) * sizeof(spdl_policy *));
    svc->policies[svc->npolicies++] = copy;
    if (commit_store(s, cand, err) != 0) {
        return -1;
    }
    if (out) {
        json_t *cj = policy_to_json(copy);
        *out = policy_from_json(cj);
        json_decref(cj);
    }
    return 0;
}

int file_store_delete_policy(file_store *s, const char *svcname, const char *id, spdl_error *err) {
    spdl_service *svc = find_service(s->data, svcname);
    if (!svc) {
        if (err) {
            err->code = ERR_NOT_FOUND;
            snprintf(err->message, sizeof(err->message), "service \"%s\" is not found", svcname);
        }
        return -1;
    }
    int found = -1;
    for (int i = 0; i < svc->npolicies; i++) {
        if (svc->policies[i]->id && strcmp(svc->policies[i]->id, id) == 0) {
            found = i;
            break;
        }
    }
    if (found < 0) {
        if (err) {
            err->code = ERR_NOT_FOUND;
            snprintf(err->message, sizeof(err->message), "unable to find policy \"%s\" in service \"%s\"", id, svcname);
        }
        return -1;
    }
    spdl_store *cand = clone_store(s->data, err);
    if (!cand) {
        return -1;
    }
    spdl_service *csvc = find_service(cand, svcname);
    policy_free(csvc->policies[found]);
    memmove(&csvc->policies[found], &csvc->policies[found + 1],
            (size_t)(csvc->npolicies - found - 1) * sizeof(spdl_policy *));
    csvc->npolicies--;
    return commit_store(s, cand, err);
}

int file_store_delete_policies(file_store *s, const char *svcname, spdl_error *err) {
    if (!find_service(s->data, svcname)) {
        if (err) {
            err->code = ERR_NOT_FOUND;
            snprintf(err->message, sizeof(err->message), "service \"%s\" is not found", svcname);
        }
        return -1;
    }
    spdl_store *cand = clone_store(s->data, err);
    if (!cand) {
        return -1;
    }
    spdl_service *svc = find_service(cand, svcname);
    for (int i = 0; i < svc->npolicies; i++) {
        policy_free(svc->policies[i]);
    }
    free(svc->policies);
    svc->policies = NULL;
    svc->npolicies = 0;
    return commit_store(s, cand, err);
}

spdl_policy *file_store_get_policy(file_store *s, const char *svcname, const char *id, spdl_error *err) {
    spdl_service *svc = find_service(s->data, svcname);
    if (!svc) {
        if (err) {
            err->code = ERR_NOT_FOUND;
            snprintf(err->message, sizeof(err->message), "service \"%s\" is not found", svcname);
        }
        return NULL;
    }
    for (int i = 0; i < svc->npolicies; i++) {
        if (svc->policies[i]->id && strcmp(svc->policies[i]->id, id) == 0) {
            return svc->policies[i];
        }
    }
    if (err) {
        err->code = ERR_NOT_FOUND;
        snprintf(err->message, sizeof(err->message), "unable to find policy \"%s\" in service \"%s\"", id, svcname);
    }
    return NULL;
}

int file_store_create_role_policy(file_store *s, const char *svcname, spdl_role_policy *p, spdl_role_policy **out, spdl_error *err) {
    if (!find_service(s->data, svcname)) {
        if (err) {
            err->code = ERR_NOT_FOUND;
            snprintf(err->message, sizeof(err->message), "service \"%s\" is not found", svcname);
        }
        return -1;
    }
    spdl_store *cand = clone_store(s->data, err);
    if (!cand) {
        return -1;
    }
    spdl_service *svc = find_service(cand, svcname);
    json_t *j = role_policy_to_json(p);
    spdl_role_policy *copy = role_policy_from_json(j);
    json_decref(j);
    if (!copy) {
        store_free(cand);
        if (err) {
            err->code = ERR_STORE;
            snprintf(err->message, sizeof(err->message), "failed to clone role policy");
        }
        return -1;
    }
    char id[21];
    suid_new(id);
    free(copy->id);
    copy->id = spdl_strdup(id);
    svc->role_policies = realloc(svc->role_policies, (size_t)(svc->nrole_policies + 1) * sizeof(spdl_role_policy *));
    svc->role_policies[svc->nrole_policies++] = copy;
    if (commit_store(s, cand, err) != 0) {
        return -1;
    }
    if (out) {
        json_t *cj = role_policy_to_json(copy);
        *out = role_policy_from_json(cj);
        json_decref(cj);
    }
    return 0;
}

int file_store_delete_role_policy(file_store *s, const char *svcname, const char *id, spdl_error *err) {
    spdl_service *svc = find_service(s->data, svcname);
    if (!svc) {
        if (err) {
            err->code = ERR_NOT_FOUND;
            snprintf(err->message, sizeof(err->message), "service \"%s\" is not found", svcname);
        }
        return -1;
    }
    int found = -1;
    for (int i = 0; i < svc->nrole_policies; i++) {
        if (svc->role_policies[i]->id && strcmp(svc->role_policies[i]->id, id) == 0) {
            found = i;
            break;
        }
    }
    if (found < 0) {
        if (err) {
            err->code = ERR_NOT_FOUND;
            snprintf(err->message, sizeof(err->message), "unable to find role policy \"%s\" in service \"%s\"", id, svcname);
        }
        return -1;
    }
    spdl_store *cand = clone_store(s->data, err);
    if (!cand) {
        return -1;
    }
    spdl_service *csvc = find_service(cand, svcname);
    role_policy_free(csvc->role_policies[found]);
    memmove(&csvc->role_policies[found], &csvc->role_policies[found + 1],
            (size_t)(csvc->nrole_policies - found - 1) * sizeof(spdl_role_policy *));
    csvc->nrole_policies--;
    return commit_store(s, cand, err);
}

int file_store_delete_role_policies(file_store *s, const char *svcname, spdl_error *err) {
    if (!find_service(s->data, svcname)) {
        if (err) {
            err->code = ERR_NOT_FOUND;
            snprintf(err->message, sizeof(err->message), "service \"%s\" is not found", svcname);
        }
        return -1;
    }
    spdl_store *cand = clone_store(s->data, err);
    if (!cand) {
        return -1;
    }
    spdl_service *svc = find_service(cand, svcname);
    for (int i = 0; i < svc->nrole_policies; i++) {
        role_policy_free(svc->role_policies[i]);
    }
    free(svc->role_policies);
    svc->role_policies = NULL;
    svc->nrole_policies = 0;
    return commit_store(s, cand, err);
}

spdl_role_policy *file_store_get_role_policy(file_store *s, const char *svcname, const char *id, spdl_error *err) {
    spdl_service *svc = find_service(s->data, svcname);
    if (!svc) {
        if (err) {
            err->code = ERR_NOT_FOUND;
            snprintf(err->message, sizeof(err->message), "service \"%s\" is not found", svcname);
        }
        return NULL;
    }
    for (int i = 0; i < svc->nrole_policies; i++) {
        if (svc->role_policies[i]->id && strcmp(svc->role_policies[i]->id, id) == 0) {
            return svc->role_policies[i];
        }
    }
    if (err) {
        err->code = ERR_NOT_FOUND;
        snprintf(err->message, sizeof(err->message), "unable to find role policy \"%s\" in service \"%s\"", id, svcname);
    }
    return NULL;
}

int file_store_create_function(file_store *s, spdl_function *f, spdl_error *err) {
    if (!f || !f->name || !f->name[0] || !f->func_url || !f->func_url[0]) {
        if (err) {
            err->code = ERR_INVALID;
            snprintf(err->message, sizeof(err->message), "\"name\" and \"funcURL\" in function definition can not be empty");
        }
        return -1;
    }
    for (int i = 0; i < s->data->nfunctions; i++) {
        if (s->data->functions[i]->name && f->name && strcmp(s->data->functions[i]->name, f->name) == 0) {
            if (err) {
                err->code = ERR_EXISTS;
                snprintf(err->message, sizeof(err->message), "function \"%s\" already exists", f->name);
            }
            return -1;
        }
    }
    spdl_store *cand = clone_store(s->data, err);
    if (!cand) {
        return -1;
    }
    json_t *j = function_to_json(f);
    spdl_function *copy = function_from_json(j);
    json_decref(j);
    if (!copy) {
        store_free(cand);
        if (err) {
            err->code = ERR_STORE;
            snprintf(err->message, sizeof(err->message), "failed to clone function");
        }
        return -1;
    }
    cand->functions = realloc(cand->functions, (size_t)(cand->nfunctions + 1) * sizeof(spdl_function *));
    cand->functions[cand->nfunctions++] = copy;
    return commit_store(s, cand, err);
}

int file_store_delete_function(file_store *s, const char *name, spdl_error *err) {
    int found = -1;
    for (int i = 0; i < s->data->nfunctions; i++) {
        if (s->data->functions[i]->name && strcmp(s->data->functions[i]->name, name) == 0) {
            found = i;
            break;
        }
    }
    if (found < 0) {
        if (err) {
            err->code = ERR_NOT_FOUND;
            snprintf(err->message, sizeof(err->message), "function \"%s\" is not found", name);
        }
        return -1;
    }
    spdl_store *cand = clone_store(s->data, err);
    if (!cand) {
        return -1;
    }
    function_free(cand->functions[found]);
    memmove(&cand->functions[found], &cand->functions[found + 1],
            (size_t)(cand->nfunctions - found - 1) * sizeof(spdl_function *));
    cand->nfunctions--;
    return commit_store(s, cand, err);
}

int file_store_delete_functions(file_store *s, spdl_error *err) {
    spdl_store *cand = clone_store(s->data, err);
    if (!cand) {
        return -1;
    }
    for (int i = 0; i < cand->nfunctions; i++) {
        function_free(cand->functions[i]);
    }
    free(cand->functions);
    cand->functions = NULL;
    cand->nfunctions = 0;
    return commit_store(s, cand, err);
}

spdl_function *file_store_get_function(file_store *s, const char *name, spdl_error *err) {
    for (int i = 0; i < s->data->nfunctions; i++) {
        if (s->data->functions[i]->name && strcmp(s->data->functions[i]->name, name) == 0) {
            return s->data->functions[i];
        }
    }
    if (err) {
        err->code = ERR_NOT_FOUND;
        snprintf(err->message, sizeof(err->message), "function \"%s\" is not found", name);
    }
    return NULL;
}
