#define _GNU_SOURCE
#include "speedle.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static const char *reserved[] = {
    "grant", "deny", "user", "group", "entity", "role", "from", "on", "if", "in"
};

int pdl_is_reserved(const char *name) {
    if (!name) {
        return 0;
    }
    for (size_t i = 0; i < sizeof(reserved) / sizeof(reserved[0]); i++) {
        if (strcasecmp(name, reserved[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

static int utf8_space_len(const unsigned char *s) {
    if (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r' || *s == '\v' || *s == '\f') {
        return 1;
    }
    if (s[0] == 0xC2 && s[1] == 0xA0) {
        return 2; /* nbsp */
    }
    if (s[0] == 0xE1 && s[1] == 0x9A && s[2] == 0x80) {
        return 3;
    }
    if (s[0] == 0xE2 && s[1] == 0x80 && (s[2] >= 0x80 && s[2] <= 0x8A)) {
        return 3;
    }
    if (s[0] == 0xE2 && s[1] == 0x80 && (s[2] == 0xA8 || s[2] == 0xA9 || s[2] == 0xAF)) {
        return 3;
    }
    if (s[0] == 0xE2 && s[1] == 0x81 && s[2] == 0x9F) {
        return 3;
    }
    if (s[0] == 0xE3 && s[1] == 0x80 && s[2] == 0x80) {
        return 3; /* ideographic space */
    }
    return 0;
}

static int skip_spaces(const char *cmd, int i) {
    int n = (int)strlen(cmd);
    while (i < n) {
        int sl = utf8_space_len((const unsigned char *)cmd + i);
        if (!sl) {
            break;
        }
        i += sl;
    }
    return i;
}

static void set_err(spdl_error *err, const char *msg, const char *cmd, int pos) {
    if (!err) {
        return;
    }
    err->code = ERR_INVALID;
    if (pos < 0) {
        snprintf(err->message, sizeof(err->message), "%s", msg);
        return;
    }
    char caret[512];
    int n = pos;
    if (n > 500) {
        n = 500;
    }
    memset(caret, ' ', (size_t)n);
    caret[n] = '^';
    caret[n + 1] = 0;
    snprintf(err->message, sizeof(err->message), "%s\n%s\n%s", msg, cmd ? cmd : "", caret);
}

static int keyword(const char *cmd, int i, const char *word, int *end) {
    size_t wlen = strlen(word);
    if (strncasecmp(cmd + i, word, wlen) != 0) {
        return 0;
    }
    int e = i + (int)wlen;
    if (cmd[e] == 0) {
        *end = e;
        return 1;
    }
    if (!utf8_space_len((const unsigned char *)cmd + e)) {
        return 0;
    }
    *end = e + utf8_space_len((const unsigned char *)cmd + e);
    return 1;
}

static int get_token(const char *cmd, int i, char *out, size_t outn, int *end) {
    i = skip_spaces(cmd, i);
    int n = (int)strlen(cmd);
    if (i >= n) {
        out[0] = 0;
        *end = i;
        return 0;
    }
    char quote = cmd[i];
    if (quote == '"' || quote == '\'') {
        size_t oi = 0;
        i++;
        while (i < n && cmd[i] != quote) {
            if (oi + 1 < outn) {
                out[oi++] = cmd[i];
            }
            i++;
        }
        out[oi] = 0;
        if (i < n && cmd[i] == quote) {
            *end = i + 1;
            return 1;
        }
        out[0] = 0;
        *end = i;
        return 0;
    }
    int start = i;
    while (i < n) {
        unsigned char c = (unsigned char)cmd[i];
        if (utf8_space_len((const unsigned char *)cmd + i) || c == ',' || c == '(' || c == ')') {
            break;
        }
        i++;
    }
    int len = i - start;
    if (len <= 0) {
        out[0] = 0;
        *end = i;
        return 0;
    }
    if ((size_t)len >= outn) {
        len = (int)outn - 1;
    }
    memcpy(out, cmd + start, (size_t)len);
    out[len] = 0;
    *end = i;
    return 1;
}

static int get_name(const char *cmd, int i, const char *what, char *out, size_t outn, int *end, spdl_error *err) {
    int start = skip_spaces(cmd, i);
    int ok = get_token(cmd, start, out, outn, end);
    if (ok && pdl_is_reserved(out)) {
        char msg[256];
        snprintf(msg, sizeof(msg), "\"%s\" is a reserved SPDL keyword and cannot be used as %s", out, what);
        set_err(err, msg, cmd, start);
        return -1;
    }
    return 0;
}

static int get_effect(const char *cmd, char *effect, int *i, spdl_error *err) {
    int p = skip_spaces(cmd, 0);
    int end;
    if (keyword(cmd, p, "grant", &end)) {
        strcpy(effect, "grant");
        *i = end;
        return 0;
    }
    if (keyword(cmd, p, "deny", &end)) {
        strcpy(effect, "deny");
        *i = end;
        return 0;
    }
    set_err(err, "Not found valid effect", cmd, p);
    return -1;
}

static int get_principal(const char *cmd, int i, char *out, size_t outn, int *end, spdl_error *err) {
    i = skip_spaces(cmd, i);
    ads_principal pr = {0};
    int e;
    const char *kinds[] = {"user", "group", "role", "entity"};
    for (int k = 0; k < 4; k++) {
        if (keyword(cmd, i, kinds[k], &e)) {
            pr.type = (char *)kinds[k];
            i = e;
            break;
        }
    }
    if (!pr.type) {
        set_err(err, "Not found principal type (user|group|role|entity)", cmd, i);
        return -1;
    }
    char name[256], idd[256];
    name[0] = 0;
    idd[0] = 0;
    if (get_name(cmd, i, "a principal name", name, sizeof(name), &i, err) != 0) {
        return -1;
    }
    if (!name[0]) {
        set_err(err, "Not found principal name", cmd, i);
        return -1;
    }
    i = skip_spaces(cmd, i);
    if (keyword(cmd, i, "from", &e)) {
        i = e;
        if (get_name(cmd, i, "an identity domain", idd, sizeof(idd), &i, err) != 0) {
            return -1;
        }
        if (!idd[0]) {
            set_err(err, "No idd found after key word \"from\"", cmd, i);
            return -1;
        }
    }
    pr.name = name;
    pr.idd = idd[0] ? idd : NULL;
    encode_principal(&pr, out, outn);
    *end = i;
    return 0;
}

static int append_str(char ***arr, int *n, const char *s) {
    char **nptr = realloc(*arr, (size_t)(*n + 1) * sizeof(char *));
    if (!nptr) {
        return -1;
    }
    *arr = nptr;
    (*arr)[*n] = spdl_strdup(s);
    (*n)++;
    return 0;
}

static int get_and_principals(const char *cmd, int i, char ***group, int *gn, int *end, spdl_error *err) {
    i = skip_spaces(cmd, i);
    int n = (int)strlen(cmd);
    if (i >= n) {
        set_err(err, "Unexpected EOF found", cmd, i);
        return -1;
    }
    *group = NULL;
    *gn = 0;
    if (cmd[i] != '(') {
        char p[512];
        if (get_principal(cmd, i, p, sizeof(p), &i, err) != 0) {
            return -1;
        }
        append_str(group, gn, p);
        *end = i;
        return 0;
    }
    i++;
    i = skip_spaces(cmd, i);
    if (i >= n) {
        set_err(err, "Unexpected EOF found", cmd, i);
        return -1;
    }
    char p[512];
    if (get_principal(cmd, i, p, sizeof(p), &i, err) != 0) {
        return -1;
    }
    if (!p[0]) {
        set_err(err, "No principal found between ()", cmd, i);
        return -1;
    }
    append_str(group, gn, p);
    i = skip_spaces(cmd, i);
    while (i < n && cmd[i] != ')') {
        i = skip_spaces(cmd, i);
        if (i >= n) {
            set_err(err, "Unexpected EOF found", cmd, i);
            return -1;
        }
        if (cmd[i] != ',') {
            set_err(err, "Principals should be sepereated by commas", cmd, i);
            return -1;
        }
        i++;
        if (get_principal(cmd, i, p, sizeof(p), &i, err) != 0) {
            return -1;
        }
        append_str(group, gn, p);
        i = skip_spaces(cmd, i);
    }
    if (i >= n || cmd[i] != ')') {
        set_err(err, "Unexpected EOF found", cmd, i);
        return -1;
    }
    *end = i + 1;
    return 0;
}

static int get_or_principals(const char *cmd, int i, spdl_policy *pol, int *end, spdl_error *err) {
    char **group = NULL;
    int gn = 0;
    if (get_and_principals(cmd, i, &group, &gn, &i, err) != 0) {
        return -1;
    }
    pol->nprincipal_groups = 1;
    pol->principals = calloc(1, sizeof(char **));
    pol->nprincipals = calloc(1, sizeof(int));
    pol->principals[0] = group;
    pol->nprincipals[0] = gn;
    i = skip_spaces(cmd, i);
    int n = (int)strlen(cmd);
    if (i >= n) {
        set_err(err, "Unexpected EOF found", cmd, i);
        return -1;
    }
    while (i < n && cmd[i] == ',') {
        i++;
        group = NULL;
        gn = 0;
        if (get_and_principals(cmd, i, &group, &gn, &i, err) != 0) {
            return -1;
        }
        pol->principals = realloc(pol->principals, (size_t)(pol->nprincipal_groups + 1) * sizeof(char **));
        pol->nprincipals = realloc(pol->nprincipals, (size_t)(pol->nprincipal_groups + 1) * sizeof(int));
        pol->principals[pol->nprincipal_groups] = group;
        pol->nprincipals[pol->nprincipal_groups] = gn;
        pol->nprincipal_groups++;
        i = skip_spaces(cmd, i);
        if (i >= n) {
            set_err(err, "Unexpected EOF found", cmd, i);
            return -1;
        }
    }
    *end = i;
    return 0;
}

static int get_tokens(const char *cmd, int i, const char *what, char ***out, int *n, int *end, spdl_error *err) {
    *out = NULL;
    *n = 0;
    char t[512];
    const char *label = strcmp(what, "resource") == 0 ? "a resource" : "an action";
    if (get_name(cmd, i, label, t, sizeof(t), &i, err) != 0) {
        return -1;
    }
    if (!t[0]) {
        *end = i;
        return 0;
    }
    append_str(out, n, t);
    i = skip_spaces(cmd, i);
    int len = (int)strlen(cmd);
    while (i < len && cmd[i] == ',') {
        if (get_name(cmd, i + 1, label, t, sizeof(t), &i, err) != 0) {
            return -1;
        }
        if (!t[0]) {
            char msg[64];
            snprintf(msg, sizeof(msg), "Not found %s", what);
            set_err(err, msg, cmd, i);
            return -1;
        }
        append_str(out, n, t);
        i = skip_spaces(cmd, i);
    }
    *end = i;
    return 0;
}

static int get_permission(const char *cmd, int i, spdl_permission **out, int *end, spdl_error *err) {
    char **acts = NULL;
    int na = 0;
    if (get_tokens(cmd, i, "action", &acts, &na, &i, err) != 0) {
        return -1;
    }
    if (na == 0) {
        *out = NULL;
        *end = i;
        set_err(err, "Not found permission", cmd, i);
        return -1;
    }
    char res[512];
    if (get_name(cmd, i, "a resource", res, sizeof(res), &i, err) != 0) {
        return -1;
    }
    if (!res[0]) {
        set_err(err, "Not found permission", cmd, i);
        return -1;
    }
    spdl_permission *p = calloc(1, sizeof(*p));
    p->actions = acts;
    p->nactions = na;
    if (strncmp(res, "expr:", 5) == 0) {
        p->resource_expression = spdl_strdup(res + 5);
    } else {
        p->resource = spdl_strdup(res);
    }
    *out = p;
    *end = i;
    return 0;
}

static int get_permissions(const char *cmd, int i, spdl_policy *pol, int *end, spdl_error *err) {
    spdl_permission *p = NULL;
    int rc = get_permission(cmd, i, &p, &i, err);
    if (rc != 0) {
        if (err && strstr(err->message, "Not found permission")) {
            /* empty permissions allowed? Go returns empty then later "No permission found" */
        }
        pol->npermissions = 0;
        *end = i;
        return rc;
    }
    if (!p) {
        *end = i;
        return 0;
    }
    pol->permissions = calloc(1, sizeof(spdl_permission *));
    pol->permissions[0] = p;
    pol->npermissions = 1;
    i = skip_spaces(cmd, i);
    int n = (int)strlen(cmd);
    while (i < n && cmd[i] == ',') {
        p = NULL;
        if (get_permission(cmd, i + 1, &p, &i, err) != 0 || !p) {
            set_err(err, "Not found permission", cmd, i);
            return -1;
        }
        pol->permissions = realloc(pol->permissions, (size_t)(pol->npermissions + 1) * sizeof(spdl_permission *));
        pol->permissions[pol->npermissions++] = p;
        i = skip_spaces(cmd, i);
    }
    *end = i;
    return 0;
}

static int get_condition(const char *cmd, int i, char **cond, int *end, spdl_error *err) {
    i = skip_spaces(cmd, i);
    int e;
    *cond = NULL;
    if (!keyword(cmd, i, "if", &e)) {
        *end = i;
        return 0;
    }
    i = e;
    int n = (int)strlen(cmd);
    if (i >= n) {
        set_err(err, "Unexpected EOF found", cmd, i);
        return -1;
    }
    i = skip_spaces(cmd, i);
    if (i >= n) {
        set_err(err, "Unexpected EOF found", cmd, i);
        return -1;
    }
    char *ret = spdl_strdup(cmd + i);
    int rlen = (int)strlen(ret);
    while (rlen > 0 && utf8_space_len((const unsigned char *)ret + rlen - 1) == 1 &&
           isspace((unsigned char)ret[rlen - 1])) {
        ret[--rlen] = 0;
    }
    /* trim trailing unicode spaces roughly */
    while (rlen > 0 && isspace((unsigned char)ret[rlen - 1])) {
        ret[--rlen] = 0;
    }
    if (pdl_condition_check(ret, err) != 0) {
        char msg[SPDL_ERR_MAX];
        snprintf(msg, sizeof(msg), "Invalid condition: %s", err ? err->message : "invalid");
        set_err(err, msg, cmd, i);
        free(ret);
        return -1;
    }
    *cond = ret;
    *end = n;
    return 0;
}

int pdl_parse_policy(const char *cmd, const char *name, spdl_policy **out, spdl_error *err) {
    *out = NULL;
    if (!cmd) {
        set_err(err, "Invalid UTF-8", cmd, 0);
        return -1;
    }
    spdl_policy *p = calloc(1, sizeof(*p));
    p->name = spdl_strdup(name ? name : "");
    char effect[8];
    int i = 0;
    if (get_effect(cmd, effect, &i, err) != 0) {
        policy_free(p);
        return -1;
    }
    p->effect = spdl_strdup(effect);
    if (get_or_principals(cmd, i, p, &i, err) != 0) {
        policy_free(p);
        return -1;
    }
    if (get_permissions(cmd, i, p, &i, err) != 0) {
        policy_free(p);
        return -1;
    }
    if (p->npermissions == 0) {
        set_err(err, "No permission found", cmd, -1);
        policy_free(p);
        return -1;
    }
    if (get_condition(cmd, i, &p->condition, &i, err) != 0) {
        policy_free(p);
        return -1;
    }
    if (skip_spaces(cmd, i) != (int)strlen(cmd)) {
        set_err(err, "Unexpected trailing input", cmd, i);
        policy_free(p);
        return -1;
    }
    *out = p;
    return 0;
}

static int get_role_principals(const char *cmd, int i, spdl_role_policy *rp, int *end, spdl_error *err) {
    char p[512];
    if (get_principal(cmd, i, p, sizeof(p), &i, err) != 0) {
        return -1;
    }
    append_str(&rp->principals, &rp->nprincipals, p);
    i = skip_spaces(cmd, i);
    int n = (int)strlen(cmd);
    if (i >= n) {
        set_err(err, "Unexpected EOF found", cmd, i);
        return -1;
    }
    while (i < n && cmd[i] == ',') {
        i++;
        if (get_principal(cmd, i, p, sizeof(p), &i, err) != 0) {
            return -1;
        }
        append_str(&rp->principals, &rp->nprincipals, p);
        i = skip_spaces(cmd, i);
        if (i >= n) {
            set_err(err, "Unexpected EOF found", cmd, i);
            return -1;
        }
    }
    *end = i;
    return 0;
}

static int get_role(const char *cmd, int i, char *out, size_t outn, int *end, spdl_error *err) {
    i = skip_spaces(cmd, i);
    int e;
    if (keyword(cmd, i, "role", &e)) {
        i = e;
    }
    return get_name(cmd, i, "a role name", out, outn, end, err);
}

static int get_roles(const char *cmd, int i, spdl_role_policy *rp, int *end, spdl_error *err) {
    char t[256];
    if (get_role(cmd, i, t, sizeof(t), &i, err) != 0) {
        return -1;
    }
    if (!t[0]) {
        *end = i;
        return 0;
    }
    append_str(&rp->roles, &rp->nroles, t);
    i = skip_spaces(cmd, i);
    int n = (int)strlen(cmd);
    while (i < n && cmd[i] == ',') {
        if (get_role(cmd, i + 1, t, sizeof(t), &i, err) != 0) {
            return -1;
        }
        if (!t[0]) {
            set_err(err, "Not found role", cmd, i);
            return -1;
        }
        append_str(&rp->roles, &rp->nroles, t);
        i = skip_spaces(cmd, i);
    }
    *end = i;
    return 0;
}

static int get_resources(const char *cmd, int i, spdl_role_policy *rp, int *end, spdl_error *err) {
    i = skip_spaces(cmd, i);
    int e;
    if (!keyword(cmd, i, "on", &e)) {
        *end = i;
        return 0;
    }
    i = e;
    char **tokens = NULL;
    int nt = 0;
    if (get_tokens(cmd, i, "resource", &tokens, &nt, &i, err) != 0) {
        return -1;
    }
    if (nt == 0) {
        set_err(err, "Not found resource", cmd, i);
        return -1;
    }
    for (int k = 0; k < nt; k++) {
        if (strncmp(tokens[k], "expr:", 5) == 0) {
            append_str(&rp->resource_expressions, &rp->nresource_expressions, tokens[k] + 5);
        } else {
            append_str(&rp->resources, &rp->nresources, tokens[k]);
        }
        free(tokens[k]);
    }
    free(tokens);
    *end = i;
    return 0;
}

int pdl_parse_role_policy(const char *cmd, const char *name, spdl_role_policy **out, spdl_error *err) {
    *out = NULL;
    spdl_role_policy *p = calloc(1, sizeof(*p));
    p->name = spdl_strdup(name ? name : "");
    char effect[8];
    int i = 0;
    if (get_effect(cmd, effect, &i, err) != 0) {
        role_policy_free(p);
        return -1;
    }
    p->effect = spdl_strdup(effect);
    if (get_role_principals(cmd, i, p, &i, err) != 0) {
        role_policy_free(p);
        return -1;
    }
    if (get_roles(cmd, i, p, &i, err) != 0) {
        role_policy_free(p);
        return -1;
    }
    if (p->nroles == 0) {
        set_err(err, "No role found", cmd, -1);
        role_policy_free(p);
        return -1;
    }
    if (get_resources(cmd, i, p, &i, err) != 0) {
        role_policy_free(p);
        return -1;
    }
    if (get_condition(cmd, i, &p->condition, &i, err) != 0) {
        role_policy_free(p);
        return -1;
    }
    if (skip_spaces(cmd, i) != (int)strlen(cmd)) {
        set_err(err, "Unexpected trailing input", cmd, i);
        role_policy_free(p);
        return -1;
    }
    *out = p;
    return 0;
}
