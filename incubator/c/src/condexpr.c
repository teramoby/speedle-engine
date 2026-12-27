#define _GNU_SOURCE
#include "speedle.h"

#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>

typedef enum { V_NULL, V_BOOL, V_NUM, V_STR, V_ARR } vkind;

typedef struct value {
    vkind kind;
    int b;
    double n;
    char *s;
    struct value **items;
    int nitems;
} value;

typedef struct {
    const char *src;
    int i;
    json_t *attrs;
    spdl_error *err;
    int failed;
    int compile_only;
    int skip_eval;
} parser;

static void value_free(value *v) {
    if (!v) {
        return;
    }
    free(v->s);
    for (int i = 0; i < v->nitems; i++) {
        value_free(v->items[i]);
    }
    free(v->items);
    free(v);
}

static value *v_null(void) {
    value *v = calloc(1, sizeof(*v));
    v->kind = V_NULL;
    return v;
}
static value *v_bool(int b) {
    value *v = calloc(1, sizeof(*v));
    v->kind = V_BOOL;
    v->b = b ? 1 : 0;
    return v;
}
static value *v_num(double n) {
    value *v = calloc(1, sizeof(*v));
    v->kind = V_NUM;
    v->n = n;
    return v;
}
static value *v_str(const char *s) {
    value *v = calloc(1, sizeof(*v));
    v->kind = V_STR;
    v->s = spdl_strdup(s ? s : "");
    return v;
}

static void syntax_fail(parser *p, const char *msg) {
    if (!p->failed && p->err) {
        p->err->code = ERR_INVALID;
        snprintf(p->err->message, sizeof(p->err->message), "%s", msg);
    }
    p->failed = 1;
}

static void eval_fail(parser *p, const char *msg) {
    if (p->skip_eval) {
        return;
    }
    syntax_fail(p, msg);
}

static int require_bool(parser *p, value *v, int *out) {
    if (p->compile_only || p->skip_eval) {
        *out = (v && v->kind == V_BOOL) ? v->b : 0;
        return 0;
    }
    if (!v || v->kind != V_BOOL) {
        eval_fail(p, "logical operator requires a boolean");
        *out = 0;
        return -1;
    }
    *out = v->b;
    return 0;
}

static void skip(parser *p) {
    while (p->src[p->i] && isspace((unsigned char)p->src[p->i])) {
        p->i++;
    }
}

static int starts(parser *p, const char *s) {
    skip(p);
    size_t n = strlen(s);
    return strncmp(p->src + p->i, s, n) == 0;
}

static int eat(parser *p, const char *s) {
    skip(p);
    size_t n = strlen(s);
    if (strncmp(p->src + p->i, s, n) == 0) {
        p->i += (int)n;
        return 1;
    }
    return 0;
}

static int parse_datetime(const char *s, double *out) {
    struct tm tm;
    memset(&tm, 0, sizeof(tm));
    const char *fmts[] = {
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d",
        "%Y/%m/%d %H:%M:%S",
        "%Y/%m/%d",
        NULL
    };
    for (int i = 0; fmts[i]; i++) {
        memset(&tm, 0, sizeof(tm));
        char *end = strptime(s, fmts[i], &tm);
        if (!end) {
            continue;
        }
        int offset = 0;
        double frac = 0;
        if (*end == '.') {
            end++;
            if (!isdigit((unsigned char)*end)) {
                continue;
            }
            double scale = 0.1;
            while (isdigit((unsigned char)*end)) {
                frac += (double)(*end - '0') * scale;
                scale *= 0.1;
                end++;
            }
        }
        if (*end == 'Z' || *end == 'z') {
            end++;
        } else if (*end == '+' || *end == '-') {
            int sign = *end == '-' ? -1 : 1;
            int hh = 0, mm = 0;
            if (sscanf(end + 1, "%2d:%2d", &hh, &mm) == 2 || sscanf(end + 1, "%2d%2d", &hh, &mm) == 2) {
                offset = sign * (hh * 3600 + mm * 60);
                end += (end[3] == ':') ? 6 : 5;
            } else {
                continue;
            }
        }
        if (*end != 0) {
            continue;
        }
        tm.tm_isdst = 0;
        time_t t = timegm(&tm);
        if (t != (time_t)-1) {
            *out = (double)(t - offset) + frac;
            return 1;
        }
    }
    return 0;
}

#define SPDL_PCRE2_MATCH_LIMIT 100000u
#define SPDL_PCRE2_DEPTH_LIMIT 1000u

static int regex_match_cond(const char *pat, const char *s) {
    int errcode;
    PCRE2_SIZE erroff;
    pcre2_code *re = pcre2_compile((PCRE2_SPTR)pat, PCRE2_ZERO_TERMINATED, 0, &errcode, &erroff, NULL);
    if (!re) {
        return -1;
    }
    pcre2_match_data *md = pcre2_match_data_create_from_pattern(re, NULL);
    if (!md) {
        pcre2_code_free(re);
        return -1;
    }
    pcre2_match_context *mctx = pcre2_match_context_create(NULL);
    if (!mctx) {
        pcre2_match_data_free(md);
        pcre2_code_free(re);
        return -1;
    }
    pcre2_set_match_limit(mctx, SPDL_PCRE2_MATCH_LIMIT);
    pcre2_set_depth_limit(mctx, SPDL_PCRE2_DEPTH_LIMIT);
    int rc = pcre2_match(re, (PCRE2_SPTR)s, PCRE2_ZERO_TERMINATED, 0, 0, md, mctx);
    pcre2_match_context_free(mctx);
    pcre2_match_data_free(md);
    pcre2_code_free(re);
    if (rc >= 0) {
        return 1;
    }
    if (rc == PCRE2_ERROR_NOMATCH) {
        return 0;
    }
    return -1;
}

static value *from_json(json_t *j) {
    if (!j || json_is_null(j)) {
        return v_null();
    }
    if (json_is_true(j)) {
        return v_bool(1);
    }
    if (json_is_false(j)) {
        return v_bool(0);
    }
    if (json_is_number(j)) {
        return v_num(json_number_value(j));
    }
    if (json_is_string(j)) {
        double d;
        if (parse_datetime(json_string_value(j), &d)) {
            return v_num(d);
        }
        return v_str(json_string_value(j));
    }
    if (json_is_array(j)) {
        value *v = calloc(1, sizeof(*v));
        v->kind = V_ARR;
        v->nitems = (int)json_array_size(j);
        v->items = calloc((size_t)v->nitems, sizeof(value *));
        for (int i = 0; i < v->nitems; i++) {
            v->items[i] = from_json(json_array_get(j, (size_t)i));
        }
        return v;
    }
    return v_null();
}

static value *parse_expr(parser *p);
static int cmp_values(value *a, value *b, int *out);

static value *call_func(parser *p, const char *name, value **args, int nargs) {
    if (strcasecmp(name, "Sqrt") == 0) {
        if (nargs != 1) {
            eval_fail(p, "Usage: Sqrt(x)");
            return v_null();
        }
        if (args[0]->kind != V_NUM) {
            if (p->compile_only) {
                return v_null();
            }
            eval_fail(p, "Usage: Sqrt(x)");
            return v_null();
        }
        if (!isfinite(args[0]->n) || args[0]->n < 0) {
            eval_fail(p, "Usage: Sqrt(x)");
            return v_null();
        }
        return v_num(sqrt(args[0]->n));
    }
    if (strcasecmp(name, "Max") == 0 || strcasecmp(name, "Min") == 0 ||
        strcasecmp(name, "Sum") == 0 || strcasecmp(name, "Avg") == 0) {
        if (nargs < 1 && strcasecmp(name, "Avg") != 0) {
            eval_fail(p, "numeric arguments required");
            return v_null();
        }
        for (int i = 0; i < nargs; i++) {
            if (args[i]->kind != V_NUM) {
                if (p->compile_only) {
                    return v_null();
                }
                eval_fail(p, "numeric arguments required");
                return v_null();
            }
            if (!isfinite(args[i]->n)) {
                eval_fail(p, "numeric arguments must be finite");
                return v_null();
            }
        }
        if (strcasecmp(name, "Avg") == 0) {
            if (nargs == 0) {
                return v_num(0);
            }
            double sum = 0;
            for (int i = 0; i < nargs; i++) {
                sum += args[i]->n;
            }
            if (isfinite(sum)) {
                return v_num(sum / (double)nargs);
            }
            double avg = 0;
            for (int i = 0; i < nargs; i++) {
                avg += args[i]->n / (double)nargs;
            }
            if (!isfinite(avg)) {
                eval_fail(p, "Avg result is not finite");
                return v_null();
            }
            return v_num(avg);
        }
        double acc = nargs ? args[0]->n : 0;
        for (int i = 1; i < nargs; i++) {
            if (strcasecmp(name, "Max") == 0) {
                if (args[i]->n > acc) {
                    acc = args[i]->n;
                }
            } else if (strcasecmp(name, "Min") == 0) {
                if (args[i]->n < acc) {
                    acc = args[i]->n;
                }
            } else {
                acc += args[i]->n;
            }
        }
        if (strcasecmp(name, "Sum") == 0) {
            if (!isfinite(acc)) {
                eval_fail(p, "Sum result is not finite");
                return v_null();
            }
            return v_num(nargs ? acc : 0);
        }
        return v_num(acc);
    }
    if (strcasecmp(name, "IsSubSet") == 0) {
        if (nargs != 2) {
            eval_fail(p, "Usage: IsSubSet(a,b)");
            return v_null();
        }
        if (p->compile_only) {
            return v_bool(0);
        }
        value *a = args[0];
        value *b = args[1];
        if (a->kind != V_ARR || b->kind != V_ARR) {
            return v_bool(0);
        }
        if (a->nitems == 0 || b->nitems == 0) {
            return v_bool(0);
        }
        for (int i = 0; i < a->nitems; i++) {
            int found = 0;
            for (int j = 0; j < b->nitems; j++) {
                int c = 0;
                if (cmp_values(a->items[i], b->items[j], &c) == 0 && c == 0) {
                    found = 1;
                    break;
                }
            }
            if (!found) {
                return v_bool(0);
            }
        }
        return v_bool(1);
    }
    /* unknown function: allow at check time; eval as false */
    return v_bool(0);
}

static value *parse_primary(parser *p) {
    skip(p);
    if (p->failed) {
        return v_null();
    }
    char c = p->src[p->i];
    if (!c) {
        syntax_fail(p, "Unexpected end of expression");
        return v_null();
    }
    if (c == '(') {
        p->i++;
        value *v = parse_expr(p);
        skip(p);
        if (p->src[p->i] == ',') {
            value *arr = calloc(1, sizeof(*arr));
            arr->kind = V_ARR;
            arr->nitems = 1;
            arr->items = calloc(32, sizeof(value *));
            arr->items[0] = v;
            while (p->src[p->i] == ',') {
                p->i++;
                if (arr->nitems >= 32) {
                    syntax_fail(p, "too many array items");
                    break;
                }
                arr->items[arr->nitems++] = parse_expr(p);
                skip(p);
            }
            if (!eat(p, ")")) {
                syntax_fail(p, "Expected ')'");
            }
            return arr;
        }
        if (!eat(p, ")")) {
            syntax_fail(p, "Expected ')'");
        }
        return v;
    }
    if (c == '\'' || c == '"') {
        char quote = c;
        p->i++;
        char buf[1024];
        int n = 0;
        while (p->src[p->i] && p->src[p->i] != quote && n < 1023) {
            if (p->src[p->i] == '\\' && p->src[p->i + 1]) {
                p->i++;
            }
            buf[n++] = p->src[p->i++];
        }
        buf[n] = 0;
        if (p->src[p->i] == quote) {
            p->i++;
        } else {
            syntax_fail(p, "Unterminated string");
        }
        double d;
        if (parse_datetime(buf, &d)) {
            return v_num(d);
        }
        return v_str(buf);
    }
    if (isdigit((unsigned char)c) || (c == '.' && isdigit((unsigned char)p->src[p->i + 1]))) {
        char *end = NULL;
        double n = strtod(p->src + p->i, &end);
        p->i = (int)(end - p->src);
        return v_num(n);
    }
    if (isalpha((unsigned char)c) || c == '_' || c == '[') {
        char name[256];
        int n = 0;
        if (c == '[') {
            p->i++;
            while (p->src[p->i] && p->src[p->i] != ']' && n < 255) {
                name[n++] = p->src[p->i++];
            }
            if (p->src[p->i] == ']') {
                p->i++;
            } else {
                syntax_fail(p, "Unterminated bracketed identifier");
            }
        } else {
            while ((isalnum((unsigned char)p->src[p->i]) || p->src[p->i] == '_' || p->src[p->i] == '.') && n < 255) {
                name[n++] = p->src[p->i++];
            }
        }
        name[n] = 0;
        if (strcasecmp(name, "true") == 0) {
            return v_bool(1);
        }
        if (strcasecmp(name, "false") == 0) {
            return v_bool(0);
        }
        skip(p);
        if (p->src[p->i] == '(') {
            p->i++;
            value *args[32];
            int nargs = 0;
            skip(p);
            if (p->src[p->i] != ')') {
                for (;;) {
                    if (nargs >= 32) {
                        syntax_fail(p, "too many arguments");
                        break;
                    }
                    args[nargs++] = parse_expr(p);
                    skip(p);
                    if (p->src[p->i] == ',') {
                        p->i++;
                        continue;
                    }
                    break;
                }
            }
            if (!eat(p, ")")) {
                syntax_fail(p, "Expected ')' after function arguments");
            }
            value *r = call_func(p, name, args, nargs);
            for (int i = 0; i < nargs; i++) {
                value_free(args[i]);
            }
            return r;
        }
        json_t *attr = p->attrs ? json_object_get(p->attrs, name) : NULL;
        if (!attr) {
            return v_null();
        }
        return from_json(attr);
    }
    syntax_fail(p, "Unexpected token");
    p->i++;
    return v_null();
}

static value *parse_unary(parser *p) {
    skip(p);
    if (eat(p, "!")) {
        value *v = parse_unary(p);
        int b = 0;
        require_bool(p, v, &b);
        value *r = v_bool(!b);
        value_free(v);
        return r;
    }
    if (starts(p, "-") && !isdigit((unsigned char)p->src[p->i + 1] ? 0 : 1)) {
        /* prefix minus if next is not part of previous token; always prefix here */
        if (p->src[p->i] == '-') {
            p->i++;
            value *v = parse_unary(p);
            if (v->kind != V_NUM) {
                if (p->compile_only) {
                    value_free(v);
                    return v_null();
                }
                eval_fail(p, "Unary '-' requires a number");
                value_free(v);
                return v_null();
            }
            value *r = v_num(-v->n);
            value_free(v);
            return r;
        }
    }
    return parse_primary(p);
}

static value *parse_mul(parser *p) {
    value *left = parse_unary(p);
    for (;;) {
        skip(p);
        char op = p->src[p->i];
        if (op != '*' && op != '/' && op != '%') {
            break;
        }
        if (op == '*' && p->src[p->i + 1] == '*') {
            p->i += 2;
            value *right = parse_unary(p);
            if (left->kind != V_NUM || right->kind != V_NUM) {
                if (!p->compile_only) {
                    eval_fail(p, "exponent requires numbers");
                }
            } else {
                double n = pow(left->n, right->n);
                value_free(left);
                left = v_num(n);
            }
            value_free(right);
            continue;
        }
        p->i++;
        value *right = parse_unary(p);
        if (left->kind != V_NUM || right->kind != V_NUM) {
            if (!p->compile_only) {
                eval_fail(p, "arithmetic requires numbers");
            }
        } else {
            double n = 0;
            if (op == '*') {
                n = left->n * right->n;
            } else if (op == '/') {
                n = right->n == 0 ? NAN : left->n / right->n;
            } else {
                n = fmod(left->n, right->n);
            }
            value_free(left);
            left = v_num(n);
        }
        value_free(right);
    }
    return left;
}

static value *parse_add(parser *p) {
    value *left = parse_mul(p);
    for (;;) {
        skip(p);
        char op = p->src[p->i];
        if (op != '+' && op != '-') {
            break;
        }
        p->i++;
        value *right = parse_mul(p);
        if (op == '+' && (left->kind == V_STR || right->kind == V_STR ||
                          ((left->kind == V_NULL || right->kind == V_NULL) &&
                           (left->kind == V_STR || right->kind == V_STR || left->kind == V_NULL || right->kind == V_NULL)))) {
            char buf[1024];
            const char *a = left->kind == V_STR ? left->s : "";
            const char *b = right->kind == V_STR ? right->s : "";
            if ((left->kind != V_STR && left->kind != V_NULL) || (right->kind != V_STR && right->kind != V_NULL)) {
                if (p->compile_only) {
                    value_free(left);
                    left = v_null();
                    value_free(right);
                    continue;
                }
                eval_fail(p, "invalid operands for + or -");
                value_free(right);
                continue;
            }
            snprintf(buf, sizeof(buf), "%s%s", a, b);
            value_free(left);
            left = v_str(buf);
        } else if (left->kind == V_NUM && right->kind == V_NUM) {
            double n = op == '+' ? left->n + right->n : left->n - right->n;
            value_free(left);
            left = v_num(n);
        } else if (p->compile_only) {
            value_free(left);
            left = v_null();
        } else {
            eval_fail(p, "invalid operands for + or -");
        }
        value_free(right);
    }
    return left;
}

static int cmp_values(value *a, value *b, int *out) {
    if (a->kind == V_NUM && b->kind == V_NUM) {
        if (isnan(a->n) || isnan(b->n)) {
            return -1;
        }
        *out = (a->n > b->n) - (a->n < b->n);
        return 0;
    }
    if (a->kind == V_STR && b->kind == V_STR) {
        *out = strcmp(a->s, b->s);
        return 0;
    }
    if (a->kind == V_BOOL && b->kind == V_BOOL) {
        *out = a->b - b->b;
        return 0;
    }
    if (a->kind == V_NULL || b->kind == V_NULL) {
        return -1;
    }
    return -1;
}

static value *parse_cmp(parser *p) {
    value *left = parse_add(p);
    skip(p);
    const char *ops[] = {">=", "<=", "==", "!=", ">", "<", "=~", "!~", NULL};
    for (int i = 0; ops[i]; i++) {
        if (starts(p, ops[i])) {
            p->i += (int)strlen(ops[i]);
            value *right = parse_add(p);
            int c = 0;
            int ok = cmp_values(left, right, &c) == 0;
            int res = 0;
            if (strcmp(ops[i], ">=") == 0) {
                res = ok && c >= 0;
            } else if (strcmp(ops[i], "<=") == 0) {
                res = ok && c <= 0;
            } else if (strcmp(ops[i], "==") == 0) {
                res = ok && c == 0;
            } else if (strcmp(ops[i], "!=") == 0) {
                res = ok && c != 0;
            } else if (strcmp(ops[i], ">") == 0) {
                res = ok && c > 0;
            } else if (strcmp(ops[i], "<") == 0) {
                res = ok && c < 0;
            } else if (strcmp(ops[i], "=~") == 0 || strcmp(ops[i], "!~") == 0) {
                if (p->compile_only) {
                    if (right->kind == V_STR) {
                        int errcode;
                        PCRE2_SIZE erroff;
                        pcre2_code *re = pcre2_compile((PCRE2_SPTR)right->s, PCRE2_ZERO_TERMINATED, 0, &errcode, &erroff, NULL);
                        if (!re) {
                            syntax_fail(p, "invalid regular expression");
                        } else {
                            pcre2_code_free(re);
                        }
                    }
                    res = 0;
                } else if (p->skip_eval) {
                    res = 0;
                } else if (left->kind != V_STR || right->kind != V_STR) {
                    eval_fail(p, "regex requires strings");
                    res = 0;
                } else {
                    int matched = regex_match_cond(right->s, left->s);
                    if (matched < 0) {
                        eval_fail(p, "regular expression match failed");
                        res = 0;
                    } else {
                        res = strcmp(ops[i], "=~") == 0 ? matched : !matched;
                    }
                }
            }
            value_free(left);
            value_free(right);
            return v_bool(res);
        }
    }
    /* IN */
    skip(p);
    if ((p->src[p->i] == 'i' || p->src[p->i] == 'I') &&
        (p->src[p->i + 1] == 'n' || p->src[p->i + 1] == 'N') &&
        !isalnum((unsigned char)p->src[p->i + 2])) {
        p->i += 2;
        skip(p);
        if (p->src[p->i] == '(') {
            p->i++;
            int found = 0;
            skip(p);
            if (p->src[p->i] != ')') {
                for (;;) {
                    value *item = parse_expr(p);
                    int c = 0;
                    if (cmp_values(left, item, &c) == 0 && c == 0) {
                        found = 1;
                    }
                    value_free(item);
                    skip(p);
                    if (p->src[p->i] == ',') {
                        p->i++;
                        continue;
                    }
                    break;
                }
            }
            if (!eat(p, ")")) {
                syntax_fail(p, "Expected ')'");
            }
            value_free(left);
            return v_bool(found);
        }
        value *right = parse_add(p);
        int found = 0;
        if (right->kind == V_ARR) {
            for (int i = 0; i < right->nitems; i++) {
                int c = 0;
                if (cmp_values(left, right->items[i], &c) == 0 && c == 0) {
                    found = 1;
                    break;
                }
            }
        }
        value_free(left);
        value_free(right);
        return v_bool(found);
    }
    return left;
}

static value *parse_and(parser *p) {
    value *left = parse_cmp(p);
    while (eat(p, "&&")) {
        int lb = 0;
        int left_ok = require_bool(p, left, &lb) == 0;
        if (!p->compile_only && !p->skip_eval && left_ok && !lb) {
            int old = p->skip_eval;
            p->skip_eval = 1;
            value *right = parse_cmp(p);
            p->skip_eval = old;
            value_free(left);
            value_free(right);
            left = v_bool(0);
            continue;
        }
        value *right = parse_cmp(p);
        int rb = 0;
        require_bool(p, right, &rb);
        value_free(left);
        value_free(right);
        left = v_bool(left_ok && lb && rb);
    }
    return left;
}

static value *parse_or(parser *p) {
    value *left = parse_and(p);
    while (eat(p, "||")) {
        int lb = 0;
        int left_ok = require_bool(p, left, &lb) == 0;
        if (!p->compile_only && !p->skip_eval && left_ok && lb) {
            int old = p->skip_eval;
            p->skip_eval = 1;
            value *right = parse_and(p);
            p->skip_eval = old;
            value_free(left);
            value_free(right);
            left = v_bool(1);
            continue;
        }
        value *right = parse_and(p);
        int rb = 0;
        require_bool(p, right, &rb);
        value_free(left);
        value_free(right);
        left = v_bool((left_ok && lb) || rb);
    }
    return left;
}

static value *parse_expr(parser *p) {
    return parse_or(p);
}

int pdl_condition_check(const char *condition, spdl_error *err) {
    if (!condition) {
        return 0;
    }
    const char *s = condition;
    while (*s && isspace((unsigned char)*s)) {
        s++;
    }
    if (!*s) {
        return 0;
    }
    /* reject === which the grammar corpus marks invalid */
    if (strstr(condition, "===")) {
        if (err) {
            err->code = ERR_INVALID;
            snprintf(err->message, sizeof(err->message), "invalid operator");
        }
        return -1;
    }
    parser p = {.src = condition, .i = 0, .attrs = NULL, .err = err, .failed = 0, .compile_only = 1};
    value *v = parse_expr(&p);
    skip(&p);
    int rc = 0;
    if (p.failed || p.src[p.i] != 0) {
        if (err && !p.failed) {
            err->code = ERR_INVALID;
            snprintf(err->message, sizeof(err->message), "Unexpected trailing input");
        }
        rc = -1;
    }
    value_free(v);
    return rc;
}

int condexpr_eval_bool(const char *expr, json_t *attrs, int *result, spdl_error *err) {
    if (!expr || !*expr) {
        *result = 1;
        return 0;
    }
    parser p = {.src = expr, .i = 0, .attrs = attrs, .err = err, .failed = 0, .compile_only = 0};
    value *v = parse_expr(&p);
    skip(&p);
    if (p.failed || p.src[p.i] != 0) {
        if (err && !p.failed) {
            err->code = ERR_INVALID;
            snprintf(err->message, sizeof(err->message), "Unexpected trailing input");
        }
        *result = 0;
        value_free(v);
        return -1;
    }
    *result = (v && v->kind == V_BOOL && v->b) ? 1 : 0;
    value_free(v);
    return 0;
}
