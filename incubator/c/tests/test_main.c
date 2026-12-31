#define _GNU_SOURCE
#include "speedle.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int failures = 0;
static int passes = 0;

#define CHECK(cond, msg) do { \
    if (cond) { passes++; } \
    else { failures++; fprintf(stderr, "FAIL: %s (%s:%d)\n", msg, __FILE__, __LINE__); } \
} while (0)

static void test_suid(void) {
    char a[21], b[21];
    suid_new(a);
    suid_new(b);
    CHECK(strlen(a) == 20, "suid length 20");
    CHECK(strcmp(a, b) != 0, "suid unique");
}

static void test_pdl(void) {
    spdl_error err = {0};
    spdl_policy *p = NULL;
    CHECK(pdl_parse_policy("grant user alice read book", "p", &p, &err) == 0, "parse simple policy");
    CHECK(p && p->effect && strcmp(p->effect, "grant") == 0, "effect grant");
    CHECK(p && p->npermissions == 1 && p->permissions[0]->resource && strcmp(p->permissions[0]->resource, "book") == 0, "resource book");
    policy_free(p);

    p = NULL;
    CHECK(pdl_parse_policy("DENY (user alice from corp, group devs), entity bot read,write 'book one' if x > 0", "p", &p, &err) == 0, "parse and-or-idd");
    CHECK(p && p->nprincipal_groups == 2, "two principal groups");
    CHECK(p && p->condition && strcmp(p->condition, "x > 0") == 0, "condition x > 0");
    policy_free(p);

    p = NULL;
    CHECK(pdl_parse_policy("grant user alice read book garbage", "p", &p, &err) != 0, "reject trailing input");
    CHECK(pdl_parse_policy("grant user alice read book iff amount < 10", "p", &p, &err) != 0, "reject iff");
    CHECK(pdl_parse_policy("grant user alice read book if x === 1", "p", &p, &err) != 0, "reject ===");
    CHECK(pdl_parse_policy("grant user alice read 'book", "p", &p, &err) != 0, "reject open quote");

    spdl_role_policy *rp = NULL;
    CHECK(pdl_parse_role_policy("grant user alice, group devs role admin, reader on book, expr:^docs/.* if x > 0", "p", &rp, &err) == 0, "parse role policy");
    CHECK(rp && rp->nroles == 2, "two roles");
    CHECK(rp && rp->nresource_expressions == 1, "resource expression");
    role_policy_free(rp);
    CHECK(pdl_parse_role_policy("grant (user alice, group devs) admin", "p", &rp, &err) != 0, "role policy rejects AND principals");

    /* Grammar corpus from testutil/pdltest. */
    struct {
        const char *kind;
        const char *text;
        int valid;
    } corpus[] = {
        {"policy", "grant user alice read book", 1},
        {"policy", "DENY (user alice from corp, group devs), entity bot read,write 'book one' if x > 0", 1},
        {"policy", "\tgrant\tuser\u2003alice\tread\u3000book\tif\tx > 0\r\n", 1},
        {"policy", "grant user alice read 'book#1' if department == 'R#D'", 1},
        {"policy", "grant user \"ali'ce\" read 'book\"one'", 1},
        {"rolepolicy", "grant user alice, group devs role admin, reader on book, expr:^docs/.* if x > 0", 1},
        {"rolepolicy", "grant\tuser\talice admin\ton\tbook\tif\tx > 0", 1},
        {"rolepolicy", "grant user alice admin on 'book#1'", 1},
        {"policy", "grant user alice read book garbage", 0},
        {"policy", "grant user alice read book iff amount < 10", 0},
        {"policy", "grant user alice read book if", 0},
        {"policy", "grant user alice read book if  ", 0},
        {"policy", "grant user alice read book)", 0},
        {"policy", "grant user alice read 'book", 0},
        {"policy", "grant user 'alice read book", 0},
        {"policy", "grant user '' read book", 0},
        {"rolepolicy", "grant user alice admin garbage", 0},
        {"rolepolicy", "grant user alice admin iff x > 0", 0},
        {"rolepolicy", "grant user alice admin if", 0},
        {"rolepolicy", "grant user alice admin on 'book", 0},
        {"rolepolicy", "grant user alice admin on", 0},
        {"rolepolicy", "grant (user alice, group devs) admin", 0},
        {"policy", "grant user alice read book if x === 1", 0},
    };
    for (size_t i = 0; i < sizeof(corpus) / sizeof(corpus[0]); i++) {
        int rc;
        if (strcmp(corpus[i].kind, "policy") == 0) {
            spdl_policy *cp = NULL;
            rc = pdl_parse_policy(corpus[i].text, "p", &cp, &err);
            policy_free(cp);
        } else {
            spdl_role_policy *cr = NULL;
            rc = pdl_parse_role_policy(corpus[i].text, "p", &cr, &err);
            role_policy_free(cr);
        }
        CHECK((rc == 0) == corpus[i].valid, corpus[i].text);
    }
}

static void test_condition(void) {
    spdl_error err = {0};
    CHECK(pdl_condition_check("x > 0", &err) == 0, "condition x > 0 compiles");
    CHECK(pdl_condition_check("Sqrt(16)<x", &err) == 0, "condition Sqrt compiles");
    CHECK(pdl_condition_check("i > 30 && j < 4", &err) == 0, "condition and compiles");
    CHECK(pdl_condition_check("x === 1", &err) != 0, "condition === rejected");
    CHECK(pdl_condition_check("Sqrt(s1) < s2", &err) == 0, "Sqrt of variable compiles");
    CHECK(pdl_condition_check("(s1+5-s2*2)/3%4 == s3", &err) == 0, "arithmetic compiles");
    CHECK(pdl_condition_check("IsSubSet(s1,('a1','b1','c1'))", &err) == 0, "IsSubSet tuple compiles");
    CHECK(pdl_condition_check("s1+s2=~'.*abc$'", &err) == 0, "regex compiles");
    CHECK(pdl_condition_check("x in (1,2.0,-2.1,3.567)", &err) == 0, "in list compiles");

    json_t *attrs = json_object();
    json_object_set_new(attrs, "x", json_real(8));
    json_object_set_new(attrs, "age", json_integer(20));
    json_object_set_new(attrs, "s1", json_real(20));
    json_object_set_new(attrs, "s2", json_real(2));
    json_object_set_new(attrs, "s3", json_real(3));
    int result = 0;
    CHECK(condexpr_eval_bool("x > 5", attrs, &result, &err) == 0 && result == 1, "eval x > 5");
    CHECK(condexpr_eval_bool("age > 10", attrs, &result, &err) == 0 && result == 1, "eval age > 10");
    CHECK(condexpr_eval_bool("Sqrt(16)<x", attrs, &result, &err) == 0 && result == 1, "eval Sqrt(16)<x");
    CHECK(condexpr_eval_bool("x < 1", attrs, &result, &err) == 0 && result == 0, "eval x < 1 false");
    CHECK(condexpr_eval_bool("(s1+5-s2*2)/3%4 == s3", attrs, &result, &err) == 0 && result == 1, "eval arithmetic allow");
    json_object_set_new(attrs, "s3", json_real(2));
    CHECK(condexpr_eval_bool("(s1+5-s2*2)/3%4 == s3", attrs, &result, &err) == 0 && result == 0, "eval arithmetic deny");
    json_decref(attrs);

    attrs = json_object();
    json_object_set_new(attrs, "s1", json_string("1"));
    json_object_set_new(attrs, "s2", json_string("23"));
    CHECK(condexpr_eval_bool("s1+s2 == '123'", attrs, &result, &err) == 0 && result == 1, "string concat");
    json_object_set_new(attrs, "s1", json_string("abc"));
    json_object_set_new(attrs, "s2", json_string("abc"));
    CHECK(condexpr_eval_bool("s1+s2=~'.*abc$'", attrs, &result, &err) == 0 && result == 1, "regex match");
    CHECK(condexpr_eval_bool("s1>s2", attrs, &result, &err) == 0 && result == 0, "string equal not greater");
    json_decref(attrs);

    attrs = json_object();
    json_t *arr = json_array();
    json_array_append_new(arr, json_string("a1"));
    json_array_append_new(arr, json_string("b1"));
    json_object_set_new(attrs, "s1", arr);
    CHECK(condexpr_eval_bool("IsSubSet(s1,('a1','b1','c1'))", attrs, &result, &err) == 0 && result == 1, "subset true");
    json_decref(attrs);

    attrs = json_object();
    json_object_set_new(attrs, "s1", json_string("2017-01-02T15:04:05-07:00"));
    json_object_set_new(attrs, "s2", json_string("2017-01-02T15:04:05-09:00"));
    CHECK(condexpr_eval_bool("s1==s2", attrs, &result, &err) == 0 && result == 0, "datetime offsets differ");
    CHECK(condexpr_eval_bool("s1 < s2", attrs, &result, &err) == 0 && result == 1, "datetime -07 is earlier instant than -09");
    json_decref(attrs);

    attrs = json_object();
    json_object_set_new(attrs, "s1", json_string("2024-01-02T03:04:05.5Z"));
    json_object_set_new(attrs, "s2", json_string("2024-01-02T03:04:05Z"));
    CHECK(condexpr_eval_bool("s1 > s2", attrs, &result, &err) == 0 && result == 1, "fractional RFC3339 datetime compares");
    json_decref(attrs);

    attrs = json_object();
    CHECK(condexpr_eval_bool("department != 'guest'", attrs, &result, &err) != 0 || result == 0, "missing attribute does not match !=");
    CHECK(condexpr_eval_bool("clearance > 5", attrs, &result, &err) != 0 || result == 0, "missing attribute does not match >");
    json_object_set_new(attrs, "authorized", json_string("false"));
    CHECK(condexpr_eval_bool("authorized", attrs, &result, &err) == 0 && result == 0, "string false is not a boolean true");
    json_object_set_new(attrs, "x", json_real(-1));
    CHECK(condexpr_eval_bool("x < 0 || Sqrt(x) > 2", attrs, &result, &err) == 0 && result == 1, "or short-circuits Sqrt");
    CHECK(condexpr_eval_bool("x > 0 && Sqrt(x) > 2", attrs, &result, &err) == 0 && result == 0, "and short-circuits Sqrt");
    json_decref(attrs);

    attrs = json_object();
    CHECK(condexpr_eval_bool("IsSubSet(a, b)", attrs, &result, &err) == 0 && result == 0, "missing IsSubSet inputs do not match");
    json_object_set_new(attrs, "x", json_real(1e308));
    CHECK(condexpr_eval_bool("Sum(x, x) > 0", attrs, &result, &err) != 0 || result == 0, "overflowing Sum does not match");
    json_object_set_new(attrs, "isAdmin", json_true());
    CHECK(condexpr_eval_bool("isAdmin ? false : true", attrs, &result, &err) != 0, "unconsumed ternary input is rejected");
    json_decref(attrs);
}

static void test_store_eval(void) {
    char path[] = "/tmp/speedle-c-unit-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0, "mkstemp");
    close(fd);
    FILE *f = fopen(path, "w");
    fputs("{}", f);
    fclose(f);

    spdl_error err = {0};
    file_store *store = file_store_open(path, &err);
    CHECK(store != NULL, "open file store");

    spdl_service *svc = calloc(1, sizeof(*svc));
    svc->name = spdl_strdup("service-simple");
    svc->type = spdl_strdup("application");
    CHECK(file_store_create_service(store, svc, &err) == 0, "create service");
    service_free(svc);

    spdl_policy *p = NULL;
    CHECK(pdl_parse_policy("grant user user1 get,del res_allow", "", &p, &err) == 0, "parse grant policy");
    spdl_policy *created = NULL;
    CHECK(file_store_create_policy(store, "service-simple", p, &created, &err) == 0, "create policy");
    CHECK(created && created->id && strlen(created->id) == 20, "policy id assigned");
    policy_free(p);
    policy_free(created);

    p = NULL;
    CHECK(pdl_parse_policy("deny user user1 get,del res_deny", "", &p, &err) == 0, "parse deny policy");
    CHECK(file_store_create_policy(store, "service-simple", p, &created, &err) == 0, "create deny policy");
    policy_free(p);
    policy_free(created);

    evaluator *ev = evaluator_new(store);
    ads_request req = {0};
    req.service_name = "service-simple";
    req.resource = "res_allow";
    req.action = "get";
    req.subject = calloc(1, sizeof(ads_subject));
    req.subject->nprincipals = 1;
    req.subject->principals = calloc(1, sizeof(ads_principal *));
    req.subject->principals[0] = calloc(1, sizeof(ads_principal));
    req.subject->principals[0]->type = "user";
    req.subject->principals[0]->name = "user1";
    int allowed = 0, reason = 0;
    evaluator_is_allowed(ev, &req, &allowed, &reason, &err);
    CHECK(allowed == 1 && reason == REASON_GRANT_POLICY_FOUND, "user1 get res_allow granted");

    req.resource = "res_deny";
    evaluator_is_allowed(ev, &req, &allowed, &reason, &err);
    CHECK(allowed == 0 && reason == REASON_DENY_POLICY_FOUND, "user1 get res_deny denied");

    req.resource = "res_allow";
    req.subject->principals[0]->name = "nobody";
    evaluator_is_allowed(ev, &req, &allowed, &reason, &err);
    CHECK(allowed == 0, "unknown user denied");

    req.service_name = "missing-app";
    evaluator_is_allowed(ev, &req, &allowed, &reason, &err);
    CHECK(allowed == 0 && reason == REASON_SERVICE_NOT_FOUND, "missing service");

    evaluator_free(ev);
    free(req.subject->principals[0]);
    free(req.subject->principals);
    free(req.subject);
    file_store_close(store);
    unlink(path);
}

static void test_subject(void) {
    ads_principal p = {.type = "user", .name = "alice", .idd = "corp"};
    char buf[128];
    encode_principal(&p, buf, sizeof(buf));
    CHECK(strcmp(buf, "idd=corp:user:alice") == 0, "encode principal with idd");
    p.idd = NULL;
    encode_principal(&p, buf, sizeof(buf));
    CHECK(strcmp(buf, "user:alice") == 0, "encode principal without idd");
}

static void test_reject_null_policy_json(void) {
    json_t *j = json_loads("{\"name\":\"svc\",\"policies\":[null]}", 0, NULL);
    CHECK(j != NULL, "parse service json with null policy");
    spdl_service *svc = service_from_json(j);
    CHECK(svc == NULL, "reject null policy element");
    json_decref(j);
    service_free(svc);

    j = json_loads("{\"effect\":\"grant\",\"permissions\":[{\"resource\":\"book\",\"actions\":\"read\"}]}", 0, NULL);
    CHECK(policy_from_json(j) == NULL, "reject scalar permission actions");
    json_decref(j);

    j = json_loads("{\"effect\":\"grant\",\"roles\":[\"reader\"],\"principals\":\"user:alice\"}", 0, NULL);
    CHECK(role_policy_from_json(j) == NULL, "reject scalar role-policy principals");
    json_decref(j);

    j = json_loads("{\"effect\":\"grant\",\"condition\":false}", 0, NULL);
    CHECK(policy_from_json(j) == NULL, "reject non-string policy condition");
    json_decref(j);

    j = json_loads("{\"effect\":\"grant\",\"roles\":[\"reader\"],\"condition\":1}", 0, NULL);
    CHECK(role_policy_from_json(j) == NULL, "reject non-string role-policy condition");
    json_decref(j);

    j = json_loads("{\"effect\":\"grant\",\"permissions\":[{\"resource\":7}]}", 0, NULL);
    CHECK(policy_from_json(j) == NULL, "reject wrong-typed permission resource");
    json_decref(j);

    j = json_loads("{\"effect\":\"grant\",\"roles\":[\"reader\"],\"resourceExpressions\":[42]}", 0, NULL);
    CHECK(role_policy_from_json(j) == NULL, "reject non-string resourceExpressions entry");
    json_decref(j);
}

static void test_invalid_json_keeps_store(void) {
    char path[] = "/tmp/speedle-c-badjson-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0, "mkstemp bad json");
    close(fd);
    FILE *f = fopen(path, "w");
    fputs("{}", f);
    fclose(f);

    spdl_error err = {0};
    file_store *store = file_store_open(path, &err);
    CHECK(store != NULL, "open store for bad json");
    spdl_service *svc = calloc(1, sizeof(*svc));
    svc->name = spdl_strdup("keepme");
    CHECK(file_store_create_service(store, svc, &err) == 0, "create keepme");
    service_free(svc);

    f = fopen(path, "w");
    fputs("this is not json\n", f);
    fclose(f);
    CHECK(file_store_reload(store, &err) != 0, "invalid json reload fails");
    CHECK(file_store_get_service(store, "keepme", &err) != NULL, "previous snapshot retained");

    FILE *rf = fopen(path, "r");
    char buf[64] = {0};
    CHECK(rf != NULL, "reopen corrupted file");
    CHECK(fgets(buf, sizeof(buf), rf) != NULL, "read corrupted file");
    fclose(rf);
    CHECK(strcmp(buf, "this is not json\n") == 0, "reload failure does not rewrite file");

    file_store_close(store);
    unlink(path);
}

static void test_denied_role_does_not_inherit(void) {
    char path[] = "/tmp/speedle-c-roledeny-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0, "mkstemp role deny");
    close(fd);
    FILE *f = fopen(path, "w");
    fputs("{}", f);
    fclose(f);

    spdl_error err = {0};
    file_store *store = file_store_open(path, &err);
    CHECK(store != NULL, "open store for role deny");
    spdl_service *svc = calloc(1, sizeof(*svc));
    svc->name = spdl_strdup("app");
    CHECK(file_store_create_service(store, svc, &err) == 0, "create app");
    service_free(svc);

    json_error_t jerr;
    json_t *g = json_loads("{\"effect\":\"grant\",\"roles\":[\"reader\"],\"principals\":[\"user:alice\"]}", 0, &jerr);
    json_t *d = json_loads("{\"effect\":\"deny\",\"roles\":[\"reader\"],\"principals\":[\"user:alice\"]}", 0, &jerr);
    json_t *inh = json_loads("{\"effect\":\"grant\",\"roles\":[\"admin\"],\"principals\":[\"role:reader\"]}", 0, &jerr);
    spdl_role_policy *rp = role_policy_from_json(g);
    CHECK(file_store_create_role_policy(store, "app", rp, NULL, &err) == 0, "grant reader");
    role_policy_free(rp);
    rp = role_policy_from_json(d);
    CHECK(file_store_create_role_policy(store, "app", rp, NULL, &err) == 0, "deny reader");
    role_policy_free(rp);
    rp = role_policy_from_json(inh);
    CHECK(file_store_create_role_policy(store, "app", rp, NULL, &err) == 0, "reader inherits admin");
    role_policy_free(rp);
    json_decref(g);
    json_decref(d);
    json_decref(inh);

    spdl_policy *p = NULL;
    CHECK(pdl_parse_policy("grant role admin get res", "", &p, &err) == 0, "parse admin grant");
    CHECK(file_store_create_policy(store, "app", p, NULL, &err) == 0, "create admin grant");
    policy_free(p);

    evaluator *ev = evaluator_new(store);
    ads_request req = {0};
    req.service_name = "app";
    req.resource = "res";
    req.action = "get";
    req.subject = calloc(1, sizeof(ads_subject));
    req.subject->nprincipals = 1;
    req.subject->principals = calloc(1, sizeof(ads_principal *));
    req.subject->principals[0] = calloc(1, sizeof(ads_principal));
    req.subject->principals[0]->type = "user";
    req.subject->principals[0]->name = "alice";
    int allowed = 1, reason = 0;
    evaluator_is_allowed(ev, &req, &allowed, &reason, &err);
    CHECK(allowed == 0, "denied reader does not inherit admin");

    evaluator_free(ev);
    free(req.subject->principals[0]);
    free(req.subject->principals);
    free(req.subject);
    file_store_close(store);
    unlink(path);
}

static void test_granted_permissions_subtract_deny(void) {
    char path[] = "/tmp/speedle-c-perms-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0, "mkstemp perms");
    close(fd);
    FILE *f = fopen(path, "w");
    fputs("{}", f);
    fclose(f);

    spdl_error err = {0};
    file_store *store = file_store_open(path, &err);
    CHECK(store != NULL, "open store for granted permissions");
    spdl_service *svc = calloc(1, sizeof(*svc));
    svc->name = spdl_strdup("app");
    CHECK(file_store_create_service(store, svc, &err) == 0, "create app for perms");
    service_free(svc);

    spdl_policy *p = NULL;
    CHECK(pdl_parse_policy("grant user alice read,write book", "g", &p, &err) == 0, "parse grant read,write");
    CHECK(file_store_create_policy(store, "app", p, NULL, &err) == 0, "create grant read,write");
    policy_free(p);
    CHECK(pdl_parse_policy("deny user alice write book", "d", &p, &err) == 0, "parse deny write");
    CHECK(file_store_create_policy(store, "app", p, NULL, &err) == 0, "create deny write");
    policy_free(p);

    evaluator *ev = evaluator_new(store);
    ads_request req = {0};
    req.service_name = "app";
    req.subject = calloc(1, sizeof(ads_subject));
    req.subject->nprincipals = 1;
    req.subject->principals = calloc(1, sizeof(ads_principal *));
    req.subject->principals[0] = calloc(1, sizeof(ads_principal));
    req.subject->principals[0]->type = "user";
    req.subject->principals[0]->name = "alice";
    json_t *got = evaluator_granted_permissions(ev, &req, &err);
    CHECK(got != NULL && json_array_size(got) == 1, "one remaining granted permission");
    json_t *item = got ? json_array_get(got, 0) : NULL;
    json_t *acts = item ? json_object_get(item, "actions") : NULL;
    CHECK(acts && json_array_size(acts) == 1, "deny write leaves one action");
    CHECK(acts && json_is_string(json_array_get(acts, 0)) && strcmp(json_string_value(json_array_get(acts, 0)), "read") == 0,
          "remaining action is read");
    json_decref(got);
    evaluator_free(ev);
    free(req.subject->principals[0]);
    free(req.subject->principals);
    free(req.subject);
    file_store_close(store);
    unlink(path);
}

static void test_unknown_effect_is_ignored(void) {
    char path[] = "/tmp/speedle-c-effect-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0, "mkstemp effect");
    close(fd);
    FILE *f = fopen(path, "w");
    fputs("{}", f);
    fclose(f);

    spdl_error err = {0};
    file_store *store = file_store_open(path, &err);
    CHECK(store != NULL, "open store for unknown effect");
    spdl_service *svc = calloc(1, sizeof(*svc));
    svc->name = spdl_strdup("app");
    CHECK(file_store_create_service(store, svc, &err) == 0, "create app for unknown effect");
    service_free(svc);

    json_t *j = json_loads("{\"effect\":\"grnat\",\"principals\":[[\"user:alice\"]],\"permissions\":[{\"resource\":\"book\",\"actions\":[\"read\"]}]}", 0, NULL);
    spdl_policy *p = policy_from_json(j);
    CHECK(p != NULL, "decode unknown effect policy");
    CHECK(file_store_create_policy(store, "app", p, NULL, &err) == 0, "store unknown effect policy");
    policy_free(p);
    json_decref(j);

    evaluator *ev = evaluator_new(store);
    ads_request req = {0};
    req.service_name = "app";
    req.resource = "book";
    req.action = "read";
    req.subject = calloc(1, sizeof(ads_subject));
    req.subject->nprincipals = 1;
    req.subject->principals = calloc(1, sizeof(ads_principal *));
    req.subject->principals[0] = calloc(1, sizeof(ads_principal));
    req.subject->principals[0]->type = "user";
    req.subject->principals[0]->name = "alice";
    int allowed = 1, reason = 0;
    evaluator_is_allowed(ev, &req, &allowed, &reason, &err);
    CHECK(allowed == 0, "unknown effect does not grant");

    evaluator_free(ev);
    free(req.subject->principals[0]);
    free(req.subject->principals);
    free(req.subject);
    file_store_close(store);
    unlink(path);
}

static void test_case_variant_effect_ignored(void) {
    char path[] = "/tmp/speedle-c-case-eff-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0, "mkstemp case effect");
    close(fd);
    FILE *f = fopen(path, "w");
    fputs("{}", f);
    fclose(f);

    spdl_error err = {0};
    file_store *store = file_store_open(path, &err);
    CHECK(store != NULL, "open store for case effect");
    spdl_service *svc = calloc(1, sizeof(*svc));
    svc->name = spdl_strdup("app");
    CHECK(file_store_create_service(store, svc, &err) == 0, "create app for case effect");
    service_free(svc);

    json_t *j = json_loads("{\"effect\":\"Grant\",\"principals\":[[\"user:alice\"]],\"permissions\":[{\"resource\":\"book\",\"actions\":[\"read\"]}]}", 0, NULL);
    spdl_policy *p = policy_from_json(j);
    CHECK(p != NULL && file_store_create_policy(store, "app", p, NULL, &err) == 0, "store Grant policy");
    policy_free(p);
    json_decref(j);

    evaluator *ev = evaluator_new(store);
    ads_request req = {0};
    req.service_name = "app";
    req.resource = "book";
    req.action = "read";
    req.subject = calloc(1, sizeof(ads_subject));
    req.subject->nprincipals = 1;
    req.subject->principals = calloc(1, sizeof(ads_principal *));
    req.subject->principals[0] = calloc(1, sizeof(ads_principal));
    req.subject->principals[0]->type = "user";
    req.subject->principals[0]->name = "alice";
    int allowed = 1, reason = 0;
    evaluator_is_allowed(ev, &req, &allowed, &reason, &err);
    CHECK(allowed == 0, "Grant (non-canonical case) does not grant");
    json_t *perms = evaluator_granted_permissions(ev, &req, &err);
    CHECK(perms != NULL && json_array_size(perms) == 0, "Grant does not appear in granted permissions");
    json_decref(perms);

    evaluator_free(ev);
    free(req.subject->principals[0]);
    free(req.subject->principals);
    free(req.subject);
    file_store_close(store);
    unlink(path);
}

static void test_invalid_regex_and_nan_conditions(void) {
    spdl_error err = {0};
    int res = 1;
    CHECK(pdl_condition_check("department !~ '['", &err) != 0, "check rejects invalid regex literal in !~");
    CHECK(pdl_condition_check("department =~ '('", &err) != 0, "check rejects invalid regex literal in =~");

    json_t *attrs = json_object();
    json_object_set_new(attrs, "department", json_string("eng"));
    json_object_set_new(attrs, "badpat", json_string("["));
    res = 1;
    CHECK(condexpr_eval_bool("department !~ '['", attrs, &res, &err) != 0 && res == 0, "invalid regex !~ fails closed");
    res = 1;
    CHECK(condexpr_eval_bool("department !~ badpat", attrs, &res, &err) != 0 && res == 0, "dynamic invalid regex !~ fails closed");
    res = 1;
    CHECK(condexpr_eval_bool("department =~ badpat", attrs, &res, &err) != 0 && res == 0, "dynamic invalid regex =~ fails closed");
    res = 0;
    CHECK(condexpr_eval_bool("department !~ '^hr$'", attrs, &res, &err) == 0 && res == 1, "valid regex !~ returns true on non-match");

    const char *nan_exprs[] = {
        "0 / 0 == 0",
        "0 / 0 <= 0",
        "0 / 0 >= 0",
        "0 / 0 < 0",
        "0 / 0 > 0",
        "0 / 0 == 0 / 0",
        "0 / 0 != 0",
        NULL
    };
    for (int i = 0; nan_exprs[i]; i++) {
        res = 1;
        CHECK(condexpr_eval_bool(nan_exprs[i], attrs, &res, &err) == 0 && res == 0, nan_exprs[i]);
    }
    json_decref(attrs);
}

static void test_function_validation(void) {
    char path[] = "/tmp/speedle-c-fnval-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0, "mkstemp fnval");
    close(fd);
    FILE *f = fopen(path, "w");
    fputs("{}", f);
    fclose(f);

    spdl_error err = {0};
    file_store *store = file_store_open(path, &err);
    CHECK(store != NULL, "open store for function validation");

    spdl_function empty_fn = {0};
    CHECK(file_store_create_function(store, &empty_fn, &err) != 0 && err.code == ERR_INVALID, "reject nameless function");
    spdl_function no_url = {0};
    no_url.name = "f1";
    CHECK(file_store_create_function(store, &no_url, &err) != 0 && err.code == ERR_INVALID, "reject function without funcURL");
    CHECK(file_store_snapshot(store)->nfunctions == 0, "rejected functions not persisted");

    spdl_function good = {0};
    good.name = "f1";
    good.func_url = "https://example.com/f1";
    CHECK(file_store_create_function(store, &good, &err) == 0, "accept valid function");
    CHECK(file_store_get_function(store, "f1", &err) != NULL, "get valid function");

    file_store_close(store);
    unlink(path);
}

static void test_spdl_trailing_comments(void) {
    char path[] = "/tmp/speedle-c-spdl-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0, "mkstemp spdl comments");
    close(fd);
    FILE *f = fopen(path, "w");
    fputs(
        "[service.demo] # service comment\n"
        "[policy] # policy section comment\n"
        "grant user alice read /orders # trailing comment\n"
        "grant user bob write '/res#1' if tag == 'a#b' # comment after condition\n"
        "[rolepolicy] # role section comment\n"
        "grant user alice admin on '/x#y' # role trailing comment\n",
        f);
    fclose(f);

    spdl_store *st = NULL;
    spdl_error err = {0};
    CHECK(spdl_read_file(path, &st, &err) == 0 && st != NULL, "parse spdl with trailing comments");
    CHECK(st && st->nservices == 1 && strcmp(st->services[0]->name, "demo") == 0, "service name stripped of comment");
    CHECK(st && st->services[0]->npolicies == 2, "two policies parsed");
    CHECK(st && st->services[0]->policies[0]->npermissions == 1 &&
              strcmp(st->services[0]->policies[0]->permissions[0]->resource, "/orders") == 0,
          "policy resource stripped of trailing comment");
    CHECK(st && st->services[0]->policies[1]->npermissions == 1 &&
              strcmp(st->services[0]->policies[1]->permissions[0]->resource, "/res#1") == 0,
          "quoted # preserved in resource");
    CHECK(st && st->services[0]->policies[1]->condition &&
              strcmp(st->services[0]->policies[1]->condition, "tag == 'a#b'") == 0,
          "quoted # preserved in condition and trailing comment stripped");
    CHECK(st && st->services[0]->nrole_policies == 1 &&
              st->services[0]->role_policies[0]->nresources == 1 &&
              strcmp(st->services[0]->role_policies[0]->resources[0], "/x#y") == 0,
          "role policy quoted # preserved and trailing comment stripped");
    store_free(st);
    unlink(path);
}

static void test_local_time_attrs(void) {
    char path[] = "/tmp/speedle-c-tz-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0, "mkstemp tz");
    close(fd);
    FILE *f = fopen(path, "w");
    fputs("{}", f);
    fclose(f);

    const char *old_tz = getenv("TZ");
    char *saved_tz = old_tz ? spdl_strdup(old_tz) : NULL;
    setenv("TZ", "UTC-8", 1);
    tzset();

    time_t now = time(NULL);
    struct tm ltm;
    localtime_r(&now, &ltm);

    spdl_error err = {0};
    file_store *store = file_store_open(path, &err);
    spdl_service *svc = calloc(1, sizeof(*svc));
    svc->name = spdl_strdup("tzapp");
    CHECK(file_store_create_service(store, svc, &err) == 0, "create tzapp");
    service_free(svc);

    char cmd[256];
    snprintf(cmd, sizeof(cmd), "grant user alice read book if request_hour == %d", ltm.tm_hour);
    spdl_policy *p = NULL;
    CHECK(pdl_parse_policy(cmd, "tzpol", &p, &err) == 0, "parse tz policy");
    CHECK(file_store_create_policy(store, "tzapp", p, NULL, &err) == 0, "store tz policy");
    policy_free(p);

    evaluator *ev = evaluator_new(store);
    ads_request req = {0};
    req.service_name = "tzapp";
    req.resource = "book";
    req.action = "read";
    req.subject = calloc(1, sizeof(ads_subject));
    req.subject->nprincipals = 1;
    req.subject->principals = calloc(1, sizeof(ads_principal *));
    req.subject->principals[0] = calloc(1, sizeof(ads_principal));
    req.subject->principals[0]->type = "user";
    req.subject->principals[0]->name = "alice";
    int allowed = 0, reason = 0;
    evaluator_is_allowed(ev, &req, &allowed, &reason, &err);
    CHECK(allowed == 1, "request_hour uses local time");

    evaluator_free(ev);
    free(req.subject->principals[0]);
    free(req.subject->principals);
    free(req.subject);
    file_store_close(store);
    unlink(path);

    if (saved_tz) {
        setenv("TZ", saved_tz, 1);
        free(saved_tz);
    } else {
        unsetenv("TZ");
    }
    tzset();
}

static void test_spctl_check_json_and_token_transport(void) {
    char bad_path[] = "/tmp/speedle-c-chkbad-XXXXXX";
    int fd = mkstemp(bad_path);
    CHECK(fd >= 0, "mkstemp bad json");
    close(fd);
    FILE *f = fopen(bad_path, "w");
    fputs("{\"services\":[{\"name\":\"orders\",\"policies\":[{\"name\":\"p1\",\"effect\":\"Deny\",\"permissions\":[{\"resource\":\"/o\",\"actions\":[\"read\"]}]}]}]}", f);
    fclose(f);
    char *argv_bad[] = {"spctl", "check", "-f", bad_path};
    CHECK(spctl_main(4, argv_bad) != 0, "spctl check rejects Deny effect in JSON");

    f = fopen(bad_path, "w");
    fputs("{\"services\":[{\"name\":\"orders\",\"policies\":[{\"effect\":\"grant\",\"conditon\":\"a == 1\",\"permissions\":[{\"resource\":\"/o\",\"actions\":[\"read\"]}]}]}]}", f);
    fclose(f);
    CHECK(spctl_main(4, argv_bad) != 0, "spctl check rejects unknown field in JSON");

    f = fopen(bad_path, "w");
    fputs("{\"services\":[{\"name\":\"orders\",\"policies\":[{\"effect\":\"grant\",\"condition\":\"amount >\",\"permissions\":[{\"resource\":\"/o\",\"actions\":[\"read\"]}]}]}]}", f);
    fclose(f);
    CHECK(spctl_main(4, argv_bad) != 0, "spctl check rejects invalid condition in JSON");

    f = fopen(bad_path, "w");
    fputs("{\"services\":[{\"name\":\"orders\",\"policies\":[{\"effect\":\"grant\",\"permissions\":[{\"resource\":\"/o\",\"actions\":[\"read\"]}]}]}]}", f);
    fclose(f);
    CHECK(spctl_main(4, argv_bad) == 0, "spctl check accepts valid JSON store");
    unlink(bad_path);

    char *argv_tok[] = {"spctl", "--pms-endpoint", "http://example.com:6733/policy-mgmt/v1", "--token", "secret-tok", "get", "service", "--all"};
    CHECK(spctl_main(8, argv_tok) != 0, "spctl refuses bearer token over non-loopback HTTP");
}

static void test_skipped_branch_syntax_avg_and_regex_budget(void) {
    spdl_error err = {0};
    int res = 1;
    CHECK(condexpr_eval_bool("true || Sqrt(", NULL, &res, &err) != 0 && res == 0,
          "syntax error in skipped || branch stays fatal");
    res = 1;
    CHECK(condexpr_eval_bool("false && (", NULL, &res, &err) != 0 && res == 0,
          "syntax error in skipped && branch stays fatal");
    res = 0;
    CHECK(condexpr_eval_bool("true || false", NULL, &res, &err) == 0 && res == 1,
          "valid skipped || branch still short-circuits");

    json_t *attrs = json_object();
    json_object_set_new(attrs, "huge", json_real(1e308));
    res = 0;
    CHECK(condexpr_eval_bool("Avg(huge, huge) == huge", attrs, &res, &err) == 0 && res == 1,
          "Avg stays finite when the intermediate sum overflows");
    json_decref(attrs);

    attrs = json_object();
    json_object_set_new(attrs, "s", json_string("aaaaaaaaaaaaaaaaaaaaaaaaaaaaab"));
    res = 1;
    CHECK(condexpr_eval_bool("s =~ '(a+)+$'", attrs, &res, &err) != 0 && res == 0,
          "catastrophic regex match fails closed under the work budget");
    json_decref(attrs);
}

static void test_store_persist_failure_keeps_memory(void) {
    char dir[] = "/tmp/speedle-c-persist-XXXXXX";
    CHECK(mkdtemp(dir) != NULL, "mkdtemp persist");
    char path[256];
    snprintf(path, sizeof(path), "%s/store.json", dir);
    FILE *f = fopen(path, "w");
    CHECK(f != NULL, "create persist store");
    fputs("{}", f);
    fclose(f);

    spdl_error err = {0};
    file_store *store = file_store_open(path, &err);
    CHECK(store != NULL, "open persist store");
    spdl_service *svc = calloc(1, sizeof(*svc));
    svc->name = spdl_strdup("orders");
    CHECK(file_store_create_service(store, svc, &err) == 0, "seed persist service");
    service_free(svc);

    CHECK(chmod(dir, 0555) == 0, "make store directory read-only");
    spdl_policy *p = NULL;
    CHECK(pdl_parse_policy("grant user alice read book", "p", &p, &err) == 0, "parse persist policy");
    CHECK(file_store_create_policy(store, "orders", p, NULL, &err) != 0, "create policy fails when write cannot persist");
    policy_free(p);
    spdl_service *live = file_store_get_service(store, "orders", &err);
    CHECK(live && live->npolicies == 0, "failed write leaves live store unchanged");
    CHECK(chmod(dir, 0755) == 0, "restore store directory permissions");

    CHECK(unlink(path) == 0, "remove persist store file");
    CHECK(mkdir(path, 0755) == 0, "replace persist store path with a directory");
    CHECK(pdl_parse_policy("grant user alice read book", "p", &p, &err) == 0, "parse rename-fail policy");
    CHECK(file_store_create_policy(store, "orders", p, NULL, &err) != 0, "create policy fails when rename cannot replace store");
    policy_free(p);
    live = file_store_get_service(store, "orders", &err);
    CHECK(live && live->npolicies == 0, "failed rename leaves live store unchanged");

    file_store_close(store);
    rmdir(path);
    rmdir(dir);
}

static void test_loopback_listen_and_insecure_flag(void) {
    char host[128];
    int port = 0, ipv6 = 0, flag = -1;
    CHECK(spdl_parse_bool_str("true", &flag) == 0 && flag == 1, "parse insecure true");
    CHECK(spdl_parse_bool_str("false", &flag) == 0 && flag == 0, "parse insecure false");
    CHECK(spdl_parse_bool_str("maybe", &flag) != 0, "reject invalid insecure value");

    CHECK(spdl_parse_loopback_endpoint(NULL, 6733, host, sizeof(host), &port, &ipv6) == 0 &&
          strcmp(host, "127.0.0.1") == 0 && port == 6733, "default listen endpoint is loopback");
    CHECK(spdl_parse_loopback_endpoint("127.0.0.1:6733", 6733, host, sizeof(host), &port, &ipv6) == 0 &&
          strcmp(host, "127.0.0.1") == 0 && port == 6733, "explicit loopback endpoint accepted");
    CHECK(spdl_parse_loopback_endpoint("localhost:6734", 6734, host, sizeof(host), &port, &ipv6) == 0 &&
          strcmp(host, "127.0.0.1") == 0 && port == 6734, "localhost maps to loopback");
    CHECK(spdl_parse_loopback_endpoint("[::1]:6734", 6734, host, sizeof(host), &port, &ipv6) == 0 &&
          ipv6 == 1 && port == 6734, "IPv6 loopback accepted");
    CHECK(spdl_parse_loopback_endpoint("0.0.0.0:6733", 6733, host, sizeof(host), &port, &ipv6) != 0,
          "refuse insecure wildcard bind");
    CHECK(spdl_parse_loopback_endpoint("192.0.2.10:6733", 6733, host, sizeof(host), &port, &ipv6) != 0,
          "refuse insecure non-loopback bind");

    char store[] = "/tmp/speedle-c-listen-XXXXXX";
    int fd = mkstemp(store);
    CHECK(fd >= 0, "mkstemp listen store");
    close(fd);
    FILE *sf = fopen(store, "w");
    fputs("{}", sf);
    fclose(sf);

    pid_t pid = fork();
    CHECK(pid >= 0, "fork pms for insecure false");
    if (pid == 0) {
        execl("./speedle-pms", "speedle-pms", "--insecure", "false", "--filestore-loc", store, (char *)NULL);
        _exit(127);
    }
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) != 0,
          "speedle-pms --insecure false does not start plaintext");

    pid = fork();
    CHECK(pid >= 0, "fork pms for wildcard bind");
    if (pid == 0) {
        execl("./speedle-pms", "speedle-pms", "--insecure=true", "--endpoint", "0.0.0.0:6733",
              "--filestore-loc", store, (char *)NULL);
        _exit(127);
    }
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) != 0,
          "speedle-pms refuses insecure 0.0.0.0 bind");

    char cfg[] = "/tmp/speedle-c-cfg-XXXXXX";
    fd = mkstemp(cfg);
    CHECK(fd >= 0, "mkstemp listen config");
    close(fd);
    FILE *cf = fopen(cfg, "w");
    fprintf(cf, "{\"storeConfig\":{\"storeType\":\"file\",\"storeProps\":{\"FileLocation\":\"%s\"}},"
            "\"serverConfig\":{\"endpoint\":\"0.0.0.0:6733\",\"insecure\":\"true\"}}", store);
    fclose(cf);
    pid = fork();
    CHECK(pid >= 0, "fork pms for config endpoint");
    if (pid == 0) {
        execl("./speedle-pms", "speedle-pms", "--config-file", cfg, (char *)NULL);
        _exit(127);
    }
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) != 0,
          "speedle-pms honors config serverConfig.endpoint and refuses non-loopback");

    unlink(cfg);
    unlink(store);
}

int main(void) {
    test_suid();
    test_pdl();
    test_condition();
    test_subject();
    test_store_eval();
    test_reject_null_policy_json();
    test_invalid_json_keeps_store();
    test_denied_role_does_not_inherit();
    test_granted_permissions_subtract_deny();
    test_unknown_effect_is_ignored();
    test_case_variant_effect_ignored();
    test_invalid_regex_and_nan_conditions();
    test_function_validation();
    test_spdl_trailing_comments();
    test_local_time_attrs();
    test_spctl_check_json_and_token_transport();
    test_skipped_branch_syntax_avg_and_regex_budget();
    test_store_persist_failure_keeps_memory();
    test_loopback_listen_and_insecure_flag();
    printf("%d passed, %d failed\n", passes, failures);
    return failures ? 1 : 0;
}
