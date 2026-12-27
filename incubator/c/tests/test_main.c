#define _GNU_SOURCE
#include "speedle.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
    printf("%d passed, %d failed\n", passes, failures);
    return failures ? 1 : 0;
}
