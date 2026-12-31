#ifndef SPEEDLE_H
#define SPEEDLE_H

#include <jansson.h>
#include <stddef.h>
#include <stdio.h>

#define SPDL_ERR_MAX 1024

typedef struct {
    char *resource;
    char *resource_expression;
    char **actions;
    int nactions;
} spdl_permission;

typedef struct {
    char *id;
    char *name;
    char *effect;
    spdl_permission **permissions;
    int npermissions;
    char ***principals; /* OR of AND groups */
    int *nprincipals;
    int nprincipal_groups;
    char *condition;
    json_t *metadata;
} spdl_policy;

typedef struct {
    char *id;
    char *name;
    char *effect;
    char **roles;
    int nroles;
    char **principals;
    int nprincipals;
    char **resources;
    int nresources;
    char **resource_expressions;
    int nresource_expressions;
    char *condition;
    json_t *metadata;
} spdl_role_policy;

typedef struct {
    char *name;
    char *description;
    char *func_url;
    char *local_func_url;
    char *ca;
    int result_cachable;
    long long result_ttl;
    char **params;
    int nparams;
    char *result;
    json_t *metadata;
} spdl_function;

typedef struct {
    char *name;
    char *type;
    spdl_policy **policies;
    int npolicies;
    spdl_role_policy **role_policies;
    int nrole_policies;
    json_t *metadata;
} spdl_service;

typedef struct {
    spdl_function **functions;
    int nfunctions;
    spdl_service **services;
    int nservices;
} spdl_store;

typedef struct {
    char *type;
    char *name;
    char *idd;
} ads_principal;

typedef struct {
    ads_principal **principals;
    int nprincipals;
    char *token_type;
    char *token;
} ads_subject;

typedef struct {
    ads_subject *subject;
    char *service_name;
    char *resource;
    char *action;
    json_t *attributes; /* object: name -> value */
} ads_request;

enum {
    REASON_GRANT_POLICY_FOUND = 0,
    REASON_DENY_POLICY_FOUND = 1,
    REASON_SERVICE_NOT_FOUND = 2,
    REASON_NO_APPLICABLE_POLICIES = 3,
    REASON_ERROR_IN_EVALUATION = 4,
    REASON_DISCOVER_MODE = 5,
    REASON_NOT_AVAILABLE = 6
};

enum {
    ERR_OK = 0,
    ERR_NOT_FOUND = 1,
    ERR_EXISTS = 2,
    ERR_INVALID = 3,
    ERR_STORE = 4,
    ERR_EVAL = 5
};

typedef struct {
    int code;
    char message[SPDL_ERR_MAX];
} spdl_error;

/* memory helpers */
char *spdl_strdup(const char *s);
void spdl_free(void *p);

/* suid */
void suid_new(char out[21]);

/* subject encoding */
void encode_principal(const ads_principal *p, char *out, size_t n);

/* pdl */
int pdl_is_reserved(const char *name);
int pdl_parse_policy(const char *cmd, const char *name, spdl_policy **out, spdl_error *err);
int pdl_parse_role_policy(const char *cmd, const char *name, spdl_role_policy **out, spdl_error *err);
int pdl_condition_check(const char *condition, spdl_error *err);

/* json conversion */
spdl_policy *policy_from_json(json_t *j);
spdl_role_policy *role_policy_from_json(json_t *j);
spdl_service *service_from_json(json_t *j);
spdl_function *function_from_json(json_t *j);
spdl_store *store_from_json(json_t *j);
json_t *policy_to_json(const spdl_policy *p);
json_t *role_policy_to_json(const spdl_role_policy *p);
json_t *service_to_json(const spdl_service *s);
json_t *function_to_json(const spdl_function *f);
json_t *store_to_json(const spdl_store *s);
void policy_free(spdl_policy *p);
void role_policy_free(spdl_role_policy *p);
void service_free(spdl_service *s);
void function_free(spdl_function *f);
void store_free(spdl_store *s);

/* file store */
typedef struct file_store file_store;
file_store *file_store_open(const char *path, spdl_error *err);
void file_store_close(file_store *s);
int file_store_reload(file_store *s, spdl_error *err);
spdl_store *file_store_snapshot(file_store *s);
int file_store_create_service(file_store *s, spdl_service *svc, spdl_error *err);
int file_store_delete_service(file_store *s, const char *name, spdl_error *err);
int file_store_delete_services(file_store *s, spdl_error *err);
spdl_service *file_store_get_service(file_store *s, const char *name, spdl_error *err);
int file_store_create_policy(file_store *s, const char *svc, spdl_policy *p, spdl_policy **out, spdl_error *err);
int file_store_delete_policy(file_store *s, const char *svc, const char *id, spdl_error *err);
int file_store_delete_policies(file_store *s, const char *svc, spdl_error *err);
spdl_policy *file_store_get_policy(file_store *s, const char *svc, const char *id, spdl_error *err);
int file_store_create_role_policy(file_store *s, const char *svc, spdl_role_policy *p, spdl_role_policy **out, spdl_error *err);
int file_store_delete_role_policy(file_store *s, const char *svc, const char *id, spdl_error *err);
int file_store_delete_role_policies(file_store *s, const char *svc, spdl_error *err);
spdl_role_policy *file_store_get_role_policy(file_store *s, const char *svc, const char *id, spdl_error *err);
int file_store_create_function(file_store *s, spdl_function *f, spdl_error *err);
int file_store_delete_function(file_store *s, const char *name, spdl_error *err);
int file_store_delete_functions(file_store *s, spdl_error *err);
spdl_function *file_store_get_function(file_store *s, const char *name, spdl_error *err);
const char *file_store_path(file_store *s);
long file_store_mtime(file_store *s);

/* SPDL file */
int spdl_read_file(const char *path, spdl_store **out, spdl_error *err);

/* evaluator */
typedef struct evaluator evaluator;
evaluator *evaluator_new(file_store *store);
void evaluator_free(evaluator *e);
int evaluator_reload(evaluator *e, spdl_error *err);
int evaluator_is_allowed(evaluator *e, ads_request *req, int *allowed, int *reason, spdl_error *err);
json_t *evaluator_diagnose(evaluator *e, ads_request *req, spdl_error *err);
json_t *evaluator_granted_roles(evaluator *e, ads_request *req, spdl_error *err);
json_t *evaluator_granted_permissions(evaluator *e, ads_request *req, spdl_error *err);

/* condition evaluation */
int condexpr_eval_bool(const char *expr, json_t *attrs, int *result, spdl_error *err);

/* HTTP servers */
int spdl_parse_bool_str(const char *v, int *out);
int spdl_parse_loopback_endpoint(const char *endpoint, int defport, char *host, size_t host_len, int *port, int *is_ipv6);
int pms_serve(file_store *store, const char *endpoint);
int ads_serve(file_store *store, const char *endpoint);

/* CLI */
int spctl_main(int argc, char **argv);

/* request helpers */
ads_request *ads_request_from_json(json_t *j, spdl_error *err);
void ads_request_free(ads_request *r);

#endif
