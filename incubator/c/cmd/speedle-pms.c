#define _GNU_SOURCE
#include "speedle.h"

#include <jansson.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *flag_val(int argc, char **argv, const char *name, const char *short_name, int *missing) {
    size_t n = strlen(name);
    size_t sn = short_name ? strlen(short_name) : 0;
    const char *val = NULL;
    if (missing) {
        *missing = 0;
    }
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], name) == 0 || (short_name && strcmp(argv[i], short_name) == 0)) {
            if (i + 1 >= argc) {
                if (missing) {
                    *missing = 1;
                }
                return NULL;
            }
            val = argv[++i];
            continue;
        }
        if (strncmp(argv[i], name, n) == 0 && argv[i][n] == '=') {
            val = argv[i] + n + 1;
            continue;
        }
        if (short_name && strncmp(argv[i], short_name, sn) == 0 && argv[i][sn] == '=') {
            val = argv[i] + sn + 1;
        }
    }
    return val;
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--version") == 0) {
            printf("speedle-pms:\n Version:       c-rewrite\n");
            return 0;
        }
    }
    int missing = 0;
    const char *cfg = flag_val(argc, argv, "--config-file", "-k", &missing);
    if (missing) {
        fprintf(stderr, "Missing value for --config-file\n");
        return 1;
    }
    if (!cfg || !cfg[0]) {
        const char *env_cfg = getenv("SPDL_CONFIG_FILE");
        if (env_cfg && env_cfg[0]) {
            cfg = env_cfg;
        }
    }
    const char *cli_insecure = flag_val(argc, argv, "--insecure", NULL, &missing);
    if (missing) {
        fprintf(stderr, "Invalid value for 'insecure' parameter: missing value\n");
        return 1;
    }
    const char *cli_endpoint = flag_val(argc, argv, "--endpoint", NULL, &missing);
    if (missing) {
        fprintf(stderr, "Missing value for --endpoint\n");
        return 1;
    }
    const char *cli_loc = flag_val(argc, argv, "--filestore-loc", NULL, &missing);
    if (missing) {
        fprintf(stderr, "Missing value for --filestore-loc\n");
        return 1;
    }
    const char *cli_store_type = flag_val(argc, argv, "--store-type", NULL, &missing);
    if (missing) {
        fprintf(stderr, "Missing value for --store-type\n");
        return 1;
    }

    char *cfg_path = NULL;
    char *cfg_endpoint = NULL;
    char *cfg_insecure = NULL;
    char *cfg_store_type = NULL;
    if (cfg && cfg[0]) {
        json_error_t err;
        json_t *j = json_load_file(cfg, 0, &err);
        if (!j) {
            fprintf(stderr, "Fail to parse config file %s, error is %s. \n", cfg, err.text);
            return 1;
        }
        json_t *sc = json_object_get(j, "storeConfig");
        json_t *st = sc ? json_object_get(sc, "storeType") : NULL;
        if (json_is_string(st) && json_string_value(st)[0]) {
            cfg_store_type = spdl_strdup(json_string_value(st));
        }
        json_t *props = sc ? json_object_get(sc, "storeProps") : NULL;
        json_t *fl = props ? json_object_get(props, "FileLocation") : NULL;
        if (json_is_string(fl) && json_string_value(fl)[0]) {
            cfg_path = spdl_strdup(json_string_value(fl));
        }
        json_t *srvc = json_object_get(j, "serverConfig");
        json_t *ep = srvc ? json_object_get(srvc, "endpoint") : NULL;
        if (json_is_string(ep) && json_string_value(ep)[0]) {
            cfg_endpoint = spdl_strdup(json_string_value(ep));
        }
        json_t *ins = srvc ? json_object_get(srvc, "insecure") : NULL;
        if (json_is_string(ins) && json_string_value(ins)[0]) {
            cfg_insecure = spdl_strdup(json_string_value(ins));
        }
        json_decref(j);
    }

    const char *store_type = cli_store_type && cli_store_type[0] ? cli_store_type :
                             (getenv("SPDL_STORE_TYPE") && getenv("SPDL_STORE_TYPE")[0] ? getenv("SPDL_STORE_TYPE") :
                             (cfg_store_type ? cfg_store_type : "file"));
    if (strcmp(store_type, "file") != 0) {
        fprintf(stderr, "C rewrite currently supports only the file store; requested %s\n", store_type);
        free(cfg_path);
        free(cfg_endpoint);
        free(cfg_insecure);
        free(cfg_store_type);
        return 1;
    }

    const char *insecure_str = cli_insecure ? cli_insecure :
                               (getenv("SPDL_INSECURE") && getenv("SPDL_INSECURE")[0] ? getenv("SPDL_INSECURE") :
                               (cfg_insecure ? cfg_insecure : "false"));
    int insecure = 0;
    if (spdl_parse_bool_str(insecure_str, &insecure) != 0) {
        fprintf(stderr, "Invalid value for 'insecure' parameter: %s\n", insecure_str);
        free(cfg_path);
        free(cfg_endpoint);
        free(cfg_insecure);
        free(cfg_store_type);
        return 1;
    }
    if (!insecure) {
        fprintf(stderr, "C rewrite currently requires --insecure=true; TLS and authentication are not implemented\n");
        free(cfg_path);
        free(cfg_endpoint);
        free(cfg_insecure);
        free(cfg_store_type);
        return 1;
    }

    const char *endpoint = cli_endpoint && cli_endpoint[0] ? cli_endpoint :
                           (getenv("SPDL_ENDPOINT") && getenv("SPDL_ENDPOINT")[0] ? getenv("SPDL_ENDPOINT") :
                           (cfg_endpoint ? cfg_endpoint : "127.0.0.1:6733"));
    char host[128];
    int port = 6733;
    int is_ipv6 = 0;
    if (spdl_parse_loopback_endpoint(endpoint, 6733, host, sizeof(host), &port, &is_ipv6) != 0) {
        fprintf(stderr, "C rewrite insecure mode only allows loopback listen endpoints; refusing %s\n", endpoint);
        free(cfg_path);
        free(cfg_endpoint);
        free(cfg_insecure);
        free(cfg_store_type);
        return 1;
    }

    const char *path = cli_loc && cli_loc[0] ? cli_loc :
                       (getenv("SPDL_FILESTORE_LOC") && getenv("SPDL_FILESTORE_LOC")[0] ? getenv("SPDL_FILESTORE_LOC") :
                       (cfg_path ? cfg_path : "/tmp/speedle-test-file-store.json"));
    spdl_error serr = {0};
    file_store *store = file_store_open(path, &serr);
    free(cfg_path);
    free(cfg_insecure);
    free(cfg_store_type);
    if (!store) {
        free(cfg_endpoint);
        fprintf(stderr, "%s\n", serr.message);
        return 1;
    }
    int rc = pms_serve(store, endpoint);
    free(cfg_endpoint);
    file_store_close(store);
    return rc;
}
