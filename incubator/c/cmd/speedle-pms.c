#define _GNU_SOURCE
#include "speedle.h"

#include <jansson.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *flag_val(int argc, char **argv, const char *name) {
    size_t n = strlen(name);
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], name) == 0 && i + 1 < argc) {
            return argv[i + 1];
        }
        if (strncmp(argv[i], name, n) == 0 && argv[i][n] == '=') {
            return argv[i] + n + 1;
        }
    }
    return NULL;
}

static int insecure_enabled(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--insecure") == 0) {
            return 1;
        }
        if (strncmp(argv[i], "--insecure=", 11) == 0) {
            const char *v = argv[i] + 11;
            return strcmp(v, "true") == 0 || strcmp(v, "1") == 0;
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--version") == 0) {
            printf("speedle-pms:\n Version:       c-rewrite\n");
            return 0;
        }
    }
    const char *cfg = flag_val(argc, argv, "--config-file");
    if (!cfg) {
        cfg = flag_val(argc, argv, "-k");
    }
    if (!insecure_enabled(argc, argv)) {
        fprintf(stderr, "C rewrite currently requires --insecure=true; TLS and authentication are not implemented\n");
        return 1;
    }
    const char *endpoint = flag_val(argc, argv, "--endpoint");
    if (!endpoint) {
        endpoint = "0.0.0.0:6733";
    }
    const char *path = "/tmp/speedle-test-file-store.json";
    const char *store_type = "file";
    if (cfg) {
        json_error_t err;
        json_t *j = json_load_file(cfg, 0, &err);
        if (!j) {
            fprintf(stderr, "Fail to parse config file %s, error is %s. \n", cfg, err.text);
            return 1;
        }
        json_t *sc = json_object_get(j, "storeConfig");
        json_t *st = sc ? json_object_get(sc, "storeType") : NULL;
        if (json_is_string(st)) {
            store_type = json_string_value(st);
        }
        json_t *props = sc ? json_object_get(sc, "storeProps") : NULL;
        json_t *fl = props ? json_object_get(props, "FileLocation") : NULL;
        if (json_is_string(fl)) {
            path = json_string_value(fl);
        }
        if (strcmp(store_type, "file") != 0) {
            fprintf(stderr, "C rewrite currently supports only the file store; requested %s\n", store_type);
            json_decref(j);
            return 1;
        }
        /* keep json alive until store opens - copy path */
        char *pathcopy = strdup(path);
        json_decref(j);
        path = pathcopy;
        const char *cli_loc = flag_val(argc, argv, "--filestore-loc");
        if (cli_loc) {
            path = cli_loc;
        }
        spdl_error serr = {0};
        file_store *store = file_store_open(path, &serr);
        free(pathcopy);
        if (!store) {
            fprintf(stderr, "%s\n", serr.message);
            return 1;
        }
        int rc = pms_serve(store, endpoint);
        file_store_close(store);
        return rc;
    }
    const char *cli_loc = flag_val(argc, argv, "--filestore-loc");
    if (cli_loc) {
        path = cli_loc;
    }
    spdl_error serr = {0};
    file_store *store = file_store_open(path, &serr);
    if (!store) {
        fprintf(stderr, "%s\n", serr.message);
        return 1;
    }
    int rc = pms_serve(store, endpoint);
    file_store_close(store);
    return rc;
}
