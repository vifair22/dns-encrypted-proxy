#define _POSIX_C_SOURCE 200809L

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <cmocka.h>

/* cmocka 2 deprecates assert_in_range in favour of typed variants that
 * cmocka 1.1 (Alpine, Debian trixie) does not have yet. */
#ifndef assert_int_in_range
#define assert_int_in_range assert_in_range
#endif

#include <curl/curl.h>
#include <pthread.h>

#ifdef curl_easy_setopt
#undef curl_easy_setopt
#endif
#ifdef curl_easy_getinfo
#undef curl_easy_getinfo
#endif

#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>

#include "upstream.h"
#include "dns_message.h"
#include "logger.h"

static upstream_server_t make_test_server(void) {
    upstream_server_t server;
    memset(&server, 0, sizeof(server));
    server.type = UPSTREAM_TYPE_DOH;
    strncpy(server.url, "https://x", sizeof(server.url) - 1);
    strncpy(server.host, "x", sizeof(server.host) - 1);
    server.port = 443;
    return server;
}

static int g_curl_http3_supported = 0;
static CURLcode g_curl_global_init_rc = CURLE_OK;
static int g_curl_easy_init_fail_at = 0;
static int g_curl_easy_init_calls = 0;
static int g_curl_slist_fail_on_call = 0;
static int g_curl_slist_calls = 0;
static CURLcode g_curl_perform_rc = CURLE_OK;
static CURLcode g_curl_perform_rc_seq[8];
static int g_curl_perform_seq_len = 0;
static int g_curl_perform_seq_idx = 0;
static CURLcode g_last_perform_rc = CURLE_OK;
static long g_curl_response_code = 200;
static long g_curl_http_version = 0;
static double g_curl_pretransfer_time = 0.0;
/* Empty means the transfer never got a usable connection. The _seq variant
 * drives it per attempt, for tests where some attempts connect and some do
 * not. */
static const char *g_curl_primary_ip = "";
static const char *g_curl_primary_ip_seq[8];
static int g_curl_primary_ip_seq_len = 0;
static int g_emit_body = 0;
static const uint8_t *g_body_ptr = NULL;
static size_t g_body_len = 0;
static int g_dns_validate_rc = 0;
static int g_pthread_mutex_init_fail = 0;
static int g_pthread_cond_init_fail = 0;
static int g_calloc_fail_on_call = 0;
static int g_calloc_calls = 0;
static int g_realloc_fail_on_call = 0;
static int g_realloc_calls = 0;
static int g_curl_http_version_setopt_calls = 0;
static long g_curl_http_version_setopt_value = 0;
static long g_curl_timeout_ms_setopt_value = 0;
static long g_curl_quick_exit_value = 0;
static char g_curl_resolve_entry[256];

typedef struct {
    size_t (*write_fn)(char *, size_t, size_t, void *);
    void *write_data;
} curl_slot_t;

static curl_slot_t g_slots[16];

static void reset_stubs(void) {
    /* Default to a fully featured libcurl; the tests that cover the
     * collapsed ladder clear this explicitly. */
    g_curl_http3_supported = 1;
    g_curl_global_init_rc = CURLE_OK;
    g_curl_easy_init_fail_at = 0;
    g_curl_easy_init_calls = 0;
    g_curl_slist_fail_on_call = 0;
    g_curl_slist_calls = 0;
    g_curl_perform_rc = CURLE_OK;
    memset(g_curl_perform_rc_seq, 0, sizeof(g_curl_perform_rc_seq));
    g_curl_perform_seq_len = 0;
    g_curl_perform_seq_idx = 0;
    g_last_perform_rc = CURLE_OK;
    g_curl_response_code = 200;
    g_curl_http_version = 0;
    g_curl_pretransfer_time = 0.0;
    g_curl_primary_ip = "";
    memset(g_curl_primary_ip_seq, 0, sizeof(g_curl_primary_ip_seq));
    g_curl_primary_ip_seq_len = 0;
    g_emit_body = 0;
    g_body_ptr = NULL;
    g_body_len = 0;
    g_dns_validate_rc = 0;
    g_pthread_mutex_init_fail = 0;
    g_pthread_cond_init_fail = 0;
    g_calloc_fail_on_call = 0;
    g_calloc_calls = 0;
    g_realloc_fail_on_call = 0;
    g_realloc_calls = 0;
    g_curl_http_version_setopt_calls = 0;
    g_curl_http_version_setopt_value = 0;
    g_curl_timeout_ms_setopt_value = 0;
    g_curl_quick_exit_value = 0;
    g_curl_resolve_entry[0] = '\0';
    memset(g_slots, 0, sizeof(g_slots));
}

static int doh_wrap_pthread_mutex_init(pthread_mutex_t *mutex, const pthread_mutexattr_t *attr) {
    if (g_pthread_mutex_init_fail) {
        return -1;
    }
    return pthread_mutex_init(mutex, attr);
}

static int doh_wrap_pthread_cond_init(pthread_cond_t *cond, const pthread_condattr_t *attr) {
    if (g_pthread_cond_init_fail) {
        return -1;
    }
    return pthread_cond_init(cond, attr);
}

static void *doh_wrap_calloc(size_t nmemb, size_t size) {
    g_calloc_calls++;
    if (g_calloc_fail_on_call > 0 && g_calloc_calls == g_calloc_fail_on_call) {
        return NULL;
    }
    return calloc(nmemb, size);
}

static void *doh_wrap_realloc(void *ptr, size_t size) {
    g_realloc_calls++;
    if (g_realloc_fail_on_call > 0 && g_realloc_calls == g_realloc_fail_on_call) {
        return NULL;
    }
    return realloc(ptr, size);
}

static size_t curl_slot_index(CURL *handle) {
    uintptr_t v = (uintptr_t)handle;
    size_t idx = (size_t)(v & 0x0Fu);
    return idx;
}

CURLcode curl_global_init(long flags) {
    (void)flags;
    return g_curl_global_init_rc;
}

void curl_global_cleanup(void) {
}

/* The ladder consults libcurl's feature bits to decide whether the h3 tier
 * can run at all; g_curl_http3_supported drives that from the test. */
curl_version_info_data *curl_version_info(CURLversion age) {
    (void)age;
    static curl_version_info_data info;
    memset(&info, 0, sizeof(info));
    info.features = g_curl_http3_supported ? CURL_VERSION_HTTP3 : 0;
    return &info;
}

CURL *curl_easy_init(void) {
    g_curl_easy_init_calls++;
    if (g_curl_easy_init_fail_at > 0 && g_curl_easy_init_calls == g_curl_easy_init_fail_at) {
        return NULL;
    }
    return (CURL *)(uintptr_t)(0x10 + g_curl_easy_init_calls);
}

void curl_easy_cleanup(CURL *curl) {
    (void)curl;
}

void curl_easy_reset(CURL *curl) {
    (void)curl;
    g_curl_resolve_entry[0] = '\0';
    g_curl_timeout_ms_setopt_value = 0;
    g_curl_quick_exit_value = 0;
}

CURLcode curl_easy_setopt(CURL *curl, CURLoption option, ...) {
    va_list ap;
    va_start(ap, option);
    size_t idx = curl_slot_index(curl);

    if (option == CURLOPT_WRITEFUNCTION) {
        g_slots[idx].write_fn = va_arg(ap, size_t (*)(char *, size_t, size_t, void *));
    } else if (option == CURLOPT_WRITEDATA) {
        g_slots[idx].write_data = va_arg(ap, void *);
    } else if (option == CURLOPT_HTTP_VERSION) {
        g_curl_http_version_setopt_value = va_arg(ap, long);
        g_curl_http_version_setopt_calls++;
    } else if (option == CURLOPT_TIMEOUT_MS) {
        g_curl_timeout_ms_setopt_value = va_arg(ap, long);
#if defined(LIBCURL_VERSION_NUM) && LIBCURL_VERSION_NUM >= 0x075700
    } else if (option == CURLOPT_QUICK_EXIT) {
        g_curl_quick_exit_value = va_arg(ap, long);
#endif
    } else if (option == CURLOPT_RESOLVE) {
        struct curl_slist *entries = va_arg(ap, struct curl_slist *);
        if (entries != NULL && entries->data != NULL) {
            snprintf(g_curl_resolve_entry, sizeof(g_curl_resolve_entry), "%s", entries->data);
        }
    } else {
        (void)va_arg(ap, void *);
    }

    va_end(ap);
    return CURLE_OK;
}

CURLcode curl_easy_perform(CURL *curl) {
    CURLcode rc;
    if (g_curl_perform_seq_len > 0 && g_curl_perform_seq_idx < g_curl_perform_seq_len) {
        rc = g_curl_perform_rc_seq[g_curl_perform_seq_idx++];
    } else {
        rc = g_curl_perform_rc;
    }
    g_last_perform_rc = rc;
    /* Only emit the body on success — the consumer discards buffer on failure
     * paths but a stale body across multiple sequenced attempts would corrupt
     * the eventual successful read. */
    if (rc == CURLE_OK && g_emit_body) {
        size_t idx = curl_slot_index(curl);
        if (g_slots[idx].write_fn != NULL && g_body_ptr != NULL && g_body_len > 0) {
            (void)g_slots[idx].write_fn((char *)(uintptr_t)g_body_ptr, 1, g_body_len, g_slots[idx].write_data);
        }
    }
    return rc;
}

CURLcode curl_easy_getinfo(CURL *curl, CURLINFO info, ...) {
    (void)curl;
    va_list ap;
    va_start(ap, info);
    if (info == CURLINFO_RESPONSE_CODE) {
        long *status = va_arg(ap, long *);
        if (status != NULL) {
            /* Real curl reports 0 when the transfer failed before any HTTP
             * status arrived; mirroring that keeps the request_sent
             * classification honest in tests. */
            *status = (g_last_perform_rc == CURLE_OK) ? g_curl_response_code : 0;
        }
    } else if (info == CURLINFO_PRIMARY_IP) {
        const char **ip = va_arg(ap, const char **);
        if (ip != NULL) {
            /* perform() has already consumed this attempt's slot, so index
             * back one to describe the transfer that just ran. */
            int idx = g_curl_perform_seq_idx - 1;
            if (g_curl_primary_ip_seq_len > 0 && idx >= 0 && idx < g_curl_primary_ip_seq_len) {
                *ip = g_curl_primary_ip_seq[idx];
            } else {
                *ip = g_curl_primary_ip;
            }
        }
    } else if (info == CURLINFO_PRETRANSFER_TIME) {
        double *pretransfer = va_arg(ap, double *);
        if (pretransfer != NULL) {
            *pretransfer = g_curl_pretransfer_time;
        }
    } else if (info == CURLINFO_HTTP_VERSION) {
        long *version = va_arg(ap, long *);
        if (version != NULL) {
            *version = g_curl_http_version;
        }
    } else {
        (void)va_arg(ap, void *);
    }
    va_end(ap);
    return CURLE_OK;
}

struct curl_slist *curl_slist_append(struct curl_slist *list, const char *data) {
    g_curl_slist_calls++;
    if (g_curl_slist_fail_on_call > 0 && g_curl_slist_calls == g_curl_slist_fail_on_call) {
        return NULL;
    }

    struct curl_slist *node = malloc(sizeof(*node));
    if (node == NULL) {
        return NULL;
    }
    node->data = strdup(data);
    node->next = NULL;

    if (list == NULL) {
        return node;
    }

    struct curl_slist *tail = list;
    while (tail->next != NULL) {
        tail = tail->next;
    }
    tail->next = node;
    return list;
}

void curl_slist_free_all(struct curl_slist *list) {
    while (list != NULL) {
        struct curl_slist *next = list->next;
        free(list->data);
        free(list);
        list = next;
    }
}

int dns_validate_response_for_query(const uint8_t *query, size_t query_len, const uint8_t *response, size_t response_len) {
    (void)query;
    (void)query_len;
    (void)response;
    (void)response_len;
    return g_dns_validate_rc;
}

void logger_logf(const char *func, const char *level, const char *fmt, ...) {
    (void)func;
    (void)level;
    (void)fmt;
}

#define pthread_mutex_init doh_wrap_pthread_mutex_init
#define pthread_cond_init doh_wrap_pthread_cond_init
#define calloc doh_wrap_calloc
#define realloc doh_wrap_realloc
#include "../../src/upstream_doh.c"
#undef realloc
#undef calloc
#undef pthread_cond_init
#undef pthread_mutex_init

static void test_write_callback_growth(void **state) {
    (void)state;
    reset_stubs();

    buffer_t b = {0};
    char chunk1[] = "abc";
    char chunk2[] = "defg";

    assert_int_equal((int)write_callback(chunk1, 1, 3, &b), 3);
    assert_int_equal((int)write_callback(chunk2, 1, 4, &b), 4);
    assert_int_equal((int)b.len, 7);
    assert_memory_equal(b.data, "abcdefg", 7);

    free(b.data);
}

static void test_write_callback_realloc_failure(void **state) {
    (void)state;
    reset_stubs();

    buffer_t b = {0};
    char chunk[] = "abcdef";
    g_realloc_fail_on_call = 1;
    assert_int_equal((int)write_callback(chunk, 1, sizeof(chunk) - 1, &b), 0);
    assert_null(b.data);
    assert_int_equal((int)b.len, 0);
}

typedef struct {
    upstream_doh_client_t *client;
    CURL *handle;
    int slot;
    int rc;
} acquire_ctx_t;

static void *pool_acquire_thread_main(void *arg) {
    acquire_ctx_t *ctx = (acquire_ctx_t *)arg;
    ctx->rc = pool_acquire(ctx->client, now_ms() + 1000, &ctx->handle, &ctx->slot);
    return NULL;
}

static void test_pool_acquire_wait_and_release_path(void **state) {
    (void)state;
    reset_stubs();

    upstream_config_t config = {
        .timeout_ms = 100,
        .pool_size = 1,
        .max_failures_before_unhealthy = 2,
        .unhealthy_backoff_ms = 1000,
    };
    upstream_doh_client_t *client = NULL;
    assert_int_equal(upstream_doh_client_init(&client, &config), PROXY_OK);
    assert_non_null(client);

    client->pool_in_use[0] = 1;

    acquire_ctx_t actx;
    memset(&actx, 0, sizeof(actx));
    actx.client = client;
    actx.slot = -1;
    actx.rc = -1;

    pthread_t t;
    assert_int_equal(pthread_create(&t, NULL, pool_acquire_thread_main, &actx), 0);

    struct timespec ts = {.tv_sec = 0, .tv_nsec = 20 * 1000 * 1000};
    nanosleep(&ts, NULL);
    pool_release(client, 0);

    pthread_join(t, NULL);
    assert_int_equal(actx.rc, 0);
    assert_int_equal(actx.slot, 0);
    assert_non_null(actx.handle);

    pool_release(client, actx.slot);
    upstream_doh_client_destroy(client);
}

static void test_doh_post_header_failures(void **state) {
    (void)state;
    reset_stubs();
    upstream_server_t server = make_test_server();

    uint8_t *resp = NULL;
    size_t resp_len = 0;
    uint8_t query[2] = {0x12, 0x34};

    g_curl_slist_fail_on_call = 1;
    assert_int_equal(doh_post_with_handle(NULL, (CURL *)0x11, &server, DOH_HTTP_TIER_H3, 0, 0, 100, query, sizeof(query), &resp, &resp_len, NULL), -1);

    reset_stubs();
    g_curl_slist_fail_on_call = 2;
    assert_int_equal(doh_post_with_handle(NULL, (CURL *)0x11, &server, DOH_HTTP_TIER_H3, 0, 0, 100, query, sizeof(query), &resp, &resp_len, NULL), -1);
}

static void test_doh_post_transport_and_status_failures(void **state) {
    (void)state;
    reset_stubs();
    upstream_server_t server = make_test_server();

    upstream_doh_client_t client;
    memset(&client, 0, sizeof(client));

    uint8_t *resp = NULL;
    size_t resp_len = 0;
    uint8_t query[2] = {0x12, 0x34};

    g_curl_perform_rc = CURLE_COULDNT_CONNECT;
    g_curl_http_version = 9999;
    assert_int_equal(doh_post_with_handle(&client, (CURL *)0x11, &server, DOH_HTTP_TIER_H3, 0, 0, 100, query, sizeof(query), &resp, &resp_len, NULL), -1);
    assert_int_equal((uint64_t)atomic_load(&client.http_other_responses_total), 0);

    reset_stubs();
    memset(&client, 0, sizeof(client));
    g_curl_response_code = 503;
    g_curl_http_version = 9999;
    assert_int_equal(doh_post_with_handle(&client, (CURL *)0x11, &server, DOH_HTTP_TIER_H3, 0, 0, 100, query, sizeof(query), &resp, &resp_len, NULL), -1);
    assert_int_equal((uint64_t)atomic_load(&client.http_other_responses_total), 0);

    reset_stubs();
    memset(&client, 0, sizeof(client));
    g_curl_http_version = 9999;
    assert_int_equal(doh_post_with_handle(&client, (CURL *)0x11, &server, DOH_HTTP_TIER_H3, 0, 0, 100, query, sizeof(query), &resp, &resp_len, NULL), -1);
    assert_int_equal((uint64_t)atomic_load(&client.http_other_responses_total), 0);
}

static void test_doh_post_success_and_http_version_counters(void **state) {
    (void)state;
    reset_stubs();
    upstream_server_t server = make_test_server();

    upstream_doh_client_t client;
    memset(&client, 0, sizeof(client));

    uint8_t query[2] = {0x12, 0x34};
    const uint8_t body[] = {0x12, 0x34, 0x81, 0x80};
    g_emit_body = 1;
    g_body_ptr = body;
    g_body_len = sizeof(body);

    uint8_t *resp = NULL;
    size_t resp_len = 0;

#if defined(CURL_HTTP_VERSION_3)
    g_curl_http_version = CURL_HTTP_VERSION_3;
    assert_int_equal(doh_post_with_handle(&client, (CURL *)0x12, &server, DOH_HTTP_TIER_H3, 0, 0, 100, query, sizeof(query), &resp, &resp_len, NULL), 0);
    free(resp);
#elif defined(CURL_HTTP_VERSION_3ONLY)
    g_curl_http_version = CURL_HTTP_VERSION_3ONLY;
    assert_int_equal(doh_post_with_handle(&client, (CURL *)0x12, &server, DOH_HTTP_TIER_H3, 0, 0, 100, query, sizeof(query), &resp, &resp_len, NULL), 0);
    free(resp);
#endif

#ifdef CURL_HTTP_VERSION_2_0
    g_curl_http_version = CURL_HTTP_VERSION_2_0;
    assert_int_equal(doh_post_with_handle(&client, (CURL *)0x12, &server, DOH_HTTP_TIER_H3, 0, 0, 100, query, sizeof(query), &resp, &resp_len, NULL), 0);
    free(resp);
#endif

#ifdef CURL_HTTP_VERSION_1_1
    resp = NULL;
    g_curl_http_version = CURL_HTTP_VERSION_1_1;
    assert_int_equal(doh_post_with_handle(&client, (CURL *)0x12, &server, DOH_HTTP_TIER_H3, 0, 0, 100, query, sizeof(query), &resp, &resp_len, NULL), 0);
    free(resp);
#endif

    resp = NULL;
    g_curl_http_version = 9999;
    assert_int_equal(doh_post_with_handle(&client, (CURL *)0x12, &server, DOH_HTTP_TIER_H3, 0, 0, 100, query, sizeof(query), &resp, &resp_len, NULL), 0);
    assert_non_null(resp);
    assert_int_equal((int)resp_len, (int)sizeof(body));
    free(resp);

    assert_true((uint64_t)atomic_load(&client.http_other_responses_total) >= 1);
}

static void test_doh_post_http_version_preference(void **state) {
    (void)state;
    reset_stubs();
    upstream_server_t server = make_test_server();

    uint8_t *resp = NULL;
    size_t resp_len = 0;
    uint8_t query[2] = {0x12, 0x34};
    const uint8_t body[] = {0x12, 0x34, 0x81, 0x80};
    g_emit_body = 1;
    g_body_ptr = body;
    g_body_len = sizeof(body);

    assert_int_equal(doh_post_with_handle(NULL, (CURL *)0x11, &server, DOH_HTTP_TIER_H3, 0, 0, 100, query, sizeof(query), &resp, &resp_len, NULL), 0);
    free(resp);
    assert_true(g_curl_http_version_setopt_calls >= 1);

#ifdef CURL_HTTP_VERSION_3
    assert_int_equal(g_curl_http_version_setopt_value, CURL_HTTP_VERSION_3);
#elif defined(CURL_HTTP_VERSION_3ONLY)
    assert_int_equal(g_curl_http_version_setopt_value, CURL_HTTP_VERSION_3ONLY);
#elif defined(CURL_HTTP_VERSION_2TLS)
    assert_int_equal(g_curl_http_version_setopt_value, CURL_HTTP_VERSION_2TLS);
#elif defined(CURL_HTTP_VERSION_2)
    assert_int_equal(g_curl_http_version_setopt_value, CURL_HTTP_VERSION_2);
#else
    assert_int_equal(g_curl_http_version_setopt_value, CURL_HTTP_VERSION_NONE);
#endif

    setenv("DNS_ENCRYPTED_PROXY_TEST_FORCE_HTTP1", "1", 1);
    reset_stubs();
    g_emit_body = 1;
    g_body_ptr = body;
    g_body_len = sizeof(body);
    resp = NULL;
    assert_int_equal(doh_post_with_handle(NULL, (CURL *)0x11, &server, DOH_HTTP_TIER_H3, 0, 0, 100, query, sizeof(query), &resp, &resp_len, NULL), 0);
    free(resp);
    assert_true(g_curl_http_version_setopt_calls >= 1);
#ifdef CURL_HTTP_VERSION_1_1
    assert_int_equal(g_curl_http_version_setopt_value, CURL_HTTP_VERSION_1_1);
#endif
    unsetenv("DNS_ENCRYPTED_PROXY_TEST_FORCE_HTTP1");
}

static void test_doh_client_init_failure_paths(void **state) {
    (void)state;
    reset_stubs();

    upstream_config_t config = {
        .timeout_ms = 100,
        .pool_size = 2,
        .max_failures_before_unhealthy = 2,
        .unhealthy_backoff_ms = 1000,
    };

    upstream_doh_client_t *client = NULL;

    g_calloc_fail_on_call = 1;
    assert_int_equal(upstream_doh_client_init(&client, &config), PROXY_ERR_RESOURCE);

    reset_stubs();

    g_curl_global_init_rc = CURLE_FAILED_INIT;
    assert_int_equal(upstream_doh_client_init(&client, &config), PROXY_ERR_RESOURCE);

    reset_stubs();
    g_curl_easy_init_fail_at = 2;
    assert_int_equal(upstream_doh_client_init(&client, &config), PROXY_ERR_RESOURCE);

    reset_stubs();
    g_pthread_mutex_init_fail = 1;
    assert_int_equal(upstream_doh_client_init(&client, &config), PROXY_ERR_RESOURCE);

    reset_stubs();
    g_pthread_cond_init_fail = 1;
    assert_int_equal(upstream_doh_client_init(&client, &config), PROXY_ERR_RESOURCE);

    reset_stubs();
    g_calloc_fail_on_call = 2; /* pool_handles alloc */
    assert_int_equal(upstream_doh_client_init(&client, &config), PROXY_ERR_RESOURCE);

    reset_stubs();
    g_calloc_fail_on_call = 3; /* pool_in_use alloc */
    assert_int_equal(upstream_doh_client_init(&client, &config), PROXY_ERR_RESOURCE);
}

static void test_doh_resolve_success_and_validation_failure(void **state) {
    (void)state;
    reset_stubs();

    upstream_config_t config = {
        .timeout_ms = 100,
        .pool_size = 1,
        .max_failures_before_unhealthy = 2,
        .unhealthy_backoff_ms = 1000,
    };
    upstream_doh_client_t *client = NULL;
    assert_int_equal(upstream_doh_client_init(&client, &config), PROXY_OK);

    upstream_server_t server;
    memset(&server, 0, sizeof(server));
    server.type = UPSTREAM_TYPE_DOH;
    strcpy(server.url, "https://example.test/dns-query");

    uint8_t query[2] = {0x12, 0x34};
    const uint8_t body[] = {0x12, 0x34, 0x81, 0x80};
    g_emit_body = 1;
    g_body_ptr = body;
    g_body_len = sizeof(body);

    uint8_t *resp = NULL;
    size_t resp_len = 0;

    /* Budgets below DOH_MIN_USEFUL_ATTEMPT_TIMEOUT_MS are refused outright. */
    g_dns_validate_rc = 0;
    assert_int_equal(upstream_doh_resolve(client, &server, 50, UPSTREAM_ATTEMPT_NONE, query, sizeof(query), &resp, &resp_len), -1);
    assert_int_equal(server.stage.last_failure_slow_response, 1);

    g_dns_validate_rc = -1;
    assert_int_equal(upstream_doh_resolve(client, &server, 200, UPSTREAM_ATTEMPT_NONE, query, sizeof(query), &resp, &resp_len), -1);

    g_dns_validate_rc = 0;
    assert_int_equal(upstream_doh_resolve(client, &server, 200, UPSTREAM_ATTEMPT_NONE, query, sizeof(query), &resp, &resp_len), 0);
    assert_non_null(resp);
    free(resp);

    upstream_doh_client_destroy(client);
}

static void test_doh_pool_stats_in_use_branch(void **state) {
    (void)state;
    reset_stubs();

    upstream_config_t config = {
        .timeout_ms = 100,
        .pool_size = 2,
        .max_failures_before_unhealthy = 2,
        .unhealthy_backoff_ms = 1000,
    };
    upstream_doh_client_t *client = NULL;
    assert_int_equal(upstream_doh_client_init(&client, &config), PROXY_OK);
    assert_non_null(client);

    client->pool_in_use[0] = 1;

    int cap = 0;
    int in_use = 0;
    uint64_t h3 = 0;
    uint64_t pool_waits = 0;
    uint64_t h2 = 0;
    uint64_t h1 = 0;
    uint64_t other = 0;
    assert_int_equal(upstream_doh_client_get_pool_stats(client, &cap, &in_use, &h3, &h2, &h1, &other, &pool_waits), 0);
    assert_int_equal(cap, 2);
    assert_int_equal(in_use, 1);

    upstream_doh_client_destroy(client);
}

static upstream_server_t make_resolve_server(void) {
    upstream_server_t server;
    memset(&server, 0, sizeof(server));
    server.type = UPSTREAM_TYPE_DOH;
    strcpy(server.url, "https://example.test/dns-query");
    return server;
}

static void test_doh_h3_failure_no_pin_below_threshold(void **state) {
    (void)state;
    reset_stubs();

    upstream_config_t config = {
        .timeout_ms = 200,
        .pool_size = 1,
        .max_failures_before_unhealthy = 2,
        .unhealthy_backoff_ms = 1000,
    };
    upstream_doh_client_t *client = NULL;
    assert_int_equal(upstream_doh_client_init(&client, &config), PROXY_OK);

    upstream_server_t server = make_resolve_server();
    uint8_t query[2] = {0x12, 0x34};
    const uint8_t body[] = {0x12, 0x34, 0x81, 0x80};
    g_emit_body = 1;
    g_body_ptr = body;
    g_body_len = sizeof(body);

    /* First perform = h3 attempt fails; second = h2 fallback succeeds. */
    g_curl_perform_rc_seq[0] = CURLE_OPERATION_TIMEDOUT;
    g_curl_perform_rc_seq[1] = CURLE_OK;
    g_curl_perform_seq_len = 2;

    uint8_t *resp = NULL;
    size_t resp_len = 0;
    assert_int_equal(upstream_doh_resolve(client, &server, 200, UPSTREAM_ATTEMPT_NONE, query, sizeof(query), &resp, &resp_len), 0);
    free(resp);

    assert_int_equal((int)server.stage.doh_forced_http_tier, (int)DOH_HTTP_TIER_H3);
    assert_int_equal((int)server.stage.doh_h3_consecutive_failures, 1);
    assert_int_equal((int)server.stage.doh_downgrade_h3_to_h2_total, 0);
    assert_int_equal((int)server.stage.doh_attempt_failures_total[DOH_HTTP_TIER_H3][UPSTREAM_FAILURE_CLASS_TIMEOUT], 1);

    upstream_doh_client_destroy(client);
}

static void test_doh_h3_pin_engages_at_threshold(void **state) {
    (void)state;
    reset_stubs();

    upstream_config_t config = {
        .timeout_ms = 200,
        .pool_size = 1,
        .max_failures_before_unhealthy = 2,
        .unhealthy_backoff_ms = 1000,
    };
    upstream_doh_client_t *client = NULL;
    assert_int_equal(upstream_doh_client_init(&client, &config), PROXY_OK);

    upstream_server_t server = make_resolve_server();
    uint8_t query[2] = {0x12, 0x34};
    const uint8_t body[] = {0x12, 0x34, 0x81, 0x80};
    g_emit_body = 1;
    g_body_ptr = body;
    g_body_len = sizeof(body);

    for (int call = 0; call < DOH_DOWNGRADE_H3_CONSECUTIVE_THRESHOLD; call++) {
        g_curl_perform_seq_idx = 0;
        g_curl_perform_rc_seq[0] = CURLE_COULDNT_CONNECT;
        g_curl_perform_rc_seq[1] = CURLE_OK;
        g_curl_perform_seq_len = 2;

        uint8_t *resp = NULL;
        size_t resp_len = 0;
        assert_int_equal(upstream_doh_resolve(client, &server, 200, UPSTREAM_ATTEMPT_NONE, query, sizeof(query), &resp, &resp_len), 0);
        free(resp);
    }

    assert_int_equal((int)server.stage.doh_forced_http_tier, (int)DOH_HTTP_TIER_H2);
    assert_int_equal((int)server.stage.doh_downgrade_h3_to_h2_total, 1);
    assert_int_equal((int)server.stage.doh_upgrade_failures, 1);
    assert_true(server.stage.doh_upgrade_retry_after_ms > 0);
    assert_int_equal((int)server.stage.doh_attempt_failures_total[DOH_HTTP_TIER_H3][UPSTREAM_FAILURE_CLASS_TRANSPORT], DOH_DOWNGRADE_H3_CONSECUTIVE_THRESHOLD);

    upstream_doh_client_destroy(client);
}

static void test_doh_h3_success_resets_consecutive_counter(void **state) {
    (void)state;
    reset_stubs();

    upstream_config_t config = {
        .timeout_ms = 200,
        .pool_size = 1,
        .max_failures_before_unhealthy = 2,
        .unhealthy_backoff_ms = 1000,
    };
    upstream_doh_client_t *client = NULL;
    assert_int_equal(upstream_doh_client_init(&client, &config), PROXY_OK);

    upstream_server_t server = make_resolve_server();
    uint8_t query[2] = {0x12, 0x34};
    const uint8_t body[] = {0x12, 0x34, 0x81, 0x80};
    g_emit_body = 1;
    g_body_ptr = body;
    g_body_len = sizeof(body);

    /* Two failed h3 attempts (each with h2 fallback succeeding) → counter = 2. */
    for (int call = 0; call < 2; call++) {
        g_curl_perform_seq_idx = 0;
        g_curl_perform_rc_seq[0] = CURLE_OPERATION_TIMEDOUT;
        g_curl_perform_rc_seq[1] = CURLE_OK;
        g_curl_perform_seq_len = 2;

        uint8_t *resp = NULL;
        size_t resp_len = 0;
        assert_int_equal(upstream_doh_resolve(client, &server, 200, UPSTREAM_ATTEMPT_NONE, query, sizeof(query), &resp, &resp_len), 0);
        free(resp);
    }
    assert_int_equal((int)server.stage.doh_h3_consecutive_failures, 2);

    /* Third call: h3 succeeds. Counter must reset to 0, no pin engaged. */
    g_curl_perform_seq_idx = 0;
    g_curl_perform_rc_seq[0] = CURLE_OK;
    g_curl_perform_seq_len = 1;

    uint8_t *resp = NULL;
    size_t resp_len = 0;
    assert_int_equal(upstream_doh_resolve(client, &server, 200, UPSTREAM_ATTEMPT_NONE, query, sizeof(query), &resp, &resp_len), 0);
    free(resp);

    assert_int_equal((int)server.stage.doh_h3_consecutive_failures, 0);
    assert_int_equal((int)server.stage.doh_forced_http_tier, (int)DOH_HTTP_TIER_H3);
    assert_int_equal((int)server.stage.doh_downgrade_h3_to_h2_total, 0);

    upstream_doh_client_destroy(client);
}

static void test_doh_attempt_failure_counter_per_class(void **state) {
    (void)state;
    reset_stubs();

    upstream_config_t config = {
        .timeout_ms = 200,
        .pool_size = 1,
        .max_failures_before_unhealthy = 2,
        .unhealthy_backoff_ms = 1000,
    };
    upstream_doh_client_t *client = NULL;
    assert_int_equal(upstream_doh_client_init(&client, &config), PROXY_OK);

    upstream_server_t server = make_resolve_server();
    uint8_t query[2] = {0x12, 0x34};
    const uint8_t body[] = {0x12, 0x34, 0x81, 0x80};
    g_emit_body = 1;
    g_body_ptr = body;
    g_body_len = sizeof(body);

    /* Call 1: h3 = TIMEOUT, h2 = OK */
    g_curl_perform_rc_seq[0] = CURLE_OPERATION_TIMEDOUT;
    g_curl_perform_rc_seq[1] = CURLE_OK;
    g_curl_perform_seq_len = 2;
    uint8_t *resp = NULL;
    size_t resp_len = 0;
    assert_int_equal(upstream_doh_resolve(client, &server, 200, UPSTREAM_ATTEMPT_NONE, query, sizeof(query), &resp, &resp_len), 0);
    free(resp);

    /* Call 2: h3 = TLS error, h2 = OK */
    g_curl_perform_seq_idx = 0;
    g_curl_perform_rc_seq[0] = CURLE_SSL_CONNECT_ERROR;
    g_curl_perform_rc_seq[1] = CURLE_OK;
    g_curl_perform_seq_len = 2;
    resp = NULL;
    assert_int_equal(upstream_doh_resolve(client, &server, 200, UPSTREAM_ATTEMPT_NONE, query, sizeof(query), &resp, &resp_len), 0);
    free(resp);

    assert_int_equal((int)server.stage.doh_attempt_failures_total[DOH_HTTP_TIER_H3][UPSTREAM_FAILURE_CLASS_TIMEOUT], 1);
    assert_int_equal((int)server.stage.doh_attempt_failures_total[DOH_HTTP_TIER_H3][UPSTREAM_FAILURE_CLASS_TLS], 1);
    assert_int_equal((int)server.stage.doh_attempt_failures_total[DOH_HTTP_TIER_H2][UPSTREAM_FAILURE_CLASS_TIMEOUT], 0);

    upstream_doh_client_destroy(client);
}

/* Without a QUIC backend the h3 tier cannot run, so counting it in the ladder
 * only divides the budget by a step that never executes. The ladder must
 * start at h2 and hand the first attempt everything but the reserve held for
 * the h1 step behind it. */
static void test_doh_ladder_collapses_without_http3(void **state) {
    (void)state;
    reset_stubs();
    g_curl_http3_supported = 0;

    upstream_config_t config = {
        .timeout_ms = 2500,
        .pool_size = 1,
        .max_failures_before_unhealthy = 2,
        .unhealthy_backoff_ms = 1000,
    };
    upstream_doh_client_t *client = NULL;
    assert_int_equal(upstream_doh_client_init(&client, &config), PROXY_OK);
    assert_int_equal(client->http3_supported, 0);

    upstream_server_t server = make_resolve_server();
    uint8_t query[2] = {0x12, 0x34};
    const uint8_t body[] = {0x12, 0x34, 0x81, 0x80};
    g_emit_body = 1;
    g_body_ptr = body;
    g_body_len = sizeof(body);
    g_curl_perform_rc = CURLE_OK;

    uint8_t *resp = NULL;
    size_t resp_len = 0;
    assert_int_equal(upstream_doh_resolve(client, &server, 2500, UPSTREAM_ATTEMPT_NONE, query, sizeof(query), &resp, &resp_len), 0);
    free(resp);

    assert_int_equal(g_curl_http_version_setopt_value, doh_http_version_for_tier(DOH_HTTP_TIER_H2));
    assert_int_equal((int)server.stage.doh_forced_http_tier, (int)DOH_HTTP_TIER_H2);
    /* Two ladder steps (h2, h1) means one reserve withheld, not two. */
    assert_int_in_range(g_curl_timeout_ms_setopt_value, 2500 - DOH_FALLBACK_RESERVE_MS - 20, 2500 - DOH_FALLBACK_RESERVE_MS);

    /* A libcurl that does speak h3 keeps the full ladder. */
    upstream_doh_client_destroy(client);
    reset_stubs();
    g_emit_body = 1;
    g_body_ptr = body;
    g_body_len = sizeof(body);
    g_curl_perform_rc = CURLE_OK;
    client = NULL;
    assert_int_equal(upstream_doh_client_init(&client, &config), PROXY_OK);
    assert_int_equal(client->http3_supported, 1);

    upstream_server_t h3_server = make_resolve_server();
    resp = NULL;
    assert_int_equal(upstream_doh_resolve(client, &h3_server, 2500, UPSTREAM_ATTEMPT_NONE, query, sizeof(query), &resp, &resp_len), 0);
    free(resp);
    assert_int_equal(g_curl_http_version_setopt_value, doh_http_version_for_tier(DOH_HTTP_TIER_H3));
    assert_int_in_range(g_curl_timeout_ms_setopt_value, 2500 - 2 * DOH_FALLBACK_RESERVE_MS - 20, 2500 - 2 * DOH_FALLBACK_RESERVE_MS);

    upstream_doh_client_destroy(client);
}

/* A query that never gets a pool handle inside its own deadline must give up
 * rather than reach the transport with a slice too small to succeed, and the
 * failure is local congestion: no evidence about the upstream. */
static void test_doh_pool_wait_timeout_is_not_server_evidence(void **state) {
    (void)state;
    reset_stubs();

    upstream_config_t config = {
        .timeout_ms = 200,
        .pool_size = 1,
        .max_failures_before_unhealthy = 2,
        .unhealthy_backoff_ms = 1000,
    };
    upstream_doh_client_t *client = NULL;
    assert_int_equal(upstream_doh_client_init(&client, &config), PROXY_OK);

    /* Hold the only handle for longer than the caller's budget. */
    client->pool_in_use[0] = 1;

    upstream_server_t server = make_resolve_server();
    uint8_t query[2] = {0x12, 0x34};
    uint8_t *resp = NULL;
    size_t resp_len = 0;

    uint64_t started = now_ms();
    assert_int_equal(upstream_doh_resolve(client, &server, 150, UPSTREAM_ATTEMPT_NONE, query, sizeof(query), &resp, &resp_len), -1);
    uint64_t elapsed = now_ms() - started;

    assert_null(resp);
    assert_true(elapsed >= 100);
    assert_true(elapsed < 1000);
    assert_int_equal(server.stage.last_failure_class, UPSTREAM_FAILURE_CLASS_TIMEOUT);
    assert_int_equal(server.stage.last_failure_slow_response, 1);
    /* No request went out, so nothing may land in the per-tier counters. */
    assert_int_equal((int)server.stage.doh_attempt_failures_total[DOH_HTTP_TIER_H3][UPSTREAM_FAILURE_CLASS_TIMEOUT], 0);

    uint64_t pool_waits = 0;
    assert_int_equal(upstream_doh_client_get_pool_stats(client, NULL, NULL, NULL, NULL, NULL, NULL, &pool_waits), 0);
    assert_int_equal((int)pool_waits, 1);

    client->pool_in_use[0] = 0;
    upstream_doh_client_destroy(client);
}

/* libcurl 8.14 held curl_easy_perform until its resolver thread returned,
 * whatever the transfer timeout said: with the system resolver forwarding
 * back to this proxy every attempt overran its budget by seconds. Every
 * transfer must tell libcurl not to wait for that thread. */
static void test_doh_transfers_do_not_wait_for_the_resolver_thread(void **state) {
    (void)state;
    reset_stubs();

    upstream_config_t config = {
        .timeout_ms = 1000,
        .pool_size = 1,
        .max_failures_before_unhealthy = 2,
        .unhealthy_backoff_ms = 1000,
    };
    upstream_doh_client_t *client = NULL;
    assert_int_equal(upstream_doh_client_init(&client, &config), PROXY_OK);

    upstream_server_t server = make_resolve_server();
    uint8_t query[2] = {0x12, 0x34};
    const uint8_t body[] = {0x12, 0x34, 0x81, 0x80};
    g_emit_body = 1;
    g_body_ptr = body;
    g_body_len = sizeof(body);
    g_curl_perform_rc = CURLE_OK;

    uint8_t *resp = NULL;
    size_t resp_len = 0;
    assert_int_equal(
        upstream_doh_resolve(client, &server, 1000, UPSTREAM_ATTEMPT_NONE, query, sizeof(query), &resp, &resp_len),
        0);
    free(resp);
#if defined(LIBCURL_VERSION_NUM) && LIBCURL_VERSION_NUM >= 0x075700
    assert_int_equal(g_curl_quick_exit_value, 1);
#endif

    upstream_doh_client_destroy(client);
}

/* After a bootstrap lookup the retry must dial the address that lookup
 * produced. Both the live libc route and the stage1 cache come from the
 * resolver that just failed, so neither may be tried first. */
static void test_doh_skip_local_route_starts_at_bootstrap(void **state) {
    (void)state;
    reset_stubs();

    upstream_config_t config = {
        .timeout_ms = 1000,
        .pool_size = 1,
        .max_failures_before_unhealthy = 2,
        .unhealthy_backoff_ms = 1000,
    };
    upstream_doh_client_t *client = NULL;
    assert_int_equal(upstream_doh_client_init(&client, &config), PROXY_OK);

    upstream_server_t server = make_resolve_server();
    strncpy(server.host, "example.test", sizeof(server.host) - 1);
    server.port = 443;
    server.stage.has_stage1_cached_v4 = 1;
    assert_int_equal(inet_pton(AF_INET, "10.1.1.1", &server.stage.stage1_cached_addr_v4_be), 1);
    server.stage.has_bootstrap_v4 = 1;
    assert_int_equal(inet_pton(AF_INET, "10.2.2.2", &server.stage.bootstrap_addr_v4_be), 1);

    uint8_t query[2] = {0x12, 0x34};
    const uint8_t body[] = {0x12, 0x34, 0x81, 0x80};
    g_emit_body = 1;
    g_body_ptr = body;
    g_body_len = sizeof(body);
    g_curl_perform_rc = CURLE_OK;

    uint8_t *resp = NULL;
    size_t resp_len = 0;
    assert_int_equal(
        upstream_doh_resolve(client, &server, 1000, UPSTREAM_ATTEMPT_SKIP_LOCAL_ROUTE, query, sizeof(query), &resp, &resp_len),
        0);
    free(resp);
    assert_string_equal(g_curl_resolve_entry, "example.test:443:10.2.2.2");

    /* Without the hint the ladder still starts on the libc route, which sets
     * no address override at all. */
    resp = NULL;
    assert_int_equal(
        upstream_doh_resolve(client, &server, 1000, UPSTREAM_ATTEMPT_NONE, query, sizeof(query), &resp, &resp_len),
        0);
    free(resp);
    assert_string_equal(g_curl_resolve_entry, "");

    upstream_doh_client_destroy(client);
}

/* A timeout on a transfer that never reached a peer is a broken path to the
 * upstream, not a slow answer from it. Production read those as slow answers
 * (libcurl stamps PRETRANSFER_TIME at teardown even when nothing resolved),
 * which stopped the ladder before the bootstrap route and kept a genuinely
 * broken resolver path out of health accounting. */
static void test_doh_unconnected_timeout_is_not_a_slow_response(void **state) {
    (void)state;
    reset_stubs();

    upstream_config_t config = {
        .timeout_ms = 2500,
        .pool_size = 1,
        .max_failures_before_unhealthy = 2,
        .unhealthy_backoff_ms = 1000,
    };
    upstream_doh_client_t *client = NULL;
    assert_int_equal(upstream_doh_client_init(&client, &config), PROXY_OK);

    upstream_server_t server = make_resolve_server();
    strncpy(server.host, "example.test", sizeof(server.host) - 1);
    server.port = 443;
    server.stage.has_bootstrap_v4 = 1;
    assert_int_equal(inet_pton(AF_INET, "10.2.2.2", &server.stage.bootstrap_addr_v4_be), 1);

    uint8_t query[2] = {0x12, 0x34};
    const uint8_t body[] = {0x12, 0x34, 0x81, 0x80};
    g_emit_body = 1;
    g_body_ptr = body;
    g_body_len = sizeof(body);

    /* No peer address on any attempt until the bootstrap route connects. */
    g_curl_primary_ip = "";
    g_curl_perform_rc_seq[0] = CURLE_OPERATION_TIMEDOUT;
    g_curl_perform_rc_seq[1] = CURLE_OPERATION_TIMEDOUT;
    g_curl_perform_rc_seq[2] = CURLE_OPERATION_TIMEDOUT;
    g_curl_perform_rc_seq[3] = CURLE_OK;
    g_curl_perform_seq_len = 4;

    uint8_t *resp = NULL;
    size_t resp_len = 0;
    assert_int_equal(upstream_doh_resolve(client, &server, 2500, UPSTREAM_ATTEMPT_NONE, query, sizeof(query), &resp, &resp_len), 0);
    free(resp);

    /* The ladder walked all three tiers of the libc route and then moved to
     * the bootstrap address, rather than stopping after one attempt. */
    assert_int_equal(g_curl_perform_seq_idx, 4);
    assert_string_equal(g_curl_resolve_entry, "example.test:443:10.2.2.2");
    assert_int_equal((int)server.stage.doh_slow_retry_attempt_total, 0);

    upstream_doh_client_destroy(client);
}

/* Production pinned dns.google to HTTP/1.1 for hours: the h2 attempt failed on
 * the libc route while h1 answered on the bootstrap route, and the ladder read
 * a routing difference as a protocol verdict. A tier that never reached the
 * peer says nothing about the version, so no pin may follow. */
static void test_doh_route_failure_does_not_pin_the_protocol(void **state) {
    (void)state;
    reset_stubs();
    g_curl_http3_supported = 0;

    upstream_config_t config = {
        .timeout_ms = 2500,
        .pool_size = 1,
        .max_failures_before_unhealthy = 5,
        .unhealthy_backoff_ms = 1000,
    };
    upstream_doh_client_t *client = NULL;
    assert_int_equal(upstream_doh_client_init(&client, &config), PROXY_OK);

    upstream_server_t server = make_resolve_server();
    strncpy(server.host, "example.test", sizeof(server.host) - 1);
    server.port = 443;
    server.stage.has_bootstrap_v4 = 1;
    assert_int_equal(inet_pton(AF_INET, "10.2.2.2", &server.stage.bootstrap_addr_v4_be), 1);

    uint8_t query[2] = {0x12, 0x34};
    const uint8_t body[] = {0x12, 0x34, 0x81, 0x80};
    g_emit_body = 1;
    g_body_ptr = body;
    g_body_len = sizeof(body);

    /* libc route: h2 then h1, neither reaching a peer. Bootstrap route: h2
     * likewise, then h1 answers. */
    g_curl_perform_rc_seq[0] = CURLE_COULDNT_RESOLVE_HOST;
    g_curl_perform_rc_seq[1] = CURLE_COULDNT_RESOLVE_HOST;
    g_curl_perform_rc_seq[2] = CURLE_COULDNT_CONNECT;
    g_curl_perform_rc_seq[3] = CURLE_OK;
    g_curl_perform_seq_len = 4;
    g_curl_primary_ip_seq[0] = "";
    g_curl_primary_ip_seq[1] = "";
    g_curl_primary_ip_seq[2] = "";
    g_curl_primary_ip_seq[3] = "10.2.2.2";
    g_curl_primary_ip_seq_len = 4;

    uint8_t *resp = NULL;
    size_t resp_len = 0;
    assert_int_equal(upstream_doh_resolve(client, &server, 2500, UPSTREAM_ATTEMPT_NONE, query, sizeof(query), &resp, &resp_len), 0);
    free(resp);

    assert_int_equal(g_curl_perform_seq_idx, 4);
    assert_int_equal((int)server.stage.doh_forced_http_tier, (int)DOH_HTTP_TIER_H2);
    assert_int_equal((int)server.stage.doh_downgrade_h2_to_h1_total, 0);
    assert_int_equal((int)server.stage.doh_upgrade_failures, 0);

    /* Same shape, except the h2 attempt on the answering route reached the
     * peer and failed there. That does implicate the version, so the pin
     * engages. */
    reset_stubs();
    g_curl_http3_supported = 0;
    upstream_server_t connected = make_resolve_server();
    strncpy(connected.host, "example.test", sizeof(connected.host) - 1);
    connected.port = 443;
    connected.stage.has_bootstrap_v4 = 1;
    assert_int_equal(inet_pton(AF_INET, "10.2.2.2", &connected.stage.bootstrap_addr_v4_be), 1);

    g_emit_body = 1;
    g_body_ptr = body;
    g_body_len = sizeof(body);
    g_curl_perform_rc_seq[0] = CURLE_COULDNT_RESOLVE_HOST;
    g_curl_perform_rc_seq[1] = CURLE_COULDNT_RESOLVE_HOST;
    g_curl_perform_rc_seq[2] = CURLE_RECV_ERROR;
    g_curl_perform_rc_seq[3] = CURLE_OK;
    g_curl_perform_seq_len = 4;
    g_curl_primary_ip_seq[0] = "";
    g_curl_primary_ip_seq[1] = "";
    g_curl_primary_ip_seq[2] = "10.2.2.2";
    g_curl_primary_ip_seq[3] = "10.2.2.2";
    g_curl_primary_ip_seq_len = 4;

    resp = NULL;
    assert_int_equal(upstream_doh_resolve(client, &connected, 2500, UPSTREAM_ATTEMPT_NONE, query, sizeof(query), &resp, &resp_len), 0);
    free(resp);
    assert_int_equal((int)connected.stage.doh_forced_http_tier, (int)DOH_HTTP_TIER_H1);
    assert_int_equal((int)connected.stage.doh_downgrade_h2_to_h1_total, 1);

    upstream_doh_client_destroy(client);
}

static void test_next_attempt_timeout_floor(void **state) {
    (void)state;
    reset_stubs();

    /* A long ladder reserves a connect-sized allowance per step still ahead,
     * capped at half the budget: 2500 ms over 9 planned attempts leaves the
     * attempt running now with half, not with a 277 ms slice that no cold
     * recursive resolution can answer inside. */
    int t = next_attempt_timeout_ms(now_ms() + 2500, 9);
    assert_int_in_range(t, 1230, 1250);

    /* A short ladder gives the current attempt everything but the reserve
     * held for the one step behind it. */
    t = next_attempt_timeout_ms(now_ms() + 2500, 2);
    assert_int_in_range(t, 2180, 2200);

    /* A single remaining attempt gets the whole remaining budget. */
    t = next_attempt_timeout_ms(now_ms() + 2500, 1);
    assert_int_in_range(t, 2400, 2500);

    /* The floor still lifts a slice that the reserve would push below one
     * cold-recursion round trip. */
    t = next_attempt_timeout_ms(now_ms() + 900, 3);
    assert_int_in_range(t, DOH_MIN_ATTEMPT_TIMEOUT_MS - 20, DOH_MIN_ATTEMPT_TIMEOUT_MS);

    /* Expired deadline refuses further attempts. */
    assert_int_equal(next_attempt_timeout_ms(now_ms(), 3), -1);

    /* Leftover budget below one useful DNS round trip refuses the attempt
     * instead of firing a can't-succeed micro-timeout request. */
    assert_int_equal(next_attempt_timeout_ms(now_ms() + DOH_MIN_USEFUL_ATTEMPT_TIMEOUT_MS / 2, 1), -1);
}

static void test_doh_slow_response_retry_succeeds(void **state) {
    (void)state;
    reset_stubs();

    upstream_config_t config = {
        .timeout_ms = 2500,
        .pool_size = 1,
        .max_failures_before_unhealthy = 2,
        .unhealthy_backoff_ms = 1000,
    };
    upstream_doh_client_t *client = NULL;
    assert_int_equal(upstream_doh_client_init(&client, &config), PROXY_OK);

    upstream_server_t server = make_resolve_server();
    uint8_t query[2] = {0x12, 0x34};
    const uint8_t body[] = {0x12, 0x34, 0x81, 0x80};
    g_emit_body = 1;
    g_body_ptr = body;
    g_body_len = sizeof(body);

    /* h3 attempt times out on a connection that was established (the peer
     * address is known), i.e. a slow upstream answer: no tier ladder, one
     * full-remaining-budget retry on h3. */
    g_curl_primary_ip = "203.0.113.10";
    g_curl_perform_rc_seq[0] = CURLE_OPERATION_TIMEDOUT;
    g_curl_perform_rc_seq[1] = CURLE_OK;
    g_curl_perform_seq_len = 2;

    uint8_t *resp = NULL;
    size_t resp_len = 0;
    assert_int_equal(upstream_doh_resolve(client, &server, 2500, UPSTREAM_ATTEMPT_NONE, query, sizeof(query), &resp, &resp_len), 0);
    free(resp);

    assert_int_equal(g_curl_perform_seq_idx, 2);
    assert_int_equal(g_curl_http_version_setopt_value, doh_http_version_for_tier(DOH_HTTP_TIER_H3));
    assert_int_equal((int)server.stage.doh_forced_http_tier, (int)DOH_HTTP_TIER_H3);
    assert_int_equal((int)server.stage.doh_h3_consecutive_failures, 0);
    assert_int_equal((int)server.stage.doh_downgrade_h3_to_h2_total, 0);
    assert_int_equal((int)server.stage.doh_downgrade_h3_to_h1_total, 0);
    assert_int_equal((int)server.stage.doh_slow_retry_attempt_total, 1);
    assert_int_equal((int)server.stage.doh_slow_retry_success_total, 1);
    assert_int_equal((int)server.stage.doh_attempt_failures_total[DOH_HTTP_TIER_H3][UPSTREAM_FAILURE_CLASS_TIMEOUT], 1);

    upstream_doh_client_destroy(client);
}

static void test_doh_slow_response_retry_failure_stops_ladder(void **state) {
    (void)state;
    reset_stubs();

    upstream_config_t config = {
        .timeout_ms = 2500,
        .pool_size = 1,
        .max_failures_before_unhealthy = 2,
        .unhealthy_backoff_ms = 1000,
    };
    upstream_doh_client_t *client = NULL;
    assert_int_equal(upstream_doh_client_init(&client, &config), PROXY_OK);

    upstream_server_t server = make_resolve_server();
    uint8_t query[2] = {0x12, 0x34};

    /* Both the slice attempt and the full-budget retry time out with the
     * request sent. The resolve must fail after exactly those two attempts
     * instead of burning more attempts on lower tiers. */
    g_curl_primary_ip = "203.0.113.10";
    g_curl_perform_rc_seq[0] = CURLE_OPERATION_TIMEDOUT;
    g_curl_perform_rc_seq[1] = CURLE_OPERATION_TIMEDOUT;
    g_curl_perform_seq_len = 2;

    uint8_t *resp = NULL;
    size_t resp_len = 0;
    assert_int_equal(upstream_doh_resolve(client, &server, 2500, UPSTREAM_ATTEMPT_NONE, query, sizeof(query), &resp, &resp_len), -1);

    assert_int_equal(g_curl_perform_seq_idx, 2);
    assert_int_equal((int)server.stage.doh_slow_retry_attempt_total, 1);
    assert_int_equal((int)server.stage.doh_slow_retry_success_total, 0);
    assert_int_equal((int)server.stage.doh_attempt_failures_total[DOH_HTTP_TIER_H3][UPSTREAM_FAILURE_CLASS_TIMEOUT], 2);
    assert_int_equal((int)server.stage.doh_forced_http_tier, (int)DOH_HTTP_TIER_H3);
    assert_int_equal(server.stage.last_failure_class, (int)UPSTREAM_FAILURE_CLASS_TIMEOUT);
    /* Slow-response failures are flagged so health accounting skips them. */
    assert_int_equal(server.stage.last_failure_slow_response, 1);

    upstream_doh_client_destroy(client);
}

static void test_doh_transport_failure_is_health_attributable(void **state) {
    (void)state;
    reset_stubs();

    upstream_config_t config = {
        .timeout_ms = 2500,
        .pool_size = 1,
        .max_failures_before_unhealthy = 2,
        .unhealthy_backoff_ms = 1000,
    };
    upstream_doh_client_t *client = NULL;
    assert_int_equal(upstream_doh_client_init(&client, &config), PROXY_OK);

    upstream_server_t server = make_resolve_server();
    uint8_t query[2] = {0x12, 0x34};

    /* Every tier fails at the transport layer: this IS evidence about the
     * server, so the slow-response flag must stay clear. */
    g_curl_perform_rc = CURLE_COULDNT_CONNECT;

    uint8_t *resp = NULL;
    size_t resp_len = 0;
    assert_int_equal(upstream_doh_resolve(client, &server, 2500, UPSTREAM_ATTEMPT_NONE, query, sizeof(query), &resp, &resp_len), -1);
    assert_int_equal(server.stage.last_failure_slow_response, 0);
    assert_int_equal(server.stage.last_failure_class, (int)UPSTREAM_FAILURE_CLASS_TRANSPORT);

    upstream_doh_client_destroy(client);
}

static void test_doh_h3_to_h1_pin_gated_below_threshold(void **state) {
    (void)state;
    reset_stubs();

    upstream_config_t config = {
        .timeout_ms = 2500,
        .pool_size = 1,
        .max_failures_before_unhealthy = 2,
        .unhealthy_backoff_ms = 1000,
    };
    upstream_doh_client_t *client = NULL;
    assert_int_equal(upstream_doh_client_init(&client, &config), PROXY_OK);

    upstream_server_t server = make_resolve_server();
    uint8_t query[2] = {0x12, 0x34};
    const uint8_t body[] = {0x12, 0x34, 0x81, 0x80};
    g_emit_body = 1;
    g_body_ptr = body;
    g_body_len = sizeof(body);

    for (int call = 0; call < DOH_DOWNGRADE_H3_CONSECUTIVE_THRESHOLD; call++) {
        /* h3 and h2 fail at the transport layer, h1 succeeds. Used to pin
         * h1 immediately; now gated behind the same threshold as h3->h2. */
        g_curl_perform_seq_idx = 0;
        g_curl_perform_rc_seq[0] = CURLE_COULDNT_CONNECT;
        g_curl_perform_rc_seq[1] = CURLE_COULDNT_CONNECT;
        g_curl_perform_rc_seq[2] = CURLE_OK;
        g_curl_perform_seq_len = 3;

        uint8_t *resp = NULL;
        size_t resp_len = 0;
        assert_int_equal(upstream_doh_resolve(client, &server, 2500, UPSTREAM_ATTEMPT_NONE, query, sizeof(query), &resp, &resp_len), 0);
        free(resp);

        if (call < DOH_DOWNGRADE_H3_CONSECUTIVE_THRESHOLD - 1) {
            assert_int_equal((int)server.stage.doh_forced_http_tier, (int)DOH_HTTP_TIER_H3);
            assert_int_equal((int)server.stage.doh_downgrade_h3_to_h1_total, 0);
            assert_int_equal((int)server.stage.doh_h3_consecutive_failures, call + 1);
        }
    }

    assert_int_equal((int)server.stage.doh_forced_http_tier, (int)DOH_HTTP_TIER_H1);
    assert_int_equal((int)server.stage.doh_downgrade_h3_to_h1_total, 1);
    assert_int_equal((int)server.stage.doh_upgrade_failures, 1);
    assert_true(server.stage.doh_upgrade_retry_after_ms > 0);

    upstream_doh_client_destroy(client);
}

/*
 * A curl easy handle owns its connection cache, so a reconnect replaces the
 * handle. Idle handles are swapped on their next checkout; the replacement
 * is created before the old one is freed, and a failed create keeps the old
 * handle and retries on the following checkout.
 */
static void test_doh_reconnect_recycles_pool_handles(void **state) {
    (void)state;
    reset_stubs();

    upstream_config_t config = {.timeout_ms = 100, .pool_size = 1};
    upstream_doh_client_t *client = NULL;
    assert_int_equal(upstream_doh_client_init(&client, &config), PROXY_OK);

    CURL *h = NULL;
    int slot = -1;
    assert_int_equal(pool_acquire(client, now_ms() + 1000, &h, &slot), 0);
    CURL *original = h;
    pool_release(client, slot);

    assert_int_equal(pool_acquire(client, now_ms() + 1000, &h, &slot), 0);
    assert_ptr_equal(h, original);
    pool_release(client, slot);

    upstream_doh_client_request_reconnect(client);
    int inits_before = g_curl_easy_init_calls;
    g_curl_easy_init_fail_at = inits_before + 1;
    assert_int_equal(pool_acquire(client, now_ms() + 1000, &h, &slot), 0);
    assert_ptr_equal(h, original);
    pool_release(client, slot);

    g_curl_easy_init_fail_at = 0;
    assert_int_equal(pool_acquire(client, now_ms() + 1000, &h, &slot), 0);
    assert_ptr_not_equal(h, original);
    CURL *recycled = h;
    pool_release(client, slot);

    /* Stays fresh until the next request. */
    assert_int_equal(pool_acquire(client, now_ms() + 1000, &h, &slot), 0);
    assert_ptr_equal(h, recycled);
    pool_release(client, slot);

    upstream_doh_client_request_reconnect(NULL);
    upstream_doh_client_destroy(client);
}

/*
 * A request that went out and was never answered may have gone down a dead
 * connection, so the slot's handle (and with it every connection it pooled)
 * is replaced before the retry, and again if the retry is swallowed too.
 */
static void test_doh_unanswered_request_redials_slot(void **state) {
    (void)state;
    reset_stubs();

    upstream_config_t config = {
        .timeout_ms = 2500,
        .pool_size = 1,
        .max_failures_before_unhealthy = 2,
        .unhealthy_backoff_ms = 1000,
    };
    upstream_doh_client_t *client = NULL;
    assert_int_equal(upstream_doh_client_init(&client, &config), PROXY_OK);
    CURL *original = client->pool_handles[0];

    upstream_server_t server = make_resolve_server();
    uint8_t query[2] = {0x12, 0x34};
    const uint8_t body[] = {0x12, 0x34, 0x81, 0x80};
    g_emit_body = 1;
    g_body_ptr = body;
    g_body_len = sizeof(body);
    g_curl_primary_ip = "203.0.113.10";

    /* Swallowed, then answered on the fresh connection. */
    g_curl_perform_rc_seq[0] = CURLE_OPERATION_TIMEDOUT;
    g_curl_perform_rc_seq[1] = CURLE_OK;
    g_curl_perform_seq_len = 2;
    uint8_t *resp = NULL;
    size_t resp_len = 0;
    assert_int_equal(upstream_doh_resolve(client, &server, 2500, UPSTREAM_ATTEMPT_NONE, query, sizeof(query), &resp, &resp_len), 0);
    free(resp);
    assert_int_equal((int)upstream_doh_client_connection_recycles_total(client), 1);
    CURL *after_first = client->pool_handles[0];
    assert_ptr_not_equal(after_first, original);

    /* An answer on the first try leaves the connection alone. */
    g_curl_perform_seq_len = 0;
    g_curl_perform_seq_idx = 0;
    g_curl_perform_rc = CURLE_OK;
    resp = NULL;
    assert_int_equal(upstream_doh_resolve(client, &server, 2500, UPSTREAM_ATTEMPT_NONE, query, sizeof(query), &resp, &resp_len), 0);
    free(resp);
    assert_int_equal((int)upstream_doh_client_connection_recycles_total(client), 1);
    assert_ptr_equal(client->pool_handles[0], after_first);

    /* Both swallowed: the retry's connection is dropped as well, so the next
     * query does not inherit it. */
    g_curl_perform_rc_seq[0] = CURLE_OPERATION_TIMEDOUT;
    g_curl_perform_rc_seq[1] = CURLE_OPERATION_TIMEDOUT;
    g_curl_perform_seq_len = 2;
    g_curl_perform_seq_idx = 0;
    resp = NULL;
    assert_int_equal(upstream_doh_resolve(client, &server, 2500, UPSTREAM_ATTEMPT_NONE, query, sizeof(query), &resp, &resp_len), -1);
    assert_int_equal((int)upstream_doh_client_connection_recycles_total(client), 3);
    assert_int_equal(server.stage.last_failure_slow_response, 1);

    /* Out of memory for a fresh handle: carry on with the old one. */
    CURL *before_oom = client->pool_handles[0];
    g_curl_easy_init_fail_at = g_curl_easy_init_calls + 1;
    g_curl_perform_rc_seq[0] = CURLE_OPERATION_TIMEDOUT;
    g_curl_perform_rc_seq[1] = CURLE_OK;
    g_curl_perform_seq_len = 2;
    g_curl_perform_seq_idx = 0;
    resp = NULL;
    assert_int_equal(upstream_doh_resolve(client, &server, 2500, UPSTREAM_ATTEMPT_NONE, query, sizeof(query), &resp, &resp_len), 0);
    free(resp);
    assert_ptr_equal(client->pool_handles[0], before_oom);
    assert_int_equal((int)upstream_doh_client_connection_recycles_total(client), 3);

    assert_int_equal((int)upstream_doh_client_connection_recycles_total(NULL), 0);
    upstream_doh_client_destroy(client);
}

static void test_doh_sockopt_bounds_unacked_data(void **state) {
    (void)state;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    assert_true(fd >= 0);

    unsigned int value = 0;
    socklen_t len = sizeof(value);

    /* Only outgoing connections are touched. */
    assert_int_equal(doh_sockopt_callback(NULL, fd, CURLSOCKTYPE_ACCEPT), CURL_SOCKOPT_OK);
    assert_int_equal(getsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &value, &len), 0);
    assert_int_equal(value, 0);

    assert_int_equal(doh_sockopt_callback(NULL, fd, CURLSOCKTYPE_IPCXN), CURL_SOCKOPT_OK);
    len = sizeof(value);
    assert_int_equal(getsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &value, &len), 0);
    assert_int_equal(value, DOH_TCP_USER_TIMEOUT_MS);

    close(fd);

    /* A UDP (h3) socket rejects the option; the callback must not fail the
     * connection over it. */
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    assert_true(fd >= 0);
    assert_int_equal(doh_sockopt_callback(NULL, fd, CURLSOCKTYPE_IPCXN), CURL_SOCKOPT_OK);
    close(fd);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_write_callback_growth),
        cmocka_unit_test(test_write_callback_realloc_failure),
        cmocka_unit_test(test_pool_acquire_wait_and_release_path),
        cmocka_unit_test(test_doh_post_header_failures),
        cmocka_unit_test(test_doh_post_transport_and_status_failures),
        cmocka_unit_test(test_doh_post_success_and_http_version_counters),
        cmocka_unit_test(test_doh_post_http_version_preference),
        cmocka_unit_test(test_doh_client_init_failure_paths),
        cmocka_unit_test(test_doh_resolve_success_and_validation_failure),
        cmocka_unit_test(test_doh_pool_stats_in_use_branch),
        cmocka_unit_test(test_doh_h3_failure_no_pin_below_threshold),
        cmocka_unit_test(test_doh_h3_pin_engages_at_threshold),
        cmocka_unit_test(test_doh_h3_success_resets_consecutive_counter),
        cmocka_unit_test(test_doh_attempt_failure_counter_per_class),
        cmocka_unit_test(test_doh_ladder_collapses_without_http3),
        cmocka_unit_test(test_doh_pool_wait_timeout_is_not_server_evidence),
        cmocka_unit_test(test_doh_skip_local_route_starts_at_bootstrap),
        cmocka_unit_test(test_doh_transfers_do_not_wait_for_the_resolver_thread),
        cmocka_unit_test(test_doh_unconnected_timeout_is_not_a_slow_response),
        cmocka_unit_test(test_doh_route_failure_does_not_pin_the_protocol),
        cmocka_unit_test(test_next_attempt_timeout_floor),
        cmocka_unit_test(test_doh_slow_response_retry_succeeds),
        cmocka_unit_test(test_doh_slow_response_retry_failure_stops_ladder),
        cmocka_unit_test(test_doh_transport_failure_is_health_attributable),
        cmocka_unit_test(test_doh_h3_to_h1_pin_gated_below_threshold),
        cmocka_unit_test(test_doh_reconnect_recycles_pool_handles),
        cmocka_unit_test(test_doh_unanswered_request_redials_slot),
        cmocka_unit_test(test_doh_sockopt_bounds_unacked_data),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
