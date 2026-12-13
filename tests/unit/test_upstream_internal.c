#define _POSIX_C_SOURCE 200809L

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <cmocka.h>

#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <pthread.h>

#include "upstream.h"
#include "upstream_bootstrap.h"
#include "upstream_doh.h"
#include "upstream_dot.h"
#include "upstream_doq.h"
#include "iterative_resolver.h"
#include "logger.h"
#include "test_report_collector.h"

static int g_mutex_init_fail = 0;
static uint64_t g_now_ms = 0;

static int g_doh_init_rc = 0;
static int g_dot_init_rc = 0;
static int g_doq_init_rc = 0;
static int g_last_attempt_flags = 0;
/* Every transport call in order, so a test can see which route each took. */
static int g_resolve_flags[8];
static int g_resolve_calls = 0;
/* Extra time a transport call takes beyond what it was given. */
static uint64_t g_overrun_ms = 0;
/* Makes the stubbed stage1 attempt advance the fake clock by the timeout it
 * was handed, i.e. an upstream that answers nothing until the slice ends.
 * Honoured by every transport stub so the test reads the same in each build
 * of the DoH/DoT/DoQ matrix. */
static int g_consume_budget = 0;
static int g_doh_resolve_rc = -1;
static int g_dot_resolve_rc = -1;
static int g_doq_resolve_rc = -1;
static int g_stage2_rc = -1;
static int g_stage3_rc = -1;
static const char *g_stage2_reason = "stub_stage2_failed";
static const char *g_stage3_reason = "stub_stage3_failed";
static int g_stage2_calls = 0;
static int g_stage3_calls = 0;
static int g_doh_failure_class = UPSTREAM_FAILURE_CLASS_UNKNOWN;
static uint64_t g_doh_transport_suppress_ms = 0;
static uint8_t g_resp_buf[16];
static size_t g_resp_len = 0;
static int g_doh_destroy_calls = 0;
static int g_dot_destroy_calls = 0;
static int g_doq_destroy_calls = 0;

#if UPSTREAM_DOH_ENABLED
#define PRIMARY_TEST_URL "https://dns.google/dns-query"
#define PRIMARY_TYPE UPSTREAM_TYPE_DOH
#elif UPSTREAM_DOT_ENABLED
#define PRIMARY_TEST_URL "tls://1.1.1.1:853"
#define PRIMARY_TYPE UPSTREAM_TYPE_DOT
#else
#define PRIMARY_TEST_URL "quic://9.9.9.9:853"
#define PRIMARY_TYPE UPSTREAM_TYPE_DOQ
#endif

static int resolve_any_server(
    upstream_client_t *client,
    const uint8_t *query,
    size_t query_len,
    uint8_t **response_out,
    size_t *response_len_out) {
    if (client == NULL || query == NULL || query_len == 0 || response_out == NULL || response_len_out == NULL) {
        return -1;
    }
    for (int i = 0; i < client->server_count; i++) {
        if (upstream_resolve_on_server(client, i, query, query_len, response_out, response_len_out) == 0) {
            return 0;
        }
    }
    return -1;
}

static void reset_stubs(void) {
    g_mutex_init_fail = 0;
    g_now_ms = 0;
    g_doh_init_rc = 0;
    g_dot_init_rc = 0;
    g_doq_init_rc = 0;
    g_doh_resolve_rc = -1;
    g_consume_budget = 0;
    g_last_attempt_flags = 0;
    g_resolve_calls = 0;
    g_overrun_ms = 0;
    memset(g_resolve_flags, 0, sizeof(g_resolve_flags));
    g_dot_resolve_rc = -1;
    g_doq_resolve_rc = -1;
    g_stage2_rc = -1;
    g_stage3_rc = -1;
    g_stage2_reason = "stub_stage2_failed";
    g_stage3_reason = "stub_stage3_failed";
    g_stage2_calls = 0;
    g_stage3_calls = 0;
    g_doh_failure_class = UPSTREAM_FAILURE_CLASS_UNKNOWN;
    g_doh_transport_suppress_ms = 0;
    g_resp_len = 0;
    g_doh_destroy_calls = 0;
    g_dot_destroy_calls = 0;
    g_doq_destroy_calls = 0;
}

static int upstream_wrap_pthread_mutex_init(pthread_mutex_t *mutex, const pthread_mutexattr_t *attr) {
    (void)mutex;
    (void)attr;
    if (g_mutex_init_fail) {
        return -1;
    }
    return 0;
}

static int upstream_wrap_pthread_mutex_lock(pthread_mutex_t *mutex) {
    (void)mutex;
    return 0;
}

static int upstream_wrap_pthread_mutex_unlock(pthread_mutex_t *mutex) {
    (void)mutex;
    return 0;
}

static int upstream_wrap_pthread_mutex_destroy(pthread_mutex_t *mutex) {
    (void)mutex;
    return 0;
}

static int upstream_wrap_clock_gettime(clockid_t clk, struct timespec *ts) {
    (void)clk;
    if (ts != NULL) {
        ts->tv_sec = (time_t)(g_now_ms / 1000);
        ts->tv_nsec = (long)((g_now_ms % 1000) * 1000000);
    }
    return 0;
}

static int g_doh_reconnect_calls = 0;
static int g_dot_reconnect_calls = 0;

void upstream_doh_client_request_reconnect(upstream_doh_client_t *client) {
    (void)client;
    g_doh_reconnect_calls++;
}

void upstream_dot_client_request_reconnect(upstream_dot_client_t *client) {
    (void)client;
    g_dot_reconnect_calls++;
}

proxy_status_t upstream_doh_client_init(upstream_doh_client_t **client, const upstream_config_t *config) {
    (void)config;
    if (g_doh_init_rc != 0) {
        return PROXY_ERR_RESOURCE;
    }
    *client = (upstream_doh_client_t *)(uintptr_t)0x1111;
    return PROXY_OK;
}

void upstream_doh_client_destroy(upstream_doh_client_t *client) {
    (void)client;
    g_doh_destroy_calls++;
}

int upstream_doh_resolve(
    upstream_doh_client_t *client,
    upstream_server_t *server,
    int timeout_ms,
    int attempt_flags,
    const uint8_t *query,
    size_t query_len,
    uint8_t **response_out,
    size_t *response_len_out) {
    (void)client;
    g_last_attempt_flags = attempt_flags;
    if (g_resolve_calls < (int)(sizeof(g_resolve_flags) / sizeof(g_resolve_flags[0]))) {
        g_resolve_flags[g_resolve_calls] = attempt_flags;
    }
    g_resolve_calls++;
    g_now_ms += g_overrun_ms;
    if (g_consume_budget && timeout_ms > 0) {
        g_now_ms += (uint64_t)timeout_ms;
    }
    (void)query;
    (void)query_len;
    if (g_doh_resolve_rc != 0 || g_resp_len == 0) {
        server->stage.last_failure_class = g_doh_failure_class;
        if (g_doh_transport_suppress_ms > 0) {
            server->stage.transport_retry_suppress_until_ms = g_now_ms + g_doh_transport_suppress_ms;
        }
        return -1;
    }
    *response_out = malloc(g_resp_len);
    assert_non_null(*response_out);
    memcpy(*response_out, g_resp_buf, g_resp_len);
    *response_len_out = g_resp_len;
    return 0;
}

int upstream_doh_client_get_pool_stats(
    upstream_doh_client_t *client,
    int *capacity_out,
    int *in_use_out,
    uint64_t *http3_total_out,
    uint64_t *http2_total_out,
    uint64_t *http1_total_out,
    uint64_t *http_other_total_out,
    uint64_t *pool_wait_timeouts_out) {
    (void)client;
    if (capacity_out) *capacity_out = 3;
    if (in_use_out) *in_use_out = 1;
    if (http3_total_out) *http3_total_out = 9;
    if (http2_total_out) *http2_total_out = 7;
    if (http1_total_out) *http1_total_out = 5;
    if (http_other_total_out) *http_other_total_out = 2;
    if (pool_wait_timeouts_out) *pool_wait_timeouts_out = 4;
    return 0;
}

uint64_t upstream_doh_client_connection_recycles_total(upstream_doh_client_t *client) {
    (void)client;
    return 6;
}

proxy_status_t upstream_dot_client_init(upstream_dot_client_t **client, const upstream_config_t *config) {
    (void)config;
    if (g_dot_init_rc != 0) {
        return PROXY_ERR_RESOURCE;
    }
    *client = (upstream_dot_client_t *)(uintptr_t)0x2222;
    return PROXY_OK;
}

void upstream_dot_client_destroy(upstream_dot_client_t *client) {
    (void)client;
    g_dot_destroy_calls++;
}

int upstream_dot_resolve(
    upstream_dot_client_t *client,
    upstream_server_t *server,
    int timeout_ms,
    int attempt_flags,
    const uint8_t *query,
    size_t query_len,
    uint8_t **response_out,
    size_t *response_len_out) {
    (void)client;
    (void)server;
    g_last_attempt_flags = attempt_flags;
    if (g_resolve_calls < (int)(sizeof(g_resolve_flags) / sizeof(g_resolve_flags[0]))) {
        g_resolve_flags[g_resolve_calls] = attempt_flags;
    }
    g_resolve_calls++;
    g_now_ms += g_overrun_ms;
    if (g_consume_budget && timeout_ms > 0) {
        g_now_ms += (uint64_t)timeout_ms;
    }
    (void)query;
    (void)query_len;
    if (g_dot_resolve_rc != 0 || g_resp_len == 0) {
        return -1;
    }
    *response_out = malloc(g_resp_len);
    assert_non_null(*response_out);
    memcpy(*response_out, g_resp_buf, g_resp_len);
    *response_len_out = g_resp_len;
    return 0;
}

int upstream_dot_client_get_pool_stats(
    upstream_dot_client_t *client,
    int *capacity_out,
    int *in_use_out,
    int *alive_out) {
    (void)client;
    if (capacity_out) *capacity_out = 4;
    if (in_use_out) *in_use_out = 2;
    if (alive_out) *alive_out = 1;
    return 0;
}

proxy_status_t upstream_doq_client_init(upstream_doq_client_t **client, const upstream_config_t *config) {
    (void)config;
    if (g_doq_init_rc != 0) {
        return PROXY_ERR_RESOURCE;
    }
    *client = (upstream_doq_client_t *)(uintptr_t)0x3333;
    return PROXY_OK;
}

void upstream_doq_client_destroy(upstream_doq_client_t *client) {
    (void)client;
    g_doq_destroy_calls++;
}

int upstream_doq_resolve(
    upstream_doq_client_t *client,
    upstream_server_t *server,
    int timeout_ms,
    int attempt_flags,
    const uint8_t *query,
    size_t query_len,
    uint8_t **response_out,
    size_t *response_len_out) {
    (void)client;
    (void)server;
    g_last_attempt_flags = attempt_flags;
    if (g_resolve_calls < (int)(sizeof(g_resolve_flags) / sizeof(g_resolve_flags[0]))) {
        g_resolve_flags[g_resolve_calls] = attempt_flags;
    }
    g_resolve_calls++;
    g_now_ms += g_overrun_ms;
    if (g_consume_budget && timeout_ms > 0) {
        g_now_ms += (uint64_t)timeout_ms;
    }
    (void)query;
    (void)query_len;
    if (g_doq_resolve_rc != 0 || g_resp_len == 0) {
        return -1;
    }
    *response_out = malloc(g_resp_len);
    assert_non_null(*response_out);
    memcpy(*response_out, g_resp_buf, g_resp_len);
    *response_len_out = g_resp_len;
    return 0;
}

int upstream_doq_client_get_pool_stats(
    upstream_doq_client_t *client,
    int *capacity_out,
    int *in_use_out,
    int *alive_out) {
    (void)client;
    if (capacity_out) *capacity_out = 5;
    if (in_use_out) *in_use_out = 3;
    if (alive_out) *alive_out = 2;
    return 0;
}

proxy_status_t iterative_resolve_a(const char *hostname, int timeout_ms, uint32_t *addr_v4_be_out) {
    (void)hostname;
    (void)timeout_ms;
    (void)addr_v4_be_out;
    return PROXY_ERR_NETWORK;
}

int upstream_bootstrap_try_stage3(upstream_server_t *server, int timeout_ms, const char **reason_out) {
    (void)server;
    (void)timeout_ms;
    g_stage3_calls++;
    if (reason_out != NULL) {
        *reason_out = g_stage3_reason;
    }
    return g_stage3_rc;
}

int upstream_bootstrap_try_stage2(upstream_client_t *client, upstream_server_t *server, int timeout_ms, const char **reason_out) {
    (void)client;
    (void)server;
    (void)timeout_ms;
    g_stage2_calls++;
    if (reason_out != NULL) {
        *reason_out = g_stage2_reason;
    }
    return g_stage2_rc;
}

int upstream_bootstrap_stage1_hydrate(upstream_client_t *client, upstream_server_t *server, int timeout_ms) {
    (void)client;
    (void)server;
    (void)timeout_ms;
    return -1;
}

upstream_stage1_cache_result_t upstream_bootstrap_stage1_prepare(upstream_client_t *client, upstream_server_t *server, int timeout_ms) {
    (void)client;
    (void)server;
    (void)timeout_ms;
    return UPSTREAM_STAGE1_CACHE_MISS;
}

void upstream_bootstrap_stage1_invalidate(upstream_server_t *server) {
    (void)server;
}

void logger_logf(const char *func, const char *level, const char *fmt, ...) {
    (void)func;
    (void)level;
    (void)fmt;
}

#define pthread_mutex_init upstream_wrap_pthread_mutex_init
#define pthread_mutex_lock upstream_wrap_pthread_mutex_lock
#define pthread_mutex_unlock upstream_wrap_pthread_mutex_unlock
#define pthread_mutex_destroy upstream_wrap_pthread_mutex_destroy
#define clock_gettime upstream_wrap_clock_gettime

#include "../../src/upstream.c"

#undef clock_gettime
#undef pthread_mutex_destroy
#undef pthread_mutex_unlock
#undef pthread_mutex_lock
#undef pthread_mutex_init

static void test_upstream_resolve_last_resort_unhealthy(void **state) {
    (void)state;
    reset_stubs();

    const char *urls[] = {
#if UPSTREAM_DOH_ENABLED
        "https://dns.google/dns-query",
#endif
#if UPSTREAM_DOT_ENABLED
        "tls://1.1.1.1:853",
#endif
#if UPSTREAM_DOQ_ENABLED
        "quic://9.9.9.9:853",
#endif
    };
    upstream_config_t config = {
        .timeout_ms = 50,
        .pool_size = 1,
        .max_failures_before_unhealthy = 1,
        .unhealthy_backoff_ms = 1000,
    };
    upstream_client_t client;
    assert_int_equal(upstream_client_init(&client, urls, (int)(sizeof(urls) / sizeof(urls[0])), &config), 0);

    g_now_ms = 2000;
    if (client.server_count > 0) {
        client.servers[0].health.healthy = 0;
        client.servers[0].health.last_failure_time = 1500;
    }
    if (client.server_count > 1) {
        client.servers[1].health.healthy = 1;
    }

    g_doh_resolve_rc = -1;
    g_resp_len = 4;
    g_resp_buf[0] = 1;
    g_resp_buf[1] = 2;
    g_resp_buf[2] = 3;
    g_resp_buf[3] = 4;
    g_dot_resolve_rc = -1;
    g_doq_resolve_rc = -1;
#if UPSTREAM_DOH_ENABLED
    g_doh_resolve_rc = 0;
#elif UPSTREAM_DOT_ENABLED
    g_dot_resolve_rc = 0;
#else
    g_doq_resolve_rc = 0;
#endif

    uint8_t q[] = {0xAA};
    uint8_t *out = NULL;
    size_t out_len = 0;
    assert_int_equal(resolve_any_server(&client, q, sizeof(q), &out, &out_len), 0);
    assert_non_null(out);
    assert_int_equal((int)out_len, 4);
    free(out);

    upstream_client_destroy(&client);
}

static void test_upstream_internal_init_and_switch_edges(void **state) {
    (void)state;
    reset_stubs();

    const char *urls[] = {PRIMARY_TEST_URL};
    upstream_config_t config = {
        .timeout_ms = 50,
        .pool_size = 1,
        .max_failures_before_unhealthy = 1,
        .unhealthy_backoff_ms = 1000,
    };

    upstream_client_t client;
    g_mutex_init_fail = 1;
    assert_int_equal(upstream_client_init(&client, urls, 1, &config), PROXY_ERR_RESOURCE);

    reset_stubs();
    assert_int_equal(upstream_client_init(&client, urls, 1, &config), PROXY_OK);

    upstream_server_t bad_server;
    memset(&bad_server, 0, sizeof(bad_server));
    bad_server.type = (upstream_type_t)99;

    uint8_t q[] = {0x01};
    uint8_t *out = NULL;
    size_t out_len = 0;
    assert_int_equal(resolve_with_server(&client, &bad_server, config.timeout_ms, UPSTREAM_ATTEMPT_NONE, q, sizeof(q), &out, &out_len), -1);

#if UPSTREAM_DOH_ENABLED
    bad_server.type = UPSTREAM_TYPE_DOH;
    g_doh_init_rc = -1;
    assert_int_equal(resolve_with_server(&client, &bad_server, config.timeout_ms, UPSTREAM_ATTEMPT_NONE, q, sizeof(q), &out, &out_len), -1);
#endif

#if UPSTREAM_DOT_ENABLED
    bad_server.type = UPSTREAM_TYPE_DOT;
    g_dot_init_rc = -1;
    assert_int_equal(resolve_with_server(&client, &bad_server, config.timeout_ms, UPSTREAM_ATTEMPT_NONE, q, sizeof(q), &out, &out_len), -1);
#endif

#if UPSTREAM_DOQ_ENABLED
    bad_server.type = UPSTREAM_TYPE_DOQ;
    g_doq_init_rc = -1;
    assert_int_equal(resolve_with_server(&client, &bad_server, config.timeout_ms, UPSTREAM_ATTEMPT_NONE, q, sizeof(q), &out, &out_len), -1);
#endif

    upstream_client_destroy(&client);
}

static void test_upstream_parse_and_stats_edges(void **state) {
    (void)state;
    reset_stubs();

    char long_url[400];
    memset(long_url, 'a', sizeof(long_url));
    long_url[0] = '\0';
    strcat(long_url, "https://");
    for (int i = 0; i < 300; i++) {
        strcat(long_url, "a");
    }
    strcat(long_url, "/dns-query");

    upstream_server_t server;
    assert_int_equal(upstream_parse_url(long_url, &server), -1);
    assert_int_equal(upstream_parse_url("tls://", &server), -1);

    upstream_runtime_stats_t stats;
    assert_int_equal(upstream_get_runtime_stats(NULL, NULL), -1);

    upstream_client_t client;
    memset(&client, 0, sizeof(client));
#if UPSTREAM_DOH_ENABLED
    client.doh_client = (upstream_doh_client_t *)(uintptr_t)0x1111;
#endif
#if UPSTREAM_DOT_ENABLED
    client.dot_client = (upstream_dot_client_t *)(uintptr_t)0x2222;
#endif
#if UPSTREAM_DOQ_ENABLED
    client.doq_client = (upstream_doq_client_t *)(uintptr_t)0x3333;
#endif
    assert_int_equal(upstream_get_runtime_stats(&client, &stats), 0);
#if UPSTREAM_DOH_ENABLED
    assert_int_equal(stats.doh_pool_capacity, 3);
#else
    assert_int_equal(stats.doh_pool_capacity, 0);
#endif
#if UPSTREAM_DOT_ENABLED
    assert_int_equal(stats.dot_pool_capacity, 4);
#else
    assert_int_equal(stats.dot_pool_capacity, 0);
#endif
#if UPSTREAM_DOQ_ENABLED
    assert_int_equal(stats.doq_pool_capacity, 5);
#else
    assert_int_equal(stats.doq_pool_capacity, 0);
#endif
}

static void test_upstream_stage_metrics_matrix(void **state) {
    (void)state;

    typedef struct {
        const char *name;
        int iterative_enabled;
        int stage2_rc;
        const char *stage2_reason;
        int stage3_rc;
        const char *stage3_reason;
        uint64_t exp_s2_attempts;
        uint64_t exp_s2_successes;
        uint64_t exp_s2_failures;
        uint64_t exp_s2_cooldowns;
        uint64_t exp_s2_reason_dns;
        uint64_t exp_s2_reason_transport;
        uint64_t exp_s2_reason_cooldown;
        uint64_t exp_s3_attempts;
        uint64_t exp_s3_successes;
        uint64_t exp_s3_failures;
        uint64_t exp_s3_cooldowns;
        uint64_t exp_s3_reason_transport;
        uint64_t exp_s3_reason_cooldown;
    } stage_case_t;

    const stage_case_t cases[] = {
        {
            .name = "s2 cooldown and s3 cooldown",
            .iterative_enabled = 1,
            .stage2_rc = -1,
            .stage2_reason = "cooldown",
            .stage3_rc = -1,
            .stage3_reason = "cooldown",
            .exp_s2_attempts = 1,
            .exp_s2_successes = 0,
            .exp_s2_failures = 1,
            .exp_s2_cooldowns = 1,
            .exp_s2_reason_dns = 0,
            .exp_s2_reason_transport = 0,
            .exp_s2_reason_cooldown = 1,
            .exp_s3_attempts = 0,
            .exp_s3_successes = 0,
            .exp_s3_failures = 0,
            .exp_s3_cooldowns = 0,
            .exp_s3_reason_transport = 0,
            .exp_s3_reason_cooldown = 0,
        },
        {
            .name = "s2 success but retry transport failure",
            .iterative_enabled = 0,
            .stage2_rc = 0,
            .stage2_reason = "ok",
            .stage3_rc = -1,
            .stage3_reason = "cooldown",
            .exp_s2_attempts = 1,
            .exp_s2_successes = 1,
            .exp_s2_failures = 1,
            .exp_s2_cooldowns = 0,
            .exp_s2_reason_dns = 0,
            .exp_s2_reason_transport = 1,
            .exp_s2_reason_cooldown = 0,
            .exp_s3_attempts = 0,
            .exp_s3_successes = 0,
            .exp_s3_failures = 0,
            .exp_s3_cooldowns = 0,
            .exp_s3_reason_transport = 0,
            .exp_s3_reason_cooldown = 0,
        },
        {
            .name = "s2 dns failure then s3 retry transport failure",
            .iterative_enabled = 1,
            .stage2_rc = -1,
            .stage2_reason = "dns_rcode_nonzero",
            .stage3_rc = 0,
            .stage3_reason = "ok",
            .exp_s2_attempts = 1,
            .exp_s2_successes = 0,
            .exp_s2_failures = 1,
            .exp_s2_cooldowns = 0,
            .exp_s2_reason_dns = 1,
            .exp_s2_reason_transport = 0,
            .exp_s2_reason_cooldown = 0,
            .exp_s3_attempts = 1,
            .exp_s3_successes = 1,
            .exp_s3_failures = 1,
            .exp_s3_cooldowns = 0,
            .exp_s3_reason_transport = 1,
            .exp_s3_reason_cooldown = 0,
        },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        reset_stubs();
        g_doh_resolve_rc = -1;
        g_dot_resolve_rc = -1;
        g_doq_resolve_rc = -1;
        g_stage2_rc = cases[i].stage2_rc;
        g_stage2_reason = cases[i].stage2_reason;
        g_stage3_rc = cases[i].stage3_rc;
        g_stage3_reason = cases[i].stage3_reason;

        upstream_config_t cfg = {
            .timeout_ms = 50,
            .pool_size = 1,
            .max_failures_before_unhealthy = 10,
            .unhealthy_backoff_ms = 1000,
            .iterative_bootstrap_enabled = cases[i].iterative_enabled,
        };
        const char *urls[] = {PRIMARY_TEST_URL};
        upstream_client_t client;
        assert_int_equal(upstream_client_init(&client, urls, 1, &cfg), 0);

        uint8_t q[] = {0x01, 0x00};
        uint8_t *out = NULL;
        size_t out_len = 0;
        assert_int_equal(resolve_any_server(&client, q, sizeof(q), &out, &out_len), -1);
        free(out);

        upstream_runtime_stats_t stats;
        assert_int_equal(upstream_get_runtime_stats(&client, &stats), 0);

        assert_int_equal(stats.stage2_attempts, cases[i].exp_s2_attempts);
        assert_int_equal(stats.stage2_successes, cases[i].exp_s2_successes);
        assert_int_equal(stats.stage2_failures, cases[i].exp_s2_failures);
        assert_int_equal(stats.stage2_cooldowns, cases[i].exp_s2_cooldowns);
        assert_int_equal(stats.stage2_reason_dns, cases[i].exp_s2_reason_dns);
        assert_int_equal(stats.stage2_reason_transport, cases[i].exp_s2_reason_transport);
        assert_int_equal(stats.stage2_reason_cooldown, cases[i].exp_s2_reason_cooldown);

        assert_int_equal(stats.stage3_attempts, cases[i].exp_s3_attempts);
        assert_int_equal(stats.stage3_successes, cases[i].exp_s3_successes);
        assert_int_equal(stats.stage3_failures, cases[i].exp_s3_failures);
        assert_int_equal(stats.stage3_cooldowns, cases[i].exp_s3_cooldowns);
        assert_int_equal(stats.stage3_reason_transport, cases[i].exp_s3_reason_transport);
        assert_int_equal(stats.stage3_reason_cooldown, cases[i].exp_s3_reason_cooldown);

        upstream_client_destroy(&client);
    }
}

static void test_upstream_transport_timeout_uses_stage2_when_stage1_cache_missing(void **state) {
    (void)state;
    reset_stubs();

    g_doh_resolve_rc = -1;
    g_doh_failure_class = UPSTREAM_FAILURE_CLASS_TIMEOUT;
    g_doh_transport_suppress_ms = 5000;
    g_now_ms = 1000;

    upstream_config_t cfg = {
        .timeout_ms = 2500,
        .pool_size = 1,
        .max_failures_before_unhealthy = 10,
        .unhealthy_backoff_ms = 1000,
        .iterative_bootstrap_enabled = 1,
    };
    const char *urls[] = {PRIMARY_TEST_URL};
    upstream_client_t client;
    assert_int_equal(upstream_client_init(&client, urls, 1, &cfg), 0);

    client.servers[0].stage.has_bootstrap_v4 = 1;
    client.servers[0].stage.bootstrap_addr_v4_be = 0x01010101u;
    client.servers[0].stage.bootstrap_expires_at_ms = g_now_ms + 60000;

    uint8_t q[] = {0x12, 0x34};
    uint8_t *out = NULL;
    size_t out_len = 0;
    assert_int_equal(resolve_any_server(&client, q, sizeof(q), &out, &out_len), -1);
    free(out);

    assert_true(g_stage2_calls >= 1);
    assert_int_equal(g_stage3_calls, 0);

    upstream_runtime_stats_t stats;
    assert_int_equal(upstream_get_runtime_stats(&client, &stats), 0);
    assert_true(stats.stage2_attempts >= 1);
    assert_int_equal(stats.stage3_attempts, 0);

    upstream_client_destroy(&client);
}

/* The reserve is what keeps the bootstrap ladder reachable: stage1 may spend
 * everything except it, and it shrinks with the deadline instead of starving
 * stage1 when little budget is left. */
static void test_stage_budget_reserve_math(void **state) {
    (void)state;
    reset_stubs();
    g_now_ms = 1000;

    /* Full budget: stage1 stops one reserve short of the query deadline. */
    assert_int_equal(
        (int)stage1_deadline_ms(g_now_ms + 2500),
        (int)(g_now_ms + 2500 - UPSTREAM_STAGE_FALLBACK_RESERVE_MS));

    /* Short budget: never withhold more than half of what is left. */
    assert_int_equal((int)stage1_deadline_ms(g_now_ms + 400), (int)(g_now_ms + 200));

    /* No deadline, and an already expired one, pass through untouched. */
    assert_int_equal((int)stage1_deadline_ms(0), 0);
    assert_int_equal((int)stage1_deadline_ms(g_now_ms), (int)g_now_ms);

    /* Stage2 is one UDP round trip; it takes its cap, not the whole reserve. */
    assert_int_equal(stage2_query_timeout_ms(g_now_ms + 2500, 2500), UPSTREAM_STAGE2_QUERY_TIMEOUT_MS);
    assert_int_equal(stage2_query_timeout_ms(g_now_ms + 300, 2500), 300);
    /* Below one useful round trip there is nothing left to spend. */
    assert_int_equal(stage2_query_timeout_ms(g_now_ms + 10, 2500), 0);
}

/* The production failure: stage1 burns the whole per-server budget, so the
 * bootstrap that exists to route around a broken local resolver was skipped
 * as "budget_exhausted". Stage2 must run, and the retry it enables must be
 * told not to re-use the libc route that just failed. */
static void test_stage2_survives_a_stage1_that_spends_its_budget(void **state) {
    (void)state;
    reset_stubs();

    /* Stage1 fails after consuming every millisecond it was given. */
    g_doh_resolve_rc = -1;
    g_doh_failure_class = UPSTREAM_FAILURE_CLASS_TIMEOUT;
    g_consume_budget = 1;
    g_stage2_rc = 0;
    g_stage2_reason = "ok";
    g_now_ms = 1000;

    upstream_config_t cfg = {
        .timeout_ms = 2500,
        .pool_size = 1,
        .max_failures_before_unhealthy = 10,
        .unhealthy_backoff_ms = 1000,
        .iterative_bootstrap_enabled = 0,
    };
    const char *urls[] = {PRIMARY_TEST_URL};
    upstream_client_t client;
    assert_int_equal(upstream_client_init(&client, urls, 1, &cfg), 0);

    uint8_t q[] = {0x12, 0x34};
    uint8_t *out = NULL;
    size_t out_len = 0;
    assert_int_equal(resolve_any_server(&client, q, sizeof(q), &out, &out_len), -1);
    free(out);

    upstream_runtime_stats_t stats;
    assert_int_equal(upstream_get_runtime_stats(&client, &stats), 0);
    assert_int_equal(stats.stage2_attempts, 1);
    assert_int_equal(stats.stage2_successes, 1);
    /* The retry that follows the bootstrap must skip the local route. */
    assert_int_equal(g_last_attempt_flags, UPSTREAM_ATTEMPT_SKIP_LOCAL_ROUTE);

    upstream_client_destroy(&client);
}

static void test_upstream_guard_and_limit_edges(void **state) {
    (void)state;
    reset_stubs();

    upstream_config_t cfg = {
        .timeout_ms = 50,
        .pool_size = 1,
        .max_failures_before_unhealthy = 1,
        .unhealthy_backoff_ms = 1000,
    };

    upstream_server_record_success(NULL);

    upstream_server_t s;
    memset(&s, 0, sizeof(s));
    upstream_server_record_failure(NULL, &cfg);
    upstream_server_record_failure(&s, NULL);

    const char *one[] = {PRIMARY_TEST_URL};
    upstream_client_t client;
    assert_int_equal(upstream_client_init(NULL, one, 1, &cfg), -1);
    assert_int_equal(upstream_client_init(&client, NULL, 1, &cfg), -1);
    assert_int_equal(upstream_client_init(&client, one, 0, &cfg), -1);
    assert_int_equal(upstream_client_init(&client, one, 1, NULL), -1);

    const char *many[UPSTREAM_MAX_SERVERS + 4];
    for (size_t i = 0; i < sizeof(many) / sizeof(many[0]); i++) {
        many[i] = PRIMARY_TEST_URL;
    }
    assert_int_equal(upstream_client_init(&client, many, (int)(sizeof(many) / sizeof(many[0])), &cfg), 0);
    assert_int_equal(client.server_count, UPSTREAM_MAX_SERVERS);

    uint8_t q[] = {0x01};
    uint8_t *out = NULL;
    size_t out_len = 0;
    assert_int_equal(resolve_any_server(NULL, q, sizeof(q), &out, &out_len), -1);
    assert_int_equal(resolve_any_server(&client, NULL, sizeof(q), &out, &out_len), -1);
    assert_int_equal(resolve_any_server(&client, q, 0, &out, &out_len), -1);
    assert_int_equal(resolve_any_server(&client, q, sizeof(q), NULL, &out_len), -1);
    assert_int_equal(resolve_any_server(&client, q, sizeof(q), &out, NULL), -1);

    upstream_client_destroy(NULL);
    upstream_client_destroy(&client);
}

static void test_record_failure_slow_response_not_health_attributed(void **state) {
    (void)state;
    reset_stubs();

    upstream_config_t cfg = {
        .timeout_ms = 50,
        .pool_size = 1,
        .max_failures_before_unhealthy = 3,
        .unhealthy_backoff_ms = 1000,
    };

    upstream_server_t s;
    memset(&s, 0, sizeof(s));
    s.health.healthy = 1;
    s.stage.last_failure_class = UPSTREAM_FAILURE_CLASS_TIMEOUT;
    s.stage.last_failure_slow_response = 1;

    /* Far past the unhealthy threshold: slow-response failures are evidence
     * about the query, never accumulate strikes, never flip health. */
    for (int i = 0; i < 10; i++) {
        upstream_server_record_failure(&s, &cfg);
    }
    assert_int_equal(s.health.healthy, 1);
    assert_int_equal((int)s.health.consecutive_failures, 0);
    assert_int_equal((int)s.health.total_failures, 10);
    assert_int_equal((int)s.health.total_queries, 10);

    /* The same failure class without the slow-response verdict counts. */
    s.stage.last_failure_slow_response = 0;
    for (int i = 0; i < 3; i++) {
        upstream_server_record_failure(&s, &cfg);
    }
    assert_int_equal(s.health.healthy, 0);
    assert_int_equal((int)s.health.consecutive_failures, 3);
}

static void test_upstream_ready_state(void **state) {
    (void)state;
    reset_stubs();

    assert_int_equal(upstream_is_ready(NULL), 0);

    upstream_client_t client;
    memset(&client, 0, sizeof(client));
    assert_int_equal(upstream_is_ready(&client), 0);

    client.server_count = 1;
    assert_int_equal(upstream_is_ready(&client), 0);

    client.servers[0].stage.has_bootstrap_v4 = 1;
    assert_int_equal(upstream_is_ready(&client), 1);

    client.servers[0].stage.has_bootstrap_v4 = 0;
    client.servers[0].health.last_success_time = 1;
    assert_int_equal(upstream_is_ready(&client), 1);
}

/*
 * A reconnect clears what the old path taught us about each server and tells
 * each transport that exists to recycle. Resolved addresses survive.
 */
/* The router outage: the system resolver forwarded back to this proxy, so
 * every query spent its stage1 budget on a lookup that could only wait on
 * itself. Once stage1 has failed and stage2 has an address, later queries go
 * straight to that address until the suppression expires. */
static void test_failed_local_route_is_suppressed_until_expiry(void **state) {
    (void)state;
    reset_stubs();

    g_doh_resolve_rc = -1;
    g_dot_resolve_rc = -1;
    g_doq_resolve_rc = -1;
    g_doh_failure_class = UPSTREAM_FAILURE_CLASS_TIMEOUT;
    g_stage2_rc = 0;
    g_stage2_reason = "ok";
    g_resp_len = 4;
    g_now_ms = 1000;

    upstream_config_t cfg = {
        .timeout_ms = 2500,
        .pool_size = 1,
        .max_failures_before_unhealthy = 10,
        .unhealthy_backoff_ms = 1000,
        .iterative_bootstrap_enabled = 0,
    };
    const char *urls[] = {PRIMARY_TEST_URL};
    upstream_client_t client;
    assert_int_equal(upstream_client_init(&client, urls, 1, &cfg), 0);
    upstream_server_t *server = &client.servers[0];
    server->stage.has_bootstrap_v4 = 1;
    server->stage.bootstrap_addr_v4_be = 0x08080808u;

    uint8_t q[] = {0x12, 0x34};
    uint8_t *out = NULL;
    size_t out_len = 0;

    /* Stage1 fails, stage2 has an address: the local route is benched. */
    assert_int_equal(resolve_any_server(&client, q, sizeof(q), &out, &out_len), -1);
    free(out);
    out = NULL;
    assert_true(g_resolve_calls >= 2);
    assert_int_equal(g_resolve_flags[0], UPSTREAM_ATTEMPT_NONE);
    assert_int_equal(server->stage.local_route_suppressed_until_ms, g_now_ms + UPSTREAM_LOCAL_ROUTE_SUPPRESS_MS);

    /* While benched, the first and only attempt skips the local route. */
    g_doh_resolve_rc = 0;
    g_dot_resolve_rc = 0;
    g_doq_resolve_rc = 0;
    g_resolve_calls = 0;
    g_now_ms += 1000;
    assert_int_equal(resolve_any_server(&client, q, sizeof(q), &out, &out_len), 0);
    free(out);
    out = NULL;
    assert_int_equal(g_resolve_calls, 1);
    assert_int_equal(g_resolve_flags[0], UPSTREAM_ATTEMPT_SKIP_LOCAL_ROUTE);

    /* Once it expires, one query probes the system resolver again. */
    g_resolve_calls = 0;
    g_now_ms += UPSTREAM_LOCAL_ROUTE_SUPPRESS_MS;
    assert_int_equal(resolve_any_server(&client, q, sizeof(q), &out, &out_len), 0);
    free(out);
    assert_int_equal(g_resolve_calls, 1);
    assert_int_equal(g_resolve_flags[0], UPSTREAM_ATTEMPT_NONE);

    upstream_client_destroy(&client);
}

/* The 0.2.8 lab failure: libcurl held each stage1 attempt for seconds past
 * its timeout, so stage2 was skipped for budget every time even though the
 * bootstrap address was already known, and suppression never started. A
 * known address is enough to send the next query straight to it. */
static void test_stage1_overrun_with_known_address_suppresses_local_route(void **state) {
    (void)state;
    reset_stubs();

    g_doh_resolve_rc = -1;
    g_dot_resolve_rc = -1;
    g_doq_resolve_rc = -1;
    g_doh_failure_class = UPSTREAM_FAILURE_CLASS_TIMEOUT;
    g_overrun_ms = 5000;
    g_now_ms = 1000;

    upstream_config_t cfg = {
        .timeout_ms = 1000,
        .pool_size = 1,
        .max_failures_before_unhealthy = 10,
        .unhealthy_backoff_ms = 1000,
        .iterative_bootstrap_enabled = 0,
    };
    const char *urls[] = {PRIMARY_TEST_URL};
    upstream_client_t client;
    assert_int_equal(upstream_client_init(&client, urls, 1, &cfg), 0);
    upstream_server_t *server = &client.servers[0];

    uint8_t q[] = {0x12, 0x34};
    uint8_t *out = NULL;
    size_t out_len = 0;

    /* No address known yet: nothing to switch to. */
    assert_int_equal(resolve_any_server(&client, q, sizeof(q), &out, &out_len), -1);
    free(out);
    out = NULL;
    assert_int_equal(g_stage2_calls, 0);
    assert_int_equal(server->stage.local_route_suppressed_until_ms, 0);

    /* Address known: the overrun benches the local route. */
    server->stage.has_bootstrap_v4 = 1;
    server->stage.bootstrap_addr_v4_be = 0x0A000202u;
    uint64_t before = g_now_ms;
    assert_int_equal(resolve_any_server(&client, q, sizeof(q), &out, &out_len), -1);
    free(out);
    assert_true(server->stage.local_route_suppressed_until_ms > before);

    upstream_client_destroy(&client);
}

/* Without a bootstrap address there is nothing better to use, so a failing
 * system resolver stays in play. */
static void test_local_route_kept_when_stage2_finds_nothing(void **state) {
    (void)state;
    reset_stubs();

    g_doh_resolve_rc = -1;
    g_dot_resolve_rc = -1;
    g_doq_resolve_rc = -1;
    g_stage2_rc = -1;
    g_now_ms = 1000;

    upstream_config_t cfg = {
        .timeout_ms = 2500,
        .pool_size = 1,
        .max_failures_before_unhealthy = 10,
        .unhealthy_backoff_ms = 1000,
        .iterative_bootstrap_enabled = 0,
    };
    const char *urls[] = {PRIMARY_TEST_URL};
    upstream_client_t client;
    assert_int_equal(upstream_client_init(&client, urls, 1, &cfg), 0);

    uint8_t q[] = {0x12, 0x34};
    uint8_t *out = NULL;
    size_t out_len = 0;
    assert_int_equal(resolve_any_server(&client, q, sizeof(q), &out, &out_len), -1);
    free(out);
    assert_int_equal(client.servers[0].stage.local_route_suppressed_until_ms, 0);

    upstream_client_destroy(&client);
}

static void test_apply_reconnect_resets_path_penalties(void **state) {
    (void)state;
    /* Two servers of whichever transport this build has, so the reset is
     * exercised in every cell of the DoH/DoT/DoQ matrix. */
#if UPSTREAM_DOH_ENABLED
    const char *urls[] = {"https://dns.example/dns-query", "https://dns2.example/dns-query"};
#elif UPSTREAM_DOT_ENABLED
    const char *urls[] = {"tls://dot.example:853", "tls://dot2.example:853"};
#else
    const char *urls[] = {"quic://doq.example:853", "quic://doq2.example:853"};
#endif
    upstream_config_t config = {.timeout_ms = 50, .pool_size = 1, .max_failures_before_unhealthy = 1, .unhealthy_backoff_ms = 1000};
    upstream_client_t client;
    assert_int_equal(upstream_client_init(&client, urls, 2, &config), PROXY_OK);

    g_doh_reconnect_calls = 0;
    g_dot_reconnect_calls = 0;

    /* No transport created yet: nothing to tell. */
    upstream_client_apply_reconnect(&client);
    assert_int_equal(g_doh_reconnect_calls, 0);
    assert_int_equal(g_dot_reconnect_calls, 0);

    client.doh_client = (upstream_doh_client_t *)(uintptr_t)0x1000;
    client.dot_client = (upstream_dot_client_t *)(uintptr_t)0x2000;
    for (int i = 0; i < client.server_count; i++) {
        upstream_server_t *s = &client.servers[i];
        s->health.healthy = 0;
        s->health.consecutive_failures = 7;
        s->stage.transport_retry_suppress_until_ms = 99999;
        s->stage.stage2_next_retry_ms = 99999;
        s->stage.local_route_suppressed_until_ms = 99999;
        s->stage.doh_forced_http_tier = 2;
        s->stage.doh_upgrade_failures = 3;
        s->stage.doh_h3_consecutive_failures = 4;
        s->stage.doh_upgrade_retry_after_ms = 99999;
        s->stage.has_stage1_cached_v4 = 1;
        s->stage.stage1_cached_addr_v4_be = 0x01020304u;
        s->stage.has_bootstrap_v4 = 1;
    }

    unsigned gen0 = upstream_client_reconnect_generation(&client);
    upstream_client_request_reconnect(&client);
    assert_int_equal(upstream_client_reconnect_generation(&client), gen0 + 1);
    upstream_client_request_reconnect(NULL);
    assert_int_equal(upstream_client_reconnect_generation(NULL), 0);

    upstream_client_apply_reconnect(&client);
#if UPSTREAM_DOH_ENABLED
    assert_int_equal(g_doh_reconnect_calls, 1);
#endif
#if UPSTREAM_DOT_ENABLED
    assert_int_equal(g_dot_reconnect_calls, 1);
#endif
    for (int i = 0; i < client.server_count; i++) {
        upstream_server_t *s = &client.servers[i];
        assert_int_equal(s->health.healthy, 1);
        assert_int_equal(s->health.consecutive_failures, 0);
        assert_int_equal(s->stage.transport_retry_suppress_until_ms, 0);
        assert_int_equal(s->stage.stage2_next_retry_ms, 0);
        assert_int_equal(s->stage.local_route_suppressed_until_ms, 0);
        assert_int_equal(s->stage.doh_forced_http_tier, 0);
        assert_int_equal(s->stage.doh_upgrade_failures, 0);
        assert_int_equal(s->stage.doh_h3_consecutive_failures, 0);
        assert_int_equal(s->stage.doh_upgrade_retry_after_ms, 0);
        assert_int_equal(s->stage.has_stage1_cached_v4, 1);
        assert_int_equal(s->stage.stage1_cached_addr_v4_be, 0x01020304u);
        assert_int_equal(s->stage.has_bootstrap_v4, 1);
    }
    upstream_client_apply_reconnect(NULL);

    /* The fake transport pointers must not reach the real destructors. */
    client.doh_client = NULL;
    client.dot_client = NULL;
    upstream_client_destroy(&client);
}


/* Health transitions become upstream events on the report socket. */
static void test_health_transitions_are_reported(void **state) {
    (void)state;
    reset_stubs();
    upstream_config_t cfg = {
        .timeout_ms = 50,
        .pool_size = 1,
        .max_failures_before_unhealthy = 2,
        .unhealthy_backoff_ms = 1000,
    };
    upstream_server_t s;
    memset(&s, 0, sizeof(s));
    s.health.healthy = 1;
    snprintf(s.host, sizeof(s.host), "dns.example");

    test_collector_t c;
    test_collector_open(&c, 1);
    char buf[REPORT_MAX_DATAGRAM];

    /* The transport's own note wins over the failure class. */
    s.stage.last_failure_class = UPSTREAM_FAILURE_CLASS_TIMEOUT;
    report_note_attempt_failure("timeout", "curl=28,http=0,sent=1");
    upstream_server_record_failure(&s, &cfg);
    test_collector_expect(&c, buf, sizeof(buf));
    assert_non_null(strstr(buf, "\"upstream\":\"dns.example\",\"event\":\"failure\",\"reason\":\"timeout\",\"detail\":\"curl=28,http=0,sent=1\""));
    assert_false(test_collector_pending(&c));

    /* Without a note the class names the reason; the second failure also
     * flips the server unhealthy. */
    s.stage.last_failure_class = UPSTREAM_FAILURE_CLASS_TLS;
    upstream_server_record_failure(&s, &cfg);
    test_collector_expect(&c, buf, sizeof(buf));
    assert_non_null(strstr(buf, "\"event\":\"failure\",\"reason\":\"tls\",\"detail\":null"));
    test_collector_expect(&c, buf, sizeof(buf));
    assert_non_null(strstr(buf, "\"event\":\"unhealthy\",\"reason\":\"tls\",\"detail\":\"consecutive_failures=2\""));

    /* A slow answer is reported but carries no health penalty. */
    s.stage.last_failure_slow_response = 1;
    upstream_server_record_failure(&s, &cfg);
    test_collector_expect(&c, buf, sizeof(buf));
    assert_non_null(strstr(buf, "\"reason\":\"slow_response\""));
    assert_false(test_collector_pending(&c));
    s.stage.last_failure_slow_response = 0;

    /* Nothing was asked of the server: no event. */
    s.stage.last_failure_class = UPSTREAM_FAILURE_CLASS_UNKNOWN;
    upstream_server_record_failure(&s, &cfg);
    assert_false(test_collector_pending(&c));

    /* Recovery, and a stale note does not leak into a later failure. */
    report_note_attempt_failure("stale", "stale");
    upstream_server_record_success(&s);
    test_collector_expect(&c, buf, sizeof(buf));
    assert_non_null(strstr(buf, "\"event\":\"recovered\",\"reason\":null"));
    upstream_server_record_success(&s);
    assert_false(test_collector_pending(&c));

    const char *names[] = {"dns", "network", "transport", "timeout", "unknown"};
    const int classes[] = {
        UPSTREAM_FAILURE_CLASS_DNS, UPSTREAM_FAILURE_CLASS_NETWORK, UPSTREAM_FAILURE_CLASS_TRANSPORT,
        UPSTREAM_FAILURE_CLASS_TIMEOUT, 99,
    };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        assert_string_equal(failure_class_name(classes[i]), names[i]);
    }

    test_collector_close(&c);
}


static void test_reconnect_reports_a_redial_per_server(void **state) {
    (void)state;
    reset_stubs();
    const char *urls[] = {PRIMARY_TEST_URL, PRIMARY_TEST_URL};
    upstream_config_t config = {.timeout_ms = 50, .pool_size = 1, .max_failures_before_unhealthy = 1, .unhealthy_backoff_ms = 1000};
    upstream_client_t client;
    assert_int_equal(upstream_client_init(&client, urls, 2, &config), PROXY_OK);

    test_collector_t c;
    test_collector_open(&c, 1);
    char buf[REPORT_MAX_DATAGRAM];
    upstream_client_apply_reconnect(&client);
    for (int i = 0; i < 2; i++) {
        test_collector_expect(&c, buf, sizeof(buf));
        assert_non_null(strstr(buf, "\"event\":\"redial\",\"reason\":\"reconnect_requested\""));
    }
    assert_false(test_collector_pending(&c));
    test_collector_close(&c);
    upstream_client_destroy(&client);
}

static void test_reconnect_reports_recovered_only_for_unhealthy(void **state) {
    (void)state;
    reset_stubs();
    const char *urls[] = {PRIMARY_TEST_URL, PRIMARY_TEST_URL};
    upstream_config_t config = {.timeout_ms = 50, .pool_size = 1, .max_failures_before_unhealthy = 1, .unhealthy_backoff_ms = 1000};
    upstream_client_t client;
    assert_int_equal(upstream_client_init(&client, urls, 2, &config), PROXY_OK);
    client.servers[1].health.healthy = 0;
    client.servers[1].health.consecutive_failures = 3;

    test_collector_t c;
    test_collector_open(&c, 1);
    char buf[REPORT_MAX_DATAGRAM];
    upstream_client_apply_reconnect(&client);
    test_collector_expect(&c, buf, sizeof(buf));
    assert_non_null(strstr(buf, "\"event\":\"redial\""));
    test_collector_expect(&c, buf, sizeof(buf));
    assert_non_null(strstr(buf, "\"event\":\"redial\""));
    test_collector_expect(&c, buf, sizeof(buf));
    assert_non_null(strstr(buf, "\"event\":\"recovered\",\"reason\":\"reconnect_requested\",\"detail\":null"));
    assert_false(test_collector_pending(&c));
    assert_true(client.servers[1].health.healthy);

    /* Nothing was unhealthy the second time, so only redials. */
    upstream_client_apply_reconnect(&client);
    for (int i = 0; i < 2; i++) {
        test_collector_expect(&c, buf, sizeof(buf));
        assert_non_null(strstr(buf, "\"event\":\"redial\""));
    }
    assert_false(test_collector_pending(&c));
    test_collector_close(&c);
    upstream_client_destroy(&client);
}

static void test_started_is_reported_per_upstream(void **state) {
    (void)state;
    reset_stubs();
    const char *urls[] = {PRIMARY_TEST_URL, PRIMARY_TEST_URL};
    upstream_config_t config = {.timeout_ms = 50, .pool_size = 1, .max_failures_before_unhealthy = 1, .unhealthy_backoff_ms = 1000};
    upstream_client_t client;
    assert_int_equal(upstream_client_init(&client, urls, 2, &config), PROXY_OK);

    /* No sink, no records and no crash. */
    upstream_client_report_started(&client);
    upstream_client_report_started(NULL);

    test_collector_t c;
    test_collector_open(&c, 1);
    char buf[REPORT_MAX_DATAGRAM];
    upstream_client_report_started(&client);
    for (int i = 0; i < 2; i++) {
        test_collector_expect(&c, buf, sizeof(buf));
        assert_non_null(strstr(buf, "\"type\":\"dns.upstream\""));
        assert_non_null(strstr(buf, "\"event\":\"started\",\"reason\":null,\"detail\":\"proto="));
    }
    assert_false(test_collector_pending(&c));
    test_collector_close(&c);
    upstream_client_destroy(&client);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_upstream_resolve_last_resort_unhealthy),
        cmocka_unit_test(test_upstream_internal_init_and_switch_edges),
        cmocka_unit_test(test_upstream_parse_and_stats_edges),
        cmocka_unit_test(test_upstream_stage_metrics_matrix),
        cmocka_unit_test(test_upstream_transport_timeout_uses_stage2_when_stage1_cache_missing),
        cmocka_unit_test(test_stage_budget_reserve_math),
        cmocka_unit_test(test_stage2_survives_a_stage1_that_spends_its_budget),
        cmocka_unit_test(test_failed_local_route_is_suppressed_until_expiry),
        cmocka_unit_test(test_local_route_kept_when_stage2_finds_nothing),
        cmocka_unit_test(test_stage1_overrun_with_known_address_suppresses_local_route),
        cmocka_unit_test(test_upstream_guard_and_limit_edges),
        cmocka_unit_test(test_record_failure_slow_response_not_health_attributed),
        cmocka_unit_test(test_health_transitions_are_reported),
        cmocka_unit_test(test_reconnect_reports_a_redial_per_server),
        cmocka_unit_test(test_reconnect_reports_recovered_only_for_unhealthy),
        cmocka_unit_test(test_started_is_reported_per_upstream),
        cmocka_unit_test(test_upstream_ready_state),
        cmocka_unit_test(test_apply_reconnect_resets_path_penalties),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
