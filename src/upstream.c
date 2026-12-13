#define _POSIX_C_SOURCE 200809L

#include "upstream.h"
#include "upstream_bootstrap.h"
#include "logger.h"
#include "report.h"

#if UPSTREAM_DOH_ENABLED
#include "upstream_doh.h"
#endif
#if UPSTREAM_DOT_ENABLED
#include "upstream_dot.h"
#endif
#if UPSTREAM_DOQ_ENABLED
#include "upstream_doq.h"
#endif

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <strings.h>
#include <stdatomic.h>
#include <string.h>
#include <time.h>

#define UPSTREAM_MAX_STAGE_ATTEMPTS_PER_QUERY 12
#define UPSTREAM_MIN_USEFUL_BUDGET_MS 25
/* Wall clock withheld from stage1 so the bootstrap ladder still has a budget
 * to run in. Stage1 used to be entitled to the whole deadline, so whenever
 * the local resolver was the thing that was broken - the exact condition
 * stage2 and stage3 exist for - they were skipped as "budget_exhausted" and
 * the query SERVFAILed with the rescue path untouched. Sized for one UDP
 * bootstrap lookup plus a short retry on the address it returns. */
#define UPSTREAM_STAGE_FALLBACK_RESERVE_MS 600
/* A stage2 lookup is a single UDP round trip to a hardcoded resolver on the
 * local network path; capping it leaves the rest of the reserve for stage3
 * and for the retry the bootstrap exists to enable. */
#define UPSTREAM_STAGE2_QUERY_TIMEOUT_MS 400
/* How long a system resolver that just failed is left alone. When it expires
 * one query probes it again, at the cost of that query's stage1 budget. */
#define UPSTREAM_LOCAL_ROUTE_SUPPRESS_MS 60000

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}


/* clang-tidy can't see through __atomic_fetch_add to know `counter` is
 * mutated; suppress the false-positive const suggestion. */
// NOLINTNEXTLINE(readability-non-const-parameter)
static void client_counter_inc(uint64_t *counter) {
    __atomic_fetch_add(counter, 1ULL, __ATOMIC_RELAXED);
}

#if UPSTREAM_DOT_ENABLED || UPSTREAM_DOQ_ENABLED
static int parse_port_strict(const char *port_text, int *port_out) {
    if (port_text == NULL || port_out == NULL || *port_text == '\0') {
        return -1;
    }

    errno = 0;
    char *endptr = NULL;
    long value = strtol(port_text, &endptr, 10);
    if (errno != 0 || endptr == NULL || *endptr != '\0') {
        return -1;
    }
    if (value <= 0 || value > 65535) {
        return -1;
    }

    *port_out = (int)value;
    return 0;
}

static int parse_authority_host_port(
    const char *authority,
    char *host_out,
    size_t host_out_len,
    int default_port,
    int *port_out) {
    if (authority == NULL || host_out == NULL || host_out_len == 0 || port_out == NULL) {
        return -1;
    }
    if (*authority == '\0') {
        return -1;
    }

    /* DoT/DoQ authority is host[:port] only; paths/fragments are invalid. */
    if (strpbrk(authority, "/?#") != NULL) {
        return -1;
    }

    const char *host_start = authority;
    const char *host_end = NULL;
    const char *port_text = NULL;

    if (authority[0] == '[') {
        const char *close_bracket = strchr(authority + 1, ']');
        if (close_bracket == NULL) {
            return -1;
        }
        host_start = authority + 1;
        host_end = close_bracket;
        if (close_bracket[1] == ':') {
            port_text = close_bracket + 2;
        } else if (close_bracket[1] != '\0') {
            return -1;
        }
    } else {
        const char *colon = strchr(authority, ':');
        if (colon != NULL) {
            if (strchr(colon + 1, ':') != NULL) {
                return -1;
            }
            host_end = colon;
            port_text = colon + 1;
        } else {
            host_end = authority + strlen(authority);
        }
    }

    size_t host_len = (size_t)(host_end - host_start);
    if (host_len == 0 || host_len >= host_out_len) {
        return -1;
    }

    memcpy(host_out, host_start, host_len);
    host_out[host_len] = '\0';
    *port_out = default_port;

    if (port_text != NULL && parse_port_strict(port_text, port_out) != 0) {
        return -1;
    }

    return 0;
}
#endif

int upstream_parse_url(const char *url, upstream_server_t *server_out) {
    if (url == NULL || server_out == NULL) {
        return -1;
    }

    memset(server_out, 0, sizeof(*server_out));
    
    /*
     * URL parsing here is intentionally strict/minimal and only accepts the
     * schemes we explicitly support. This keeps config failures obvious and
     * avoids silently treating unknown schemes as valid upstreams.
     */
    /* Check for https:// (DoH) */
#if UPSTREAM_DOH_ENABLED
    if (strncmp(url, "https://", 8) == 0) {
        server_out->type = UPSTREAM_TYPE_DOH;
        strncpy(server_out->url, url, UPSTREAM_MAX_URL_LEN - 1);
        server_out->url[UPSTREAM_MAX_URL_LEN - 1] = '\0';
        
        /* Parse host from URL */
        const char *host_start = url + 8;
        const char *host_end = host_start;
        while (*host_end != '\0' && *host_end != '/' && *host_end != ':') {
            host_end++;
        }
        
        size_t host_len = (size_t)(host_end - host_start);
        if (host_len == 0 || host_len >= sizeof(server_out->host)) {
            return -1;
        }
        
        memcpy(server_out->host, host_start, host_len);
        server_out->host[host_len] = '\0';
        server_out->port = 443;  /* Default HTTPS port */
        
        /* Parse port if specified */
        if (*host_end == ':') {
            server_out->port = atoi(host_end + 1);
            if (server_out->port <= 0 || server_out->port > 65535) {
                return -1;
            }
        }
        
        server_out->health.healthy = 1;
        return 0;
    }
#endif
    
    /* Check for tls:// (DoT) */
#if UPSTREAM_DOT_ENABLED
    if (strncmp(url, "tls://", 6) == 0) {
        server_out->type = UPSTREAM_TYPE_DOT;
        strncpy(server_out->url, url, UPSTREAM_MAX_URL_LEN - 1);
        server_out->url[UPSTREAM_MAX_URL_LEN - 1] = '\0';
        if (parse_authority_host_port(
                url + 6,
                server_out->host,
                sizeof(server_out->host),
                853,
                &server_out->port)
            != 0) {
            return -1;
        }
        
        server_out->health.healthy = 1;
        return 0;
    }
#endif

#if UPSTREAM_DOQ_ENABLED
    if (strncmp(url, "quic://", 7) == 0) {
        const char *host_start = url + 7;
        server_out->type = UPSTREAM_TYPE_DOQ;
        strncpy(server_out->url, url, UPSTREAM_MAX_URL_LEN - 1);
        server_out->url[UPSTREAM_MAX_URL_LEN - 1] = '\0';
        if (parse_authority_host_port(
                host_start,
                server_out->host,
                sizeof(server_out->host),
                853,
                &server_out->port)
            != 0) {
            return -1;
        }

        server_out->health.healthy = 1;
        return 0;
    }
#endif
    
    /* Unknown scheme */
    return -1;
}

int upstream_server_should_skip(const upstream_server_t *server, const upstream_config_t *config) {
    if (server == NULL || config == NULL) {
        return 1;
    }
    
    if (server->health.healthy) {
        return 0;
    }
    
    /* Skip recently-failed upstreams for a bit so we don't thrash them. */
    /* Check if backoff period has elapsed */
    uint64_t now = now_ms();
    uint64_t elapsed = now - server->health.last_failure_time;
    
    if (elapsed >= (uint64_t)config->unhealthy_backoff_ms) {
        /*
         * Retry probe after backoff even for unhealthy servers so they can
         * re-enter service automatically without operator intervention.
         */
        return 0;
    }
    
    return 1;
}

static const char *failure_class_name(int failure_class) {
    switch (failure_class) {
        case UPSTREAM_FAILURE_CLASS_DNS: return "dns";
        case UPSTREAM_FAILURE_CLASS_NETWORK: return "network";
        case UPSTREAM_FAILURE_CLASS_TRANSPORT: return "transport";
        case UPSTREAM_FAILURE_CLASS_TIMEOUT: return "timeout";
        case UPSTREAM_FAILURE_CLASS_TLS: return "tls";
        default: return "unknown";
    }
}

/* One failure event per query that failed on this server, carrying the last
 * attempt's own reason when the transport left one. */
static void report_server_failure(const upstream_server_t *server) {
    char reason[48];
    char detail[96];
    report_take_attempt_failure(reason, sizeof(reason), detail, sizeof(detail));
    if (!report_enabled()) {
        return;
    }
    if (reason[0] == '\0') {
        (void)snprintf(reason, sizeof(reason), "%s",
                       server->stage.last_failure_slow_response ? "slow_response" : failure_class_name(server->stage.last_failure_class));
    }
    report_upstream(server->host, "failure", reason, detail[0] != '\0' ? detail : NULL);
}

void upstream_server_record_success(upstream_server_t *server) {
    if (server == NULL) {
        return;
    }

    int was_unhealthy = !server->health.healthy;
    
    server->health.healthy = 1;
    server->health.consecutive_failures = 0;
    server->stage.stage1_cached_failures = 0;
    server->health.last_success_time = now_ms();
    server->health.total_queries++;

    report_take_attempt_failure(NULL, 0, NULL, 0);
    if (was_unhealthy) {
        report_upstream(server->host, "recovered", NULL, NULL);
        LOGF_INFO(
            "Upstream recovered: host=%s type=%s total_failures=%llu",
            server->host,
            upstream_type_name(server->type),
            (unsigned long long)server->health.total_failures);
    }
}

void upstream_server_record_failure(upstream_server_t *server, const upstream_config_t *config) {
    if (server == NULL || config == NULL) {
        return;
    }

    if (server->stage.last_failure_class == UPSTREAM_FAILURE_CLASS_UNKNOWN) {
        server->health.last_failure_time = now_ms();
        server->health.total_queries++;
        return;
    }

    /* A slow answer over a working transport is evidence about the query,
     * not the server - the same lesson RFC 4697 draws for lame delegations:
     * zone-specific breakage must not poison server selection. One
     * pathological domain polled on a timer would otherwise flip a healthy
     * upstream unhealthy and starve unrelated queries. Keep the failure
     * bookkeeping, skip the health penalty. */
    report_server_failure(server);

    if (server->stage.last_failure_slow_response) {
        server->health.last_failure_time = now_ms();
        server->health.total_queries++;
        server->health.total_failures++;
        return;
    }

    int was_healthy = server->health.healthy;
    
    server->health.consecutive_failures++;
    server->health.last_failure_time = now_ms();
    server->health.total_queries++;
    server->health.total_failures++;
    
    if (server->health.consecutive_failures >= (uint32_t)config->max_failures_before_unhealthy) {
        server->health.healthy = 0;
    }

    if (was_healthy && !server->health.healthy) {
        if (report_enabled()) {
            char detail[48];
            (void)snprintf(detail, sizeof(detail), "consecutive_failures=%u", server->health.consecutive_failures);
            report_upstream(server->host, "unhealthy", failure_class_name(server->stage.last_failure_class), detail);
        }
        LOGF_WARN(
            "Upstream marked unhealthy: host=%s type=%s consecutive_failures=%u backoff_ms=%d",
            server->host,
            upstream_type_name(server->type),
            server->health.consecutive_failures,
            config->unhealthy_backoff_ms);
    }
}

proxy_status_t upstream_client_init(
    upstream_client_t *client,
    const char *urls[],
    int url_count,
    const upstream_config_t *config) {

    if (client == NULL || urls == NULL || url_count <= 0 || config == NULL) {
        return set_error(PROXY_ERR_INVALID_ARG,
                         "client=%p urls=%p url_count=%d config=%p",
                         (const void *)client, (const void *)urls,
                         url_count, (const void *)config);
    }

    if (url_count > UPSTREAM_MAX_SERVERS) {
        url_count = UPSTREAM_MAX_SERVERS;
    }

    memset(client, 0, sizeof(*client));
    client->config = *config;

    /* Set defaults for policy settings */
    if (client->config.max_failures_before_unhealthy <= 0) {
        client->config.max_failures_before_unhealthy = 3;
    }
    if (client->config.unhealthy_backoff_ms <= 0) {
        client->config.unhealthy_backoff_ms = 10000;  /* 10 seconds */
    }
    if (client->config.max_inflight_doh <= 0) {
        client->config.max_inflight_doh = 4;
    }
    if (client->config.max_inflight_dot <= 0) {
        client->config.max_inflight_dot = 1;
    }
    if (client->config.max_inflight_doq <= 0) {
        client->config.max_inflight_doq = 1;
    }
    if (client->config.iterative_bootstrap_enabled != 0) {
        client->config.iterative_bootstrap_enabled = 1;
    }

    /*
     * Parse all configured URLs up front so runtime resolution path only
     * handles transport work and health policy, not config validation.
     * upstream_parse_url is a predicate; bad URLs are silently dropped here
     * and surface as the "no valid URLs" error below if they were the only
     * ones in the list.
     */
    for (int i = 0; i < url_count; i++) {
        if (upstream_parse_url(urls[i], &client->servers[client->server_count]) == 0) {
            client->server_count++;
        }
    }

    if (client->server_count == 0) {
        return set_error(PROXY_ERR_CONFIG,
                         "no valid upstream URLs after parsing %d candidates",
                         url_count);
    }

    int mtx_rc = pthread_mutex_init(&client->stage1_cache_mutex, NULL);
    if (mtx_rc != 0) {
        return set_error(PROXY_ERR_RESOURCE,
                         "pthread_mutex_init stage1_cache_mutex failed (rc=%d)",
                         mtx_rc);
    }

    int transport_mtx_rc = pthread_mutex_init(&client->transport_mutex, NULL);
    if (transport_mtx_rc != 0) {
        pthread_mutex_destroy(&client->stage1_cache_mutex);
        return set_error(PROXY_ERR_RESOURCE,
                         "pthread_mutex_init transport_mutex failed (rc=%d)",
                         transport_mtx_rc);
    }

    /*
     * Lazily initialize DoH/DoT/DoQ clients so startup remains lightweight when a
     * protocol is configured but never selected on the active path.
     */
    client->doh_client = NULL;
    client->dot_client = NULL;
    client->doq_client = NULL;

    return PROXY_OK;
}

/* A signal handler may call upstream_client_request_reconnect; an atomic RMW
 * is only async-signal-safe when it does not fall back to a lock. */
_Static_assert(ATOMIC_INT_LOCK_FREE == 2,
               "reconnect_generation must be lock-free for signal-handler use");

void upstream_client_request_reconnect(upstream_client_t *client) {
    if (client == NULL) {
        return;
    }
    (void)__atomic_add_fetch(&client->reconnect_generation, 1u, __ATOMIC_RELEASE);
}

unsigned upstream_client_reconnect_generation(const upstream_client_t *client) {
    if (client == NULL) {
        return 0;
    }
    return __atomic_load_n(&client->reconnect_generation, __ATOMIC_ACQUIRE);
}

void upstream_client_report_started(const upstream_client_t *client) {
    if (client == NULL || !report_enabled()) {
        return;
    }
    for (int i = 0; i < client->server_count; i++) {
        const upstream_server_t *server = &client->servers[i];
        char detail[32];
        (void)snprintf(detail, sizeof(detail), "proto=%s", upstream_type_name(server->type));
        report_upstream(server->host, "started", NULL, detail);
    }
}

void upstream_client_apply_reconnect(upstream_client_t *client) {
    if (client == NULL) {
        return;
    }

    /* transport_mutex keeps a transport from being created half-way through
     * this; one created after it starts on fresh connections anyway. */
    pthread_mutex_lock(&client->transport_mutex);
#if UPSTREAM_DOH_ENABLED
    if (client->doh_client != NULL) {
        upstream_doh_client_request_reconnect(client->doh_client);
    }
#endif
#if UPSTREAM_DOT_ENABLED
    if (client->dot_client != NULL) {
        upstream_dot_client_request_reconnect(client->dot_client);
    }
#endif
    /* DoQ opens a fresh QUIC connection per query; nothing pooled to drop. */
    pthread_mutex_unlock(&client->transport_mutex);

    for (int i = 0; i < client->server_count; i++) {
        upstream_server_t *server = &client->servers[i];
        report_upstream(server->host, "redial", "reconnect_requested", NULL);
        /* The reset below puts an unhealthy server back into rotation, so
         * its next success would find nothing to recover from. */
        if (!server->health.healthy) {
            report_upstream(server->host, "recovered", "reconnect_requested", NULL);
            LOGF_INFO(
                "Upstream recovered: host=%s type=%s reason=reconnect_requested",
                server->host,
                upstream_type_name(server->type));
        }
        server->health.healthy = 1;
        server->health.consecutive_failures = 0;
        server->stage.transport_retry_suppress_until_ms = 0;
        server->stage.stage2_next_retry_ms = 0;
        __atomic_store_n(&server->stage.local_route_suppressed_until_ms, 0, __ATOMIC_RELAXED);
        /* Protocol pins are evidence about the path as much as the server;
         * 0 is re-clamped to the top usable tier on the next resolve. */
        server->stage.doh_forced_http_tier = 0;
        server->stage.doh_upgrade_failures = 0;
        server->stage.doh_h3_consecutive_failures = 0;
        server->stage.doh_upgrade_retry_after_ms = 0;
    }
}

void upstream_client_destroy(upstream_client_t *client) {
    if (client == NULL) {
        return;
    }
    
#if UPSTREAM_DOH_ENABLED
    if (client->doh_client != NULL) {
        upstream_doh_client_destroy(client->doh_client);
    }
#endif

#if UPSTREAM_DOT_ENABLED
    if (client->dot_client != NULL) {
        upstream_dot_client_destroy(client->dot_client);
    }
#endif

#if UPSTREAM_DOQ_ENABLED
    if (client->doq_client != NULL) {
        upstream_doq_client_destroy(client->doq_client);
    }
#endif
    
    pthread_mutex_destroy(&client->stage1_cache_mutex);
    pthread_mutex_destroy(&client->transport_mutex);
    memset(client, 0, sizeof(*client));
}

/*
 * Lazy transport construction is double-checked: the fast path is a plain
 * pointer read, and only the first callers serialize. Without the lock two
 * workers arriving together each built a client, one assignment won, and the
 * loser's connection pool leaked - invisible while UDP resolved one query at
 * a time, reachable the moment queries run in parallel.
 */
#if UPSTREAM_DOH_ENABLED
static int ensure_doh_client(upstream_client_t *client) {
    if (__atomic_load_n(&client->doh_client, __ATOMIC_ACQUIRE) != NULL) {
        return 0;
    }
    pthread_mutex_lock(&client->transport_mutex);
    int rc = 0;
    if (client->doh_client == NULL) {
        upstream_doh_client_t *created = NULL;
        rc = upstream_doh_client_init(&created, &client->config);
        if (rc == 0) {
            __atomic_store_n(&client->doh_client, created, __ATOMIC_RELEASE);
        }
    }
    pthread_mutex_unlock(&client->transport_mutex);
    return rc;
}
#endif

#if UPSTREAM_DOT_ENABLED
static int ensure_dot_client(upstream_client_t *client) {
    if (__atomic_load_n(&client->dot_client, __ATOMIC_ACQUIRE) != NULL) {
        return 0;
    }
    pthread_mutex_lock(&client->transport_mutex);
    int rc = 0;
    if (client->dot_client == NULL) {
        upstream_dot_client_t *created = NULL;
        rc = upstream_dot_client_init(&created, &client->config);
        if (rc == 0) {
            __atomic_store_n(&client->dot_client, created, __ATOMIC_RELEASE);
        }
    }
    pthread_mutex_unlock(&client->transport_mutex);
    return rc;
}
#endif

#if UPSTREAM_DOQ_ENABLED
static int ensure_doq_client(upstream_client_t *client) {
    if (__atomic_load_n(&client->doq_client, __ATOMIC_ACQUIRE) != NULL) {
        return 0;
    }
    pthread_mutex_lock(&client->transport_mutex);
    int rc = 0;
    if (client->doq_client == NULL) {
        upstream_doq_client_t *created = NULL;
        rc = upstream_doq_client_init(&created, &client->config);
        if (rc == 0) {
            __atomic_store_n(&client->doq_client, created, __ATOMIC_RELEASE);
        }
    }
    pthread_mutex_unlock(&client->transport_mutex);
    return rc;
}
#endif

static int resolve_with_server(
    upstream_client_t *client,
    upstream_server_t *server,
    int timeout_ms,
    int attempt_flags,
    const uint8_t *query,
    size_t query_len,
    uint8_t **response_out,
    size_t *response_len_out) {
    
    int result = -1;
    server->stage.last_failure_class = UPSTREAM_FAILURE_CLASS_UNKNOWN;
    
    /* Central protocol dispatch keeps upstream selection policy transport-agnostic. */
    switch (server->type) {
        case UPSTREAM_TYPE_DOH:
#if UPSTREAM_DOH_ENABLED
            if (ensure_doh_client(client) != 0) {
                return -1;
            }
            result = upstream_doh_resolve(
                client->doh_client,
                server,
                timeout_ms,
                attempt_flags,
                query, query_len,
                response_out, response_len_out);
            break;
#else
            return -1;
#endif
            
        case UPSTREAM_TYPE_DOT:
#if UPSTREAM_DOT_ENABLED
            if (ensure_dot_client(client) != 0) {
                return -1;
            }
            result = upstream_dot_resolve(
                client->dot_client,
                server,
                timeout_ms,
                attempt_flags,
                query, query_len,
                response_out, response_len_out);
            break;
#else
            return -1;
#endif

        case UPSTREAM_TYPE_DOQ:
#if UPSTREAM_DOQ_ENABLED
            if (ensure_doq_client(client) != 0) {
                return -1;
            }
            result = upstream_doq_resolve(
                client->doq_client,
                server,
                timeout_ms,
                attempt_flags,
                query,
                query_len,
                response_out,
                response_len_out);
            break;
#else
            return -1;
#endif
    }
    
    return result;
}

static int stage1_hydrate_timeout_ms(const upstream_client_t *client) {
    int hydrate_timeout_ms = client->config.timeout_ms / 4;
    if (hydrate_timeout_ms < 100) {
        hydrate_timeout_ms = 100;
    }
    if (hydrate_timeout_ms > 500) {
        hydrate_timeout_ms = 500;
    }
    return hydrate_timeout_ms;
}

static int normalize_timeout_ms(int timeout_ms) {
    if (timeout_ms <= 0) {
        return 1000;
    }
    return timeout_ms;
}

static int remaining_budget_ms(uint64_t deadline_ms, int fallback_timeout_ms) {
    if (deadline_ms == 0) {
        return normalize_timeout_ms(fallback_timeout_ms);
    }

    uint64_t now = now_ms();
    if (now >= deadline_ms) {
        return 0;
    }

    uint64_t remain = deadline_ms - now;
    if (remain > (uint64_t)INT32_MAX) {
        remain = (uint64_t)INT32_MAX;
    }
    return (int)remain;
}

static int effective_attempt_timeout_ms(uint64_t deadline_ms, int configured_timeout_ms) {
    int configured = normalize_timeout_ms(configured_timeout_ms);
    int remain = remaining_budget_ms(deadline_ms, configured);
    if (remain <= 0) {
        return 0;
    }
    if (remain < UPSTREAM_MIN_USEFUL_BUDGET_MS) {
        return 0;
    }
    return remain < configured ? remain : configured;
}

/* Deadline stage1 must respect so the fallback stages inherit a usable
 * budget. Never withholds more than half of what is left: with a nearly
 * expired deadline the reserve shrinks with it instead of starving stage1. */
static uint64_t stage1_deadline_ms(uint64_t deadline_ms) {
    if (deadline_ms == 0) {
        return 0;
    }
    uint64_t now = now_ms();
    if (deadline_ms <= now) {
        return deadline_ms;
    }
    uint64_t budget = deadline_ms - now;
    uint64_t reserve = UPSTREAM_STAGE_FALLBACK_RESERVE_MS;
    if (reserve > budget / 2) {
        reserve = budget / 2;
    }
    return deadline_ms - reserve;
}

static int stage2_query_timeout_ms(uint64_t deadline_ms, int configured_timeout_ms) {
    int remain = effective_attempt_timeout_ms(deadline_ms, configured_timeout_ms);
    if (remain <= 0) {
        return remain;
    }
    return remain < UPSTREAM_STAGE2_QUERY_TIMEOUT_MS ? remain : UPSTREAM_STAGE2_QUERY_TIMEOUT_MS;
}

static upstream_stage1_cache_result_t prepare_stage1_cache(upstream_client_t *client, upstream_server_t *server, int timeout_ms) {
    upstream_stage1_cache_result_t stage1_cache = upstream_bootstrap_stage1_prepare(client, server, timeout_ms);

    if (stage1_cache == UPSTREAM_STAGE1_CACHE_HIT) {
        client_counter_inc(&client->stage_metrics.stage1_cache_hits);
    } else if (stage1_cache == UPSTREAM_STAGE1_CACHE_REFRESHED) {
        client_counter_inc(&client->stage_metrics.stage1_cache_refreshes);
    } else {
        client_counter_inc(&client->stage_metrics.stage1_cache_misses);
    }
    return stage1_cache;
}

static void maybe_hydrate_stage1_cache(
    upstream_client_t *client,
    upstream_server_t *server,
    upstream_stage1_cache_result_t stage1_cache) {
    if (stage1_cache != UPSTREAM_STAGE1_CACHE_REFRESHED) {
        return;
    }
    if (upstream_bootstrap_stage1_hydrate(client, server, stage1_hydrate_timeout_ms(client)) == 0) {
        LOGF_DEBUG("Stage1 cache hydrated with DNS TTL: host=%s", server->host);
    }
}

static void note_stage1_failure(upstream_client_t *client, upstream_server_t *server) {
    pthread_mutex_lock(&client->stage1_cache_mutex);
    if (server->stage.has_stage1_cached_v4) {
        server->stage.stage1_cached_failures++;
        if (server->stage.stage1_cached_failures >= 2) {
            upstream_bootstrap_stage1_invalidate(server);
            client_counter_inc(&client->stage_metrics.stage1_cache_invalidations);
        }
    }
    pthread_mutex_unlock(&client->stage1_cache_mutex);
}

typedef enum {
    UPSTREAM_REASON_CLASS_NETWORK = 0,
    UPSTREAM_REASON_CLASS_DNS = 1,
    UPSTREAM_REASON_CLASS_TRANSPORT = 2,
    UPSTREAM_REASON_CLASS_COOLDOWN = 3,
    UPSTREAM_REASON_CLASS_OTHER = 4,
} upstream_reason_class_t;

static int reason_in_list(const char *reason, const char *const *list, size_t list_len) {
    if (reason == NULL || list == NULL) {
        return 0;
    }
    for (size_t i = 0; i < list_len; i++) {
        if (strcmp(reason, list[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

static upstream_reason_class_t classify_stage_reason(const char *reason) {
    static const char *const dns_reasons[] = {
        "dns_resolve_failed",
        "dns_rcode_nonzero",
        "invalid_dns_response",
        "invalid_question_section",
        "invalid_answer_section",
        "invalid_rdata_length",
        "no_a_answer",
        "txid_mismatch",
        "invalid_hostname",
    };
    static const char *const network_reasons[] = {
        "invalid_resolver_ip",
        "socket_create_failed",
        "sendto_failed",
        "poll_timeout",
        "poll_failed",
        "poll_revents_error",
        "recv_short_or_failed",
        "iterative_resolve_failed",
        "timeout",
    };
    static const char *const transport_reasons[] = {
        "transport_connect_failed",
        "transport_io_failed",
        "transport_failed",
        "transport_retry_failed",
        "tls_handshake_failed",
        "protocol_exchange_failed",
        "upstream_http_status",
    };

    if (reason == NULL) {
        return UPSTREAM_REASON_CLASS_OTHER;
    }
    if (strcmp(reason, "cooldown") == 0) {
        return UPSTREAM_REASON_CLASS_COOLDOWN;
    }
    if (reason_in_list(reason, dns_reasons, sizeof(dns_reasons) / sizeof(dns_reasons[0]))) {
        return UPSTREAM_REASON_CLASS_DNS;
    }
    if (reason_in_list(reason, network_reasons, sizeof(network_reasons) / sizeof(network_reasons[0]))) {
        return UPSTREAM_REASON_CLASS_NETWORK;
    }
    if (reason_in_list(reason, transport_reasons, sizeof(transport_reasons) / sizeof(transport_reasons[0]))) {
        return UPSTREAM_REASON_CLASS_TRANSPORT;
    }
    return UPSTREAM_REASON_CLASS_OTHER;
}

static void note_stage_reason(upstream_client_t *client, int stage, const char *reason) {
    if (client == NULL || reason == NULL) {
        return;
    }

    upstream_reason_class_t reason_class = classify_stage_reason(reason);
    if (stage == 2) {
        switch (reason_class) {
            case UPSTREAM_REASON_CLASS_NETWORK:
                client_counter_inc(&client->stage_metrics.stage2_reason_network);
                break;
            case UPSTREAM_REASON_CLASS_DNS:
                client_counter_inc(&client->stage_metrics.stage2_reason_dns);
                break;
            case UPSTREAM_REASON_CLASS_TRANSPORT:
                client_counter_inc(&client->stage_metrics.stage2_reason_transport);
                break;
            case UPSTREAM_REASON_CLASS_COOLDOWN:
                client_counter_inc(&client->stage_metrics.stage2_reason_cooldown);
                break;
            case UPSTREAM_REASON_CLASS_OTHER:
            default:
                client_counter_inc(&client->stage_metrics.stage2_reason_other);
                break;
        }
    } else {
        switch (reason_class) {
            case UPSTREAM_REASON_CLASS_NETWORK:
                client_counter_inc(&client->stage_metrics.stage3_reason_network);
                break;
            case UPSTREAM_REASON_CLASS_DNS:
                client_counter_inc(&client->stage_metrics.stage3_reason_dns);
                break;
            case UPSTREAM_REASON_CLASS_TRANSPORT:
                client_counter_inc(&client->stage_metrics.stage3_reason_transport);
                break;
            case UPSTREAM_REASON_CLASS_COOLDOWN:
                client_counter_inc(&client->stage_metrics.stage3_reason_cooldown);
                break;
            case UPSTREAM_REASON_CLASS_OTHER:
            default:
                client_counter_inc(&client->stage_metrics.stage3_reason_other);
                break;
        }
    }
}

static void format_ipv4(uint32_t addr_v4_be, char *out, size_t out_len) {
    if (out == NULL || out_len == 0) {
        return;
    }
    struct in_addr addr;
    addr.s_addr = addr_v4_be;
    if (inet_ntop(AF_INET, &addr, out, (socklen_t)out_len) == NULL) {
        out[0] = '\0';
    }
}

static uint64_t stage_cooldown_remaining_ms(const upstream_server_t *server, int stage_id) {
    if (server == NULL) {
        return 0;
    }
    uint64_t now = now_ms();
    if (stage_id == 2) {
        if (server->stage.stage2_next_retry_ms > now) {
            return server->stage.stage2_next_retry_ms - now;
        }
        return 0;
    }
    if (stage_id == 3) {
        if (server->stage.iterative_last_attempt_ms == 0 || now <= server->stage.iterative_last_attempt_ms) {
            return 0;
        }
        uint64_t elapsed = now - server->stage.iterative_last_attempt_ms;
        if (elapsed >= UPSTREAM_STAGE3_RETRY_COOLDOWN_MS) {
            return 0;
        }
        return UPSTREAM_STAGE3_RETRY_COOLDOWN_MS - elapsed;
    }
    return 0;
}

static void log_stage_event_impl(
    const char *caller_func,
    const upstream_server_t *server,
    int stage_id,
    const char *stage,
    const char *action,
    const char *reason,
    const char *detail,
    int timeout_ms) {
    uint64_t cooldown_ms = stage_cooldown_remaining_ms(server, stage_id);
    char ip_text[INET_ADDRSTRLEN];
    ip_text[0] = '\0';
    if (server->stage.has_bootstrap_v4) {
        format_ipv4(server->stage.bootstrap_addr_v4_be, ip_text, sizeof(ip_text));
    }

    logger_logf(
        caller_func,
        "WARN",
        "Upstream stage event: host=%s type=%s stage=%s action=%s reason=%s detail=%s timeout_ms=%d cooldown_ms=%llu override_ip=%s",
        server->host,
        upstream_type_name(server->type),
        stage,
        action,
        reason != NULL ? reason : "none",
        detail != NULL ? detail : "none",
        timeout_ms,
        (unsigned long long)cooldown_ms,
        ip_text[0] != '\0' ? ip_text : "none");
}

#define LOG_STAGE_EVENT(server, stage_id, stage, action, reason, detail, timeout_ms) \
    log_stage_event_impl(__func__, server, stage_id, stage, action, reason, detail, timeout_ms)

static int consume_retry_budget(int *budget, const upstream_server_t *server, const char *phase) {
    if (budget == NULL || server == NULL || phase == NULL) {
        return -1;
    }
    if (*budget <= 0) {
        LOGF_WARN("Upstream retry budget exhausted: host=%s phase=%s", server->host, phase);
        return -1;
    }
    (*budget)--;
    return 0;
}

static int should_try_stage3_after_stage2_failure(const char *stage2_reason) {
    upstream_reason_class_t reason_class = classify_stage_reason(stage2_reason);
    return reason_class == UPSTREAM_REASON_CLASS_DNS || reason_class == UPSTREAM_REASON_CLASS_NETWORK;
}

static int local_route_suppressed(const upstream_server_t *server) {
    uint64_t until = __atomic_load_n(&server->stage.local_route_suppressed_until_ms, __ATOMIC_RELAXED);
    return until != 0 && now_ms() < until;
}

static void suppress_local_route(upstream_server_t *server) {
    uint64_t now = now_ms();
    uint64_t prev = __atomic_exchange_n(
        &server->stage.local_route_suppressed_until_ms,
        now + UPSTREAM_LOCAL_ROUTE_SUPPRESS_MS,
        __ATOMIC_RELAXED);
    if (prev <= now) {
        LOGF_WARN(
            "System resolver failed for upstream, using bootstrap address: host=%s type=%s for_ms=%d",
            server->host,
            upstream_type_name(server->type),
            UPSTREAM_LOCAL_ROUTE_SUPPRESS_MS);
    }
}

static int resolve_server_with_fallback(
    upstream_client_t *client,
    upstream_server_t *server,
    const uint8_t *query,
    size_t query_len,
    uint8_t **response_out,
    size_t *response_len_out,
    int *retry_budget,
    int unhealthy_probe,
    uint64_t deadline_ms) {
    uint8_t *response = NULL;
    size_t response_len = 0;
    /* Stage1 runs against a shortened deadline so a local resolver that hangs
     * cannot consume the budget the bootstrap stages need to route around it. */
    int timeout_ms = effective_attempt_timeout_ms(stage1_deadline_ms(deadline_ms), client->config.timeout_ms);
    int stage1_attempted = 0;
    int skip_local_route = local_route_suppressed(server);

    if (skip_local_route) {
        /* Announced once, when the suppression starts; every query in the
         * window taking this path is the expected case, not news. */
        LOGF_DEBUG("Upstream stage1 skipped, system resolver suppressed: host=%s", server->host);
    } else if (timeout_ms <= 0) {
        LOG_STAGE_EVENT(server, 1, "stage1", "skipped", "budget_exhausted", "insufficient_remaining_budget", 0);
        server->stage.last_failure_class = UPSTREAM_FAILURE_CLASS_TIMEOUT;
        /* Nothing was asked of this server, so the failure carries no
         * evidence about it; the bootstrap ladder below still gets its turn. */
        server->stage.last_failure_slow_response = 1;
    } else {
        /* The system lookup gets half the stage1 budget; the request that
         * follows needs the rest, and its own time is measured from here. */
        upstream_stage1_cache_result_t stage1_cache = prepare_stage1_cache(client, server, timeout_ms / 2);
        timeout_ms = effective_attempt_timeout_ms(stage1_deadline_ms(deadline_ms), client->config.timeout_ms);

        if (unhealthy_probe) {
            LOGF_DEBUG("Upstream connect retry unhealthy: host=%s type=%s", server->host, upstream_type_name(server->type));
        } else {
            LOGF_DEBUG("Upstream connect stage1 local resolver: host=%s type=%s", server->host, upstream_type_name(server->type));
        }

        stage1_attempted = 1;
        if (timeout_ms > 0 &&
            consume_retry_budget(retry_budget, server, "stage1") == 0 &&
            resolve_with_server(client, server, timeout_ms, UPSTREAM_ATTEMPT_NONE, query, query_len, &response, &response_len) == 0) {
            maybe_hydrate_stage1_cache(client, server, stage1_cache);
            upstream_server_record_success(server);
            *response_out = response;
            *response_len_out = response_len;
            return 0;
        }

        if (unhealthy_probe) {
            LOGF_WARN("Upstream unhealthy retry failed: host=%s type=%s", server->host, upstream_type_name(server->type));
        } else {
            LOGF_WARN("Upstream failed: host=%s type=%s", server->host, upstream_type_name(server->type));
        }

        note_stage1_failure(client, server);
    }

    timeout_ms = stage2_query_timeout_ms(deadline_ms, client->config.timeout_ms);
    if (timeout_ms <= 0) {
        LOG_STAGE_EVENT(server, 2, "stage2", "skipped", "budget_exhausted", "insufficient_remaining_budget", 0);
        server->stage.last_failure_class = UPSTREAM_FAILURE_CLASS_TIMEOUT;
        if (stage1_attempted) {
            /* Stage1 overran and left nothing for stage2. If an address is
             * already known, the next query should start there rather than
             * repeat the stage1 that ate this one. */
            if (server->stage.has_bootstrap_v4) {
                suppress_local_route(server);
            }
            upstream_server_record_failure(server, &client->config);
        }
        return -1;
    }

    if (!skip_local_route) {
        LOG_STAGE_EVENT(server, 2, "stage2", "enter", "stage1_failed", NULL, timeout_ms);
    }
    client_counter_inc(&client->stage_metrics.stage2_attempts);
    const char *stage2_reason = NULL;
    if (upstream_bootstrap_try_stage2(client, server, timeout_ms, &stage2_reason) == 0) {
        client_counter_inc(&client->stage_metrics.stage2_successes);
        if (stage1_attempted) {
            suppress_local_route(server);
        }
        timeout_ms = effective_attempt_timeout_ms(deadline_ms, client->config.timeout_ms);
        if (consume_retry_budget(retry_budget, server, "stage2") == 0 &&
            timeout_ms > 0 &&
            resolve_with_server(client, server, timeout_ms, UPSTREAM_ATTEMPT_SKIP_LOCAL_ROUTE, query, query_len, &response, &response_len) == 0) {
            upstream_server_record_success(server);
            *response_out = response;
            *response_len_out = response_len;
            return 0;
        }
        client_counter_inc(&client->stage_metrics.stage2_failures);
        note_stage_reason(client, 2, "transport_retry_failed");
        LOG_STAGE_EVENT(
            server,
            2,
            "stage2",
            "retry_failed",
            "transport_retry_failed",
            stage2_reason,
            timeout_ms);
        LOG_STAGE_EVENT(
            server,
            3,
            "stage3",
            "skipped",
            "stage2_resolved_transport_failed",
            stage2_reason,
            timeout_ms);
        upstream_server_record_failure(server, &client->config);
        return -1;
    } else {
        client_counter_inc(&client->stage_metrics.stage2_failures);
        if (stage2_reason != NULL && strcmp(stage2_reason, "cooldown") == 0) {
            client_counter_inc(&client->stage_metrics.stage2_cooldowns);
        }
        note_stage_reason(client, 2, stage2_reason);
        LOG_STAGE_EVENT(server, 2, "stage2", "failed", stage2_reason, NULL, timeout_ms);
    }

    if (client->config.iterative_bootstrap_enabled && should_try_stage3_after_stage2_failure(stage2_reason)) {
        timeout_ms = effective_attempt_timeout_ms(deadline_ms, client->config.timeout_ms);
        if (timeout_ms <= 0) {
            LOG_STAGE_EVENT(server, 3, "stage3", "skipped", "budget_exhausted", "insufficient_remaining_budget", 0);
            server->stage.last_failure_class = UPSTREAM_FAILURE_CLASS_TIMEOUT;
            upstream_server_record_failure(server, &client->config);
            return -1;
        }

        LOG_STAGE_EVENT(server, 3, "stage3", "enter", "stage2_failed", stage2_reason, timeout_ms);
        client_counter_inc(&client->stage_metrics.stage3_attempts);

        const char *stage3_reason = NULL;
        if (upstream_bootstrap_try_stage3(server, timeout_ms, &stage3_reason) == 0) {
            client_counter_inc(&client->stage_metrics.stage3_successes);
            LOGF_INFO("Upstream stage3 iterative bootstrap resolved host=%s", server->host);
            timeout_ms = effective_attempt_timeout_ms(deadline_ms, client->config.timeout_ms);
            if (consume_retry_budget(retry_budget, server, "stage3") == 0 &&
                timeout_ms > 0 &&
                resolve_with_server(client, server, timeout_ms, UPSTREAM_ATTEMPT_SKIP_LOCAL_ROUTE, query, query_len, &response, &response_len) == 0) {
                upstream_server_record_success(server);
                *response_out = response;
                *response_len_out = response_len;
                return 0;
            }
            client_counter_inc(&client->stage_metrics.stage3_failures);
            note_stage_reason(client, 3, "transport_retry_failed");
            LOG_STAGE_EVENT(
                server,
                3,
                "stage3",
                "retry_failed",
                "transport_retry_failed",
                stage3_reason,
                timeout_ms);
        } else {
            client_counter_inc(&client->stage_metrics.stage3_failures);
            if (stage3_reason != NULL && strcmp(stage3_reason, "cooldown") == 0) {
                client_counter_inc(&client->stage_metrics.stage3_cooldowns);
            }
            note_stage_reason(client, 3, stage3_reason);
            LOG_STAGE_EVENT(server, 3, "stage3", "failed", stage3_reason, NULL, timeout_ms);
        }
    } else if (client->config.iterative_bootstrap_enabled) {
        timeout_ms = effective_attempt_timeout_ms(deadline_ms, client->config.timeout_ms);
        LOG_STAGE_EVENT(
            server,
            3,
            "stage3",
            "skipped",
            "non_lookup_stage2_failure",
            stage2_reason,
            timeout_ms);
    }

    upstream_server_record_failure(server, &client->config);
    return -1;
}

int upstream_resolve_on_server(
    upstream_client_t *client,
    int server_index,
    const uint8_t *query,
    size_t query_len,
    uint8_t **response_out,
    size_t *response_len_out) {
    int timeout_ms = normalize_timeout_ms(client != NULL ? client->config.timeout_ms : 0);
    uint64_t deadline_ms = now_ms() + (uint64_t)timeout_ms;
    return upstream_resolve_on_server_with_deadline(
        client,
        server_index,
        query,
        query_len,
        deadline_ms,
        response_out,
        response_len_out);
}

int upstream_resolve_on_server_with_deadline(
    upstream_client_t *client,
    int server_index,
    const uint8_t *query,
    size_t query_len,
    uint64_t deadline_ms,
    uint8_t **response_out,
    size_t *response_len_out) {
    if (client == NULL || query == NULL || query_len == 0 ||
        response_out == NULL || response_len_out == NULL ||
        server_index < 0 || server_index >= client->server_count) {
        return -1;
    }

    *response_out = NULL;
    *response_len_out = 0;

    upstream_server_t *server = &client->servers[server_index];
    int retry_budget = UPSTREAM_MAX_STAGE_ATTEMPTS_PER_QUERY;

    if (!upstream_server_should_skip(server, &client->config)) {
        if (resolve_server_with_fallback(
                client,
                server,
                query,
                query_len,
                response_out,
                response_len_out,
                &retry_budget,
                0,
                deadline_ms)
            == 0) {
            return 0;
        }
    }

    if (!server->health.healthy) {
        if (resolve_server_with_fallback(
                client,
                server,
                query,
                query_len,
                response_out,
                response_len_out,
                &retry_budget,
                1,
                deadline_ms)
            == 0) {
            return 0;
        }
    }

    return -1;
}

int upstream_client_set_bootstrap_ipv4(upstream_client_t *client, const char *host, uint32_t addr_v4_be) {
    if (client == NULL || host == NULL || *host == '\0') {
        return 0;
    }

    int applied = 0;
    for (int i = 0; i < client->server_count; i++) {
        upstream_server_t *server = &client->servers[i];
        if (strcasecmp(server->host, host) == 0) {
            server->stage.bootstrap_addr_v4_be = addr_v4_be;
            server->stage.has_bootstrap_v4 = 1;
            applied++;
        }
    }

    return applied;
}

int upstream_get_runtime_stats(upstream_client_t *client, upstream_runtime_stats_t *stats_out) {
    if (stats_out == NULL) {
        return -1;
    }

    memset(stats_out, 0, sizeof(*stats_out));
    if (client == NULL) {
        return -1;
    }

    stats_out->stage1_cache_hits = __atomic_load_n(&client->stage_metrics.stage1_cache_hits, __ATOMIC_RELAXED);
    stats_out->stage1_cache_misses = __atomic_load_n(&client->stage_metrics.stage1_cache_misses, __ATOMIC_RELAXED);
    stats_out->stage1_cache_refreshes = __atomic_load_n(&client->stage_metrics.stage1_cache_refreshes, __ATOMIC_RELAXED);
    stats_out->stage1_cache_invalidations = __atomic_load_n(&client->stage_metrics.stage1_cache_invalidations, __ATOMIC_RELAXED);
    stats_out->stage2_attempts = __atomic_load_n(&client->stage_metrics.stage2_attempts, __ATOMIC_RELAXED);
    stats_out->stage2_successes = __atomic_load_n(&client->stage_metrics.stage2_successes, __ATOMIC_RELAXED);
    stats_out->stage2_failures = __atomic_load_n(&client->stage_metrics.stage2_failures, __ATOMIC_RELAXED);
    stats_out->stage2_cooldowns = __atomic_load_n(&client->stage_metrics.stage2_cooldowns, __ATOMIC_RELAXED);
    stats_out->stage3_attempts = __atomic_load_n(&client->stage_metrics.stage3_attempts, __ATOMIC_RELAXED);
    stats_out->stage3_successes = __atomic_load_n(&client->stage_metrics.stage3_successes, __ATOMIC_RELAXED);
    stats_out->stage3_failures = __atomic_load_n(&client->stage_metrics.stage3_failures, __ATOMIC_RELAXED);
    stats_out->stage3_cooldowns = __atomic_load_n(&client->stage_metrics.stage3_cooldowns, __ATOMIC_RELAXED);
    stats_out->stage2_reason_network = __atomic_load_n(&client->stage_metrics.stage2_reason_network, __ATOMIC_RELAXED);
    stats_out->stage2_reason_dns = __atomic_load_n(&client->stage_metrics.stage2_reason_dns, __ATOMIC_RELAXED);
    stats_out->stage2_reason_transport = __atomic_load_n(&client->stage_metrics.stage2_reason_transport, __ATOMIC_RELAXED);
    stats_out->stage2_reason_cooldown = __atomic_load_n(&client->stage_metrics.stage2_reason_cooldown, __ATOMIC_RELAXED);
    stats_out->stage2_reason_other = __atomic_load_n(&client->stage_metrics.stage2_reason_other, __ATOMIC_RELAXED);
    stats_out->stage3_reason_network = __atomic_load_n(&client->stage_metrics.stage3_reason_network, __ATOMIC_RELAXED);
    stats_out->stage3_reason_dns = __atomic_load_n(&client->stage_metrics.stage3_reason_dns, __ATOMIC_RELAXED);
    stats_out->stage3_reason_transport = __atomic_load_n(&client->stage_metrics.stage3_reason_transport, __ATOMIC_RELAXED);
    stats_out->stage3_reason_cooldown = __atomic_load_n(&client->stage_metrics.stage3_reason_cooldown, __ATOMIC_RELAXED);
    stats_out->stage3_reason_other = __atomic_load_n(&client->stage_metrics.stage3_reason_other, __ATOMIC_RELAXED);

#if UPSTREAM_DOH_ENABLED
    if (client->doh_client != NULL) {
        (void)upstream_doh_client_get_pool_stats(
            client->doh_client,
            &stats_out->doh_pool_capacity,
            &stats_out->doh_pool_in_use,
            &stats_out->doh_http3_responses_total,
            &stats_out->doh_http2_responses_total,
            &stats_out->doh_http1_responses_total,
            &stats_out->doh_http_other_responses_total,
            &stats_out->doh_pool_wait_timeouts_total);
        stats_out->doh_connection_recycles_total =
            upstream_doh_client_connection_recycles_total(client->doh_client);
    }

    for (int i = 0; i < client->server_count; i++) {
        const upstream_server_t *server = &client->servers[i];
        if (server->type != UPSTREAM_TYPE_DOH) {
            continue;
        }
        stats_out->doh_downgrade_h3_to_h2_total +=
            __atomic_load_n(&server->stage.doh_downgrade_h3_to_h2_total, __ATOMIC_RELAXED);
        stats_out->doh_downgrade_h3_to_h1_total +=
            __atomic_load_n(&server->stage.doh_downgrade_h3_to_h1_total, __ATOMIC_RELAXED);
        stats_out->doh_downgrade_h2_to_h1_total +=
            __atomic_load_n(&server->stage.doh_downgrade_h2_to_h1_total, __ATOMIC_RELAXED);
        stats_out->doh_upgrade_probe_attempt_total +=
            __atomic_load_n(&server->stage.doh_upgrade_probe_attempt_total, __ATOMIC_RELAXED);
        stats_out->doh_upgrade_probe_success_total +=
            __atomic_load_n(&server->stage.doh_upgrade_probe_success_total, __ATOMIC_RELAXED);
        stats_out->doh_upgrade_probe_failure_total +=
            __atomic_load_n(&server->stage.doh_upgrade_probe_failure_total, __ATOMIC_RELAXED);
    }
#endif

#if UPSTREAM_DOT_ENABLED
    if (client->dot_client != NULL) {
        (void)upstream_dot_client_get_pool_stats(
            client->dot_client,
            &stats_out->dot_pool_capacity,
            &stats_out->dot_pool_in_use,
            &stats_out->dot_connections_alive);
    }
#endif

#if UPSTREAM_DOQ_ENABLED
    if (client->doq_client != NULL) {
        (void)upstream_doq_client_get_pool_stats(
            client->doq_client,
            &stats_out->doq_pool_capacity,
            &stats_out->doq_pool_in_use,
            &stats_out->doq_connections_alive);
    }
#endif

    return 0;
}

int upstream_is_ready(const upstream_client_t *client) {
    if (client == NULL || client->server_count <= 0) {
        return 0;
    }

    for (int i = 0; i < client->server_count; i++) {
        const upstream_server_t *server = &client->servers[i];
        if (server->health.last_success_time != 0) {
            return 1;
        }
        if (server->stage.has_stage1_cached_v4 || server->stage.has_bootstrap_v4) {
            return 1;
        }
    }

    return 0;
}
