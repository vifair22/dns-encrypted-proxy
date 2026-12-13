#ifndef UPSTREAM_H
#define UPSTREAM_H

#include <stddef.h>
#include <stdint.h>
#include <pthread.h>

#include "errors.h"

#define UPSTREAM_MAX_SERVERS 8
#define UPSTREAM_MAX_URL_LEN 512
#define UPSTREAM_MAX_BOOTSTRAP_RESOLVERS 8

/*
 * Upstream server types
 */
typedef enum {
    UPSTREAM_TYPE_DOH,  /* DNS-over-HTTPS (https://) */
    UPSTREAM_TYPE_DOT,  /* DNS-over-TLS (tls://) */
    UPSTREAM_TYPE_DOQ   /* DNS-over-QUIC (quic://) */
} upstream_type_t;

static inline const char *upstream_type_name(upstream_type_t type) {
    switch (type) {
        case UPSTREAM_TYPE_DOH:
            return "doh";
        case UPSTREAM_TYPE_DOT:
            return "dot";
        case UPSTREAM_TYPE_DOQ:
            return "doq";
        default:
            return "unknown";
    }
}

/*
 * Health status for a single upstream server
 */
typedef struct {
    int healthy;                    /* 1 = healthy, 0 = unhealthy */
    uint32_t consecutive_failures;  /* Count of consecutive failures */
    uint64_t last_failure_time;     /* Unix timestamp of last failure */
    uint64_t last_success_time;     /* Unix timestamp of last success */
    uint64_t total_queries;         /* Total queries sent to this server */
    uint64_t total_failures;        /* Total failures for this server */
} upstream_health_t;

typedef enum {
    UPSTREAM_FAILURE_CLASS_UNKNOWN = 0,
    UPSTREAM_FAILURE_CLASS_DNS = 1,
    UPSTREAM_FAILURE_CLASS_NETWORK = 2,
    UPSTREAM_FAILURE_CLASS_TRANSPORT = 3,
    UPSTREAM_FAILURE_CLASS_TIMEOUT = 4,
    UPSTREAM_FAILURE_CLASS_TLS = 5,
    UPSTREAM_FAILURE_CLASS_COUNT = 6
} upstream_failure_class_t;

#define DOH_HTTP_TIER_COUNT 3

/* Per-attempt hints a transport honours when the caller already knows
 * something about this query that the transport cannot see for itself. */
#define UPSTREAM_ATTEMPT_NONE 0
/* Skip the libc-resolved route: the caller just watched it fail for this
 * query and has since obtained an address out of band. */
#define UPSTREAM_ATTEMPT_SKIP_LOCAL_ROUTE (1 << 0)

typedef struct {
    uint32_t bootstrap_addr_v4_be;
    uint64_t bootstrap_expires_at_ms;
    int has_bootstrap_v4;

    uint64_t stage2_next_retry_ms;

    /* Until this time, queries skip the system resolver route and go straight
     * to the bootstrap address. Set when stage1 failed and stage2 found an
     * address anyway: the system resolver, not the upstream, is what broke,
     * and when it forwards back to this proxy every query would otherwise
     * spend its stage1 budget waiting on itself. */
    uint64_t local_route_suppressed_until_ms;

    uint32_t stage1_cached_addr_v4_be;
    uint64_t stage1_cache_expires_at_ms;
    int has_stage1_cached_v4;
    uint32_t stage1_cached_failures;
    /* Set while one thread is inside the blocking system lookup for this
     * host so the others use the last known address instead of queueing. */
    int stage1_lookup_in_flight;

    uint64_t iterative_last_attempt_ms;

    int last_failure_class;
    /* Set when the last resolve failed as a "slow response": the request
     * reached the upstream over a working transport but the answer did not
     * arrive within budget (or no attempt could run at all). Such failures
     * are evidence about the query, not the server, and are excluded from
     * health accounting. */
    int last_failure_slow_response;
    uint64_t transport_retry_suppress_until_ms;

    uint8_t doh_forced_http_tier;
    uint8_t doh_upgrade_failures;
    uint8_t doh_h3_consecutive_failures;
    uint64_t doh_upgrade_retry_after_ms;

    uint64_t doh_downgrade_h3_to_h2_total;
    uint64_t doh_downgrade_h3_to_h1_total;
    uint64_t doh_downgrade_h2_to_h1_total;
    uint64_t doh_upgrade_probe_attempt_total;
    uint64_t doh_upgrade_probe_success_total;
    uint64_t doh_upgrade_probe_failure_total;

    /* Full-remaining-budget retries issued after a timed-out attempt whose
     * request had reached the upstream (slow answer, not broken transport).
     * Updated atomically. */
    uint64_t doh_slow_retry_attempt_total;
    uint64_t doh_slow_retry_success_total;

    /* Per-tier per-class attempt failure counts. Indexed [tier][class] using
     * doh_http_tier_t and upstream_failure_class_t. Updated atomically. */
    uint64_t doh_attempt_failures_total[DOH_HTTP_TIER_COUNT][UPSTREAM_FAILURE_CLASS_COUNT];
} upstream_stage_state_t;

typedef struct {
    uint64_t stage1_cache_hits;
    uint64_t stage1_cache_misses;
    uint64_t stage1_cache_refreshes;
    uint64_t stage1_cache_invalidations;

    uint64_t stage2_attempts;
    uint64_t stage2_successes;
    uint64_t stage2_failures;
    uint64_t stage2_cooldowns;

    uint64_t stage3_attempts;
    uint64_t stage3_successes;
    uint64_t stage3_failures;
    uint64_t stage3_cooldowns;

    uint64_t stage2_reason_network;
    uint64_t stage2_reason_dns;
    uint64_t stage2_reason_transport;
    uint64_t stage2_reason_cooldown;
    uint64_t stage2_reason_other;

    uint64_t stage3_reason_network;
    uint64_t stage3_reason_dns;
    uint64_t stage3_reason_transport;
    uint64_t stage3_reason_cooldown;
    uint64_t stage3_reason_other;
} upstream_stage_metrics_t;

/*
 * Configuration for a single upstream server
 */
typedef struct {
    upstream_type_t type;
    char url[UPSTREAM_MAX_URL_LEN];  /* Full URL for DoH, or host:port for DoT */
    char host[256];                   /* Parsed hostname */
    int port;                         /* Parsed port (853 default for DoT) */
    upstream_stage_state_t stage;
    upstream_health_t health;
} upstream_server_t;

/*
 * Upstream client configuration
 */
typedef struct {
    int timeout_ms;                  /* Per-query timeout */
    int pool_size;                   /* Connection pool size per protocol */
    int max_inflight_doh;            /* Per-member inflight limit for DoH */
    int max_inflight_dot;            /* Per-member inflight limit for DoT */
    int max_inflight_doq;            /* Per-member inflight limit for DoQ */
    int max_failures_before_unhealthy;  /* Mark unhealthy after N consecutive failures */
    int unhealthy_backoff_ms;        /* Wait time before retrying unhealthy server */
    int iterative_bootstrap_enabled; /* Placeholder for future iterative bootstrap resolver */
} upstream_config_t;

/*
 * Forward declarations for protocol-specific clients
 */
typedef struct upstream_doh_client upstream_doh_client_t;
typedef struct upstream_dot_client upstream_dot_client_t;
typedef struct upstream_doq_client upstream_doq_client_t;

/*
 * Main upstream client - manages all upstream servers
 */
typedef struct {
    upstream_server_t servers[UPSTREAM_MAX_SERVERS];
    int server_count;
    
    upstream_config_t config;
    
    /* Protocol-specific clients (lazily initialized) */
    upstream_doh_client_t *doh_client;
    upstream_dot_client_t *dot_client;
    upstream_doq_client_t *doq_client;
    
    pthread_mutex_t stage1_cache_mutex;
    /* Guards the lazy creation of the per-protocol transport clients. Two
     * workers reaching an unused transport at the same moment would each
     * build one and one of them would be dropped on the floor. */
    pthread_mutex_t transport_mutex;

    int bootstrap_resolver_count;
    char bootstrap_resolvers[UPSTREAM_MAX_BOOTSTRAP_RESOLVERS][64];

    upstream_stage_metrics_t stage_metrics;

    /* Bumped by upstream_client_request_reconnect (possibly from a signal
     * handler); the dispatch allocator thread notices the change and runs
     * upstream_client_apply_reconnect. Accessed only through __atomic. */
    unsigned reconnect_generation;
} upstream_client_t;

typedef struct {
    int doh_pool_capacity;
    int doh_pool_in_use;
    uint64_t doh_http3_responses_total;
    uint64_t doh_http2_responses_total;
    uint64_t doh_http1_responses_total;
    uint64_t doh_http_other_responses_total;
    /* Attempts abandoned because no pool handle came free inside the query's
     * own deadline: local congestion, not an upstream fault. */
    uint64_t doh_pool_wait_timeouts_total;
    /* Pool handles replaced after a request on their connection went
     * unanswered, so the next query dials fresh instead of queueing on a
     * connection that may be dead. */
    uint64_t doh_connection_recycles_total;
    uint64_t doh_downgrade_h3_to_h2_total;
    uint64_t doh_downgrade_h3_to_h1_total;
    uint64_t doh_downgrade_h2_to_h1_total;
    uint64_t doh_upgrade_probe_attempt_total;
    uint64_t doh_upgrade_probe_success_total;
    uint64_t doh_upgrade_probe_failure_total;

    int dot_pool_capacity;
    int dot_pool_in_use;
    int dot_connections_alive;

    int doq_pool_capacity;
    int doq_pool_in_use;
    int doq_connections_alive;

    uint64_t stage1_cache_hits;
    uint64_t stage1_cache_misses;
    uint64_t stage1_cache_refreshes;
    uint64_t stage1_cache_invalidations;

    uint64_t stage2_attempts;
    uint64_t stage2_successes;
    uint64_t stage2_failures;
    uint64_t stage2_cooldowns;

    uint64_t stage3_attempts;
    uint64_t stage3_successes;
    uint64_t stage3_failures;
    uint64_t stage3_cooldowns;

    uint64_t stage2_reason_network;
    uint64_t stage2_reason_dns;
    uint64_t stage2_reason_transport;
    uint64_t stage2_reason_cooldown;
    uint64_t stage2_reason_other;

    uint64_t stage3_reason_network;
    uint64_t stage3_reason_dns;
    uint64_t stage3_reason_transport;
    uint64_t stage3_reason_cooldown;
    uint64_t stage3_reason_other;
} upstream_runtime_stats_t;

/*
 * Initialize upstream client with parsed server list
 * 
 * @param client      Client to initialize
 * @param urls        Array of URL strings (https://, tls://, quic://)
 * @param url_count   Number of URLs
 * @param config      Client configuration
 * @return 0 on success, -1 on error
 */
proxy_status_t upstream_client_init(
    upstream_client_t *client,
    const char *urls[],
    int url_count,
    const upstream_config_t *config);

/*
 * Destroy upstream client and free resources
 */
void upstream_client_destroy(upstream_client_t *client);

int upstream_resolve_on_server(
    upstream_client_t *client,
    int server_index,
    const uint8_t *query,
    size_t query_len,
    uint8_t **response_out,
    size_t *response_len_out);
int upstream_resolve_on_server_with_deadline(
    upstream_client_t *client,
    int server_index,
    const uint8_t *query,
    size_t query_len,
    uint64_t deadline_ms,
    uint8_t **response_out,
    size_t *response_len_out);

/*
 * Parse a URL string and determine the upstream type
 * 
 * Supported schemes:
 *   https://host/path  -> UPSTREAM_TYPE_DOH
 *   tls://host:port    -> UPSTREAM_TYPE_DOT (port defaults to 853)
 *   quic://host:port   -> UPSTREAM_TYPE_DOQ (port defaults to 853)
 * 
 * @param url        URL string to parse
 * @param server_out Output: parsed server configuration
 * @return 0 on success, -1 on parse error
 */
int upstream_parse_url(const char *url, upstream_server_t *server_out);

/*
 * Check if a server should be skipped due to health/backoff
 */
int upstream_server_should_skip(const upstream_server_t *server, const upstream_config_t *config);

/*
 * Record a successful query to a server
 */
void upstream_server_record_success(upstream_server_t *server);

/*
 * Record a failed query to a server
 */
void upstream_server_record_failure(upstream_server_t *server, const upstream_config_t *config);

int upstream_get_runtime_stats(upstream_client_t *client, upstream_runtime_stats_t *stats_out);
int upstream_client_set_bootstrap_ipv4(upstream_client_t *client, const char *host, uint32_t addr_v4_be);
int upstream_is_ready(const upstream_client_t *client);

/*
 * Ask for every pooled upstream connection to be dropped and redialled.
 * Meant for a route change (WAN failover): connections pinned to the old
 * path would otherwise keep timing out until each one is individually
 * declared dead. Async-signal-safe: it only bumps reconnect_generation; the
 * work happens later in upstream_client_apply_reconnect.
 */
void upstream_client_request_reconnect(upstream_client_t *client);
unsigned upstream_client_reconnect_generation(const upstream_client_t *client);

/*
 * Carry out a reconnect request in normal thread context: tell each live
 * transport to recycle its pooled connections on next checkout, and clear
 * the penalties (health backoff, transport suppression, stage2 cooldown,
 * DoH protocol pin) that were earned on the old path. Resolved upstream
 * addresses are kept on purpose: provider IPs do not depend on the WAN, and
 * on a router the system resolver may itself route through this proxy.
 */
void upstream_client_apply_reconnect(upstream_client_t *client);

/*
 * Send a "started" report for every configured upstream. A new process
 * holds no health history, so this tells the collector to drop whatever
 * state it kept from the previous run, such as an upstream left unhealthy.
 */
void upstream_client_report_started(const upstream_client_t *client);

#endif /* UPSTREAM_H */
