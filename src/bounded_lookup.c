#define _POSIX_C_SOURCE 200809L

#include "bounded_lookup.h"

#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

/* Shared between the caller and the helper thread. Whichever lets go last
 * frees it, so an abandoned lookup cleans up after itself. */
typedef struct {
    pthread_mutex_t mutex;
    pthread_cond_t cond;
    int refs;
    int done;
    int gai_rc;
    struct addrinfo *res;
    struct addrinfo hints;
    int has_hints;
    char *host;
    char *service;
} lookup_job_t;

static int g_outstanding = 0;

int bounded_lookup_outstanding(void) {
    return __atomic_load_n(&g_outstanding, __ATOMIC_RELAXED);
}

/* Test hook: hold the helper thread this long before it asks the resolver,
 * standing in for a system resolver that hangs. */
static long test_lookup_delay_ms(void) {
    const char *v = getenv("DNS_ENCRYPTED_PROXY_TEST_GETADDRINFO_DELAY_MS");
    if (v == NULL || *v == '\0') {
        return 0;
    }
    char *end = NULL;
    long ms = strtol(v, &end, 10);
    if (end == v || ms <= 0) {
        return 0;
    }
    return ms;
}

static void job_release(lookup_job_t *job) {
    pthread_mutex_lock(&job->mutex);
    int last = --job->refs == 0;
    pthread_mutex_unlock(&job->mutex);
    if (!last) {
        return;
    }
    if (job->res != NULL) {
        freeaddrinfo(job->res);
    }
    free(job->host);
    free(job->service);
    pthread_cond_destroy(&job->cond);
    pthread_mutex_destroy(&job->mutex);
    free(job);
}

static void *lookup_thread(void *arg) {
    lookup_job_t *job = arg;

    long delay_ms = test_lookup_delay_ms();
    if (delay_ms > 0) {
        struct timespec ts = {delay_ms / 1000, (delay_ms % 1000) * 1000000L};
        while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {
        }
    }

    struct addrinfo *res = NULL;
    int rc = getaddrinfo(job->host, job->service, job->has_hints ? &job->hints : NULL, &res);

    pthread_mutex_lock(&job->mutex);
    job->gai_rc = rc;
    job->res = rc == 0 ? res : NULL;
    job->done = 1;
    pthread_cond_signal(&job->cond);
    pthread_mutex_unlock(&job->mutex);
    if (rc != 0 && res != NULL) {
        freeaddrinfo(res);
    }

    __atomic_sub_fetch(&g_outstanding, 1, __ATOMIC_RELAXED);
    job_release(job);
    return NULL;
}

static char *dup_or_null(const char *s) {
    if (s == NULL) {
        return NULL;
    }
    size_t len = strlen(s) + 1;
    char *copy = malloc(len);
    if (copy != NULL) {
        memcpy(copy, s, len);
    }
    return copy;
}

static void deadline_after(struct timespec *ts, int timeout_ms) {
    clock_gettime(CLOCK_MONOTONIC, ts);
    ts->tv_sec += timeout_ms / 1000;
    ts->tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (ts->tv_nsec >= 1000000000L) {
        ts->tv_sec += 1;
        ts->tv_nsec -= 1000000000L;
    }
}

static lookup_job_t *job_create(const char *host, const char *service, const struct addrinfo *hints) {
    lookup_job_t *job = calloc(1, sizeof(*job));
    if (job == NULL) {
        return NULL;
    }
    job->host = dup_or_null(host);
    job->service = dup_or_null(service);
    if ((host != NULL && job->host == NULL) || (service != NULL && job->service == NULL)) {
        free(job->host);
        free(job->service);
        free(job);
        return NULL;
    }
    if (hints != NULL) {
        job->hints.ai_flags = hints->ai_flags;
        job->hints.ai_family = hints->ai_family;
        job->hints.ai_socktype = hints->ai_socktype;
        job->hints.ai_protocol = hints->ai_protocol;
        job->has_hints = 1;
    }

    pthread_condattr_t cattr;
    pthread_condattr_init(&cattr);
    pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC);
    int cond_rc = pthread_cond_init(&job->cond, &cattr);
    pthread_condattr_destroy(&cattr);
    if (cond_rc != 0) {
        free(job->host);
        free(job->service);
        free(job);
        return NULL;
    }
    if (pthread_mutex_init(&job->mutex, NULL) != 0) {
        pthread_cond_destroy(&job->cond);
        free(job->host);
        free(job->service);
        free(job);
        return NULL;
    }
    job->refs = 2;
    return job;
}

int bounded_getaddrinfo(
    const char *host,
    const char *service,
    const struct addrinfo *hints,
    int timeout_ms,
    struct addrinfo **res_out) {
    if (res_out == NULL || (host == NULL && service == NULL)) {
        return BOUNDED_LOOKUP_FAILED;
    }
    *res_out = NULL;
    if (timeout_ms <= 0) {
        return BOUNDED_LOOKUP_TIMEOUT;
    }

    if (__atomic_add_fetch(&g_outstanding, 1, __ATOMIC_RELAXED) > BOUNDED_LOOKUP_MAX_OUTSTANDING) {
        __atomic_sub_fetch(&g_outstanding, 1, __ATOMIC_RELAXED);
        return BOUNDED_LOOKUP_TIMEOUT;
    }

    lookup_job_t *job = job_create(host, service, hints);
    if (job == NULL) {
        __atomic_sub_fetch(&g_outstanding, 1, __ATOMIC_RELAXED);
        return BOUNDED_LOOKUP_FAILED;
    }

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_t thread;
    int create_rc = pthread_create(&thread, &attr, lookup_thread, job);
    pthread_attr_destroy(&attr);
    if (create_rc != 0) {
        __atomic_sub_fetch(&g_outstanding, 1, __ATOMIC_RELAXED);
        job->refs = 1;
        job_release(job);
        return BOUNDED_LOOKUP_FAILED;
    }

    struct timespec deadline;
    deadline_after(&deadline, timeout_ms);

    int result = BOUNDED_LOOKUP_TIMEOUT;
    pthread_mutex_lock(&job->mutex);
    while (!job->done) {
        if (pthread_cond_timedwait(&job->cond, &job->mutex, &deadline) == ETIMEDOUT) {
            break;
        }
    }
    if (job->done) {
        if (job->gai_rc == 0 && job->res != NULL) {
            *res_out = job->res;
            job->res = NULL;
            result = BOUNDED_LOOKUP_OK;
        } else {
            result = BOUNDED_LOOKUP_FAILED;
        }
    }
    pthread_mutex_unlock(&job->mutex);

    job_release(job);
    return result;
}
