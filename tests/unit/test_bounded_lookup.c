#define _POSIX_C_SOURCE 200809L

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <cmocka.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

#include "bounded_lookup.h"

static long elapsed_ms(const struct timespec *start) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (long)(now.tv_sec - start->tv_sec) * 1000L + (now.tv_nsec - start->tv_nsec) / 1000000L;
}

/* Numeric hosts never reach the network, so these run the same offline. */
static void test_numeric_lookup_returns_address(void **state) {
    (void)state;
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICHOST;

    struct addrinfo *res = NULL;
    assert_int_equal(bounded_getaddrinfo("192.0.2.7", "853", &hints, 1000, &res), BOUNDED_LOOKUP_OK);
    assert_non_null(res);
    struct sockaddr_in sin;
    memcpy(&sin, res->ai_addr, sizeof(sin));
    assert_int_equal(sin.sin_addr.s_addr, htonl(0xC0000207u));
    assert_int_equal(ntohs(sin.sin_port), 853);
    freeaddrinfo(res);
}

static void test_resolver_error_is_failed(void **state) {
    (void)state;
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_flags = AI_NUMERICHOST;

    struct addrinfo *res = NULL;
    assert_int_equal(bounded_getaddrinfo("not-an-address", NULL, &hints, 1000, &res), BOUNDED_LOOKUP_FAILED);
    assert_null(res);
}

static void test_bad_arguments(void **state) {
    (void)state;
    struct addrinfo *res = NULL;
    assert_int_equal(bounded_getaddrinfo(NULL, NULL, NULL, 1000, &res), BOUNDED_LOOKUP_FAILED);
    assert_int_equal(bounded_getaddrinfo("192.0.2.1", NULL, NULL, 1000, NULL), BOUNDED_LOOKUP_FAILED);
    assert_int_equal(bounded_getaddrinfo("192.0.2.1", NULL, NULL, 0, &res), BOUNDED_LOOKUP_TIMEOUT);
    assert_null(res);
}

/* The case this module exists for: a resolver that hangs costs the caller
 * its timeout and no more, and the abandoned lookup cleans itself up. */
static void test_hung_resolver_returns_at_deadline(void **state) {
    (void)state;
    setenv("DNS_ENCRYPTED_PROXY_TEST_GETADDRINFO_DELAY_MS", "600", 1);

    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    struct addrinfo *res = NULL;
    int rc = bounded_getaddrinfo("192.0.2.9", NULL, NULL, 100, &res);
    long took = elapsed_ms(&start);
    unsetenv("DNS_ENCRYPTED_PROXY_TEST_GETADDRINFO_DELAY_MS");

    assert_int_equal(rc, BOUNDED_LOOKUP_TIMEOUT);
    assert_null(res);
    assert_true(took >= 90);
    assert_true(took < 400);
    assert_int_equal(bounded_lookup_outstanding(), 1);

    for (int i = 0; i < 200 && bounded_lookup_outstanding() != 0; i++) {
        struct timespec ts = {0, 10 * 1000000L};
        nanosleep(&ts, NULL);
    }
    assert_int_equal(bounded_lookup_outstanding(), 0);
}

static void test_outstanding_cap_fails_fast(void **state) {
    (void)state;
    setenv("DNS_ENCRYPTED_PROXY_TEST_GETADDRINFO_DELAY_MS", "400", 1);
    struct addrinfo *res = NULL;
    for (int i = 0; i < BOUNDED_LOOKUP_MAX_OUTSTANDING; i++) {
        assert_int_equal(bounded_getaddrinfo("192.0.2.9", NULL, NULL, 1, &res), BOUNDED_LOOKUP_TIMEOUT);
    }
    assert_int_equal(bounded_lookup_outstanding(), BOUNDED_LOOKUP_MAX_OUTSTANDING);

    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    assert_int_equal(bounded_getaddrinfo("192.0.2.9", NULL, NULL, 1000, &res), BOUNDED_LOOKUP_TIMEOUT);
    assert_true(elapsed_ms(&start) < 50);
    unsetenv("DNS_ENCRYPTED_PROXY_TEST_GETADDRINFO_DELAY_MS");

    for (int i = 0; i < 300 && bounded_lookup_outstanding() != 0; i++) {
        struct timespec ts = {0, 10 * 1000000L};
        nanosleep(&ts, NULL);
    }
    assert_int_equal(bounded_lookup_outstanding(), 0);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_numeric_lookup_returns_address),
        cmocka_unit_test(test_resolver_error_is_failed),
        cmocka_unit_test(test_bad_arguments),
        cmocka_unit_test(test_hung_resolver_returns_at_deadline),
        cmocka_unit_test(test_outstanding_cap_fails_fast),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
