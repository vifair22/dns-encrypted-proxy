#ifndef BOUNDED_LOOKUP_H
#define BOUNDED_LOOKUP_H

#include <netdb.h>

/*
 * getaddrinfo with a deadline.
 *
 * getaddrinfo takes no timeout. When the system resolver is slow, or
 * forwards back to this proxy so that every lookup waits on itself, one call
 * blocks for the resolver's own retry schedule (tens of seconds), far past
 * any query budget. The lookup runs on a detached helper thread instead and
 * the caller stops waiting at its deadline. A lookup that outlives its caller
 * finishes in the background and frees its own result.
 *
 * Abandoned lookups still hold a thread until the resolver gives up, so the
 * number running at once is capped; past the cap a call fails at once with
 * BOUNDED_LOOKUP_TIMEOUT rather than starting another.
 */

#define BOUNDED_LOOKUP_OK 0
/* The resolver answered with an error (no such name, no address). */
#define BOUNDED_LOOKUP_FAILED (-1)
/* No answer before the deadline, or too many lookups already outstanding. */
#define BOUNDED_LOOKUP_TIMEOUT (-2)

#define BOUNDED_LOOKUP_MAX_OUTSTANDING 16

/* On BOUNDED_LOOKUP_OK *res_out holds a list the caller releases with
 * freeaddrinfo(); otherwise it is NULL. hints may be NULL. */
int bounded_getaddrinfo(
    const char *host,
    const char *service,
    const struct addrinfo *hints,
    int timeout_ms,
    struct addrinfo **res_out);

/* Lookups started and not yet finished, abandoned ones included. */
int bounded_lookup_outstanding(void);

#endif
