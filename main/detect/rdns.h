#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Reverse DNS for unnamed internet destinations (fork addition, Robert Mech)
 *
 * Rob, 2026-11-28: "why not poll if we find an unknown entry". When the
 * Traffic tab or a device page shows an internet destination with no name
 * (none from the router's DNS cache or Pi-hole's DNS log), rdns_want() queues
 * one PTR query for it; the answer names it on the next refresh.
 *
 * Asked of the board's own DNS server (lwIP's dns_getserver(0), the one DHCP
 * gave, normally the Pi-hole): one raw UDP pcb on the tcpip thread, no
 * socket. One query in flight at a time, RDNS_RATE a minute at most, an
 * answer within RDNS_TIMEOUT_MS or none. An answer counts only from that
 * server's port 53, with the query's ID (random per query) and question; the
 * PTR name is cut to a DNS name's characters (lower case, at most
 * RDNS_NAME_LEN - 1). The pcb keeps one ephemeral port, so the ID and the
 * question are what a spoofed answer has to guess.
 *
 * Cache (PSRAM, RDNS_CACHE entries, the oldest replaced): a name for
 * RDNS_OK_S, "none" (NXDOMAIN, no PTR, timeout) for RDNS_NONE_S.
 *
 * Untrusted: whoever owns an address writes its PTR name. Names from here are
 * labelled reverse DNS on the pages and go to dest_group.h as
 * DGROUP_SRC_RDNS, which can name a destination but never make it expected.
 *
 * Task "rdns" (PSRAM stack: RAM and lwIP only, no flash), started by
 * rdns_init() from app_main.
 */

#define RDNS_CACHE          512
#define RDNS_QUEUE          32
#define RDNS_RATE           20          // queries a minute
#define RDNS_TIMEOUT_MS     3000
#define RDNS_OK_S           86400
#define RDNS_NONE_S         3600
#define RDNS_NAME_LEN       64
#define RDNS_TASK_STACK     4096        // parse, dest_group's name copy, a save's log line
#define RDNS_TASK_PRIO      2
#define RDNS_TASK_CORE      1

void rdns_init(void);

// Any task: ask for ip's PTR name unless it is cached, queued or not a public
// address. Never blocks; a full queue drops it (asked again on a later refresh).
void rdns_want(uint32_t ip);

// Any task: the cached PTR name of ip (network order). False when none (yet).
bool rdns_name(uint32_t ip, char *name, size_t len);

// For /api/traffic: queries sent, answered with a name, answered without,
// timed out, dropped (full queue or the rate cap), cache entries in use.
typedef struct { uint32_t sent, named, none, timeouts, dropped, cached; bool on; } rdns_stats_t;
void rdns_get_stats(rdns_stats_t *out);

#ifdef __cplusplus
}
#endif
