#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Destination groups: names for internet services (fork addition, Robert Mech)
 *
 * Rob, 2026-11-28: "add the ability to 'name' or do an rdns lookup and then
 * link to a name", "we still need to have the ability to assign to a group,
 * as the IP may change" (the Traffic tab flagged his CrashPlan backup to
 * 162.222.43.67 TCP 4287 as an upload).
 *
 * A group is a name ("CrashPlan backup"), a note and an "expected" switch,
 * with match rules (DGROUP_RULE_MAX across all groups):
 *   addr  an address or range, a.b.c.d/16..32
 *   name  a DNS name ending ("code42.com" matches code42.com and
 *         anything.code42.com, at a label boundary, any case)
 *   port  a remote port, TCP, UDP or either
 * A destination is matched in this order: an address rule (the longest
 * prefix), an address a name rule learned from a DNS lookup, a port rule,
 * an address a name rule learned from reverse DNS.
 *
 * Changing addresses: name rules learn. dgroup_note_name() is told every
 * name-to-address answer the board sees (Pi-hole's DNS log, the router's DNS
 * cache, reverse DNS); an answer whose name matches a rule puts the address
 * in that group for DGROUP_LEARN_S after the newest such answer
 * (DGROUP_LEARN_MAX addresses, the stalest go first).
 *
 * Trust: the owner of an address writes its reverse DNS name, so an attacker
 * can make it read "backup.code42.com". An address learned only from reverse
 * DNS carries the group's name but is never "expected"; only a forward lookup
 * (a device asked Pi-hole, or the router resolved it) can make it so. A port
 * rule in an expected group marks every address on that port expected: the
 * page says so where the rule is made.
 *
 * Kept on the microSD card, DGROUP_FILE ("SSGR", version, size, CRC-32;
 * another layout or a damaged file is ignored), not NVS: the 16 KB NVS
 * partition is nearly full and learned addresses change too often for
 * flash. Definitions are saved when changed, learned addresses at most every
 * DGROUP_SAVE_S, and on dgroup_flush() (reboot, OTA). Loaded once the card
 * is mounted by a short-lived task with an internal stack; until then the
 * groups are empty and changes are refused (dgroup_state() "loading"), so an
 * empty state never overwrites the file. With no card after
 * DGROUP_LOAD_GIVE_UP_S the groups live in RAM only ("no_card").
 *
 * One lock, a leaf: nothing is called while it is held, so any task may call
 * in with its own locks held (router_flow's, Pi-hole's map). State in PSRAM
 * (about 50 KB).
 */

#define DGROUP_MAX              32
#define DGROUP_RULE_MAX         64
#define DGROUP_LEARN_MAX        512
#define DGROUP_NAME_LEN         33      // 32 printable ASCII characters
#define DGROUP_NOTE_LEN         81      // 80
#define DGROUP_SUFFIX_LEN       64      // 63: a-z, 0-9, '-', '.', two labels at least
#define DGROUP_LNAME_LEN        64      // the learned name kept for the page (its last 63 characters)
#define DGROUP_PREFIX_MIN       16      // an address rule covers at most 65,536 addresses
#define DGROUP_LEARN_S          (30u * 86400u)
#define DGROUP_SAVE_S           600
#define DGROUP_LOAD_GIVE_UP_S   180
#define DGROUP_FILE             "/sd/groups.bin"
#define DGROUP_VERSION          1
#define DGROUP_LOAD_STACK       4096    // the load task's internal stack (FATFS read)
#define DGROUP_LOAD_PRIO        2
#define DGROUP_LOAD_CORE        1

typedef enum { DGROUP_RULE_ADDR = 1, DGROUP_RULE_NAME = 2, DGROUP_RULE_PORT = 3 } dgroup_rule_kind_t;

// How a destination matched.
typedef enum {
    DGROUP_VIA_NONE = 0,
    DGROUP_VIA_ADDR,                    // an address rule
    DGROUP_VIA_NAME,                    // a name rule, from a forward lookup
    DGROUP_VIA_PORT,                    // a port rule
    DGROUP_VIA_RDNS,                    // a name rule, from reverse DNS only
} dgroup_via_t;

// Where a name came from (dgroup_note_name()).
typedef enum { DGROUP_SRC_DNS = 1, DGROUP_SRC_RDNS = 2 } dgroup_src_t;

typedef struct {
    uint8_t  kind;                      // dgroup_rule_kind_t, 0 = free
    uint8_t  prefix;                    // addr
    uint8_t  proto;                     // port: 6, 17, 0 either
    uint8_t  pad;
    uint16_t group;                     // dgroup_t.id
    uint16_t port;                      // port
    uint32_t ip;                        // addr: network order, masked to the prefix
    char     suffix[DGROUP_SUFFIX_LEN]; // name: lower case, no leading or trailing dot
} dgroup_rule_t;

typedef struct {
    uint16_t id;                        // 0 = free slot; ids are not reused
    uint8_t  expected;
    uint8_t  pad;
    uint32_t created, changed;          // unix time
    char     name[DGROUP_NAME_LEN];
    char     note[DGROUP_NOTE_LEN];
} dgroup_t;

typedef struct {
    uint32_t ip;                        // network order, 0 = free
    uint32_t seen;                      // unix time of the newest matching answer
    uint16_t group;
    uint8_t  src;                       // dgroup_src_t; DNS once any forward lookup matched
    uint8_t  pad;
    uint32_t rule;                      // hash of the name rule's ending that matched (kept when the
                                        // group is edited only while the group still has that ending)
    char     name[DGROUP_LNAME_LEN];    // the newest matching name (the tail, if longer)
} dgroup_learned_t;

// A destination's group.
typedef struct {
    uint16_t id;                        // 0: no group
    uint8_t  via;                       // dgroup_via_t
    bool     expected;                  // the group's switch, never for DGROUP_VIA_RDNS
    char     name[DGROUP_NAME_LEN];
    char     by[DGROUP_LNAME_LEN];      // the learned name (name, rdns), else ""
} dgroup_hit_t;

// "addr", "name", "port", "rdns" or "" for a dgroup_via_t.
const char *dgroup_via_key(uint8_t via);

// app_main, after sd_log_init(): allocate and start the load task (waits for the card).
void dgroup_init(void);

// "off" (no PSRAM), "loading", "ok", "no_card".
const char *dgroup_state(void);

// Any task: the group of a destination (remote port and IP protocol; 0 for
// either when unknown; port 0 skips the port rules, for inbound records,
// whose remote port may be a client's source port). False, and out->id 0,
// when none.
bool dgroup_match(uint32_t ip, uint16_t port, uint8_t proto, dgroup_hit_t *out);

// Any task: name answered with ip (untrusted text) at ts (unix time, 0 now).
// Learns ip for the group whose name rule matches best. Cheap when no name
// rule exists; nothing is learned before the clock is set.
void dgroup_note_name(uint32_t ip, const char *name, dgroup_src_t src, uint32_t ts);

// Readers for the API (copies, under the lock). Return the number copied.
int dgroup_list(dgroup_t *g, int max);
int dgroup_rules(dgroup_rule_t *r, int max);
int dgroup_learned(uint16_t group, dgroup_learned_t *l, int max, int *total);

typedef enum {
    DGROUP_OK = 0,
    DGROUP_BAD,                         // why says what
    DGROUP_FULL,                        // too many groups or rules
    DGROUP_NOT_FOUND,
    DGROUP_BUSY,                        // still loading from the card
} dgroup_result_t;

// Admin task: create (id 0, *id_out set) or replace a group with its rules.
// The rules' group field is ignored. why: a reason for DGROUP_BAD / _FULL.
dgroup_result_t dgroup_put(uint16_t id, const char *name, const char *note, bool expected,
                           const dgroup_rule_t *rules, int n, uint16_t *id_out, char *why, size_t len);
dgroup_result_t dgroup_remove(uint16_t id);

// Checks and normalises a name rule's ending in place (lower case, dots
// trimmed). False if it is not one.
bool dgroup_suffix_norm(char *s);

// Before a deliberate restart: queue a save if anything changed since the
// last one (the caller waits on sd_log_settle()).
// dgroup_unsaved(): a change the card has not taken yet (no card, or the
// writer's queue was full; retried every minute).
void dgroup_flush(void);
bool dgroup_unsaved(void);

#ifdef __cplusplus
}
#endif
