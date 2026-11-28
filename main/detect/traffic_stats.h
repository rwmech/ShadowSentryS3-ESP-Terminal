#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Traffic statistics: per-device byte counts and histograms from the router's
 * IPFIX flows (fork addition, Robert Mech)
 *
 * Rob, 2026-11-28: "a log page or even traffic page that indicates top
 * traffic devices based on the data. Need summary metrics, biggest offenders,
 * time / traffic histograms". router_flow.c keeps each device's destinations
 * for the device page; this keeps the totals over time for the Traffic tab.
 *
 * Fed by router_flow.c: traffic_stats_note() for every flow record it keeps
 * (the router task, with the flow table's lock held; this module has its own
 * lock, taken after it, never the other way round).
 *
 * What it keeps (one struct in PSRAM, about 390 KB):
 *   - up to TRAFFIC_DEVICES devices by IPv4 (the least recently seen goes when
 *     full): bytes, packets and flows each way since first seen, hourly
 *     buckets for TRAFFIC_HOURS hours, daily (local date) for TRAFFIC_DAYS days,
 *     an estimate of today's distinct remote addresses (linear counting over a
 *     TRAFFIC_DST_BITS-bit map) and yesterday's, and which of correlate.c's
 *     unusual ports it used (outbound remote port, bit per port);
 *   - the LAN as a whole: the same hourly and daily buckets, plus 5-minute
 *     buckets for the last 24 h;
 *   - today's and yesterday's busiest remote addresses (TRAFFIC_TOP_DST) and
 *     remote ports (TRAFFIC_TOP_PORTS), with which device slots used each;
 *   - per device, the hourly and daily bytes to destinations in an "expected"
 *     destination group (dest_group.h) when the record came; such records set
 *     no unusual-port bit.
 *     Space-Saving: when a table is full a new key takes the entry with the
 *     smallest estimate (bytes plus err) and inherits that estimate as its err,
 *     so a steady talker that arrives late is not evicted at once; out and in
 *     are what the key itself was seen to carry (a lower bound).
 * Buckets are keyed by absolute hour, local day and 5-minute number, so a slot
 * that has not been reached since its last use reads as empty.
 *
 * Counted: only what the router exports, so traffic through its WAN port;
 * LAN to LAN is not seen. Devices are keyed by IP, so a new DHCP lease starts
 * a new device.
 *
 * Record times are the router's export time, clamped to the board's clock (a
 * router clock running ahead cannot push the buckets past now).
 *
 * Saved to TRAFFIC_FILE through sd_log's writer every TRAFFIC_SAVE_S and on
 * traffic_stats_flush() (reboot, OTA); loaded once the card is mounted, by a
 * short-lived helper task with an internal stack (TRAFFIC_LOAD_STACK), so the
 * router task never touches FAT. A file with another magic, version, size or
 * CRC is ignored.
 */

#define TRAFFIC_DEVICES     128
#define TRAFFIC_HOURS       48
#define TRAFFIC_DAYS        30
#define TRAFFIC_FIVES       288             // 5-minute buckets, 24 h
#define TRAFFIC_DST_BITS    1024            // distinct-address map per device per day
#define TRAFFIC_TOP_DST     256
#define TRAFFIC_TOP_PORTS   96
#define TRAFFIC_SAVE_S      3600
#define TRAFFIC_FILE        "/sd/traffic.bin"
#define TRAFFIC_VERSION     2               // 1: without known_hour / known_day (read, those zero)
#define TRAFFIC_LOAD_STACK  4096            // the load helper's internal stack (FATFS read)
#define TRAFFIC_LOAD_PRIO   2               // as the router task, which starts it
#define TRAFFIC_LOAD_CORE   1

typedef struct { uint64_t out, in; } traffic_pair_t;

typedef struct {
    uint32_t ip;                            // network order, 0 = free slot
    uint32_t first, last;                   // unix time
    uint64_t out, in;                       // bytes since first
    uint32_t pkts_out, pkts_in;
    uint32_t flows;
    uint16_t odd;                           // correlate_odd_port_at() bits used
    uint16_t dst_prev;                      // yesterday's distinct remote addresses (estimate)
    uint32_t odd_last;                      // unix time of the last unusual-port flow
    uint32_t dst_day;                       // local day number dst_bits counts
    uint8_t  dst_bits[TRAFFIC_DST_BITS / 8];
    traffic_pair_t hour[TRAFFIC_HOURS];     // slot = hour % TRAFFIC_HOURS
    traffic_pair_t day[TRAFFIC_DAYS];       // slot = local day % TRAFFIC_DAYS
} traffic_dev_t;

typedef struct {
    uint32_t ip;                            // remote, network order, 0 = free
    uint32_t last;
    uint64_t out, in;
    uint32_t flows;
    uint64_t err;                           // the evicted entry's estimate it took over
    uint16_t port;                          // the last remote port used
    uint8_t  proto;
    uint8_t  pad;
    uint8_t  devs[TRAFFIC_DEVICES / 8];     // device slots that used it
} traffic_dst_t;

typedef struct {
    uint16_t port;                          // remote port, 0 = free
    uint8_t  proto;
    uint8_t  pad;
    uint32_t flows;
    uint64_t out, in;
    uint64_t err;                           // as traffic_dst_t
    uint8_t  devs[TRAFFIC_DEVICES / 8];
} traffic_port_t;

typedef struct {
    traffic_dst_t  dst[TRAFFIC_TOP_DST];
    traffic_port_t port[TRAFFIC_TOP_PORTS];
} traffic_top_t;

typedef struct {
    uint32_t hour_id[TRAFFIC_HOURS];        // absolute hour (unix / 3600) in each slot
    uint32_t day_id[TRAFFIC_DAYS];          // local day number (days since 1970-01-01) in each slot
    uint32_t five_id[TRAFFIC_FIVES];        // unix / 300 in each slot
    uint32_t cur_hour, cur_day, cur_five;   // the newest of each reached
    uint32_t top_day;                       // the local day top[0] counts
    uint32_t since;                         // unix time of the first record kept
    uint64_t out, in;                       // the LAN, since `since`
    uint32_t records;                       // records counted
    uint32_t late;                          // records older than the hourly window, not bucketed
    traffic_pair_t lan_hour[TRAFFIC_HOURS];
    traffic_pair_t lan_day[TRAFFIC_DAYS];
    traffic_pair_t lan_five[TRAFFIC_FIVES];
    traffic_dev_t  dev[TRAFFIC_DEVICES];
    traffic_top_t  top[2];                  // [0] today, [1] yesterday
    // Version 2 (lane groups): each device's bytes to destinations in an
    // "expected" group (dest_group.h) at the time, by the same hour and day
    // slots, so the Traffic tab's rules can leave them out. Last, so a
    // version 1 file is this struct's start.
    traffic_pair_t known_hour[TRAFFIC_DEVICES][TRAFFIC_HOURS];
    traffic_pair_t known_day[TRAFFIC_DEVICES][TRAFFIC_DAYS];
} traffic_t;

// Router task, from router_flow_init(): allocate (true when there is PSRAM).
bool traffic_stats_init(void);

// Router task, from router_flow.c's keep(): one flow record. inside is the LAN
// device, remote the far end (network order), out true when the device sent
// the bytes. Never blocks for long (a 50 ms lock wait, then counted as lost).
void traffic_stats_note(uint32_t inside, uint32_t remote, uint16_t rport, uint8_t proto, bool out,
                        uint64_t bytes, uint64_t pkts, uint32_t ts);

// Router task, every loop: load the file once the card is up, roll the day,
// save every TRAFFIC_SAVE_S.
void traffic_stats_service(void);

// Any task: copy the whole state into out (PSRAM, sizeof(traffic_t)). False
// when the module is off or the lock was busy.
bool traffic_stats_snapshot(traffic_t *out);

// One device and the bucket keys its histograms need.
typedef struct {
    bool          found;
    traffic_dev_t dev;
    traffic_pair_t known_hour[TRAFFIC_HOURS], known_day[TRAFFIC_DAYS];
    uint32_t      hour_id[TRAFFIC_HOURS], day_id[TRAFFIC_DAYS];
    uint32_t      cur_hour, cur_day;
} traffic_one_t;

// Any task: the device with this IPv4 (network order) into out. False when
// the module is off or the lock was busy; out->found false when not counted.
bool traffic_stats_device(uint32_t ip, traffic_one_t *out);

// Load and save state for the API: "off", "loading", "ok"; when, if ever, the
// file was last read or queued for writing (unix time); records lost to a busy
// lock.
const char *traffic_stats_state(uint32_t *loaded, uint32_t *saved, uint32_t *lost);

// Estimate of distinct addresses from a TRAFFIC_DST_BITS map.
uint32_t traffic_stats_distinct(const uint8_t *bits);

// Local day number (days since 1970-01-01 in local time) of t.
uint32_t traffic_stats_local_day(uint32_t t);

// Before a deliberate restart (any task but the router's): queue a save and
// wait up to wait_ms for the card writer to finish it, and anything queued
// before it.
void traffic_stats_flush(uint32_t wait_ms);

#ifdef __cplusplus
}
#endif
