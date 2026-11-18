#pragma once

/*
 * Wi-Fi deauth forensics: is a deauth frame really from the access point it
 * names? Fork addition, Robert Mech.
 *
 * Every deauth attack sends its frames under the access point's own address,
 * so the transmitter field proves nothing. Two things a spoofer cannot copy
 * from where it sits: the signal strength at this board (it transmits from
 * somewhere else) and the access point's 802.11 sequence counter (one
 * counter per transmitter, modulo 4096). So for every deauth or disassoc
 * frame the monitor counts (broadcast, or addressed to this board) this
 * module compares its RSSI and sequence number with the same access point's
 * last beacons, keeps its reason code, and gives a verdict:
 *
 *   matches the AP   signal within WF_RSSI_MATCH_DB and sequence in step
 *   looks spoofed    signal WF_RSSI_SPOOF_DB or more off, or the sequence
 *                    out of step with the signal also off
 *   unclear          one of the two off, not both (some access points send
 *                    beacons from a separate hardware counter)
 *   AP not heard     no beacon from that address on this channel lately
 *
 * The thresholds are first guesses, kept in this module until real events
 * have been read. Only the channel this board is on is seen.
 *
 * Output: one {"kind":"deauth",...} line on the card per frame and per
 * forced disconnect of this board (at most WF_LINES_PER_MIN a minute), and
 * the verdict appended to the monitor's ATTACK_WIFI event.
 *
 * Threads: wifi_forensics_frame() runs in the Wi-Fi task from the monitor's
 * promiscuous callback (constant time, a spinlock and a ring slot, no
 * logging); the disconnect handler on the event loop task only stores;
 * wifi_forensics_service() runs on the monitor task every window and does
 * the rest.
 */

#include "esp_wifi_types.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Allocate the state (PSRAM) and register the disconnect handler. Call once
// from the monitor task, before promiscuous mode is on.
void wifi_forensics_init(void);

// Every management frame from the promiscuous callback.
void wifi_forensics_frame(const wifi_promiscuous_pkt_t *pkt);

// Drain the frames seen since the last call: verdicts, card lines. Call from
// the monitor task once per window, before it decides on an alert.
void wifi_forensics_service(void);

// The worst verdict for frames from transmitter ta in the last span_ms, as
// text ("looks spoofed"), into out. False if none were seen.
bool wifi_forensics_verdict(const uint8_t ta[6], uint32_t span_ms, char *out, size_t len);

// The newest forced disconnect of this board in the last span_ms (the
// reasons the monitor counts): "reason 7, looks spoofed" or "reason 7, frame
// not captured" into out. False if none. The frame's transmitter is not
// returned: a deauth carries the access point's address, not the sender's.
bool wifi_forensics_disconnect(uint32_t span_ms, char *out, size_t len);
