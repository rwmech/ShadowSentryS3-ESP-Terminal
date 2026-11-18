// Wi-Fi deauth forensics: signal and sequence of each deauth frame against
// the access point's own beacons. See wifi_forensics.h. Fork addition,
// Robert Mech.

#include "wifi_forensics.h"
#include "wifi_manager.h"
#include "sd_log.h"
#include "freertos/FreeRTOS.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_timer.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static const char *TAG = "WIFI-FX";

#define WF_APS            32        // access points tracked by their beacons
#define WF_RING           16        // frames between two service calls
#define WF_TA             8         // transmitters with a recent verdict
#define WF_RECENT         4         // frames kept to explain a disconnect
#define WF_AP_STALE_MS    30000     // no beacon for this long: AP not heard
#define WF_RSSI_MATCH_DB  8         // within this of the beacons' mean: the same transmitter
#define WF_RSSI_SPOOF_DB  15        // this far off: another transmitter
#define WF_SEQ_AHEAD      512       // a frame up to this far past the AP's last beacon is in step
#define WF_SEQ_BEHIND     16        // or this little before it (reordering)
#define WF_DISC_BEFORE_MS 3000      // a frame this long before a disconnect explains it
#define WF_LINES_PER_MIN  30        // card lines, then counted until the next minute
#define WF_LINE_MAX       512

// Worse is larger: the verdict per transmitter is its worst frame's.
enum { V_MATCH, V_UNHEARD, V_UNCLEAR, V_SPOOF };
static const char *const VERDICT[] = { "matches the AP", "AP not heard", "unclear", "looks spoofed" };

typedef struct {
    uint8_t  addr[6];           // the beacon's transmitter, the BSSID
    int16_t  avg16;             // running mean of its RSSI, x16
    uint16_t seq;               // its last sequence number
    uint32_t n;                 // beacons seen
    int64_t  at_us;             // the last one
} wf_ap_t;

typedef struct {
    int64_t  at_us;
    uint8_t  sub, ch;
    bool     to_us;             // addressed to this board, else broadcast
    int8_t   rssi;
    uint8_t  ta[6], bssid[6];
    uint16_t seq, reason;
    bool     ap;                // the transmitter's beacons heard within WF_AP_STALE_MS
    int8_t   ap_rssi;           // their mean
    uint16_t ap_seq;
    uint32_t ap_age_ms, ap_n;
} wf_frame_t;

typedef struct { uint8_t ta[6]; uint8_t worst; int64_t at_us; } wf_ta_t;

typedef struct { wf_frame_t f; uint8_t v; } wf_recent_t;

typedef struct {
    wf_ap_t     ap[WF_APS];             // Wi-Fi task only
    wf_frame_t  ring[WF_RING];          // Wi-Fi task to the monitor task
    wf_ta_t     ta[WF_TA];              // the monitor task only, from here down
    wf_recent_t recent[WF_RECENT];
    int         recent_n;
    struct {
        bool     set, captured;
        int64_t  at_us;
        uint8_t  reason, v, ta[6];
    } disc;
    int64_t     win_us;                 // the line rate limit's minute
    int         win_n;
    uint32_t    lines_dropped, missed_seen;
} wf_t;

static wf_t             *W;
static uint8_t           s_mac[6];
static volatile uint32_t s_head, s_tail, s_missed;   // ring indexes; frames lost to a full ring

// The last disconnect, from the event loop task
static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;
static struct {
    bool    pending;
    int64_t at_us;
    uint8_t bssid[6], reason;
    int8_t  rssi;
} s_disc;

// ── Wi-Fi task ────────────────────────────────────────────────────────────────

static wf_ap_t *ap_find(wf_t *w, const uint8_t a[6])
{
    for (int i = 0; i < WF_APS; i++)
        if (w->ap[i].n && !memcmp(w->ap[i].addr, a, 6)) return &w->ap[i];
    return NULL;
}

static void ap_beacon(wf_t *w, const uint8_t a[6], int8_t rssi, uint16_t seq, int64_t now)
{
    wf_ap_t *p = ap_find(w, a);
    if (!p) {                                   // a new one takes the stalest slot
        p = &w->ap[0];
        for (int i = 1; i < WF_APS; i++) if (w->ap[i].at_us < p->at_us) p = &w->ap[i];
        memset(p, 0, sizeof(*p));
        memcpy(p->addr, a, 6);
        p->avg16 = (int16_t)(rssi * 16);
    } else {
        p->avg16 = (int16_t)(p->avg16 + (rssi * 16 - p->avg16) / 8);
    }
    p->seq = seq;
    p->n++;
    p->at_us = now;
}

void wifi_forensics_frame(const wifi_promiscuous_pkt_t *pkt)
{
    wf_t *w = W;
    if (!w || !pkt) return;
    unsigned len = pkt->rx_ctrl.sig_len;        // with the 4-byte FCS
    if (len < 24 + 4) return;                   // not a whole management header
    const uint8_t *f = pkt->payload;
    if (((f[0] >> 2) & 0x3) != 0) return;       // not a management frame
    uint8_t sub = (uint8_t)(f[0] >> 4);
    uint16_t seq = (uint16_t)((f[22] | (f[23] << 8)) >> 4);
    int8_t rssi = (int8_t)pkt->rx_ctrl.rssi;
    int64_t now = esp_timer_get_time();
    if (sub == 8) {                             // beacon: addr2 is the AP
        ap_beacon(w, f + 10, rssi, seq, now);
        return;
    }
    if (sub != 12 && sub != 10) return;         // deauth, disassoc
    bool bcast = (f[4] & f[5] & f[6] & f[7] & f[8] & f[9]) == 0xFF;
    bool to_us = !memcmp(f + 4, s_mac, 6);
    if (!bcast && !to_us) return;               // the monitor counts only these

    uint32_t h = s_head, t = __atomic_load_n(&s_tail, __ATOMIC_ACQUIRE);
    if (h - t >= WF_RING) { s_missed++; return; }
    wf_frame_t *r = &w->ring[h % WF_RING];
    r->at_us = now;
    r->sub = sub;
    r->ch = (uint8_t)pkt->rx_ctrl.channel;
    r->to_us = to_us;
    r->rssi = rssi;
    memcpy(r->ta, f + 10, 6);
    memcpy(r->bssid, f + 16, 6);
    r->seq = seq;
    r->reason = len >= 26 + 4 ? (uint16_t)(f[24] | (f[25] << 8)) : 0;
    const wf_ap_t *a = ap_find(w, f + 10);
    r->ap = a && now - a->at_us < (int64_t)WF_AP_STALE_MS * 1000;
    r->ap_rssi = a ? (int8_t)(a->avg16 / 16) : 0;
    r->ap_seq = a ? a->seq : 0;
    r->ap_age_ms = a ? (uint32_t)((now - a->at_us) / 1000) : 0;
    r->ap_n = a ? a->n : 0;
    __atomic_store_n(&s_head, h + 1, __ATOMIC_RELEASE);
}

// ── Event loop task ───────────────────────────────────────────────────────────

static void on_disconnect(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg; (void)base; (void)id;
    const wifi_event_sta_disconnected_t *d = data;
    // The disconnects the monitor counts (wifi_manager.c): an 802.11 reason
    // from a frame, not our own radio's (200 and up), and not the benign
    // leave and inactivity codes. A roam's own disconnect is 8.
    if (!d || d->reason == 0 || d->reason >= 200 || d->reason == WIFI_REASON_AUTH_LEAVE ||
        d->reason == WIFI_REASON_DISASSOC_DUE_TO_INACTIVITY || d->reason == WIFI_REASON_ASSOC_LEAVE) return;
    int64_t now = esp_timer_get_time();
    portENTER_CRITICAL(&s_mux);
    s_disc.pending = true;
    s_disc.at_us = now;
    memcpy(s_disc.bssid, d->bssid, 6);
    s_disc.reason = d->reason;
    s_disc.rssi = d->rssi;
    portEXIT_CRITICAL(&s_mux);
}

// ── Monitor task ──────────────────────────────────────────────────────────────

// 802.11-2016 table 9-45, the reasons deauths carry.
static const char *reason_name(unsigned r)
{
    switch (r) {
    case 1:  return "unspecified";
    case 2:  return "previous authentication no longer valid";
    case 3:  return "station leaving";
    case 4:  return "inactivity";
    case 5:  return "AP cannot handle all stations";
    case 6:  return "class 2 frame from a non-authenticated station";
    case 7:  return "class 3 frame from a non-associated station";
    case 8:  return "station leaving the BSS";
    case 9:  return "station not authenticated";
    case 15: return "4-way handshake timeout";
    case 16: return "group key handshake timeout";
    case 23: return "802.1X authentication failed";
    default: return "";
    }
}

static uint8_t judge(const wf_frame_t *r, char *why, size_t len)
{
    if (!r->ap) {
        if (r->ap_n) snprintf(why, len, "no beacon from it for %lu s on channel %u",
                              (unsigned long)(r->ap_age_ms / 1000), (unsigned)r->ch);
        else         snprintf(why, len, "no beacon from it on channel %u", (unsigned)r->ch);
        return V_UNHEARD;
    }
    int d = r->rssi - r->ap_rssi, ad = d < 0 ? -d : d;
    uint16_t gap = (uint16_t)((r->seq - r->ap_seq) & 0xFFF);
    bool step = gap <= WF_SEQ_AHEAD || gap >= 4096 - WF_SEQ_BEHIND;
    int sgap = gap >= 2048 ? (int)gap - 4096 : (int)gap;
    if (ad >= WF_RSSI_SPOOF_DB) {
        snprintf(why, len, "signal %d dB off the AP's beacons (%d vs %d dBm)%s", ad, r->rssi, r->ap_rssi,
                 step ? "" : ", sequence out of step");
        return V_SPOOF;
    }
    if (!step && ad > WF_RSSI_MATCH_DB) {
        snprintf(why, len, "signal %d dB off and sequence %d from the AP's last beacon", ad, sgap);
        return V_SPOOF;
    }
    if (step && ad <= WF_RSSI_MATCH_DB) {
        snprintf(why, len, "signal within %d dB of the AP's beacons, sequence %d after its last", ad, sgap);
        return V_MATCH;
    }
    if (step) snprintf(why, len, "signal %d dB off the AP's beacons, sequence in step", ad);
    else      snprintf(why, len, "signal matches the AP's beacons, sequence %d from its last", sgap);
    return V_UNCLEAR;
}

static void ta_note(wf_t *w, const uint8_t ta[6], uint8_t v, int64_t at)
{
    wf_ta_t *e = NULL, *old = &w->ta[0];
    for (int i = 0; i < WF_TA; i++) {
        if (!memcmp(w->ta[i].ta, ta, 6) && w->ta[i].at_us) { e = &w->ta[i]; break; }
        if (w->ta[i].at_us < old->at_us) old = &w->ta[i];
    }
    if (!e || at - e->at_us > 60LL * 1000000) {   // new, or its last frame a minute ago: start again
        if (!e) e = old;
        memcpy(e->ta, ta, 6);
        e->worst = v;
    } else if (v > e->worst) {
        e->worst = v;
    }
    e->at_us = at;
}

// A buffer for one card line, or NULL (counted) when the minute's lines are
// used up or there is no memory.
static char *line_new(wf_t *w)
{
    int64_t now = esp_timer_get_time();
    if (now - w->win_us >= 60LL * 1000000) { w->win_us = now; w->win_n = 0; }
    char *line = w->win_n < WF_LINES_PER_MIN ? heap_caps_malloc(WF_LINE_MAX, MALLOC_CAP_SPIRAM) : NULL;
    if (!line) w->lines_dropped++;
    return line;
}

// line (from line_new) to the card; the SD writer owns it from here.
static void card_line(wf_t *w, char *line, int n)
{
    if (n <= 0 || n >= WF_LINE_MAX) {
        w->lines_dropped++;
        free(line);
        return;
    }
    w->win_n++;
    sd_log_line(line, (size_t)n);               // frees it
}

static void line_frame(wf_t *w, const wf_frame_t *r, uint8_t v, const char *why, uint32_t ts)
{
    char *line = line_new(w);
    if (!line) return;
    char ta[WIFI_MAC_STR_LEN], bs[WIFI_MAC_STR_LEN], ap[96];
    wifi_manager_format_mac(r->ta, ta, sizeof(ta));
    wifi_manager_format_mac(r->bssid, bs, sizeof(bs));
    if (r->ap_n) snprintf(ap, sizeof(ap), "{\"rssi\":%d,\"seq\":%u,\"age_ms\":%lu,\"beacons\":%lu}",
                          r->ap_rssi, (unsigned)r->ap_seq, (unsigned long)r->ap_age_ms, (unsigned long)r->ap_n);
    else         strlcpy(ap, "null", sizeof(ap));
    uint32_t missed = s_missed, lost = missed - w->missed_seen;
    w->missed_seen = missed;
    int n = snprintf(line, WF_LINE_MAX,
        "{\"kind\":\"deauth\",\"ts\":%lu,\"frame\":\"%s\",\"to\":\"%s\",\"ta\":\"%s\",\"bssid\":\"%s\","
        "\"rssi\":%d,\"ch\":%u,\"seq\":%u,\"reason\":%u,\"reason_name\":\"%s\",\"ap\":%s,"
        "\"verdict\":\"%s\",\"why\":\"%s\",\"missed\":%lu,\"lines_dropped\":%lu}\n",
        (unsigned long)ts, r->sub == 12 ? "deauth" : "disassoc", r->to_us ? "this board" : "broadcast",
        ta, bs, r->rssi, (unsigned)r->ch, (unsigned)r->seq, (unsigned)r->reason, reason_name(r->reason), ap,
        VERDICT[v], why, (unsigned long)lost, (unsigned long)w->lines_dropped);
    card_line(w, line, n);
}

// The disconnect the event loop stored: which frame explains it, if one was
// seen (addressed to this board, or broadcast under its access point).
static void disc_service(wf_t *w, uint32_t wall_now, int64_t now)
{
    bool pending;
    int64_t at;
    uint8_t bssid[6], reason;
    int8_t rssi;
    portENTER_CRITICAL(&s_mux);
    pending = s_disc.pending;
    s_disc.pending = false;
    at = s_disc.at_us;
    memcpy(bssid, s_disc.bssid, 6);
    reason = s_disc.reason;
    rssi = s_disc.rssi;
    portEXIT_CRITICAL(&s_mux);
    if (!pending) return;

    const wf_recent_t *hit = NULL;
    for (int i = 0; i < w->recent_n; i++) {
        const wf_recent_t *c = &w->recent[i];
        if (c->f.at_us > at + 500000 || at - c->f.at_us > (int64_t)WF_DISC_BEFORE_MS * 1000) continue;
        if (!c->f.to_us && memcmp(c->f.bssid, bssid, 6)) continue;
        if (!hit || c->f.at_us > hit->f.at_us) hit = c;
    }
    w->disc.set = true;
    w->disc.captured = hit != NULL;
    w->disc.at_us = at;
    w->disc.reason = reason;
    w->disc.v = hit ? hit->v : V_UNHEARD;
    if (hit) memcpy(w->disc.ta, hit->f.ta, 6);
    else     memset(w->disc.ta, 0, 6);

    char bs[WIFI_MAC_STR_LEN], ta[WIFI_MAC_STR_LEN];
    wifi_manager_format_mac(bssid, bs, sizeof(bs));
    wifi_manager_format_mac(w->disc.ta, ta, sizeof(ta));
    ESP_LOGW(TAG, "Disconnected by %s, reason %u %s: %s", bs, (unsigned)reason, reason_name(reason),
             hit ? VERDICT[hit->v] : "the frame was not captured");
    char *line = line_new(w);
    if (!line) return;
    uint32_t ts = wall_now - (uint32_t)((now - at) / 1000000);
    int n = snprintf(line, WF_LINE_MAX,
        "{\"kind\":\"deauth\",\"ts\":%lu,\"frame\":\"disconnect\",\"bssid\":\"%s\",\"reason\":%u,"
        "\"reason_name\":\"%s\",\"rssi\":%d,\"captured\":%s,\"ta\":\"%s\",\"verdict\":\"%s\"}\n",
        (unsigned long)ts, bs, (unsigned)reason, reason_name(reason), rssi, hit ? "true" : "false",
        hit ? ta : "", hit ? VERDICT[hit->v] : "frame not captured");
    card_line(w, line, n);
}

void wifi_forensics_service(void)
{
    wf_t *w = W;
    if (!w) return;
    int64_t now = esp_timer_get_time();
    uint32_t wall = (uint32_t)time(NULL);
    uint32_t t = s_tail, h = __atomic_load_n(&s_head, __ATOMIC_ACQUIRE);
    while (t != h) {
        wf_frame_t r = w->ring[t % WF_RING];    // copied, then the slot is free
        t++;
        __atomic_store_n(&s_tail, t, __ATOMIC_RELEASE);
        char why[96];
        uint8_t v = judge(&r, why, sizeof(why));
        ta_note(w, r.ta, v, r.at_us);
        if (w->recent_n == WF_RECENT) memmove(w->recent, w->recent + 1, sizeof(w->recent[0]) * (WF_RECENT - 1));
        else w->recent_n++;
        w->recent[w->recent_n - 1] = (wf_recent_t){ .f = r, .v = v };
        line_frame(w, &r, v, why, wall - (uint32_t)((now - r.at_us) / 1000000));
    }
    disc_service(w, wall, now);
}

bool wifi_forensics_verdict(const uint8_t ta[6], uint32_t span_ms, char *out, size_t len)
{
    wf_t *w = W;
    if (!w) return false;
    int64_t now = esp_timer_get_time();
    for (int i = 0; i < WF_TA; i++) {
        const wf_ta_t *e = &w->ta[i];
        if (!e->at_us || memcmp(e->ta, ta, 6) || now - e->at_us > (int64_t)span_ms * 1000) continue;
        strlcpy(out, VERDICT[e->worst], len);
        return true;
    }
    return false;
}

bool wifi_forensics_disconnect(uint32_t span_ms, char *out, size_t len)
{
    wf_t *w = W;
    if (!w || !w->disc.set || esp_timer_get_time() - w->disc.at_us > (int64_t)span_ms * 1000) return false;
    snprintf(out, len, "reason %u, %s", (unsigned)w->disc.reason,
             w->disc.captured ? VERDICT[w->disc.v] : "frame not captured");
    return true;
}

void wifi_forensics_init(void)
{
    if (W) return;
    W = heap_caps_calloc(1, sizeof(*W), MALLOC_CAP_SPIRAM);
    if (!W) { ESP_LOGE(TAG, "Deauth forensics off: no memory"); return; }
    esp_wifi_get_mac(WIFI_IF_STA, s_mac);
    esp_err_t err = esp_event_handler_instance_register(WIFI_EVENT, WIFI_EVENT_STA_DISCONNECTED,
                                                        on_disconnect, NULL, NULL);
    ESP_LOGI(TAG, "Deauth forensics: %u B in PSRAM, %d access points by their beacons; disconnect reasons %s",
             (unsigned)sizeof(*W), WF_APS, err == ESP_OK ? "on" : esp_err_to_name(err));
}
