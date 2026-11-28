// Traffic statistics from the router's IPFIX flows. See traffic_stats.h.
// Fork addition, Robert Mech.
//
// Everything here runs on the router task except traffic_stats_snapshot()
// and traffic_stats_flush() (admin task), which take the same lock. The state
// is one PSRAM struct; the card is read and written through stdio (the load,
// router task) and sd_log's writer (the saves).

#include "traffic_stats.h"
#include "correlate.h"
#include "dest_group.h"
#include "sd_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_rom_crc.h"
#include <math.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static const char *TAG = "TRAFFIC";

#define CLOCK_OK        1600000000u     // a unix time before this is an unset clock
#define LOAD_GIVE_UP_S  180             // no card by then: start without the file
#define LOCK_WAIT_MS    50
#define CLOCK_SLACK_S   300             // a record this far past our clock is clamped to it

_Static_assert(TRAFFIC_DST_BITS == 1024, "the address hash takes 10 bits");
_Static_assert(TRAFFIC_DEVICES % 8 == 0, "device slot bitmaps are whole bytes");

typedef struct {
    char     magic[4];                  // "SSTR"
    uint16_t version;
    uint16_t hdr;                       // sizeof(file_hdr_t)
    uint32_t size;                      // sizeof(traffic_t)
    uint32_t crc;                       // CRC-32 of the body
} file_hdr_t;

static traffic_t        *T;
static SemaphoreHandle_t s_lock;
static volatile bool     s_load_started, s_load_done;   // the load helper sets done
static bool              s_save_armed;
static uint32_t          s_loaded, s_saved, s_lost;
static int64_t           s_next_save;
static uint32_t          s_dc_q, s_dc_day;       // the local day of the last quarter hour asked about

static int64_t up_s(void) { return esp_timer_get_time() / 1000000LL; }

// ── Calendar ──────────────────────────────────────────────────────────────────

// Days since 1970-01-01 of a proleptic Gregorian date (H. Hinnant's days_from_civil).
static int32_t days_from_civil(int y, unsigned m, unsigned d)
{
    y -= m <= 2;
    int era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + (int32_t)doe - 719468;
}

uint32_t traffic_stats_local_day(uint32_t t)
{
    time_t tt = (time_t)t;
    struct tm lt;
    localtime_r(&tt, &lt);
    int32_t d = days_from_civil(lt.tm_year + 1900, (unsigned)lt.tm_mon + 1, (unsigned)lt.tm_mday);
    return d > 0 ? (uint32_t)d : 0;
}

// The local day of ts, worked out once per quarter hour (every UTC offset in
// use is a whole number of quarter hours, so local midnight starts one).
static uint32_t day_of(uint32_t ts)
{
    uint32_t q = ts / 900;
    if (q != s_dc_q) { s_dc_q = q; s_dc_day = traffic_stats_local_day(ts); }
    return s_dc_day;
}

// ── Distinct addresses ────────────────────────────────────────────────────────

uint32_t traffic_stats_distinct(const uint8_t *bits)
{
    unsigned zero = 0;
    for (int i = 0; i < TRAFFIC_DST_BITS / 8; i++) zero += 8 - (unsigned)__builtin_popcount(bits[i]);
    const float m = TRAFFIC_DST_BITS;
    if (zero == 0) return (uint32_t)(m * logf(m));          // saturated: the map's ceiling
    return (uint32_t)lroundf(-m * logf((float)zero / m));
}

static unsigned dst_bit(uint32_t ip) { return (ip * 2654435761u) >> 22; }

// ── Rolling the buckets (lock held) ──────────────────────────────────────────

static void dev_day_roll(traffic_dev_t *d, uint32_t today)
{
    if (d->dst_day == today) return;
    d->dst_prev = d->dst_day + 1 == today ? (uint16_t)traffic_stats_distinct(d->dst_bits) : 0;
    memset(d->dst_bits, 0, sizeof(d->dst_bits));
    d->dst_day = today;
}

static void roll_hours(uint32_t h)
{
    uint32_t from = T->cur_hour + 1;
    if (!T->cur_hour || h - T->cur_hour >= TRAFFIC_HOURS) from = h - TRAFFIC_HOURS + 1;
    for (uint32_t x = from; x <= h; x++) {
        unsigned s = x % TRAFFIC_HOURS;
        if (T->hour_id[s] == x) continue;
        T->hour_id[s] = x;
        memset(&T->lan_hour[s], 0, sizeof(T->lan_hour[s]));
        for (int i = 0; i < TRAFFIC_DEVICES; i++) {
            memset(&T->dev[i].hour[s], 0, sizeof(traffic_pair_t));
            memset(&T->known_hour[i][s], 0, sizeof(traffic_pair_t));
        }
    }
    T->cur_hour = h;
}

static void roll_days(uint32_t d)
{
    uint32_t from = T->cur_day + 1;
    if (!T->cur_day || d - T->cur_day >= TRAFFIC_DAYS) from = d - TRAFFIC_DAYS + 1;
    for (uint32_t x = from; x <= d; x++) {
        unsigned s = x % TRAFFIC_DAYS;
        if (T->day_id[s] == x) continue;
        T->day_id[s] = x;
        memset(&T->lan_day[s], 0, sizeof(T->lan_day[s]));
        for (int i = 0; i < TRAFFIC_DEVICES; i++) {
            memset(&T->dev[i].day[s], 0, sizeof(traffic_pair_t));
            memset(&T->known_day[i][s], 0, sizeof(traffic_pair_t));
        }
    }
    T->cur_day = d;
    if (T->top_day != d) {
        if (T->top_day + 1 == d) T->top[1] = T->top[0];
        else memset(&T->top[1], 0, sizeof(T->top[1]));
        memset(&T->top[0], 0, sizeof(T->top[0]));
        T->top_day = d;
    }
}

static void roll_fives(uint32_t f)
{
    uint32_t from = T->cur_five + 1;
    if (!T->cur_five || f - T->cur_five >= TRAFFIC_FIVES) from = f - TRAFFIC_FIVES + 1;
    for (uint32_t x = from; x <= f; x++) {
        unsigned s = x % TRAFFIC_FIVES;
        if (T->five_id[s] == x) continue;
        T->five_id[s] = x;
        memset(&T->lan_five[s], 0, sizeof(T->lan_five[s]));
    }
    T->cur_five = f;
}

// ── Recording (router task, lock held) ───────────────────────────────────────

static int dev_slot(uint32_t ip, uint32_t ts)
{
    static int hint;                        // a datagram's records often name the same device
    if (T->dev[hint].ip == ip) return hint;
    int free_i = -1, old_i = 0;
    for (int i = 0; i < TRAFFIC_DEVICES; i++) {
        const traffic_dev_t *d = &T->dev[i];
        if (d->ip == ip) return hint = i;
        if (!d->ip) { if (free_i < 0) free_i = i; continue; }
        if (d->last < T->dev[old_i].last || !T->dev[old_i].ip) old_i = i;
    }
    int i = free_i >= 0 ? free_i : old_i;
    traffic_dev_t *d = &T->dev[i];
    memset(d, 0, sizeof(*d));
    memset(T->known_hour[i], 0, sizeof(T->known_hour[i]));
    memset(T->known_day[i], 0, sizeof(T->known_day[i]));
    d->ip = ip;
    d->first = ts;
    d->dst_day = T->cur_day;
    // The slot's old device leaves the top tables' device maps.
    for (int k = 0; k < 2; k++) {
        for (int j = 0; j < TRAFFIC_TOP_DST; j++) T->top[k].dst[j].devs[i / 8] &= (uint8_t)~(1u << (i % 8));
        for (int j = 0; j < TRAFFIC_TOP_PORTS; j++) T->top[k].port[j].devs[i / 8] &= (uint8_t)~(1u << (i % 8));
    }
    return hint = i;
}

static void pair_add(traffic_pair_t *p, bool out, uint64_t bytes)
{
    if (out) p->out += bytes; else p->in += bytes;
}

// A top-table entry's estimate: its own bytes plus what it took over.
#define EST(x) ((x)->out + (x)->in + (x)->err)

static void top_note(traffic_top_t *t, int di, uint32_t remote, uint16_t rport, uint8_t proto, bool out,
                     uint64_t bytes, uint32_t ts)
{
    traffic_dst_t *d = NULL, *low = NULL;
    for (int i = 0; i < TRAFFIC_TOP_DST; i++) {
        traffic_dst_t *x = &t->dst[i];
        if (x->ip == remote) { d = x; break; }
        if (!low || (low->ip && (!x->ip || EST(x) < EST(low)))) low = x;
    }
    if (!d) {                               // Space-Saving: take the smallest, inherit its estimate
        uint64_t err = low->ip ? EST(low) : 0;
        d = low;
        memset(d, 0, sizeof(*d));
        d->ip = remote;
        d->err = err;
    }
    if (out) d->out += bytes; else d->in += bytes;
    d->flows++;
    d->last = ts;
    d->port = rport;
    d->proto = proto;
    d->devs[di / 8] |= (uint8_t)(1u << (di % 8));

    traffic_port_t *p = NULL, *plow = NULL;
    for (int i = 0; i < TRAFFIC_TOP_PORTS; i++) {
        traffic_port_t *x = &t->port[i];
        if (x->flows && x->port == rport && x->proto == proto) { p = x; break; }
        if (!plow || (plow->flows && (!x->flows || EST(x) < EST(plow)))) plow = x;
    }
    if (!p) {
        uint64_t err = plow->flows ? EST(plow) : 0;
        p = plow;
        memset(p, 0, sizeof(*p));
        p->port = rport;
        p->proto = proto;
        p->err = err;
    }
    if (out) p->out += bytes; else p->in += bytes;
    p->flows++;
    p->devs[di / 8] |= (uint8_t)(1u << (di % 8));
}

void traffic_stats_note(uint32_t inside, uint32_t remote, uint16_t rport, uint8_t proto, bool out,
                        uint64_t bytes, uint64_t pkts, uint32_t ts)
{
    if (!T || !inside || ts < CLOCK_OK) return;
    uint32_t now = (uint32_t)time(NULL);
    if (now >= CLOCK_OK && ts > now + CLOCK_SLACK_S) ts = now;     // a router clock running ahead
    // The destination's group, before this lock (the groups' lock is a leaf).
    dgroup_hit_t hit;
    // Port rules only for the device's own sends: inbound, the remote port of
    // a connection from outside is its client's source port.
    bool known = dgroup_match(remote, out ? rport : 0, proto, &hit) && hit.expected;
    if (xSemaphoreTake(s_lock, pdMS_TO_TICKS(LOCK_WAIT_MS)) != pdTRUE) { s_lost++; return; }
    uint32_t h = ts / 3600, f = ts / 300, d = day_of(ts);
    if (h > T->cur_hour) roll_hours(h);
    if (f > T->cur_five) roll_fives(f);
    if (d > T->cur_day) roll_days(d);

    int di = dev_slot(inside, ts);
    traffic_dev_t *dv = &T->dev[di];
    dev_day_roll(dv, T->cur_day);
    if (out) { dv->out += bytes; dv->pkts_out += (uint32_t)pkts; }
    else     { dv->in += bytes;  dv->pkts_in += (uint32_t)pkts; }
    dv->flows++;
    if (ts > dv->last) dv->last = ts;
    dv->dst_bits[dst_bit(remote) / 8] |= (uint8_t)(1u << (dst_bit(remote) % 8));
    // Unusual ports: the device's own sends only (inbound, the remote port of a
    // connection from outside is its client's source port, not a service),
    // and not to an expected group (one with a port rule names that port).
    int odd = out && !known ? correlate_odd_port_index(rport) : -1;
    if (odd >= 0 && odd < 16) { dv->odd |= (uint16_t)(1u << odd); dv->odd_last = ts; }

    bool late = true;
    unsigned hs = h % TRAFFIC_HOURS;
    if (T->hour_id[hs] == h) {
        pair_add(&dv->hour[hs], out, bytes);
        pair_add(&T->lan_hour[hs], out, bytes);
        if (known) pair_add(&T->known_hour[di][hs], out, bytes);
        late = false;
    }
    unsigned ds = d % TRAFFIC_DAYS;
    if (T->day_id[ds] == d) {
        pair_add(&dv->day[ds], out, bytes);
        pair_add(&T->lan_day[ds], out, bytes);
        if (known) pair_add(&T->known_day[di][ds], out, bytes);
    }
    unsigned fs = f % TRAFFIC_FIVES;
    if (T->five_id[fs] == f) pair_add(&T->lan_five[fs], out, bytes);
    if (late) T->late++;

    if (d == T->top_day) top_note(&T->top[0], di, remote, rport, proto, out, bytes, ts);
    if (out) T->out += bytes; else T->in += bytes;
    if (!T->since) T->since = ts;
    T->records++;
    xSemaphoreGive(s_lock);
}

// ── Card ──────────────────────────────────────────────────────────────────────

static void save(void)
{
    size_t len = sizeof(file_hdr_t) + sizeof(traffic_t);
    uint8_t *buf = heap_caps_malloc(len, MALLOC_CAP_SPIRAM);
    if (!buf) { ESP_LOGW(TAG, "save skipped: out of memory"); return; }
    if (xSemaphoreTake(s_lock, pdMS_TO_TICKS(500)) != pdTRUE) { free(buf); return; }
    memcpy(buf + sizeof(file_hdr_t), T, sizeof(traffic_t));
    xSemaphoreGive(s_lock);
    file_hdr_t h = { .magic = { 'S', 'S', 'T', 'R' }, .version = TRAFFIC_VERSION,
                     .hdr = sizeof(file_hdr_t), .size = sizeof(traffic_t) };
    h.crc = esp_rom_crc32_le(0, buf + sizeof(file_hdr_t), sizeof(traffic_t));
    memcpy(buf, &h, sizeof(h));
    if (sd_log_write_file(TRAFFIC_FILE, buf, len)) s_saved = (uint32_t)time(NULL);    // buf is sd_log's now
}

static void load(void)
{
    FILE *fp = fopen(TRAFFIC_FILE, "rb");
    if (!fp) { ESP_LOGI(TAG, "No %s yet: starting empty", TRAFFIC_FILE); return; }
    file_hdr_t h;
    traffic_t *b = heap_caps_calloc(1, sizeof(traffic_t), MALLOC_CAP_SPIRAM);
    // Version 1 is this layout without the known_* tables at the end.
    const size_t v1 = offsetof(traffic_t, known_hour);
    bool ok = b && fread(&h, 1, sizeof(h), fp) == sizeof(h) && !memcmp(h.magic, "SSTR", 4) && h.hdr == sizeof(h) &&
              ((h.version == TRAFFIC_VERSION && h.size == sizeof(traffic_t)) || (h.version == 1 && h.size == v1)) &&
              fread(b, 1, h.size, fp) == h.size &&
              esp_rom_crc32_le(0, (const uint8_t *)b, h.size) == h.crc;
    fclose(fp);
    if (!ok) { ESP_LOGW(TAG, "%s ignored: not a version %d file of this layout, or damaged", TRAFFIC_FILE, TRAFFIC_VERSION); free(b); return; }
    if (xSemaphoreTake(s_lock, pdMS_TO_TICKS(1000)) == pdTRUE) {
        uint32_t lost = T->records;
        memcpy(T, b, sizeof(traffic_t));
        xSemaphoreGive(s_lock);
        s_loaded = (uint32_t)time(NULL);
        ESP_LOGI(TAG, "Loaded %s (version %u): %lu records since %lu (%lu counted before the load are dropped)",
                 TRAFFIC_FILE, (unsigned)h.version, (unsigned long)T->records, (unsigned long)T->since,
                 (unsigned long)lost);
    }
    free(b);
}

// ── Router task ───────────────────────────────────────────────────────────────

bool traffic_stats_init(void)
{
    T = heap_caps_calloc(1, sizeof(traffic_t), MALLOC_CAP_SPIRAM);
    s_lock = xSemaphoreCreateMutex();
    if (!T || !s_lock) {
        ESP_LOGE(TAG, "Traffic statistics off: out of memory");
        free(T);
        T = NULL;
        return false;
    }
    ESP_LOGI(TAG, "Traffic statistics: %u B in PSRAM, %d devices, %d h hourly, %d days daily",
             (unsigned)sizeof(traffic_t), TRAFFIC_DEVICES, TRAFFIC_HOURS, TRAFFIC_DAYS);
    return true;
}

// Short-lived, internal stack: the FATFS read stays off the router task's
// small PSRAM stack, and the router task keeps draining its rings meanwhile.
static void load_task(void *arg)
{
    (void)arg;
    load();
    s_load_done = true;
    vTaskDelete(NULL);
}

void traffic_stats_service(void)
{
    if (!T) return;
    int64_t now_up = up_s();
    if (!s_load_done) {
        if (!s_load_started) {
            sd_status_t st;
            sd_log_status(&st);
            if (st.mounted) {
                s_load_started = true;
                if (xTaskCreatePinnedToCore(load_task, "trload", TRAFFIC_LOAD_STACK, NULL, TRAFFIC_LOAD_PRIO, NULL,
                                            TRAFFIC_LOAD_CORE) != pdPASS) {
                    ESP_LOGW(TAG, "%s not read: no memory for the load task", TRAFFIC_FILE);
                    s_load_done = true;
                }
            } else if (now_up >= LOAD_GIVE_UP_S) {
                s_load_done = true;             // no card: RAM only
            }
        }
        return;
    }
    if (!s_save_armed) { s_save_armed = true; s_next_save = now_up + TRAFFIC_SAVE_S; }
    uint32_t now = (uint32_t)time(NULL);
    if (now < CLOCK_OK) return;
    // A state from the future (a clock that ran ahead) would never be reached
    // again: start over.
    if (T->cur_hour > now / 3600 + 2 && xSemaphoreTake(s_lock, pdMS_TO_TICKS(LOCK_WAIT_MS)) == pdTRUE) {
        ESP_LOGW(TAG, "State is ahead of the clock (hour %lu, now %lu): cleared",
                 (unsigned long)T->cur_hour, (unsigned long)(now / 3600));
        memset(T, 0, sizeof(*T));
        xSemaphoreGive(s_lock);
    }
    // Roll the buckets with the clock, so a quiet hour or day reads as zero.
    if (xSemaphoreTake(s_lock, pdMS_TO_TICKS(LOCK_WAIT_MS)) == pdTRUE) {
        uint32_t h = now / 3600, f = now / 300, d = day_of(now);
        if (T->cur_hour && h > T->cur_hour) roll_hours(h);
        if (T->cur_five && f > T->cur_five) roll_fives(f);
        if (T->cur_day && d > T->cur_day) roll_days(d);
        xSemaphoreGive(s_lock);
    }
    if (now_up >= s_next_save) {
        s_next_save = now_up + TRAFFIC_SAVE_S;
        if (T->records) save();
    }
}

// ── Readers ───────────────────────────────────────────────────────────────────

bool traffic_stats_snapshot(traffic_t *out)
{
    if (!T || xSemaphoreTake(s_lock, pdMS_TO_TICKS(500)) != pdTRUE) return false;
    memcpy(out, T, sizeof(*out));
    xSemaphoreGive(s_lock);
    return true;
}

bool traffic_stats_device(uint32_t ip, traffic_one_t *out)
{
    memset(out, 0, sizeof(*out));
    if (!T || !ip || xSemaphoreTake(s_lock, pdMS_TO_TICKS(500)) != pdTRUE) return false;
    for (int i = 0; i < TRAFFIC_DEVICES; i++) {
        if (T->dev[i].ip != ip) continue;
        out->found = true;
        out->dev = T->dev[i];
        memcpy(out->known_hour, T->known_hour[i], sizeof(out->known_hour));
        memcpy(out->known_day, T->known_day[i], sizeof(out->known_day));
        break;
    }
    memcpy(out->hour_id, T->hour_id, sizeof(out->hour_id));
    memcpy(out->day_id, T->day_id, sizeof(out->day_id));
    out->cur_hour = T->cur_hour;
    out->cur_day = T->cur_day;
    xSemaphoreGive(s_lock);
    return true;
}

const char *traffic_stats_state(uint32_t *loaded, uint32_t *saved, uint32_t *lost)
{
    *loaded = s_loaded;
    *saved = s_saved;
    *lost = s_lost;
    if (!T) return "off";
    return s_load_done ? "ok" : "loading";
}

void traffic_stats_flush(uint32_t wait_ms)
{
    if (T && s_load_done && T->records) save();
    sd_log_settle(wait_ms);             // also whatever was queued before (dgroup_flush())
}
