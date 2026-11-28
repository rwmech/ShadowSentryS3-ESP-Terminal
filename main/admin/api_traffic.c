// Traffic routes on the admin port. See api_traffic.h. Fork addition, Robert Mech.
//
// Runs on the admin task (8 KB internal stack): the statistics are copied
// whole into a PSRAM snapshot per request, so the router task's lock is held
// only for the copy, and the reply is built in PSRAM too.

#include "api_traffic.h"
#include "traffic_stats.h"
#include "correlate.h"
#include "discovery.h"
#include "mikrotik.h"
#include "geoip.h"
#include "dest_group.h"
#include "rdns.h"
#include "json_esc.h"
#include "wifi_manager.h"
#include "lwip/sockets.h"
#include "lwip/ip4_addr.h"
#include "esp_heap_caps.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define SEND_TIMEOUT_S    10
#define TRAFFIC_JSON_MAX  (288 * 1024)  // 128 devices at up to about 650 B, 2 x 50 destinations at
                                        // up to about 800 B, 2 x 32 groups at up to about 400 B,
                                        // ports, 48 + 30 + 288 buckets (PSRAM)
#define DEVICE_ROOM       (128 * 1024)  // devices stop (and "devices_cut" counts the rest) when
                                        // less than this is left for the destinations, groups and ports
#define TOP_OUT           50            // destinations and ports listed per day
#define DEST_DEVS         8             // devices named per destination
#define QUERY_MAX         64

// ── Reply helpers ─────────────────────────────────────────────────────────────

typedef struct { char *b; size_t n, cap; bool full; } jb_t;

static void jb_fmt(jb_t *j, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void jb_fmt(jb_t *j, const char *fmt, ...)
{
    if (j->full) return;
    va_list ap;
    va_start(ap, fmt);
    int w = vsnprintf(j->b + j->n, j->cap - j->n, fmt, ap);
    va_end(ap);
    if (w < 0 || (size_t)w >= j->cap - j->n) { j->full = true; j->b[j->n] = '\0'; return; }
    j->n += (size_t)w;
}

// "key":"escaped value"
static void jb_kv(jb_t *j, const char *key, const char *val, size_t max)
{
    char esc[200];
    json_esc(val ? val : "", max, esc, sizeof(esc));
    jb_fmt(j, "\"%s\":\"%s\"", key, esc);
}

static void ip_s(uint32_t ip, char *b, size_t n)
{
    b[0] = '\0';
    if (ip) { ip4_addr_t a = { .addr = ip }; ip4addr_ntoa_r(&a, b, (int)n); }
}

static bool send_all(int sock, const void *p, size_t n)
{
    const char *c = p;
    while (n) {
        int r = send(sock, c, n, 0);
        if (r <= 0) return false;
        c += r;
        n -= (size_t)r;
    }
    return true;
}

static void send_json(int sock, const char *status, const char *body, size_t len)
{
    char hdr[256];
    int n = snprintf(hdr, sizeof(hdr),
        "HTTP/1.1 %s\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: %u\r\n"
        "Cache-Control: no-store\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "Connection: close\r\n\r\n",
        status, (unsigned)len);
    if (n <= 0 || n >= (int)sizeof(hdr)) return;
    if (send_all(sock, hdr, (size_t)n)) send_all(sock, body, len);
}

static void send_err(int sock, const char *status, const char *msg)
{
    char b[160];
    int n = snprintf(b, sizeof(b), "{\"error\":\"%s\"}", msg);     // msg: our own fixed text
    send_json(sock, status, b, (size_t)(n > 0 && n < (int)sizeof(b) ? n : 0));
}

// ── Query ─────────────────────────────────────────────────────────────────────

// key=value from the query, as is (the values taken here need no decoding),
// bounded. False if absent or too long.
static bool qparam(const char *q, const char *key, char *out, size_t cap)
{
    size_t kl = strlen(key);
    for (const char *p = q; p && *p; ) {
        const char *amp = strchr(p, '&');
        size_t seg = amp ? (size_t)(amp - p) : strlen(p);
        if (seg > kl && p[kl] == '=' && !strncmp(p, key, kl)) {
            size_t vl = seg - kl - 1;
            if (vl >= cap) return false;
            memcpy(out, p + kl + 1, vl);
            out[vl] = '\0';
            return true;
        }
        p = amp ? amp + 1 : NULL;
    }
    return false;
}

static bool parse_ipv4(const char *t, uint32_t *out)
{
    uint8_t b[4];
    for (int i = 0; i < 4; i++) {
        if (*t < '0' || *t > '9') return false;
        unsigned v = 0, d = 0;
        while (*t >= '0' && *t <= '9') {
            v = v * 10 + (unsigned)(*t++ - '0');
            if (++d > 3 || v > 255) return false;
        }
        b[i] = (uint8_t)v;
        if (i < 3 && *t++ != '.') return false;
    }
    if (*t) return false;
    memcpy(out, b, 4);
    return true;
}

// ── Calendar ──────────────────────────────────────────────────────────────────

// "YYYY-MM-DD" of a day number (days since 1970-01-01; H. Hinnant's civil_from_days).
static void day_s(uint32_t z, char *b, size_t n)
{
    int32_t zz = (int32_t)z + 719468;
    int32_t era = zz / 146097;
    unsigned doe = (unsigned)(zz - era * 146097);
    unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int y = (int)yoe + era * 400;
    unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    unsigned mp = (5 * doy + 2) / 153;
    unsigned d = doy - (153 * mp + 2) / 5 + 1;
    unsigned m = mp < 10 ? mp + 3 : mp - 9;
    snprintf(b, n, "%04d-%02u-%02u", y + (m <= 2), m, d);
}

// ── Work area (PSRAM, per request) ────────────────────────────────────────────

typedef struct { int slot; uint64_t out, in; } win_t;      // one device's window totals

typedef struct {
    traffic_t snap;
    bool      in_win_h[TRAFFIC_HOURS];      // hour slot inside the window
    bool      in_win_d[TRAFFIC_DAYS];
    bool      last24[TRAFFIC_HOURS];        // hour slot inside the last 24 h
    bool      night[TRAFFIC_HOURS];         // ... and 00:00-05:59 local
    win_t     order[TRAFFIC_DEVICES];
    int       idx[TRAFFIC_TOP_DST];
    mikrotik_host_t host;                   // one device's router record at a time
    // One day's destination groups (top_json()): totals over all its entries.
    struct { uint16_t id; bool expected; char name[DGROUP_NAME_LEN]; uint64_t out, in; uint32_t dests;
             uint8_t devs[TRAFFIC_DEVICES / 8]; } grp[DGROUP_MAX];
    int       n_grp;
} work_t;

static work_t *work_new(void)
{
    work_t *w = heap_caps_calloc(1, sizeof(work_t), MALLOC_CAP_SPIRAM);
    if (w && !traffic_stats_snapshot(&w->snap)) { free(w); w = NULL; }
    return w;
}

static void odd_list(jb_t *j, uint16_t bits)
{
    jb_fmt(j, "\"odd\":[");
    int n = 0;
    for (int i = 0; i < 16; i++) {
        uint16_t port;
        const char *what;
        if ((bits & (1u << i)) && correlate_odd_port_at(i, &port, &what)) jb_fmt(j, "%s%u", n++ ? "," : "", port);
    }
    jb_fmt(j, "]");
}

static void hours_json(jb_t *j, const uint32_t *hour_id, uint32_t cur, const traffic_pair_t *h)
{
    jb_fmt(j, "\"hours\":[");
    for (int k = cur ? TRAFFIC_HOURS - 1 : -1, first = 1; k >= 0; k--) {     // none before the first record
        uint32_t id = cur - (uint32_t)k;
        unsigned s = id % TRAFFIC_HOURS;
        bool ok = cur && hour_id[s] == id;
        jb_fmt(j, "%s{\"t\":%lu,\"out\":%llu,\"in\":%llu}", first ? "" : ",", (unsigned long)id * 3600UL,
               ok ? (unsigned long long)h[s].out : 0ULL, ok ? (unsigned long long)h[s].in : 0ULL);
        first = 0;
    }
    jb_fmt(j, "]");
}

static void days_json(jb_t *j, const uint32_t *day_id, uint32_t cur, const traffic_pair_t *d)
{
    jb_fmt(j, "\"days\":[");
    for (int k = cur ? TRAFFIC_DAYS - 1 : -1, first = 1; k >= 0; k--) {
        uint32_t id = cur - (uint32_t)k;
        unsigned s = id % TRAFFIC_DAYS;
        bool ok = cur && day_id[s] == id;
        char ds[12];
        day_s(id, ds, sizeof(ds));
        jb_fmt(j, "%s{\"d\":\"%s\",\"out\":%llu,\"in\":%llu}", first ? "" : ",", ds,
               ok ? (unsigned long long)d[s].out : 0ULL, ok ? (unsigned long long)d[s].in : 0ULL);
        first = 0;
    }
    jb_fmt(j, "]");
}

// Today's distinct estimate and yesterday's, as the device's map stands.
static void dst_counts(uint32_t cur_day, const traffic_dev_t *d, uint32_t *today, uint32_t *yday)
{
    if (d->dst_day == cur_day) { *today = traffic_stats_distinct(d->dst_bits); *yday = d->dst_prev; }
    else { *today = 0; *yday = d->dst_day + 1 == cur_day ? traffic_stats_distinct(d->dst_bits) : 0; }
}

// ── GET /api/traffic ──────────────────────────────────────────────────────────

static int cmp_order(const void *a, const void *b)
{
    const win_t *x = a, *y = b;
    uint64_t bx = x->out + x->in, by = y->out + y->in;
    return bx < by ? 1 : bx > by ? -1 : 0;
}

static const traffic_top_t *s_cmp_top;
static int cmp_dst(const void *a, const void *b)
{
    const traffic_dst_t *x = &s_cmp_top->dst[*(const int *)a], *y = &s_cmp_top->dst[*(const int *)b];
    uint64_t bx = x->out + x->in, by = y->out + y->in;
    return bx < by ? 1 : bx > by ? -1 : 0;
}
static int cmp_port(const void *a, const void *b)
{
    const traffic_port_t *x = &s_cmp_top->port[*(const int *)a], *y = &s_cmp_top->port[*(const int *)b];
    uint64_t bx = x->out + x->in, by = y->out + y->in;
    return bx < by ? 1 : bx > by ? -1 : 0;
}

static int ndev(const uint8_t *devs)
{
    int n = 0;
    for (int i = 0; i < TRAFFIC_DEVICES / 8; i++) n += __builtin_popcount(devs[i]);
    return n;
}

// ,"group":{...} or ,"group":null
static void group_json(jb_t *j, const dgroup_hit_t *h)
{
    if (!h->id) { jb_fmt(j, ",\"group\":null"); return; }
    jb_fmt(j, ",\"group\":{\"id\":%u,", (unsigned)h->id);
    jb_kv(j, "name", h->name, sizeof(h->name));
    jb_fmt(j, ",\"expected\":%s,\"via\":\"%s\",", h->expected ? "true" : "false", dgroup_via_key(h->via));
    jb_kv(j, "by", h->by, sizeof(h->by));
    jb_fmt(j, "}");
}

// A destination's name: the router's DNS cache, else Pi-hole's DNS log (the
// name a device asked for), else reverse DNS (rdns.h; asked for here when
// there is none yet, answered on a later refresh). Returns its source,
// "router_dns", "pihole", "rdns" or "".
static const char *dest_name(uint32_t ip, char *name, size_t len)
{
    name[0] = '\0';
    if (mikrotik_dns_name(ip, name, len) && name[0]) return "router_dns";
    correlate_answer_t a;
    if (correlate_pihole_answers(0, NULL, &ip, 1, &a) && a.found && a.name[0]) {
        strlcpy(name, a.name, len);
        return "pihole";
    }
    if (rdns_name(ip, name, len)) return "rdns";
    rdns_want(ip);
    name[0] = '\0';
    return "";
}

static void group_add(work_t *w, const dgroup_hit_t *h, const traffic_dst_t *d)
{
    int g = 0;
    while (g < w->n_grp && w->grp[g].id != h->id) g++;
    if (g == w->n_grp) {
        if (w->n_grp >= DGROUP_MAX) return;
        memset(&w->grp[g], 0, sizeof(w->grp[g]));
        w->grp[g].id = h->id;
        strlcpy(w->grp[g].name, h->name, sizeof(w->grp[g].name));
        w->n_grp++;
    }
    w->grp[g].out += d->out;
    w->grp[g].in += d->in;
    w->grp[g].dests++;
    if (h->expected) w->grp[g].expected = true;
    for (int i = 0; i < TRAFFIC_DEVICES / 8; i++) w->grp[g].devs[i] |= d->devs[i];
}

static void top_json(jb_t *j, work_t *w, const traffic_top_t *top)
{
    const traffic_t *t = &w->snap;
    int n = 0;
    for (int i = 0; i < TRAFFIC_TOP_DST; i++) if (top->dst[i].ip) w->idx[n++] = i;
    s_cmp_top = top;                      // admin task only: one request at a time
    qsort(w->idx, (size_t)n, sizeof(int), cmp_dst);
    jb_fmt(j, "{\"dests\":[");
    for (int k = 0; k < n && k < TOP_OUT; k++) {
        const traffic_dst_t *d = &top->dst[w->idx[k]];
        char ip[16], name[64] = "";
        ip_s(d->ip, ip, sizeof(ip));
        const char *nsrc = dest_name(d->ip, name, sizeof(name));
        dgroup_hit_t hit;
        dgroup_match(d->ip, d->port, d->proto, &hit);
        geoip_info_t g;
        bool geo = geoip_lookup(d->ip, &g);
        jb_fmt(j, "%s{\"ip\":\"%s\",\"port\":%u,\"proto\":%u,\"out\":%llu,\"in\":%llu,\"flows\":%lu,\"last\":%lu,",
               k ? "," : "", ip, d->port, d->proto, (unsigned long long)d->out, (unsigned long long)d->in,
               (unsigned long)d->flows, (unsigned long)d->last);
        jb_kv(j, "name", name, sizeof(name));
        jb_fmt(j, ",\"name_src\":\"%s\"", nsrc);
        group_json(j, &hit);
        jb_fmt(j, ",");
        jb_kv(j, "cc", geo ? g.cc : "", sizeof(g.cc));
        jb_fmt(j, ",");
        jb_kv(j, "org", geo ? g.org : "", sizeof(g.org));
        jb_fmt(j, ",\"ndev\":%d,\"devices\":[", ndev(d->devs));
        for (int s = 0, m = 0; s < TRAFFIC_DEVICES && m < DEST_DEVS; s++) {
            if (!(d->devs[s / 8] & (1u << (s % 8))) || !t->dev[s].ip) continue;
            char dip[16];
            ip_s(t->dev[s].ip, dip, sizeof(dip));
            jb_fmt(j, "%s\"%s\"", m++ ? "," : "", dip);
        }
        jb_fmt(j, "]}");
    }
    n = 0;
    for (int i = 0; i < TRAFFIC_TOP_PORTS; i++) if (top->port[i].flows) w->idx[n++] = i;
    qsort(w->idx, (size_t)n, sizeof(int), cmp_port);
    jb_fmt(j, "],\"ports\":[");
    for (int k = 0; k < n && k < TOP_OUT; k++) {
        const traffic_port_t *p = &top->port[w->idx[k]];
        jb_fmt(j, "%s{\"port\":%u,\"proto\":%u,\"out\":%llu,\"in\":%llu,\"flows\":%lu,\"ndev\":%d}",
               k ? "," : "", p->port, p->proto, (unsigned long long)p->out, (unsigned long long)p->in,
               (unsigned long)p->flows, ndev(p->devs));
    }
    // Groups: over every entry of the day, not only the ones listed.
    w->n_grp = 0;
    for (int i = 0; i < TRAFFIC_TOP_DST; i++) {
        const traffic_dst_t *d = &top->dst[i];
        dgroup_hit_t hit;
        if (d->ip && dgroup_match(d->ip, d->port, d->proto, &hit)) group_add(w, &hit, d);
    }
    jb_fmt(j, "],\"groups\":[");
    for (int g = 0; g < w->n_grp; g++) {
        jb_fmt(j, "%s{\"id\":%u,", g ? "," : "", (unsigned)w->grp[g].id);
        jb_kv(j, "name", w->grp[g].name, sizeof(w->grp[g].name));
        jb_fmt(j, ",\"expected\":%s,\"out\":%llu,\"in\":%llu,\"dests\":%lu,\"ndev\":%d,\"devices\":[",
               w->grp[g].expected ? "true" : "false", (unsigned long long)w->grp[g].out,
               (unsigned long long)w->grp[g].in, (unsigned long)w->grp[g].dests, ndev(w->grp[g].devs));
        for (int s = 0, m = 0; s < TRAFFIC_DEVICES && m < DEST_DEVS; s++) {
            if (!(w->grp[g].devs[s / 8] & (1u << (s % 8))) || !t->dev[s].ip) continue;
            char dip[16];
            ip_s(t->dev[s].ip, dip, sizeof(dip));
            jb_fmt(j, "%s\"%s\"", m++ ? "," : "", dip);
        }
        jb_fmt(j, "]}");
    }
    jb_fmt(j, "]}");
}

// Statistics off (no flow collector, or no PSRAM): a plain 200 that says so, so
// the pages can show "off" or hide instead of an error. ip: the device route's
// address (already checked), NULL for the LAN route. True when answered.
static bool send_off(int sock, const char *ip)
{
    uint32_t loaded, saved, lost;
    if (strcmp(traffic_stats_state(&loaded, &saved, &lost), "off") != 0) return false;
    char b[96];
    int n = ip ? snprintf(b, sizeof(b), "{\"ip\":\"%s\",\"found\":false,\"state\":\"off\"}", ip)
               : snprintf(b, sizeof(b), "{\"state\":\"off\"}");
    send_json(sock, "200 OK", b, (size_t)(n > 0 && n < (int)sizeof(b) ? n : 0));
    return true;
}

static void get_traffic(int sock, const char *query)
{
    char win[8] = "24h";
    qparam(query, "window", win, sizeof(win));
    uint32_t hours = 0, days = 0;
    if (!strcmp(win, "1h")) hours = 1;
    else if (!strcmp(win, "24h")) hours = 24;
    else if (!strcmp(win, "7d")) days = 7;
    else if (!strcmp(win, "30d")) days = 30;
    else { send_err(sock, "400 Bad Request", "window is 1h, 24h, 7d or 30d"); return; }
    if (send_off(sock, NULL)) return;

    work_t *w = work_new();
    char *buf = heap_caps_malloc(TRAFFIC_JSON_MAX, MALLOC_CAP_SPIRAM);
    if (!w || !buf) {
        free(w); free(buf);
        send_err(sock, "503 Service Unavailable", "traffic statistics busy or out of memory");
        return;
    }
    traffic_t *t = &w->snap;
    uint32_t now = (uint32_t)time(NULL);
    // The window and the night hours, by slot. Hours count back from the
    // current hour (this hour so far is "1h"); days from today.
    for (int s = 0; s < TRAFFIC_HOURS; s++) {
        uint32_t id = t->hour_id[s];
        bool live = t->cur_hour && id && id <= t->cur_hour;
        w->in_win_h[s] = live && hours && t->cur_hour - id < hours;
        w->last24[s] = live && t->cur_hour - id < 24;
        if (w->last24[s]) {
            time_t ht = (time_t)id * 3600;
            struct tm lt;
            localtime_r(&ht, &lt);
            w->night[s] = lt.tm_hour < 6;
        }
    }
    for (int s = 0; s < TRAFFIC_DAYS; s++) {
        uint32_t id = t->day_id[s];
        w->in_win_d[s] = days && t->cur_day && id && id <= t->cur_day && t->cur_day - id < days;
    }

    // Each device's window totals.
    int nd = 0, used = 0;
    uint64_t tot_out = 0, tot_in = 0;
    for (int i = 0; i < TRAFFIC_DEVICES; i++) {
        const traffic_dev_t *d = &t->dev[i];
        if (!d->ip) continue;
        used++;
        uint64_t o = 0, n = 0;
        if (hours) { for (int s = 0; s < TRAFFIC_HOURS; s++) if (w->in_win_h[s]) { o += d->hour[s].out; n += d->hour[s].in; } }
        else       { for (int s = 0; s < TRAFFIC_DAYS; s++)  if (w->in_win_d[s]) { o += d->day[s].out;  n += d->day[s].in; } }
        if (!o && !n) continue;
        w->order[nd].slot = i;
        w->order[nd].out = o;
        w->order[nd].in = n;
        nd++;
        tot_out += o;
        tot_in += n;
    }
    qsort(w->order, (size_t)nd, sizeof(w->order[0]), cmp_order);

    uint32_t loaded, saved, lost;
    const char *state = traffic_stats_state(&loaded, &saved, &lost);
    jb_t j = { .b = buf, .cap = TRAFFIC_JSON_MAX };
    jb_fmt(&j, "{\"state\":\"%s\",\"loaded\":%lu,\"saved\":%lu,\"lost\":%lu,\"now\":%lu,\"since\":%lu,"
               "\"records\":%lu,\"late\":%lu,\"window\":\"%s\",\"window_s\":%lu,\"odd_ports\":[",
           state, (unsigned long)loaded, (unsigned long)saved, (unsigned long)lost, (unsigned long)now,
           (unsigned long)t->since, (unsigned long)t->records, (unsigned long)t->late, win,
           (unsigned long)(hours ? hours * 3600UL : days * 86400UL));
    for (int i = 0; i < 16; i++) {
        uint16_t port;
        const char *what;
        if (!correlate_odd_port_at(i, &port, &what)) break;
        jb_fmt(&j, "%s{\"port\":%u,", i ? "," : "", port);
        jb_kv(&j, "what", what, 32);
        jb_fmt(&j, "}");
    }
    jb_fmt(&j, "],\"totals\":{\"out\":%llu,\"in\":%llu,\"devices\":%d,\"active\":%d},",
           (unsigned long long)tot_out, (unsigned long long)tot_in, used, nd);
    rdns_stats_t rs;
    rdns_get_stats(&rs);
    jb_fmt(&j, "\"rdns\":{\"on\":%s,\"sent\":%lu,\"named\":%lu,\"none\":%lu,\"timeouts\":%lu,\"dropped\":%lu,\"cached\":%lu},",
           rs.on ? "true" : "false", (unsigned long)rs.sent, (unsigned long)rs.named, (unsigned long)rs.none,
           (unsigned long)rs.timeouts, (unsigned long)rs.dropped, (unsigned long)rs.cached);
    hours_json(&j, t->hour_id, t->cur_hour, t->lan_hour);
    jb_fmt(&j, ",");
    days_json(&j, t->day_id, t->cur_day, t->lan_day);
    // 5-minute buckets, oldest first.
    uint32_t f0 = t->cur_five ? t->cur_five - (TRAFFIC_FIVES - 1) : 0;
    jb_fmt(&j, ",\"fives\":{\"start\":%lu,\"step\":300,\"out\":[", (unsigned long)f0 * 300UL);
    for (int pass = 0; pass < 2; pass++) {
        if (pass) jb_fmt(&j, "],\"in\":[");
        for (int k = 0; t->cur_five && k < TRAFFIC_FIVES; k++) {      // none before the first record
            uint32_t id = f0 + (uint32_t)k;
            unsigned s = id % TRAFFIC_FIVES;
            uint64_t v = t->cur_five && t->five_id[s] == id ? (pass ? t->lan_five[s].in : t->lan_five[s].out) : 0;
            jb_fmt(&j, "%s%llu", k ? "," : "", (unsigned long long)v);
        }
    }
    jb_fmt(&j, "]},\"devices\":[");

    int cut = 0;
    for (int k = 0; k < nd; k++) {
        if (j.cap - j.n < DEVICE_ROOM) { cut = nd - k; break; }
        const traffic_dev_t *d = &t->dev[w->order[k].slot];
        char ip[16], label[64] = "", macs[WIFI_MAC_STR_LEN] = "";
        ip_s(d->ip, ip, sizeof(ip));
        uint8_t mac[6];
        bool have_mac = false, have_host = mikrotik_host(NULL, d->ip, &w->host, NULL);
        if (have_host) {
            memcpy(mac, w->host.mac, 6);
            have_mac = true;
        } else {
            have_mac = wifi_manager_lookup_mac(d->ip, mac);
        }
        discovery_label_for(d->ip, have_mac ? mac : NULL, label, sizeof(label));
        if (!label[0] && have_host && w->host.hostname[0]) strlcpy(label, w->host.hostname, sizeof(label));
        if (have_mac) wifi_manager_format_mac(mac, macs, sizeof(macs));
        int sl = w->order[k].slot;
        uint64_t no = 0, ni = 0, peak = 0, ko = 0, ki = 0, nk = 0;
        uint32_t peak_t = 0;
        // Bytes to expected destination groups, in the window and overnight.
        if (hours) { for (int s = 0; s < TRAFFIC_HOURS; s++) if (w->in_win_h[s]) { ko += t->known_hour[sl][s].out; ki += t->known_hour[sl][s].in; } }
        else       { for (int s = 0; s < TRAFFIC_DAYS; s++)  if (w->in_win_d[s]) { ko += t->known_day[sl][s].out;  ki += t->known_day[sl][s].in; } }
        for (int s = 0; s < TRAFFIC_HOURS; s++) {
            if (!w->last24[s]) continue;
            if (w->night[s]) {
                no += d->hour[s].out;
                ni += d->hour[s].in;
                nk += t->known_hour[sl][s].out + t->known_hour[sl][s].in;
            }
            if (d->hour[s].out > peak) { peak = d->hour[s].out; peak_t = t->hour_id[s] * 3600UL; }
        }
        uint32_t dt, dy;
        dst_counts(t->cur_day, d, &dt, &dy);
        jb_fmt(&j, "%s{\"ip\":\"%s\",\"mac\":\"%s\",", k ? "," : "", ip, macs);
        jb_kv(&j, "label", label, sizeof(label));
        jb_fmt(&j, ",");
        jb_kv(&j, "vendor", have_mac ? wifi_manager_mac_vendor(mac) : "", 64);
        jb_fmt(&j, ",\"out\":%llu,\"in\":%llu,\"all_out\":%llu,\"all_in\":%llu,\"pkts_out\":%lu,\"pkts_in\":%lu,"
                   "\"flows\":%lu,\"first\":%lu,\"last\":%lu,\"dst_today\":%lu,\"dst_yesterday\":%lu,"
                   "\"night_out\":%llu,\"night_in\":%llu,\"peak_hour\":%lu,\"peak_out\":%llu,",
               (unsigned long long)w->order[k].out, (unsigned long long)w->order[k].in,
               (unsigned long long)d->out, (unsigned long long)d->in, (unsigned long)d->pkts_out,
               (unsigned long)d->pkts_in, (unsigned long)d->flows, (unsigned long)d->first,
               (unsigned long)d->last, (unsigned long)dt, (unsigned long)dy, (unsigned long long)no,
               (unsigned long long)ni, (unsigned long)peak_t, (unsigned long long)peak);
        jb_fmt(&j, "\"known_out\":%llu,\"known_in\":%llu,\"night_known\":%llu,",
               (unsigned long long)ko, (unsigned long long)ki, (unsigned long long)nk);
        odd_list(&j, d->odd);
        jb_fmt(&j, ",\"odd_last\":%lu}", (unsigned long)d->odd_last);
    }
    jb_fmt(&j, "],\"devices_cut\":%d,\"today\":", cut);
    top_json(&j, w, &t->top[0]);
    jb_fmt(&j, ",\"yesterday\":");
    top_json(&j, w, &t->top[1]);
    jb_fmt(&j, "}");
    free(w);
    if (j.full) { free(buf); send_err(sock, "500 Internal Server Error", "reply too large"); return; }
    send_json(sock, "200 OK", buf, j.n);
    free(buf);
}

// ── GET /api/traffic/device ───────────────────────────────────────────────────

static void get_device(int sock, const char *query)
{
    char v[20];
    uint32_t ip;
    if (!qparam(query, "ip", v, sizeof(v)) || !parse_ipv4(v, &ip) || !ip) {
        send_err(sock, "400 Bad Request", "ip=a.b.c.d required");
        return;
    }
    if (send_off(sock, v)) return;
    traffic_one_t *o = heap_caps_malloc(sizeof(*o), MALLOC_CAP_SPIRAM);
    char *buf = heap_caps_malloc(8 * 1024, MALLOC_CAP_SPIRAM);
    if (!o || !buf || !traffic_stats_device(ip, o)) {
        free(o); free(buf);
        send_err(sock, "503 Service Unavailable", "traffic statistics busy or out of memory");
        return;
    }
    const traffic_dev_t *d = o->found ? &o->dev : NULL;
    jb_t j = { .b = buf, .cap = 8 * 1024 };
    char ips[16];
    ip_s(ip, ips, sizeof(ips));
    if (!d) {
        jb_fmt(&j, "{\"ip\":\"%s\",\"found\":false,\"state\":\"%s\"}", ips,
               traffic_stats_state(&(uint32_t){0}, &(uint32_t){0}, &(uint32_t){0}));
    } else {
        uint32_t dt, dy;
        dst_counts(o->cur_day, d, &dt, &dy);
        jb_fmt(&j, "{\"ip\":\"%s\",\"found\":true,\"first\":%lu,\"last\":%lu,\"out\":%llu,\"in\":%llu,"
                   "\"pkts_out\":%lu,\"pkts_in\":%lu,\"flows\":%lu,\"dst_today\":%lu,\"dst_yesterday\":%lu,",
               ips, (unsigned long)d->first, (unsigned long)d->last, (unsigned long long)d->out,
               (unsigned long long)d->in, (unsigned long)d->pkts_out, (unsigned long)d->pkts_in,
               (unsigned long)d->flows, (unsigned long)dt, (unsigned long)dy);
        uint64_t kho = 0, khi = 0;              // to expected groups, last 24 h
        for (int s = 0; s < TRAFFIC_HOURS; s++) {
            uint32_t id = o->hour_id[s];
            if (o->cur_hour && id && id <= o->cur_hour && o->cur_hour - id < 24) {
                kho += o->known_hour[s].out;
                khi += o->known_hour[s].in;
            }
        }
        jb_fmt(&j, "\"known_out_24h\":%llu,\"known_in_24h\":%llu,", (unsigned long long)kho, (unsigned long long)khi);
        odd_list(&j, d->odd);
        jb_fmt(&j, ",\"odd_last\":%lu,", (unsigned long)d->odd_last);
        hours_json(&j, o->hour_id, o->cur_hour, d->hour);
        jb_fmt(&j, ",");
        days_json(&j, o->day_id, o->cur_day, d->day);
        jb_fmt(&j, "}");
    }
    free(o);
    if (j.full) { free(buf); send_err(sock, "500 Internal Server Error", "reply too large"); return; }
    send_json(sock, "200 OK", buf, j.n);
    free(buf);
}

// ── Dispatch ──────────────────────────────────────────────────────────────────

bool api_traffic_handle(int sock, const char *req, int req_len)
{
    (void)req_len;
    if (strncmp(req, "GET /api/traffic", 16) != 0) return false;
    const char *t = req + 4, *e = t;
    while (*e && *e != ' ' && *e != '\r' && *e != '\n') e++;
    const char *q = memchr(t, '?', (size_t)(e - t));
    size_t plen = (size_t)((q ? q : e) - t);
    char path[24], query[QUERY_MAX + 1] = "";
    if (plen >= sizeof(path)) return false;
    memcpy(path, t, plen);
    path[plen] = '\0';
    bool all = !strcmp(path, "/api/traffic"), dev = !strcmp(path, "/api/traffic/device");
    if (!all && !dev) return false;
    if (q) {
        size_t ql = (size_t)(e - q - 1);
        if (ql > QUERY_MAX) { send_err(sock, "414 URI Too Long", "query too long"); return true; }
        memcpy(query, q + 1, ql);
        query[ql] = '\0';
    }
    struct timeval tv = { .tv_sec = SEND_TIMEOUT_S, .tv_usec = 0 };
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (all) get_traffic(sock, query);
    else get_device(sock, query);
    return true;
}
