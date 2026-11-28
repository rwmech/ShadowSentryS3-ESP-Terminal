// Reverse DNS for unnamed internet destinations. See rdns.h.
// Fork addition, Robert Mech.
//
// The pcb lives on the tcpip thread (core locking is off, so it is created
// and written through tcpip_callback()); its receive callback copies the
// answer into one slot and wakes the task, which parses it. One query in
// flight, so one slot is enough. The cache and the queue are under one mutex.

#include "rdns.h"
#include "dest_group.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "freertos/idf_additions.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_random.h"
#include "lwip/dns.h"
#include "lwip/pbuf.h"
#include "lwip/tcpip.h"
#include "lwip/udp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

static const char *TAG = "RDNS";

#define CLOCK_OK        1600000000u
#define PKT_MAX         512             // a UDP DNS answer without EDNS
#define QNAME_MAX       32              // "255.255.255.255.in-addr.arpa" and the NUL
#define MAX_ANSWERS     16
#define MAX_JUMPS       16              // compression pointers followed in one name
#define REFILL_MS       (60000 / RDNS_RATE)

typedef struct {
    uint32_t ip;                        // network order, 0 = free
    uint32_t ts;                        // unix time answered (uptime s while the clock is unset)
    uint8_t  ok;                        // a name; 0: none
    char     name[RDNS_NAME_LEN];
} entry_t;

typedef struct {
    entry_t  c[RDNS_CACHE];
    uint32_t q[RDNS_QUEUE];
    uint16_t qh, qn;
    uint8_t  rx[PKT_MAX];               // the tcpip thread's copy of an answer
    uint16_t rx_len;
    uint32_t rx_from;                   // the answer's source address
    uint8_t  tx[PKT_MAX];
    uint16_t tx_len;
    uint32_t tx_to;
} st_t;

static st_t             *R;
static SemaphoreHandle_t s_lock;
static TaskHandle_t      s_task;
static struct udp_pcb   *s_pcb;
static volatile uint8_t  s_rx_full;     // set by the tcpip thread, cleared by the task
static rdns_stats_t      s_st;

static int64_t up_ms(void) { return esp_timer_get_time() / 1000; }
static uint32_t stamp(void) { uint32_t t = (uint32_t)time(NULL); return t >= CLOCK_OK ? t : (uint32_t)(up_ms() / 1000); }

static bool lock(uint32_t ms) { return s_lock && xSemaphoreTake(s_lock, pdMS_TO_TICKS(ms)) == pdTRUE; }
static void unlock(void) { xSemaphoreGive(s_lock); }

// An internet address worth a PTR query (not private, loopback, link-local,
// CGNAT, multicast or reserved).
static bool public_ip(uint32_t ip_net)
{
    const uint8_t *b = (const uint8_t *)&ip_net;
    if (b[0] == 0 || b[0] == 10 || b[0] == 127 || b[0] >= 224) return false;
    if (b[0] == 169 && b[1] == 254) return false;
    if (b[0] == 172 && (b[1] & 0xF0) == 16) return false;
    if (b[0] == 192 && b[1] == 168) return false;
    if (b[0] == 100 && (b[1] & 0xC0) == 64) return false;
    return true;
}

// ── Cache (lock held) ─────────────────────────────────────────────────────────

static entry_t *find(uint32_t ip)
{
    for (int i = 0; i < RDNS_CACHE; i++) if (R->c[i].ip == ip) return &R->c[i];
    return NULL;
}

static bool fresh(const entry_t *e, uint32_t now)
{
    return e && now - e->ts < (e->ok ? RDNS_OK_S : RDNS_NONE_S);
}

static void put(uint32_t ip, const char *name, uint32_t now)
{
    entry_t *e = find(ip);
    if (!e) {
        e = &R->c[0];
        for (int i = 0; i < RDNS_CACHE; i++) {
            if (!R->c[i].ip) { e = &R->c[i]; break; }
            if (R->c[i].ts < e->ts) e = &R->c[i];
        }
        if (!e->ip) s_st.cached++;
    }
    e->ip = ip;
    e->ts = now;
    e->ok = name && name[0];
    strlcpy(e->name, e->ok ? name : "", sizeof(e->name));
}

// ── Public API ────────────────────────────────────────────────────────────────

void rdns_want(uint32_t ip)
{
    if (!R || !ip || !public_ip(ip) || !lock(20)) return;
    uint32_t now = stamp();
    bool known = fresh(find(ip), now);
    for (int i = 0; i < R->qn && !known; i++) known = R->q[(R->qh + i) % RDNS_QUEUE] == ip;
    if (!known) {
        if (R->qn < RDNS_QUEUE) { R->q[(R->qh + R->qn) % RDNS_QUEUE] = ip; R->qn++; }
        else s_st.dropped++;
    }
    unlock();
    if (!known && s_task) xTaskNotifyGive(s_task);
}

bool rdns_name(uint32_t ip, char *name, size_t len)
{
    if (!len) return false;
    name[0] = '\0';
    if (!R || !ip || !lock(20)) return false;
    const entry_t *e = find(ip);
    bool ok = e && e->ok && fresh(e, stamp());
    if (ok) strlcpy(name, e->name, len);
    unlock();
    return ok;
}

void rdns_get_stats(rdns_stats_t *out)
{
    *out = s_st;
    out->on = R && s_pcb;
}

// ── tcpip thread ──────────────────────────────────────────────────────────────

static void recv_cb(void *arg, struct udp_pcb *pcb, struct pbuf *p, const ip_addr_t *addr, u16_t port)
{
    (void)arg; (void)pcb;
    if (!p) return;
    if (!__atomic_load_n(&s_rx_full, __ATOMIC_ACQUIRE) && addr && IP_IS_V4(addr) && port == 53 && p->tot_len <= PKT_MAX) {
        R->rx_len = pbuf_copy_partial(p, R->rx, p->tot_len, 0);
        R->rx_from = ip_2_ip4(addr)->addr;
        __atomic_store_n(&s_rx_full, 1, __ATOMIC_RELEASE);
        if (s_task) xTaskNotifyGive(s_task);
    }
    pbuf_free(p);
}

static void create_cb(void *arg)
{
    (void)arg;
    if (s_pcb) return;                              // a second queued create (a slow tcpip thread)
    struct udp_pcb *pcb = udp_new_ip_type(IPADDR_TYPE_V4);
    if (!pcb) return;
    if (udp_bind(pcb, IP4_ADDR_ANY, 0) != ERR_OK) { udp_remove(pcb); return; }    // an ephemeral port
    udp_recv(pcb, recv_cb, NULL);
    s_pcb = pcb;
}

static void send_cb(void *arg)
{
    (void)arg;
    if (!s_pcb || !R->tx_len) return;
    struct pbuf *p = pbuf_alloc(PBUF_TRANSPORT, R->tx_len, PBUF_RAM);
    if (!p) return;
    pbuf_take(p, R->tx, R->tx_len);
    ip_addr_t to = IPADDR4_INIT(R->tx_to);
    udp_sendto(s_pcb, p, &to, 53);
    pbuf_free(p);
}

// ── Query and answer (task) ───────────────────────────────────────────────────

// "d.c.b.a.in-addr.arpa" of a network-order address.
static void qname_of(uint32_t ip, char *b, size_t n)
{
    const uint8_t *a = (const uint8_t *)&ip;
    snprintf(b, n, "%u.%u.%u.%u.in-addr.arpa", a[3], a[2], a[1], a[0]);
}

static size_t build_query(uint16_t id, const char *qname, uint8_t *b, size_t cap)
{
    size_t o = 0;
    if (cap < 12 + QNAME_MAX + 6) return 0;
    b[o++] = (uint8_t)(id >> 8); b[o++] = (uint8_t)id;
    b[o++] = 0x01; b[o++] = 0x00;                       // RD
    b[o++] = 0; b[o++] = 1;                             // one question
    memset(b + o, 0, 6); o += 6;
    for (const char *s = qname; *s; ) {
        const char *d = strchr(s, '.');
        size_t l = d ? (size_t)(d - s) : strlen(s);
        if (!l || l > 63) return 0;
        b[o++] = (uint8_t)l;
        memcpy(b + o, s, l); o += l;
        s += l + (d ? 1 : 0);
    }
    b[o++] = 0;
    b[o++] = 0; b[o++] = 12;                            // PTR
    b[o++] = 0; b[o++] = 1;                             // IN
    return o;
}

// A (possibly compressed) name at *off into out (lower case, at most
// len - 1), *off moved past it. False on anything malformed or a character a
// host name does not have.
static bool read_name(const uint8_t *p, size_t n, size_t *off, char *out, size_t len)
{
    size_t o = *off, w = 0, after = 0;
    int jumps = 0;
    for (;;) {
        if (o >= n) return false;
        uint8_t l = p[o];
        if ((l & 0xC0) == 0xC0) {
            if (o + 1 >= n || ++jumps > MAX_JUMPS) return false;
            if (!after) after = o + 2;
            o = ((size_t)(l & 0x3F) << 8) | p[o + 1];
            continue;
        }
        if (l & 0xC0) return false;
        o++;
        if (!l) break;
        if (o + l > n) return false;
        if (w && w + 1 < len) out[w++] = '.';
        for (uint8_t k = 0; k < l; k++) {
            char c = (char)p[o + k];
            if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) return false;
            if (w + 1 < len) out[w++] = c;
        }
        o += l;
    }
    out[w] = '\0';
    *off = after ? after : o;
    return true;
}

typedef enum { ANS_BAD, ANS_NAME, ANS_NONE } ans_t;

static ans_t parse(const uint8_t *p, size_t n, uint16_t id, const char *qname, char *out, size_t len)
{
    if (n < 12 || ((p[0] << 8) | p[1]) != id || !(p[2] & 0x80)) return ANS_BAD;
    unsigned rcode = p[3] & 0x0F, qd = (unsigned)((p[4] << 8) | p[5]), an = (unsigned)((p[6] << 8) | p[7]);
    if (qd != 1) return ANS_BAD;
    size_t off = 12;
    char q[QNAME_MAX + 8];
    if (!read_name(p, n, &off, q, sizeof(q)) || strcasecmp(q, qname) || off + 4 > n) return ANS_BAD;
    off += 4;
    if (rcode == 3) return ANS_NONE;                    // NXDOMAIN
    if (rcode) return ANS_NONE;                         // SERVFAIL and the like: try again in RDNS_NONE_S
    char tmp[RDNS_NAME_LEN];
    for (unsigned a = 0; a < an && a < MAX_ANSWERS; a++) {
        if (!read_name(p, n, &off, tmp, sizeof(tmp)) || off + 10 > n) return ANS_BAD;
        unsigned type = (unsigned)((p[off] << 8) | p[off + 1]), cls = (unsigned)((p[off + 2] << 8) | p[off + 3]);
        size_t rdlen = (size_t)((p[off + 8] << 8) | p[off + 9]);
        off += 10;
        if (off + rdlen > n) return ANS_BAD;
        if (type == 12 && cls == 1) {
            size_t r = off;
            if (read_name(p, n, &r, out, len) && out[0]) return ANS_NAME;
        }
        off += rdlen;
    }
    return ANS_NONE;
}

static void task(void *arg)
{
    (void)arg;
    uint16_t id = 0;
    uint32_t inflight = 0;
    char qname[QNAME_MAX];
    int64_t sent_ms = 0, refill_ms = up_ms();
    int tokens = RDNS_RATE;
    for (;;) {
        ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(250));
        if (!s_pcb) {
            tcpip_callback(create_cb, NULL);
            vTaskDelay(pdMS_TO_TICKS(1000));
            continue;
        }
        int64_t now_ms = up_ms();
        while (tokens < RDNS_RATE && now_ms - refill_ms >= REFILL_MS) { tokens++; refill_ms += REFILL_MS; }
        if (tokens >= RDNS_RATE) refill_ms = now_ms;

        if (__atomic_load_n(&s_rx_full, __ATOMIC_ACQUIRE)) {
            if (inflight && R->rx_from == R->tx_to) {
                char name[RDNS_NAME_LEN];
                ans_t a = parse(R->rx, R->rx_len, id, qname, name, sizeof(name));
                if (a != ANS_BAD) {
                    uint32_t ip = inflight;
                    inflight = 0;
                    if (lock(100)) { put(ip, a == ANS_NAME ? name : NULL, stamp()); unlock(); }
                    if (a == ANS_NAME) { s_st.named++; dgroup_note_name(ip, name, DGROUP_SRC_RDNS, 0); }
                    else s_st.none++;
                }
            }
            __atomic_store_n(&s_rx_full, 0, __ATOMIC_RELEASE);
        }
        if (inflight && now_ms - sent_ms >= RDNS_TIMEOUT_MS) {
            if (lock(100)) { put(inflight, NULL, stamp()); unlock(); }
            s_st.timeouts++;
            inflight = 0;
        }
        if (inflight || tokens <= 0) continue;

        // The next queued address not answered meanwhile.
        uint32_t ip = 0;
        if (lock(100)) {
            uint32_t now = stamp();
            while (R->qn && !ip) {
                uint32_t x = R->q[R->qh];
                R->qh = (uint16_t)((R->qh + 1) % RDNS_QUEUE);
                R->qn--;
                if (!fresh(find(x), now)) ip = x;
            }
            unlock();
        }
        if (!ip) continue;
        const ip_addr_t *srv = dns_getserver(0);
        if (!srv || !IP_IS_V4(srv) || ip_addr_isany(srv)) continue;     // no server yet: dropped, asked again later
        id = (uint16_t)esp_random();                    // a fresh, unpredictable ID per query
        qname_of(ip, qname, sizeof(qname));
        size_t ql = build_query(id, qname, R->tx, sizeof(R->tx));
        if (!ql) continue;
        R->tx_len = (uint16_t)ql;
        R->tx_to = ip_2_ip4(srv)->addr;
        if (tcpip_callback(send_cb, NULL) != ERR_OK) continue;
        inflight = ip;
        sent_ms = now_ms;
        tokens--;
        s_st.sent++;
    }
}

void rdns_init(void)
{
    R = heap_caps_calloc(1, sizeof(st_t), MALLOC_CAP_SPIRAM);
    s_lock = xSemaphoreCreateMutex();
    if (!R || !s_lock) { ESP_LOGE(TAG, "Reverse DNS off: out of memory"); free(R); R = NULL; return; }
    if (xTaskCreatePinnedToCoreWithCaps(task, "rdns", RDNS_TASK_STACK, NULL, RDNS_TASK_PRIO, &s_task,
                                        RDNS_TASK_CORE, MALLOC_CAP_SPIRAM) != pdPASS) {
        ESP_LOGE(TAG, "Reverse DNS off: no task");
        free(R);
        R = NULL;
        return;
    }
    ESP_LOGI(TAG, "Reverse DNS: %u B in PSRAM, %d cached names, %d queries a minute at most",
             (unsigned)sizeof(st_t), RDNS_CACHE, RDNS_RATE);
}
