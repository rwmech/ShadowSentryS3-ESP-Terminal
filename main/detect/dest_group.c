// Destination groups. See dest_group.h. Fork addition, Robert Mech.
//
// One PSRAM struct under one mutex (a leaf lock: nothing is called while it
// is held). The card is read by a short-lived load task and written through
// sd_log's writer.

#include "dest_group.h"
#include "sd_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_rom_crc.h"
#include "lwip/def.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static const char *TAG = "DGROUP";

#define CLOCK_OK        1600000000u     // a unix time before this is an unset clock
#define LOCK_WAIT_MS    50              // the matchers' wait (router task, admin task)
#define RULES_PER_GROUP 16
#define NAME_IN_MAX     254             // a DNS name, with a trailing dot

typedef struct {
    uint16_t         next_id;
    uint16_t         pad;
    dgroup_t         g[DGROUP_MAX];
    dgroup_rule_t    r[DGROUP_RULE_MAX];
    dgroup_learned_t l[DGROUP_LEARN_MAX];
} dg_state_t;

typedef struct {
    char     magic[4];                  // "SSGR"
    uint16_t version;
    uint16_t hdr;                       // sizeof(file_hdr_t)
    uint32_t size;                      // sizeof(dg_state_t)
    uint32_t crc;                       // CRC-32 of the body
} file_hdr_t;

static dg_state_t       *G;
static SemaphoreHandle_t s_lock;
static volatile uint8_t  s_state;       // 0 loading, 1 ok, 2 no card
static volatile int      s_name_rules;  // rules in use by kind: the matchers' quick exits
static volatile int      s_addr_rules, s_port_rules;
static uint32_t         *s_lip;         // G->l[i].ip, packed (PSRAM, 2 KB): the per-record scan
                                        // reads this, not the 40 KB table
static bool              s_dirty;       // a change (definitions or learned) the card has not taken
static bool              s_last_failed; // the last save was refused (no card, full queue)
static int64_t           s_tried_up;    // uptime of the last save attempt, s

#define RETRY_S         60              // a refused save is tried again after this

static int64_t up_s(void) { return esp_timer_get_time() / 1000000LL; }
static uint32_t now_s(void) { uint32_t t = (uint32_t)time(NULL); return t >= CLOCK_OK ? t : 0; }

static bool lock(uint32_t ms) { return s_lock && xSemaphoreTake(s_lock, pdMS_TO_TICKS(ms)) == pdTRUE; }
static void unlock(void) { xSemaphoreGive(s_lock); }

// ── Helpers (lock held) ───────────────────────────────────────────────────────

static const dgroup_t *group_by_id(uint16_t id)
{
    for (int i = 0; id && i < DGROUP_MAX; i++) if (G->g[i].id == id) return &G->g[i];
    return NULL;
}

static uint32_t mask_of(uint8_t prefix) { return prefix ? htonl(0xFFFFFFFFu << (32 - prefix)) : 0; }

static bool expired(const dgroup_learned_t *l, uint32_t now)
{
    return !l->ip || (now && l->seen && l->seen + DGROUP_LEARN_S < now);
}

// name ends in suffix at a label boundary (both lower case).
static bool ends_with(const char *name, size_t nl, const char *suffix)
{
    size_t sl = strlen(suffix);
    if (!sl || nl < sl) return false;
    if (memcmp(name + nl - sl, suffix, sl)) return false;
    return nl == sl || name[nl - sl - 1] == '.';
}

// FNV-1a of a rule's ending: what a learned address remembers of the rule.
static uint32_t suffix_hash(const char *s)
{
    uint32_t h = 2166136261u;
    for (; *s; s++) { h ^= (uint8_t)*s; h *= 16777619u; }
    return h ? h : 1;
}

// The group whose name rule matches name best (the longest ending), 0 none;
// *rule the hash of that ending.
static uint16_t name_group(const char *name, size_t nl, uint32_t *rule)
{
    uint16_t best = 0;
    size_t bl = 0;
    for (int i = 0; i < DGROUP_RULE_MAX; i++) {
        const dgroup_rule_t *r = &G->r[i];
        if (r->kind != DGROUP_RULE_NAME || !ends_with(name, nl, r->suffix)) continue;
        size_t sl = strlen(r->suffix);
        if (sl > bl) { bl = sl; best = r->group; *rule = suffix_hash(r->suffix); }
    }
    return best;
}

// The group still has the name rule a learned address came from.
static bool has_rule(uint16_t gid, uint32_t rule)
{
    for (int i = 0; i < DGROUP_RULE_MAX; i++)
        if (G->r[i].kind == DGROUP_RULE_NAME && G->r[i].group == gid && suffix_hash(G->r[i].suffix) == rule) return true;
    return false;
}

// After a load or a change of the rules or learned table: the counts by kind
// and the packed address index.
static void count_name_rules(void)
{
    int n = 0, a = 0, p = 0;
    for (int i = 0; i < DGROUP_RULE_MAX; i++) {
        n += G->r[i].kind == DGROUP_RULE_NAME;
        a += G->r[i].kind == DGROUP_RULE_ADDR;
        p += G->r[i].kind == DGROUP_RULE_PORT;
    }
    s_name_rules = n;
    s_addr_rules = a;
    s_port_rules = p;
    for (int i = 0; i < DGROUP_LEARN_MAX; i++) s_lip[i] = G->l[i].ip;
}

// ── Card ──────────────────────────────────────────────────────────────────────

// Queue a save (any task, the lock not held). False when nothing was queued;
// the change then stays dirty and is tried again after RETRY_S.
static bool save(void)
{
    if (!G || s_state != 1) return false;
    s_tried_up = up_s();
    size_t len = sizeof(file_hdr_t) + sizeof(dg_state_t);
    uint8_t *buf = heap_caps_malloc(len, MALLOC_CAP_SPIRAM);
    if (!buf) { ESP_LOGW(TAG, "save skipped: out of memory"); s_last_failed = true; return false; }
    if (!lock(500)) { free(buf); s_last_failed = true; return false; }
    memcpy(buf + sizeof(file_hdr_t), G, sizeof(dg_state_t));
    s_dirty = false;
    unlock();
    file_hdr_t h = { .magic = { 'S', 'S', 'G', 'R' }, .version = DGROUP_VERSION,
                     .hdr = sizeof(file_hdr_t), .size = sizeof(dg_state_t) };
    h.crc = esp_rom_crc32_le(0, buf + sizeof(file_hdr_t), sizeof(dg_state_t));
    memcpy(buf, &h, sizeof(h));
    bool ok = sd_log_write_file(DGROUP_FILE, buf, len);    // buf is sd_log's now
    if (!ok && lock(500)) { s_dirty = true; unlock(); }
    if (!ok) ESP_LOGW(TAG, "%s not queued (no card, or the writer's queue is full): tried again in %d s", DGROUP_FILE, RETRY_S);
    s_last_failed = !ok;
    return ok;
}

// Whether a save is due: something changed, and either the last attempt was
// refused RETRY_S ago or the last good one DGROUP_SAVE_S ago.
static bool save_due(void)
{
    return s_dirty && s_state == 1 && up_s() - s_tried_up >= (s_last_failed ? RETRY_S : DGROUP_SAVE_S);
}

static void load(void)
{
    FILE *fp = fopen(DGROUP_FILE, "rb");
    if (!fp) { ESP_LOGI(TAG, "No %s yet: no groups", DGROUP_FILE); return; }
    file_hdr_t h;
    dg_state_t *b = heap_caps_malloc(sizeof(dg_state_t), MALLOC_CAP_SPIRAM);
    bool ok = b && fread(&h, 1, sizeof(h), fp) == sizeof(h) && !memcmp(h.magic, "SSGR", 4) &&
              h.version == DGROUP_VERSION && h.hdr == sizeof(h) && h.size == sizeof(dg_state_t) &&
              fread(b, 1, sizeof(dg_state_t), fp) == sizeof(dg_state_t) &&
              esp_rom_crc32_le(0, (const uint8_t *)b, sizeof(dg_state_t)) == h.crc;
    fclose(fp);
    if (!ok) {
        ESP_LOGW(TAG, "%s ignored: not a version %d file of this layout, or damaged", DGROUP_FILE, DGROUP_VERSION);
        free(b);
        return;
    }
    // Strings from the card are ours, but a damaged-yet-CRC-valid file must
    // still not run past a buffer.
    for (int i = 0; i < DGROUP_MAX; i++) { b->g[i].name[DGROUP_NAME_LEN - 1] = 0; b->g[i].note[DGROUP_NOTE_LEN - 1] = 0; }
    for (int i = 0; i < DGROUP_RULE_MAX; i++) b->r[i].suffix[DGROUP_SUFFIX_LEN - 1] = 0;
    for (int i = 0; i < DGROUP_LEARN_MAX; i++) b->l[i].name[DGROUP_LNAME_LEN - 1] = 0;
    if (lock(1000)) {
        memcpy(G, b, sizeof(*G));
        count_name_rules();
        unlock();
        int ng = 0, nl = 0;
        for (int i = 0; i < DGROUP_MAX; i++) ng += G->g[i].id != 0;
        for (int i = 0; i < DGROUP_LEARN_MAX; i++) nl += G->l[i].ip != 0;
        ESP_LOGI(TAG, "Loaded %s: %d groups, %d learned addresses", DGROUP_FILE, ng, nl);
    }
    free(b);
}

static void load_task(void *arg)
{
    (void)arg;
    for (int s = 0; s < DGROUP_LOAD_GIVE_UP_S; s++) {
        sd_status_t st;
        sd_log_status(&st);
        if (st.mounted) {
            load();
            s_state = 1;
            vTaskDelete(NULL);
        }
        vTaskDelay(pdMS_TO_TICKS(1000));
    }
    ESP_LOGW(TAG, "No card after %d s: groups are kept in RAM only", DGROUP_LOAD_GIVE_UP_S);
    s_state = 2;
    vTaskDelete(NULL);
}

void dgroup_init(void)
{
    G = heap_caps_calloc(1, sizeof(dg_state_t), MALLOC_CAP_SPIRAM);
    s_lip = heap_caps_calloc(DGROUP_LEARN_MAX, sizeof(uint32_t), MALLOC_CAP_SPIRAM);
    s_lock = xSemaphoreCreateMutex();
    if (!G || !s_lip || !s_lock) {
        ESP_LOGE(TAG, "Destination groups off: out of memory");
        free(G);
        free(s_lip);
        G = NULL;
        return;
    }
    G->next_id = 1;
    if (xTaskCreatePinnedToCore(load_task, "grload", DGROUP_LOAD_STACK, NULL, DGROUP_LOAD_PRIO, NULL,
                                DGROUP_LOAD_CORE) != pdPASS) {
        ESP_LOGW(TAG, "%s not read: no memory for the load task; RAM only", DGROUP_FILE);
        s_state = 2;
    }
    ESP_LOGI(TAG, "Destination groups: %u B in PSRAM, %d groups, %d rules, %d learned addresses",
             (unsigned)sizeof(dg_state_t), DGROUP_MAX, DGROUP_RULE_MAX, DGROUP_LEARN_MAX);
}

const char *dgroup_state(void)
{
    if (!G) return "off";
    return s_state == 0 ? "loading" : s_state == 1 ? "ok" : "no_card";
}

void dgroup_flush(void)
{
    if (G && s_state == 1 && s_dirty) save();
}

bool dgroup_unsaved(void) { return G && s_dirty; }

const char *dgroup_via_key(uint8_t via)
{
    switch (via) {
    case DGROUP_VIA_ADDR: return "addr";
    case DGROUP_VIA_NAME: return "name";
    case DGROUP_VIA_PORT: return "port";
    case DGROUP_VIA_RDNS: return "rdns";
    default:              return "";
    }
}

// ── Matching ──────────────────────────────────────────────────────────────────

bool dgroup_match(uint32_t ip, uint16_t port, uint8_t proto, dgroup_hit_t *out)
{
    memset(out, 0, sizeof(*out));
    // No rules, no learned addresses (they come from name rules): nothing to
    // match, without the lock (the router task calls this for every record).
    if (!G || !ip || !(s_addr_rules || s_port_rules || s_name_rules)) return false;
    if (!lock(LOCK_WAIT_MS)) return false;
    uint32_t now = now_s();
    uint16_t id = 0;
    uint8_t via = DGROUP_VIA_NONE;
    int best = -1;
    for (int i = 0; s_addr_rules && i < DGROUP_RULE_MAX; i++) {
        const dgroup_rule_t *r = &G->r[i];
        if (r->kind == DGROUP_RULE_ADDR && (ip & mask_of(r->prefix)) == r->ip && r->prefix > best) {
            best = r->prefix;
            id = r->group;
            via = DGROUP_VIA_ADDR;
        }
    }
    const dgroup_learned_t *l = NULL;
    for (int i = 0; s_name_rules && i < DGROUP_LEARN_MAX && !l; i++)
        if (s_lip[i] == ip && !expired(&G->l[i], now)) l = &G->l[i];
    if (!id && l && l->src == DGROUP_SRC_DNS) { id = l->group; via = DGROUP_VIA_NAME; }
    if (!id && port && s_port_rules) {
        for (int pass = 0; pass < 2 && !id; pass++)
            for (int i = 0; i < DGROUP_RULE_MAX && !id; i++) {
                const dgroup_rule_t *r = &G->r[i];
                if (r->kind == DGROUP_RULE_PORT && r->port == port && (pass ? !r->proto : (proto && r->proto == proto))) {
                    id = r->group;
                    via = DGROUP_VIA_PORT;
                }
            }
    }
    if (!id && l) { id = l->group; via = DGROUP_VIA_RDNS; }
    const dgroup_t *g = group_by_id(id);
    if (g) {
        out->id = g->id;
        out->via = via;
        out->expected = g->expected && via != DGROUP_VIA_RDNS;
        strlcpy(out->name, g->name, sizeof(out->name));
        if (l && l->group == g->id && (via == DGROUP_VIA_NAME || via == DGROUP_VIA_RDNS))
            strlcpy(out->by, l->name, sizeof(out->by));
    }
    unlock();
    return g != NULL;
}

void dgroup_note_name(uint32_t ip, const char *name, dgroup_src_t src, uint32_t ts)
{
    if (!G || !ip || !name || !s_name_rules || s_state == 0) return;
    uint32_t now = now_s();
    if (!now) return;                   // no clock: a learned time of 0 would never expire
    if (ts && ts < now) now = ts;       // the answer's own time (a replay of older answers)
    // Untrusted text: a DNS name's characters only, lower case, at most 253.
    char n[NAME_IN_MAX + 1];
    size_t nl = 0;
    for (const char *p = name; *p; p++) {
        char c = *p;
        if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_')) return;
        if (nl >= NAME_IN_MAX) return;
        n[nl++] = c;
    }
    while (nl && n[nl - 1] == '.') nl--;
    n[nl] = '\0';
    if (!nl) return;
    // Kept for the page: the tail, where the matching ending is.
    const char *keep = nl >= DGROUP_LNAME_LEN ? n + nl - (DGROUP_LNAME_LEN - 1) : n;
    if (!lock(LOCK_WAIT_MS)) return;
    uint32_t rule = 0;
    uint16_t gid = name_group(n, nl, &rule);
    if (gid) {
        dgroup_learned_t *e = NULL, *free_e = NULL, *old = NULL;
        for (int i = 0; i < DGROUP_LEARN_MAX; i++) {
            dgroup_learned_t *x = &G->l[i];
            if (x->ip == ip) { e = x; break; }
            if (expired(x, now)) { if (!free_e) free_e = x; continue; }
            if (!old || x->seen < old->seen) old = x;
        }
        if (e && expired(e, now)) memset(e, 0, sizeof(*e));    // an expired entry counts for nothing
        if (!e || !e->ip) {
            if (!e) e = free_e ? free_e : old;
            memset(e, 0, sizeof(*e));
            e->ip = ip;
            e->src = (uint8_t)src;
        }
        // Reverse DNS never touches what a forward lookup learned: not its
        // group, and not its time (so it cannot keep an address expected
        // after the forward lookups stop).
        if (!(src == DGROUP_SRC_RDNS && e->src == DGROUP_SRC_DNS && e->group) && now >= e->seen) {
            if (e->group != gid || e->src != src || e->rule != rule || strcmp(e->name, keep)) s_dirty = true;
            e->src = (uint8_t)src;
            e->group = gid;
            e->rule = rule;
            e->seen = now;
            strlcpy(e->name, keep, sizeof(e->name));
        }
        s_lip[e - G->l] = e->ip;
    }
    bool due = save_due();
    unlock();
    if (due) save();
}

// ── Readers ───────────────────────────────────────────────────────────────────

int dgroup_list(dgroup_t *g, int max)
{
    int n = 0;
    if (!G || !lock(500)) return 0;
    for (int i = 0; i < DGROUP_MAX && n < max; i++) if (G->g[i].id) g[n++] = G->g[i];
    unlock();
    return n;
}

int dgroup_rules(dgroup_rule_t *r, int max)
{
    int n = 0;
    if (!G || !lock(500)) return 0;
    for (int i = 0; i < DGROUP_RULE_MAX && n < max; i++) if (G->r[i].kind) r[n++] = G->r[i];
    unlock();
    return n;
}

int dgroup_learned(uint16_t group, dgroup_learned_t *l, int max, int *total)
{
    int n = 0, t = 0;
    if (total) *total = 0;
    if (!G || !lock(500)) return 0;
    uint32_t now = now_s();
    for (int i = 0; i < DGROUP_LEARN_MAX; i++) {
        const dgroup_learned_t *x = &G->l[i];
        if (x->group != group || expired(x, now)) continue;
        t++;
        if (n < max) l[n++] = *x;
    }
    unlock();
    // Newest first.
    for (int i = 1; i < n; i++)
        for (int j = i; j > 0 && l[j].seen > l[j - 1].seen; j--) { dgroup_learned_t s = l[j]; l[j] = l[j - 1]; l[j - 1] = s; }
    if (total) *total = t;
    return n;
}

// ── Changes (admin task) ──────────────────────────────────────────────────────

bool dgroup_suffix_norm(char *s)
{
    size_t n = strlen(s), a = 0;
    while (a < n && s[a] == '.') a++;
    while (n > a && s[n - 1] == '.') n--;
    if (n - a < 3 || n - a >= DGROUP_SUFFIX_LEN) return false;
    memmove(s, s + a, n - a);
    s[n - a] = '\0';
    bool dot = false;
    char prev = '.';
    for (char *p = s; *p; p++) {
        if (*p >= 'A' && *p <= 'Z') *p = (char)(*p + 32);
        char c = *p;
        if (c == '.') { if (prev == '.') return false; dot = true; }
        else if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) return false;
        prev = c;
    }
    return dot;                         // two labels at least: "com" alone would match half the internet
}

static bool text_ok(const char *s, size_t max, bool need)
{
    size_t n = strlen(s);
    if ((need && !n) || n >= max) return false;
    for (const char *p = s; *p; p++) if (*p < 0x20 || *p > 0x7e) return false;
    return true;
}

static bool same_rule(const dgroup_rule_t *a, const dgroup_rule_t *b)
{
    if (a->kind != b->kind) return false;
    switch (a->kind) {
    case DGROUP_RULE_ADDR: return a->ip == b->ip && a->prefix == b->prefix;
    case DGROUP_RULE_NAME: return !strcmp(a->suffix, b->suffix);
    case DGROUP_RULE_PORT: return a->port == b->port && a->proto == b->proto;
    default:               return false;
    }
}

// Checks one rule from the API and normalises it into out.
static bool rule_ok(const dgroup_rule_t *in, dgroup_rule_t *out, char *why, size_t len)
{
    memset(out, 0, sizeof(*out));
    out->kind = in->kind;
    switch (in->kind) {
    case DGROUP_RULE_ADDR:
        if (in->prefix < DGROUP_PREFIX_MIN || in->prefix > 32) {
            snprintf(why, len, "an address range must be /%d to /32", DGROUP_PREFIX_MIN);
            return false;
        }
        out->prefix = in->prefix;
        out->ip = in->ip & mask_of(in->prefix);
        if (!out->ip) { snprintf(why, len, "an address rule needs an address"); return false; }
        return true;
    case DGROUP_RULE_NAME:
        strlcpy(out->suffix, in->suffix, sizeof(out->suffix));
        if (!dgroup_suffix_norm(out->suffix)) {
            snprintf(why, len, "a name ending is two labels or more of letters, digits and '-' (like example.com)");
            return false;
        }
        return true;
    case DGROUP_RULE_PORT:
        if (!in->port || (in->proto && in->proto != 6 && in->proto != 17)) {
            snprintf(why, len, "a port rule is a port 1 to 65535, TCP, UDP or either");
            return false;
        }
        out->port = in->port;
        out->proto = in->proto;
        return true;
    default:
        snprintf(why, len, "a rule is addr, name or port");
        return false;
    }
}

static const char *rule_text(const dgroup_rule_t *r, char *b, size_t n)
{
    if (r->kind == DGROUP_RULE_ADDR) {
        uint32_t h = ntohl(r->ip);
        snprintf(b, n, "%lu.%lu.%lu.%lu/%u", (unsigned long)(h >> 24), (unsigned long)((h >> 16) & 255),
                 (unsigned long)((h >> 8) & 255), (unsigned long)(h & 255), (unsigned)r->prefix);
    } else if (r->kind == DGROUP_RULE_NAME) {
        snprintf(b, n, "%s", r->suffix);
    } else {
        snprintf(b, n, "%s %u", r->proto == 6 ? "TCP" : r->proto == 17 ? "UDP" : "port", (unsigned)r->port);
    }
    return b;
}

dgroup_result_t dgroup_put(uint16_t id, const char *name, const char *note, bool expected,
                           const dgroup_rule_t *rules, int n, uint16_t *id_out, char *why, size_t len)
{
    why[0] = '\0';
    if (!G) { snprintf(why, len, "groups are off (no PSRAM)"); return DGROUP_BAD; }
    if (s_state == 0) return DGROUP_BUSY;
    if (!text_ok(name ? name : "", DGROUP_NAME_LEN, true)) {
        snprintf(why, len, "name: 1 to %d printable ASCII characters", DGROUP_NAME_LEN - 1);
        return DGROUP_BAD;
    }
    if (!text_ok(note ? note : "", DGROUP_NOTE_LEN, false)) {
        snprintf(why, len, "note: at most %d printable ASCII characters", DGROUP_NOTE_LEN - 1);
        return DGROUP_BAD;
    }
    if (n < 0 || n > RULES_PER_GROUP) { snprintf(why, len, "at most %d rules a group", RULES_PER_GROUP); return DGROUP_FULL; }
    dgroup_rule_t *nr = heap_caps_calloc(RULES_PER_GROUP, sizeof(*nr), MALLOC_CAP_SPIRAM);
    if (!nr) { snprintf(why, len, "out of memory"); return DGROUP_BAD; }
    int m = 0;
    for (int i = 0; i < n; i++) {
        dgroup_rule_t r;
        if (!rule_ok(&rules[i], &r, why, len)) { free(nr); return DGROUP_BAD; }
        bool dup = false;
        for (int k = 0; k < m && !dup; k++) dup = same_rule(&nr[k], &r);
        if (!dup) nr[m++] = r;
    }

    dgroup_result_t res = DGROUP_OK;
    if (!lock(1000)) { free(nr); snprintf(why, len, "busy"); return DGROUP_BAD; }
    dgroup_t *g = NULL;
    if (id) {
        for (int i = 0; i < DGROUP_MAX && !g; i++) if (G->g[i].id == id) g = &G->g[i];
        if (!g) { res = DGROUP_NOT_FOUND; goto out; }
    }
    // A rule another group already has would make the match ambiguous.
    for (int k = 0; k < m; k++)
        for (int i = 0; i < DGROUP_RULE_MAX; i++) {
            const dgroup_rule_t *x = &G->r[i];
            if (!x->kind || x->group == id || !same_rule(x, &nr[k])) continue;
            const dgroup_t *o = group_by_id(x->group);
            char t[40];
            snprintf(why, len, "%s is already a rule of \"%s\"", rule_text(&nr[k], t, sizeof(t)), o ? o->name : "?");
            res = DGROUP_BAD;
            goto out;
        }
    int used = 0;
    for (int i = 0; i < DGROUP_RULE_MAX; i++) used += G->r[i].kind && (!id || G->r[i].group != id);
    if (used + m > DGROUP_RULE_MAX) { snprintf(why, len, "at most %d rules over all groups", DGROUP_RULE_MAX); res = DGROUP_FULL; goto out; }
    if (!g) {
        for (int i = 0; i < DGROUP_MAX && !g; i++) if (!G->g[i].id) g = &G->g[i];
        if (!g) { snprintf(why, len, "at most %d groups", DGROUP_MAX); res = DGROUP_FULL; goto out; }
        memset(g, 0, sizeof(*g));
        g->id = G->next_id++;
        if (!G->next_id) G->next_id = 1;
        g->created = now_s();
    }
    uint16_t gid = g->id;
    g->expected = expected;
    g->changed = now_s();
    strlcpy(g->name, name, sizeof(g->name));
    strlcpy(g->note, note ? note : "", sizeof(g->note));
    for (int i = 0; i < DGROUP_RULE_MAX; i++) if (G->r[i].kind && G->r[i].group == gid) memset(&G->r[i], 0, sizeof(G->r[i]));
    for (int k = 0, i = 0; k < m; k++) {
        while (G->r[i].kind) i++;               // room checked above
        G->r[i] = nr[k];
        G->r[i].group = gid;
    }
    // Learned addresses whose name rule this group no longer has go.
    for (int i = 0; i < DGROUP_LEARN_MAX; i++) {
        dgroup_learned_t *l = &G->l[i];
        if (l->ip && l->group == gid && !has_rule(gid, l->rule)) memset(l, 0, sizeof(*l));
    }
    count_name_rules();
    s_dirty = true;
    if (id_out) *id_out = gid;
out:
    unlock();
    free(nr);
    if (res == DGROUP_OK) save();
    return res;
}

dgroup_result_t dgroup_remove(uint16_t id)
{
    if (!G || !id) return DGROUP_NOT_FOUND;
    if (s_state == 0) return DGROUP_BUSY;
    if (!lock(1000)) return DGROUP_BUSY;
    dgroup_t *g = NULL;
    for (int i = 0; i < DGROUP_MAX && !g; i++) if (G->g[i].id == id) g = &G->g[i];
    if (!g) { unlock(); return DGROUP_NOT_FOUND; }
    memset(g, 0, sizeof(*g));
    for (int i = 0; i < DGROUP_RULE_MAX; i++) if (G->r[i].group == id) memset(&G->r[i], 0, sizeof(G->r[i]));
    for (int i = 0; i < DGROUP_LEARN_MAX; i++) if (G->l[i].group == id) memset(&G->l[i], 0, sizeof(G->l[i]));
    count_name_rules();
    s_dirty = true;
    unlock();
    save();
    return DGROUP_OK;
}
