// Destination group routes. See api_groups.h. Fork addition, Robert Mech.
//
// Runs on the admin task (8 KB internal stack): bodies, replies and the
// copies of the tables are PSRAM, allocated per request.

#include "api_groups.h"
#include "dest_group.h"
#include "pihole.h"
#include "mikrotik.h"
#include "json_esc.h"
#include "cJSON.h"
#include "lwip/sockets.h"
#include "lwip/ip4_addr.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static const char *TAG = "GROUPAPI";

#define BODY_MAX    4096            // 16 rules at about 60 B, the name and note
#define LIST_JSON   (192 * 1024)    // 32 groups with 16 rules and 20 addresses each, at worst

// ── Replies ───────────────────────────────────────────────────────────────────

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

static void send_body(int sock, const char *status, const char *body, size_t len)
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
    if (send_all(sock, hdr, (size_t)n) && len) send_all(sock, body, len);
}

static void send_err(int sock, const char *status, const char *msg)
{
    char esc[240], b[280];
    json_esc(msg, 200, esc, sizeof(esc));
    int n = snprintf(b, sizeof(b), "{\"error\":\"%s\"}", esc);
    send_body(sock, status, b, (size_t)(n > 0 && n < (int)sizeof(b) ? n : 0));
}

static void ip_s(uint32_t ip, char *b, size_t n) { ip4_addr_t a = { .addr = ip }; ip4addr_ntoa_r(&a, b, (int)n); }

static bool parse_ipv4(const char *t, uint32_t *out)
{
    uint8_t b[4];
    if (!t) return false;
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

static void jb_kv(jb_t *j, const char *key, const char *val, size_t max)
{
    char esc[200];
    json_esc(val ? val : "", max, esc, sizeof(esc));
    jb_fmt(j, "\"%s\":\"%s\"", key, esc);
}

// ── Body ──────────────────────────────────────────────────────────────────────

static long content_length(const char *req, const char *hend)
{
    for (const char *p = strchr(req, '\n'); p && p < hend; p = strchr(p, '\n')) {
        p++;
        if (p >= hend) break;
        if (strncasecmp(p, "Content-Length:", 15)) continue;
        p += 15;
        while (*p == ' ' || *p == '\t') p++;
        if (*p < '0' || *p > '9') return -1;
        long v = 0;
        for (; *p >= '0' && *p <= '9'; p++) { v = v * 10 + (*p - '0'); if (v > BODY_MAX) return BODY_MAX + 1; }
        return v;
    }
    return -1;
}

static char *read_body(int sock, const char *req, int req_len, const char **status, const char **err)
{
    const char *hend = strstr(req, "\r\n\r\n");
    if (!hend) { *status = "431 Request Header Fields Too Large"; *err = "headers too large"; return NULL; }
    long cl = content_length(req, hend);
    if (cl < 0)        { *status = "411 Length Required"; *err = "Content-Length required"; return NULL; }
    if (cl > BODY_MAX) { *status = "413 Payload Too Large"; *err = "body too large"; return NULL; }
    char *b = heap_caps_malloc((size_t)cl + 1, MALLOC_CAP_SPIRAM);
    if (!b) { *status = "503 Service Unavailable"; *err = "out of memory"; return NULL; }
    size_t start = (size_t)(hend + 4 - req);
    size_t have = (req_len > 0 && (size_t)req_len > start) ? (size_t)req_len - start : 0;
    if (have > (size_t)cl) have = (size_t)cl;
    memcpy(b, req + start, have);
    while (have < (size_t)cl) {                     // recv timeout set by admin_panel.c
        int n = recv(sock, b + have, (size_t)cl - have, 0);
        if (n <= 0) { free(b); *status = "408 Request Timeout"; *err = "body incomplete"; return NULL; }
        have += (size_t)n;
    }
    b[have] = '\0';
    if (strlen(b) != have) { free(b); *status = "400 Bad Request"; *err = "NUL in the body"; return NULL; }
    return b;
}

// ── GET /api/groups ───────────────────────────────────────────────────────────

typedef struct {
    dgroup_t         g[DGROUP_MAX];
    dgroup_rule_t    r[DGROUP_RULE_MAX];
    dgroup_learned_t l[API_GROUPS_ADDRS];
} list_work_t;

static void send_list(int sock, uint16_t new_id)
{
    char *buf = heap_caps_malloc(LIST_JSON, MALLOC_CAP_SPIRAM);
    list_work_t *w = heap_caps_malloc(sizeof(*w), MALLOC_CAP_SPIRAM);
    if (!buf || !w) { free(buf); free(w); send_err(sock, "503 Service Unavailable", "out of memory"); return; }
    int ng = dgroup_list(w->g, DGROUP_MAX), nr = dgroup_rules(w->r, DGROUP_RULE_MAX);
    jb_t j = { .b = buf, .cap = LIST_JSON };
    jb_fmt(&j, "{\"state\":\"%s\",\"unsaved\":%s,", dgroup_state(), dgroup_unsaved() ? "true" : "false");
    if (new_id) jb_fmt(&j, "\"id\":%u,", (unsigned)new_id);
    jb_fmt(&j, "\"max\":%d,\"rules_max\":%d,\"rules_used\":%d,\"learned_max\":%d,\"prefix_min\":%d,\"groups\":[",
           DGROUP_MAX, DGROUP_RULE_MAX, nr, DGROUP_LEARN_MAX, DGROUP_PREFIX_MIN);
    for (int i = 0; i < ng; i++) {
        const dgroup_t *g = &w->g[i];
        jb_fmt(&j, "%s{\"id\":%u,", i ? "," : "", (unsigned)g->id);
        jb_kv(&j, "name", g->name, sizeof(g->name));
        jb_fmt(&j, ",");
        jb_kv(&j, "note", g->note, sizeof(g->note));
        jb_fmt(&j, ",\"expected\":%s,\"created\":%lu,\"changed\":%lu,\"rules\":[", g->expected ? "true" : "false",
               (unsigned long)g->created, (unsigned long)g->changed);
        for (int k = 0, m = 0; k < nr; k++) {
            const dgroup_rule_t *r = &w->r[k];
            if (r->group != g->id) continue;
            jb_fmt(&j, "%s", m++ ? "," : "");
            if (r->kind == DGROUP_RULE_ADDR) {
                char a[16];
                ip_s(r->ip, a, sizeof(a));
                jb_fmt(&j, "{\"kind\":\"addr\",\"ip\":\"%s\",\"prefix\":%u}", a, (unsigned)r->prefix);
            } else if (r->kind == DGROUP_RULE_NAME) {
                jb_fmt(&j, "{\"kind\":\"name\",");
                jb_kv(&j, "suffix", r->suffix, sizeof(r->suffix));
                jb_fmt(&j, "}");
            } else {
                jb_fmt(&j, "{\"kind\":\"port\",\"proto\":%u,\"port\":%u}", (unsigned)r->proto, (unsigned)r->port);
            }
        }
        int total = 0, nl = dgroup_learned(g->id, w->l, API_GROUPS_ADDRS, &total);
        jb_fmt(&j, "],\"learned\":%d,\"addrs\":[", total);
        for (int k = 0; k < nl; k++) {
            char a[16];
            ip_s(w->l[k].ip, a, sizeof(a));
            jb_fmt(&j, "%s{\"ip\":\"%s\",", k ? "," : "", a);
            jb_kv(&j, "name", w->l[k].name, sizeof(w->l[k].name));
            jb_fmt(&j, ",\"src\":\"%s\",\"seen\":%lu}", w->l[k].src == DGROUP_SRC_DNS ? "dns" : "rdns",
                   (unsigned long)w->l[k].seen);
        }
        jb_fmt(&j, "]}");
    }
    jb_fmt(&j, "]}");
    free(w);
    if (j.full) send_err(sock, "500 Internal Server Error", "response too large");
    else send_body(sock, "200 OK", buf, j.n);
    free(buf);
}

// ── POST ──────────────────────────────────────────────────────────────────────

static void replay_one(uint32_t ip, const char *name, uint32_t last, void *ctx)
{
    (void)ctx;
    dgroup_note_name(ip, name, DGROUP_SRC_DNS, last);
}

// The names the board already has, so a new name rule learns at once.
static void replay(void)
{
    int a = pihole_each_answer(replay_one, NULL);
    int b = mikrotik_each_dns_name(replay_one, NULL);
    dgroup_flush();                         // what the replay learned, saved now rather than in 10 minutes
    ESP_LOGI(TAG, "Group change replayed over %d Pi-hole answers and %d router DNS names", a, b);
}

// A JSON number that is a whole number from lo to hi.
static bool whole(const cJSON *j, double lo, double hi)
{
    return cJSON_IsNumber(j) && j->valuedouble >= lo && j->valuedouble <= hi && j->valuedouble == (double)(long)j->valuedouble;
}

static bool rule_from(const cJSON *o, dgroup_rule_t *r, const char **err)
{
    memset(r, 0, sizeof(*r));
    const cJSON *k = cJSON_GetObjectItemCaseSensitive(o, "kind");
    if (!cJSON_IsObject(o) || !cJSON_IsString(k)) { *err = "each rule is an object with a kind"; return false; }
    if (!strcmp(k->valuestring, "addr")) {
        const cJSON *ip = cJSON_GetObjectItemCaseSensitive(o, "ip"), *p = cJSON_GetObjectItemCaseSensitive(o, "prefix");
        r->kind = DGROUP_RULE_ADDR;
        r->prefix = 32;
        if (!cJSON_IsString(ip) || !parse_ipv4(ip->valuestring, &r->ip)) { *err = "addr: ip must be a dotted quad"; return false; }
        if (p && !cJSON_IsNull(p)) {
            if (!whole(p, 0, 32)) { *err = "addr: prefix 16 to 32"; return false; }
            r->prefix = (uint8_t)p->valuedouble;
        }
        return true;
    }
    if (!strcmp(k->valuestring, "name")) {
        const cJSON *s = cJSON_GetObjectItemCaseSensitive(o, "suffix");
        r->kind = DGROUP_RULE_NAME;
        if (!cJSON_IsString(s) || strlen(s->valuestring) >= sizeof(r->suffix)) { *err = "name: suffix must be a name ending"; return false; }
        strlcpy(r->suffix, s->valuestring, sizeof(r->suffix));
        return true;
    }
    if (!strcmp(k->valuestring, "port")) {
        const cJSON *p = cJSON_GetObjectItemCaseSensitive(o, "port"), *pr = cJSON_GetObjectItemCaseSensitive(o, "proto");
        r->kind = DGROUP_RULE_PORT;
        if (!whole(p, 1, 65535)) { *err = "port: 1 to 65535"; return false; }
        r->port = (uint16_t)p->valuedouble;
        if (pr && !cJSON_IsNull(pr)) {
            if (!whole(pr, 0, 17)) { *err = "port: proto 6, 17 or 0"; return false; }
            r->proto = (uint8_t)pr->valuedouble;
        }
        return true;
    }
    *err = "a rule's kind is addr, name or port";
    return false;
}

// replay: the change saved a name rule, so the names already seen are run
// past it (a delete, or an edit of the name, note or switch, needs none).
static void send_result(int sock, dgroup_result_t r, const char *why, uint16_t id, bool replay_names)
{
    switch (r) {
    case DGROUP_OK:        if (replay_names) replay(); send_list(sock, id); break;
    case DGROUP_BUSY:      send_err(sock, "503 Service Unavailable", "the groups are still loading from the card"); break;
    case DGROUP_NOT_FOUND: send_err(sock, "404 Not Found", "no such group"); break;
    case DGROUP_FULL:      send_err(sock, "409 Conflict", why[0] ? why : "full"); break;
    default:               send_err(sock, "400 Bad Request", why[0] ? why : "not a group"); break;
    }
}

static void post(int sock, const char *req, int req_len, bool remove)
{
    const char *status = NULL, *err = NULL;
    char *body = read_body(sock, req, req_len, &status, &err);
    if (!body) { send_err(sock, status, err); return; }
    cJSON *o = cJSON_Parse(body);
    free(body);
    if (!o || !cJSON_IsObject(o)) { cJSON_Delete(o); send_err(sock, "400 Bad Request", "body must be a JSON object"); return; }
    const cJSON *id_j = cJSON_GetObjectItemCaseSensitive(o, "id");
    uint16_t id = 0;
    if (id_j && !cJSON_IsNull(id_j)) {
        if (!whole(id_j, 1, 65535)) {
            cJSON_Delete(o); send_err(sock, "400 Bad Request", "id must be a group's number"); return;
        }
        id = (uint16_t)id_j->valuedouble;
    }
    if (remove) {
        cJSON_Delete(o);
        if (!id) { send_err(sock, "400 Bad Request", "id required"); return; }
        send_result(sock, dgroup_remove(id), "", 0, false);
        return;
    }
    const cJSON *name_j = cJSON_GetObjectItemCaseSensitive(o, "name");
    const cJSON *note_j = cJSON_GetObjectItemCaseSensitive(o, "note");
    const cJSON *exp_j = cJSON_GetObjectItemCaseSensitive(o, "expected");
    const cJSON *rules_j = cJSON_GetObjectItemCaseSensitive(o, "rules");
    if (!cJSON_IsString(name_j)) { cJSON_Delete(o); send_err(sock, "400 Bad Request", "name required"); return; }
    if (note_j && !cJSON_IsNull(note_j) && !cJSON_IsString(note_j)) { cJSON_Delete(o); send_err(sock, "400 Bad Request", "note must be a string"); return; }
    if (exp_j && !cJSON_IsBool(exp_j)) { cJSON_Delete(o); send_err(sock, "400 Bad Request", "expected must be true or false"); return; }
    if (!cJSON_IsArray(rules_j)) { cJSON_Delete(o); send_err(sock, "400 Bad Request", "rules must be a list"); return; }
    int n = cJSON_GetArraySize(rules_j);
    if (n > 16) { cJSON_Delete(o); send_err(sock, "409 Conflict", "at most 16 rules a group"); return; }
    dgroup_rule_t *rules = heap_caps_calloc(n ? (size_t)n : 1, sizeof(*rules), MALLOC_CAP_SPIRAM);
    if (!rules) { cJSON_Delete(o); send_err(sock, "503 Service Unavailable", "out of memory"); return; }
    int k = 0;
    const cJSON *it;
    cJSON_ArrayForEach(it, rules_j) {
        if (!rule_from(it, &rules[k], &err)) { free(rules); cJSON_Delete(o); send_err(sock, "400 Bad Request", err); return; }
        k++;
    }
    // A replay is needed only for a name ending this group did not have.
    bool names = false;
    dgroup_rule_t *old = heap_caps_malloc(DGROUP_RULE_MAX * sizeof(*old), MALLOC_CAP_SPIRAM);
    int no = old ? dgroup_rules(old, DGROUP_RULE_MAX) : 0;
    for (int i = 0; i < k && !names; i++) {
        if (rules[i].kind != DGROUP_RULE_NAME) continue;
        char s[DGROUP_SUFFIX_LEN];
        strlcpy(s, rules[i].suffix, sizeof(s));
        if (!dgroup_suffix_norm(s)) continue;           // dgroup_put() refuses it
        bool had = false;
        for (int j = 0; j < no && !had; j++)
            had = id && old[j].group == id && old[j].kind == DGROUP_RULE_NAME && !strcmp(old[j].suffix, s);
        names = !had;
    }
    free(old);
    char name[DGROUP_NAME_LEN] = "", note[DGROUP_NOTE_LEN] = "";
    if (strlen(name_j->valuestring) >= sizeof(name)) { free(rules); cJSON_Delete(o); send_err(sock, "400 Bad Request", "name: at most 32 characters"); return; }
    strlcpy(name, name_j->valuestring, sizeof(name));
    if (cJSON_IsString(note_j)) {
        if (strlen(note_j->valuestring) >= sizeof(note)) { free(rules); cJSON_Delete(o); send_err(sock, "400 Bad Request", "note: at most 80 characters"); return; }
        strlcpy(note, note_j->valuestring, sizeof(note));
    }
    bool expected = cJSON_IsTrue(exp_j);
    cJSON_Delete(o);
    char why[120] = "";
    uint16_t out_id = 0;
    dgroup_result_t r = dgroup_put(id, name, note, expected, rules, k, &out_id, why, sizeof(why));
    free(rules);
    send_result(sock, r, why, out_id, names);
}

// ── Dispatch ──────────────────────────────────────────────────────────────────

bool api_groups_handle(int sock, const char *req, int req_len)
{
    bool get = !strncmp(req, "GET ", 4), pst = !strncmp(req, "POST ", 5);
    if (!get && !pst) return false;
    const char *t = req + (get ? 4 : 5), *e = t;
    while (*e && *e != ' ' && *e != '?' && *e != '\r' && *e != '\n') e++;
    size_t pl = (size_t)(e - t);
    bool list = pl == 11 && !strncmp(t, "/api/groups", 11);
    bool rm = pl == 18 && !strncmp(t, "/api/groups/remove", 18);
    if (!list && !rm) return false;
    struct timeval tv = { .tv_sec = 10, .tv_usec = 0 };
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (list && get)      send_list(sock, 0);
    else if (list && pst) post(sock, req, req_len, false);
    else if (rm && pst)   post(sock, req, req_len, true);
    else                  send_err(sock, "405 Method Not Allowed", "use POST");
    return true;
}
