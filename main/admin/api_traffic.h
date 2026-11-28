#pragma once
#include <stdbool.h>

/*
 * Traffic routes on the admin port (Basic auth already checked by
 * admin_panel.c), from main/detect/traffic_stats.h. Fork addition, Robert Mech.
 *
 *   GET /api/traffic[?window=1h|24h|7d|30d]
 *       {"state","loaded","saved","lost","now","since","records","late",
 *        "window","window_s","odd_ports":[{"port","what"}],
 *        "totals":{"out","in","devices","active"},
 *        "hours":[{"t","out","in"}]            48, oldest first, t the hour's start
 *        "days":[{"d","out","in"}]             30, oldest first, d "YYYY-MM-DD" (local)
 *        "fives":{"start","step","out":[],"in":[]}   288 5-minute buckets, oldest first
 *        "devices":[{"ip","mac","label","vendor","out","in","all_out","all_in",
 *                    "pkts_out","pkts_in","flows","first","last","dst_today",
 *                    "dst_yesterday","night_out","night_in","peak_hour","peak_out",
 *                    "odd":[port],"odd_last"}]   busiest in the window first; only
 *                    devices with traffic in it; night: 00:00-06:00 local in the last 24 h
 *        "devices_cut"   devices left out because the reply ran short of room
 *        "today":{"dests":[...],"ports":[...]},"yesterday":{...}
 *                    top 50 each by bytes; dests {"ip","port","proto","out","in",
 *                    "flows","last","name","cc","org","devices":[ip, at most 8],"ndev"};
 *                    ports {"port","proto","out","in","flows","ndev"}}
 *   GET /api/traffic/device?ip=a.b.c.d
 *       {"ip","found","first","last","out","in","pkts_out","pkts_in","flows",
 *        "dst_today","dst_yesterday","odd":[port],"odd_last",
 *        "hours":[{"t","out","in"}],"days":[{"d","out","in"}]}
 *
 * Byte counts are numbers (JSON doubles in the page: exact to 2^53). Names
 * and organisations are router and ip-api text, escaped. Returns true when
 * the request was one of these routes and has been answered.
 */
bool api_traffic_handle(int sock, const char *req, int req_len);
