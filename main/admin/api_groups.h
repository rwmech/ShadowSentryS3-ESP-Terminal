#pragma once
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Destination group routes on the admin port (fork addition, Robert Mech)
 *
 * See dest_group.h for what a group is.
 *
 *   GET  /api/groups          {"state","unsaved","max","rules_max","rules_used",
 *                              "learned_max","prefix_min","groups":[{"id",
 *                              "name","note","expected","created","changed",
 *                              "rules":[{"kind":"addr","ip","prefix"} |
 *                              {"kind":"name","suffix"} | {"kind":"port",
 *                              "proto","port"}],"learned","addrs":[{"ip",
 *                              "name","src":"dns"|"rdns","seen"}]}]}
 *                             (addrs: the newest API_GROUPS_ADDRS)
 *   POST /api/groups          {"id"?,"name","note"?,"expected"?,"rules":[...]}
 *                             no id creates, an id replaces; 200 the list
 *                             plus "id", 400 / 409 with {"error"}, 503 while
 *                             the groups are still loading from the card
 *   POST /api/groups/remove   {"id"}: 200 the list, 404
 *
 * proto is 6 (TCP), 17 (UDP) or 0 (either). A change is replayed over the
 * names the board already has (Pi-hole's DNS log, the router's DNS cache), so
 * a new name rule learns at once. Every POST carries X-ShadowSentry
 * (admin_panel.c). Admin task; bodies and replies in PSRAM.
 */

#define API_GROUPS_ADDRS    20

bool api_groups_handle(int sock, const char *req, int req_len);

#ifdef __cplusplus
}
#endif
