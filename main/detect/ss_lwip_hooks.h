#pragma once
/*
 * Extra lwIP hooks for ShadowSentry, compiled into the lwip component.
 *
 * ESP-IDF 5.4 has no Kconfig option for the IPv4 input hook (only
 * LWIP_HOOK_IP6_INPUT has one). lwipopts.h sets LWIP_HOOK_FILENAME to
 * "lwip_default_hooks.h", which includes ESP_IDF_LWIP_HOOK_FILENAME when it is
 * defined. The project CMakeLists.txt defines it for the lwip target only, with
 * this directory on that target's include path, the way IDF's
 * examples/network/vlan_support injects its hooks.
 *
 * lwIP calls the hook from ip4_input() on the tcpip task, after the version
 * check and before its own header checks: return 0 to pass the packet on, or
 * free it and return non-zero to eat it.
 */

struct pbuf;
struct netif;

int ss_ip4_input_hook(struct pbuf *p, struct netif *inp);   // main/detect/detect.c

#define LWIP_HOOK_IP4_INPUT(p, inp)  ss_ip4_input_hook((p), (inp))

// lwIP's DNS client takes a random local port of 1024 and up for each query
// (LWIP_DNS_SECURE_RAND_SRC_PORT). The decoy and router taps read datagrams to
// some of those ports straight off the Wi-Fi input, with no socket bound, so
// an answer to one of our own lookups could land on one (a DNS answer on
// 20561 raised a MAC-Telnet alarm, 2026-11-21). dns.c includes this file
// before its own default of DNS_PORT_ALLOWED; it is called on the tcpip task.
int ss_dns_port_allowed(unsigned port);                      // main/detect/detect.c

#define DNS_PORT_ALLOWED(port)  ss_dns_port_allowed(port)
