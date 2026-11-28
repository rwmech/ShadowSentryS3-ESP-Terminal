# ShadowSentry S3 Terminal 1.1.0: Elecrow CrowPanel 3.5 and Waveshare 4.3B

Tag: `terminal-1.1.0-crowpanel35-waveshare43`

A feature release on top of [terminal 1.0.0](terminal-1.0.0.md). The main addition is a Traffic tab that ranks the devices on your network by what they send and receive, from your MikroTik router's flow export. The rest are fixes for false alarms, a simpler front panel for incidents, Wi-Fi deauth forensics and a better Pi-hole connection test.

As before there are no firmware images to download: an image carries your Wi-Fi and admin passwords, so you build your own. The README's "Build and flash" section takes you from a fresh computer to a running board. Everything below is described in full in the README, section "This fork".

## Upgrading from 1.0.0

- Over the air (`crowpanel35_ota` or `waveshare43_ota`) or over USB, as before. The partition table is unchanged, and saved settings, the summary metrics and the ignore list are kept.
- The router integrity check learns the `/ip/service` baseline again by itself after the update, so the false "new service" alarm (below) does not fire on the first check.
- A new file, `/sd/traffic.bin`, appears on the microSD card about an hour after the first flows arrive.

## Traffic tab (new)

- A dashboard tab built from the router's IPFIX flows (`tools/routeros/flow.rsc` sets up the export, as in 1.0.0):
  - A window: this hour, 24 hours, 7 days or 30 days.
  - Summary tiles: bytes up and down, the up to down ratio, active devices, the top talker with its share of the LAN, and the top uploader.
  - Histograms of the whole LAN, with upload stacked on download: per hour over 48 hours, per day over 30 days, and in 5-minute steps over 24 hours.
  - The ten biggest uploaders.
  - "Worth a look": each device that matches a rule, listed with the rule. The rules: at least 1 MB sent and four times what came back; 50 MB or more between 00:00 and 06:00; an unusual port (Telnet, IRC, ADB, SMB, 4444, 31337, Tor's 9001 and others); about 200 or more internet addresses in a day.
  - A sortable table of the top devices: up, down, total, ratio, internet addresses today, overnight bytes and last seen. A row opens the device page.
  - Today's and yesterday's top destinations, with the name from the router's DNS cache, the owner and country when known, and which devices used them. Also today's and yesterday's top ports.
- The device page gains a "Traffic through the router" card: the device's totals, internet addresses today and yesterday, unusual ports, and its own 48-hour and 30-day histograms.
- On the board: up to 128 devices are kept in about 230 KB of PSRAM, with no extra internal RAM. They are saved to the card every hour and before a reboot or OTA, and read back at boot.
- API: `GET /api/traffic?window=1h|24h|7d|30d` and `GET /api/traffic/device?ip=`. Their fields are in the README's API table.
- Without a flow export the tab says the statistics are off, and the device page card stays hidden.

## Front panel and alarm

- ACKNOWLEDGE (RED) and RESOLVE (YELLOW) are plain taps on the panel; the 2-second hold is gone. A YELLOW incident can now be resolved from the panel in every style.
- Two guards against acting on the wrong incident:
  - A tap acts only if the panel still shows the same incident and condition.
  - A tap is ignored for one second after the button changes meaning, so a double tap on ACKNOWLEDGE cannot also resolve.

## Detection

- Wi-Fi deauth forensics. Each counted deauth or disassociation frame is checked against the access point's own beacons: signal strength, sequence number and reason code. The verdict is "matches the AP", "looks spoofed", "unclear" or "AP not heard". It is added to the 50-02 headline and written to the card as a `deauth` line.
- False alarm fixed: on RouterOS 7.2x the router's `/ip/service` list includes open connections as extra rows. The integrity check read them as new services (Code 55-05). Connection rows are now skipped.
- False alarm fixed: the board's own DNS client could pick UDP 20561 or 5678 as its random local port. The answer to its own lookup then raised a MAC-Telnet or MNDP alarm. The DNS client now stays off the decoy ports and the router feed ports.
- Bytes on the MNDP (5678) and MAC-Telnet (20561) decoy ports that do not parse as those protocols are now logged as a `decoy_info` card line with the full evidence, not raised as an event.
- MNDP announcements must be a complete record chain that includes the MAC record.
- Every tripwire and decoy event names the client's source port (and the destination, for the UDP decoys) after its detail.

## Pi-hole

- Test connection tries the values on the form, so you can check a URL, password or certificate before saving it.
  - A blank password uses the saved one, but only for the saved address. A different address needs the password typed.
  - An https URL without a pinned certificate reports the server's certificate fingerprint for you to check and pin.
- Save shows "Saving..." and its result next to the button, and names a field whose value is out of range.
- Connection errors name the host, the port, the step that failed, the socket error and the time taken.

## Docs

- The README, the router guides and the RouterOS scripts use placeholder addresses throughout: router 192.168.1.1, sentry 192.168.1.50, Pi-hole 192.168.1.53, admin PCs 192.168.1.10 and .11.

## Known open items

- Traffic tab:
  - It counts only what the router exports, which is traffic through its WAN port. Traffic between LAN devices is not seen.
  - Devices are counted by IP address, so a device that gets a new DHCP lease starts again as a new device.
  - Flows counted between a boot and the card being read are dropped.
  - A port-forwarded server answering a client whose source port happens to be an unusual one can still show that port.
  - Owner names need GeoIP: some Pi-hole block lists block ip-api.com.
- Deauth verdicts use first-guess thresholds (8 dB for a match, 15 dB for spoofed, a sequence window), not yet tuned against real attacks.
- Bytes sent to the MNDP and MAC-Telnet decoy ports that do not parse no longer raise an alarm, so a UDP scan with junk payloads on those two ports is logged but not alerted.
- The Waveshare 4.3B has not run this release on its screen. CI builds it, and the changes are board-independent apart from the panel buttons.
- The 1.0.0 known items still apply (camera, RouterOS script testing, FastTrack and IPFIX, the first Wi-Fi join, `.local` Pi-hole names, admin port limits).
