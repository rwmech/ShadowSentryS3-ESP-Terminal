# ShadowSentry S3 Terminal 1.2.0: Elecrow CrowPanel 3.5 and Waveshare 4.3B

Tag: `terminal-1.2.0-crowpanel35-waveshare43`

A feature release on top of [terminal 1.1.0](terminal-1.1.0.md). It lets you name the internet services your devices talk to and mark the ones you expect, so the Traffic tab stops flagging your own backups and updates. Unnamed destinations now get a reverse DNS name.

As before there are no firmware images to download: an image carries your Wi-Fi and admin passwords, so you build your own. The README's "Build and flash" section takes you from a fresh computer to a running board. Everything below is described in full in the README, section "This fork".

## Upgrading from 1.1.0

- Over the air (`crowpanel35_ota` or `waveshare43_ota`) or over USB, as before. The partition table is unchanged, and saved settings, the summary metrics and the ignore list are kept.
- `/sd/traffic.bin` moves to version 2. The 1.1.0 file is read at the first boot, with no expected bytes in it, and written back in the new layout.
- A new file, `/sd/groups.bin`, appears on the microSD card once you save the first group.

## Destination groups (new)

- A group names an internet service, for example "Offsite backup". It has a note, an "Expected" switch, and up to 16 rules (64 across all 32 groups). A rule is one of:
  - an address or range, /16 to /32
  - a DNS name ending, matched at a label boundary: `example.com` matches `example.com` and `anything.example.com`
  - a remote port, TCP, UDP or either
- Order of matching: an address rule (the longest prefix wins), then an address a name rule has learned, then a port rule.
- Name rules follow a service when its address changes. Every name-to-address answer the board sees, in Pi-hole's DNS log and the router's DNS cache, is checked against them. A matching address joins the group and stays for 30 days after its last answer (512 learned addresses at most). A new name rule is also checked against the names the board already holds, so it takes effect at once.
- Expected traffic is counted separately per device, per hour and per day. "Worth a look" leaves it out from the moment the group exists, and a device flagged only because of it shows greyed as "Known". Traffic counted before the group existed stays as it was.
- A port rule in an expected group makes every address on that port expected. The editor warns you.
- "Name this" on a Traffic tab destination, or on a device page outbound row, opens the editor. It offers the address, its /24, its port and its domain as rules, and can add them to a new group or an existing one.
- The Traffic tab gains a Destination groups table: each group's rules, learned addresses, and today's bytes up and down with the devices that sent them. A row opens the editor. Destinations and outbound rows show their group as a chip. The device page's traffic card gains a "To expected groups" line.
- Kept on the microSD card, CRC-checked. Definitions are saved at once, learned addresses at most every 10 minutes and before a reboot or OTA. A refused save is retried every minute, and the editor says when the last change is not on the card yet. Without a card, groups last until the next restart.
- API: `GET /api/groups`, `POST /api/groups` (create or replace), `POST /api/groups/remove`. The fields are in the README's API table.

## Reverse DNS (new)

- A destination with no name from the router's DNS cache or Pi-hole's log gets one reverse DNS (PTR) lookup when a page shows it. It uses the board's DNS server (your Pi-hole), and the log is not polled any faster.
- Limits: one query in flight, 20 a minute, a 3-second timeout, 512 names cached (24 hours for a name, 1 hour for no name). An answer only counts if it comes from that server's port 53 with the query's random ID and question.
- A reverse DNS name can name a destination and put it in a group, but never makes it expected: whoever owns an address writes its PTR name.
- Each destination now says where its name came from: router DNS, Pi-hole, or reverse DNS. `GET /api/traffic` reports the lookup counters.

## Known open items

- The device page's own "Sends much more than it gets" flag (from the router's connection list) does not read the groups yet, so it still shows on rows in an expected group.
- A group only knows the names a device looked up through Pi-hole or the router while the board was watching. A service reached by a long-lived connection opened before the board started is matched by address rules only, until its name is looked up again.
- The lowest internal heap seen on the CrowPanel in the first minutes after the update was 39.5 KB, against 46.4 KB on 1.1.0. It is still above the 35 KB the Wi-Fi stack needs, and is being watched.
- The Waveshare 4.3B has not run this release on its screen. CI builds it, and the changes are board-independent.
- The 1.1.0 and 1.0.0 known items still apply.
