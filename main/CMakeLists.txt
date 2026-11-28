# ── ShadowSentry S3 — main component ─────────────────────────────────────────
#
# Single ESP-IDF component that contains the entire firmware.
# Source layout:
#
#   main.c                  — app_main(), task spawn
#   wifi_manager.c          — WiFi STA + SNTP
#   honeypot/rtsp_trap.c    — port 554, fake Hikvision camera (Core 0)
#   honeypot/http_trap.c    — port 80,  fake NVR login page  (Core 0)
#   honeypot/telnet_trap.c  — port 23,  fake Ubuntu banner   (Core 0)
#   honeypot/adb_trap.c     - port 5555, fake Android TV box (Core 0)
#   honeypot/trap_listen.c  - 2323 and 2222 on the Telnet and SSH tasks
#   honeypot/http_engine.c  - ports 80, 8080, 8000, 9000 in one task (replaces http_trap)
#   honeypot/tripwire.c     - RDP, VNC, SMB, Redis, MySQL, MSSQL, JetDirect tripwires
#                             and the MikroTik decoys (Winbox, API, btest, MNDP, MAC-Telnet)
#   honeypot/mt_decoy.c     - MikroTik decoy readers, frame tap and whitelist
#   detect/discovery.c      - LAN discovery listeners (log only), seen-devices table
#   detect/correlate.c      - device intelligence: honeypot, router and Pi-hole views merged
#   detect/router_trip.c    - router syslog copied off the Wi-Fi input, router tripwires 55-21..27
#   detect/router_flow.c    - IPFIX / NetFlow v9 collector for the router's traffic-flow
#   detect/traffic_stats.c  - per-device traffic totals and histograms from those flows
#   detect/dest_group.c     - destination groups: names and "expected" for internet services
#   detect/rdns.c           - reverse DNS (PTR) for unnamed internet destinations
#   admin/blocklist.c       - block list the router pulls (/routeros/block.txt), never-block list
#   admin/mikrotik.c        - MikroTik RouterOS REST client, read only (Core 1)
#   storage/oui.c           - MAC vendor database on the microSD card (tools/make_oui.py)
#   storage/crash.c         - panic record in RTC memory, reported on the next boot
#   wifi_roam.c             - re-roam to a stronger AP on a weak link
#   wifi_forensics.c        - deauth frames against the AP's beacons (signal, sequence, reason)
#   admin/admin_panel.c     — port 9999, HTTP dashboard       (Core 1)
#   admin/telegram.c        — HTTPS alert sender              (Core 1)
#   admin/pihole.c          - optional Pi-hole v6 client, read only (Core 1)
#   storage/log_store.c     — ring buffer + SPIFFS persistence
#
# EMBED_TXTFILES "index.html"
#   CMake embeds the dashboard HTML into the firmware binary and exposes it
#   as two linker symbols accessed in admin_panel.c:
#     extern const uint8_t index_html_start[] asm("_binary_index_html_start");
#     extern const uint8_t index_html_end[]   asm("_binary_index_html_end");
#   The file is embedded as text (null-terminated); use EMBED_FILES for binary.
#
# Fork (alert-web): the dashboard, the device page and analysis.js are embedded
# gzip-compressed instead, from gz/ (written by tools/gzip_assets.py, run here
# at configure time and by PlatformIO as a pre: script), and served by
# admin/web_assets.c with Content-Encoding: gzip.
#     _binary_index_html_gz_start / _end, _binary_device_html_gz_*, _binary_analysis_js_gz_*,
#     _binary_groups_js_gz_* (lane groups: the destination group editor)
idf_build_get_property(ss_python PYTHON)
if(NOT ss_python)
    set(ss_python python)
endif()
execute_process(
    COMMAND ${ss_python} "${CMAKE_CURRENT_LIST_DIR}/../tools/gzip_assets.py" "${CMAKE_CURRENT_LIST_DIR}/.."
    RESULT_VARIABLE ss_gzip_result)
if(NOT ss_gzip_result EQUAL 0)
    message(FATAL_ERROR "tools/gzip_assets.py failed")
endif()
# Fork (subsys): gz/build_id.h, the git short hash and build date for the
# panel's SUBSYS screen (tools/build_id.py; PlatformIO runs it on every build).
execute_process(
    COMMAND ${ss_python} "${CMAKE_CURRENT_LIST_DIR}/../tools/build_id.py" "${CMAKE_CURRENT_LIST_DIR}/.."
    RESULT_VARIABLE ss_build_id_result)
if(NOT ss_build_id_result EQUAL 0)
    message(FATAL_ERROR "tools/build_id.py failed")
endif()
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_LIST_DIR}/index.html" "${CMAKE_CURRENT_LIST_DIR}/device.html"
    "${CMAKE_CURRENT_LIST_DIR}/analysis.js" "${CMAKE_CURRENT_LIST_DIR}/groups.js")

idf_component_register(
    SRCS
        "main.c"
        "json_esc.c"
        "wifi_manager.c"
        "arp_monitor.c"
        "geoip.c"
        "wifi_monitor.c"
        "honeypot/rtsp_trap.c"
        "honeypot/http_trap.c"
        "honeypot/http_engine.c"
        "honeypot/telnet_trap.c"
        "honeypot/fake_shell.c"
        "honeypot/ssh_trap.c"
        "honeypot/ftp_trap.c"
        "honeypot/trap_listen.c"
        "honeypot/adb_trap.c"
        "honeypot/tripwire.c"
        "honeypot/mt_decoy.c"
        "admin/admin_panel.c"
        "admin/api_ext.c"
        "admin/ws_server.c"
        "admin/telegram.c"
        "admin/discord.c"
        "admin/notify.c"
        "admin/whatsapp.c"
        "storage/log_store.c"
        "storage/sd_log.c"
        "settings.c"
        "alarm/alarm.c"
        "alarm/buzzer.c"
        "alarm/describe.c"
        "ui/display.cpp"
        "ui/display_waveshare43.c"
        "ui/ui.c"
        "ui/ui_lcars.c"
        "ui/ui_clan.c"
        "ui/ui_clan_tex.c"
        "ui/lv_mem_psram.c"
        "ui/ui_subsys.c"
        "ui/ui_logo.c"
        "camera/cam.c"
        "admin/api_cam.c"
        "detect/detect.c"
        "detect/ignore.c"
        "detect/discovery.c"
        "admin/api_devices.c"
        "admin/api_oui.c"
        "admin/api_logo.c"
        "admin/api_devlog.c"
        "admin/web_assets.c"
        "admin/api_tasks.c"
        "admin/pihole.c"
        "admin/api_pihole.c"
        "admin/mikrotik.c"
        "admin/mikrotik_watch.c"
        "admin/api_mikrotik.c"
        "admin/api_traffic.c"
        "admin/api_groups.c"
        "detect/correlate.c"
        "detect/router_trip.c"
        "detect/router_flow.c"
        "detect/traffic_stats.c"
        "detect/dest_group.c"
        "detect/rdns.c"
        "admin/blocklist.c"
        "admin/api_block.c"
        "storage/oui.c"
        "storage/crash.c"
        "admin/api_crash.c"
        "wifi_roam.c"
        "wifi_forensics.c"

    INCLUDE_DIRS
        "."            # config.h, wifi_manager.h
        "honeypot"     # rtsp_trap.h, http_trap.h, telnet_trap.h
        "admin"        # admin_panel.h, telegram.h
        "storage"      # log_store.h
        "board"        # board.h, CrowPanel 3.5" pin map
        "alarm"        # alarm.h, buzzer.h
        "ui"           # display.h, ui.h
        "camera"       # cam.h, OV2640 panel-press snapshots
        "detect"       # detect.h, ignore.h, discovery.h (recon detection, ignore list, LAN discovery)

    EMBED_FILES
        "gz/index.html.gz"   # dashboard, gzip (web_assets.c)
        "gz/device.html.gz"  # device page, gzip (web_assets.c)
        "gz/analysis.js.gz"  # device analysis rules for both pages, gzip (web_assets.c)
        "gz/groups.js.gz"    # destination group editor for both pages, gzip (web_assets.c)
        "../docs/mockups/shadowsentry-logo-200.png"  # built-in panel logo, PNG (ui/ui_logo.c)

    REQUIRES
        # Core system
        nvs_flash           # nvs_flash_init() — required by WiFi driver
        esp_wifi            # esp_wifi_*
        esp_netif           # esp_netif_*, esp_netif_sntp_init()
        esp_event           # esp_event_loop_create_default()
        mdns                # managed component espressif/mdns (see idf_component.yml)
                            # — .local name resolution in wifi_manager.c

        # Network stack
        lwip                # BSD sockets (socket/bind/listen/accept/recv/send),
                            # lwip/inet.h, lwip/sockets.h

        # Storage
        spiffs              # esp_vfs_spiffs_register(), SPIFFS on flash
                            # (maps to the "storage" partition in partitions.csv)

        # Crypto / TLS
        mbedtls             # mbedtls_base64_decode() — used by RTSP and admin auth
                            # esp_crt_bundle.h — Mozilla CA bundle for Telegram SSL
        esp-tls             # esp_crt_bundle_attach() — wires cert bundle into
                            # esp_http_client for api.telegram.org validation

        # Timer
        esp_timer           # esp_timer_get_time() — device uptime in /api/status

        # HTTP client
        esp_http_client     # telegram.c — HTTPS POST to Telegram Bot API

        # HTTP server (WebSocket)
        esp_http_server     # ws_server.c — live WebSocket push to the dashboard

        # Front panel and buzzer (LVGL + LovyanGFX come from idf_component.yml)
        driver              # LEDC (buzzer), I2C (touch), GPIO (backlight)
        esp_lcd             # RGB panel (ui/display_waveshare43.c, Waveshare 4.3B)

        # OTA
        app_update          # esp_ota_* — POST /api/ota, rollback confirmation

        # microSD log + settings API
        fatfs               # esp_vfs_fat_sdspi_mount, FAT on the card
        sdmmc               # sdmmc_card_t, SD protocol
        json                # cJSON: /api/settings body
)

# wolfSSL ships include/config.h, and PlatformIO's include order lets it shadow
# main/config.h. -iquote dirs are searched before every -I dir, so ours wins
# (joined form: SCons would read a separate path token as a library).
target_compile_options(${COMPONENT_LIB} PRIVATE "-iquote${CMAKE_CURRENT_SOURCE_DIR}")
# Crash capture (storage/crash.c): esp_system/port/panic_handler.c calls
# esp_panic_handler() (esp_system/panic.c, a separate object), so --wrap sends
# that one call to __wrap_esp_panic_handler, which saves a record in RTC memory
# and calls __real_esp_panic_handler. Same mechanism as IDF's own wraps (heap,
# lwip, cxx).
target_link_libraries(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=esp_panic_handler")
# GCC 13+ (IDF 5.4) flags fake_shell.c's bounded snprintf as possible truncation;
# the truncation is intended, keep it a warning.
target_compile_options(${COMPONENT_LIB} PRIVATE -Wno-error=format-truncation)
