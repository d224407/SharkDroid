# SharkHook

Wireshark (tshark and dumpcap, arm64) for rooted Android, with per-app capture and Frida-based TLS decryption. Fork of SharkDroid with its own package name (`dev.sharkdroid.hook`), so it installs next to the original.

## Features

- Root capture with dumpcap and dissection with the real tshark, running in an isolated process. The app has no internet permission.
- Per-app capture: only the packets of the selected app are kept. Flows are matched to the app by UID through netlink socket diagnostics.
- TLS decryption with Frida and the friTap agent. Spawn or attach to the selected app, collect its TLS keys and decrypt in tshark (optional library scan and socket tracing in Settings). The keys are embedded in the pcapng as a Decryption Secrets Block, so saved captures stay decryptable anywhere. Live view refreshes as keys arrive. Keys can be exported as an NSS key log. Before each hook, a few well-known Frida/GLib runtime strings (thread/main-loop names and GLib/GumJS class names) are renamed in memory with LIEF so passive scans see less of it. The Frida core devkit itself is also taken from zer0def/undetected-frida's own community-patched build when one is published for the pinned version, falling back to the official frida/frida devkit otherwise.
- Resources: list HTTP/1.x, HTTP/2 and HTTP/3 (QUIC) objects found in the capture (decrypted HTTPS included), filter by type (images, JSON, scripts, styles, HTML, fonts, media), save one or all (gzip, deflate, brotli and zstd are decoded).
- TLS hygiene (friTap checks): weak protocol versions, weak cipher suites, cleartext HTTP, with CWE and MASVS references.
- Display filters checked by tshark, packet details, hex view, follow stream, statistics reports, open, export and share pcapng files.

## Limits

- Requires root. Frida, friTap and LIEF versions are pinned in `scripts/versions.env`.
- Per-app capture can miss flows shorter than the capture latency; DNS and non-TCP/UDP traffic are excluded in that mode.
- Resources: HTTP/3 needs the QUIC keys from the hooked app (Chromium, Cronet, quiche, neqo via friTap) and a capture that includes the start of the QUIC connection.

## License

GPL-3.0-or-later for the combined work, see `NOTICE`. Upstream sources: `SOURCES.txt`.
