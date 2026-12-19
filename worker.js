/*
 * ==================================================================================================================================
 * GOONIX VPN — V 1.0.0 — Developed by Saman — MERGED SINGLE-FILE CLOUDFLARE WORKER — GOONIX (UI / security / storage / branding) × NEXA (protocol / connection / Radar)
 * ==================================================================================================================================
 *
 * This block documents THIS file. Appendix A (at the end of this comment) is the header that arrived inside the GOONIX source
 * file; it is kept verbatim for provenance and attribution, but its figures describe the GOONIX build as delivered. Where the two
 * disagree, this block wins: every number in sections 3 and 5 below was measured on the file you are reading.
 *
 * ----------------------------------------------------------------------------------------------------------------------------------
 * 0. WHAT THIS FILE IS
 * ----------------------------------------------------------------------------------------------------------------------------------
 *   One ES-module Cloudflare Worker. The only import is `cloudflare:sockets` (outbound leg only). Exact route table:
 *       WS upgrade  ->  <vless_path> (default /vl)  |  <trojan_path> (default /tr)     VLESS v0 / Trojan over WebSocket+TLS
 *       GET /          administrator SPA (single page; FA/EN; 8 themes × light/dark; login view first)
 *       /api/...       panel API (session cookie + CSRF token; 401 when unauthenticated, 503 when unconfigured)
 *       GET /sub/<t>   raw subscription feed (AUTO | base64 | plain | clash)
 *       GET /s/<t>     end-user browser information page (logo, links, QR, Radar)
 *       /favicon.ico   204
 *   Nothing else: no raw TCP listener, no UDP listener, no setup/migration/self-update endpoint, no remote asset, no messaging
 *   integration. Outbound, VLESS UDP (cmd 2) can be relayed — port 53 through DNS-over-HTTPS, other allowlisted ports through a
 *   datagram socket — but only when UDP is switched on and those ports are allowlisted (§3, §6).
 *   Branding is fixed: product name "GOONIX VPN", version "V 1.0.0", permanent watermark "Developed by Saman" on every view
 *   (including 320 px), the owner's logo on login / panel header / subscription info page, an info popup with no external links,
 *   one I18N object with exactly `fa` and `en`, and a language button labelled exactly "FA/EN".
 *
 * ----------------------------------------------------------------------------------------------------------------------------------
 * 1. WHAT THIS MERGE CHANGED (relative to the GOONIX upload)
 * ----------------------------------------------------------------------------------------------------------------------------------
 *   KEPT FROM GOONIX (the task makes GOONIX authoritative for UI, security, storage, branding): Liquid-Glass layout, dialogs and
 *   toasts, login view, subscription information page, 8 themes × light/dark with complete token sets restored before first paint,
 *   I18N + FA/EN, logo / watermark / popup, admin sessions (signed __Host- cookie, server-side invalidation), CSRF + Origin check,
 *   D1 login throttling that fails closed, nonce CSP, audit log without secrets, D1-as-source-of-truth + rebuildable KV snapshot,
 *   profiles, private subscription tokens (hash + encrypted copy, revocable/rotatable), raw subscription feed, QR generator,
 *   Clean IP editor, NAT64 RFC 6052 mapping, soft quota, kill switch, settings export/import, D1_SCHEMA_SQL (manual only).
 *   TAKEN FROM NEXA (the task makes NEXA authoritative for protocol and connection): the connection layer and Radar.
 *       - Protocols: exactly the two the NEXA source implements server-side — VLESS (TCP CONNECT) and Trojan (CONNECT), both over
 *         WebSocket + TLS. Incremental header parsing across arbitrary frame splits, credential lookup, connect, fallback retry,
 *         bidirectional piping, teardown on either side, measured usage accounting.
 *       - Radar: measurement engine (bounded concurrency, precision profiles, per-candidate latency / jitter / loss / score),
 *         Cloudflare-range candidate pool interleaved across /24s, ranking table, "apply to Clean IP".
 *       - Connection network settings (paths, ports, NAT64 prefixes, blocked domains, UDP flags, session recheck) are editable in
 *         the panel and feed both the proxy path and subscription/config generation.
 *   NEXA FEATURES DELIBERATELY NOT CARRIED OVER: CDN proxy-IP relay chain, SOCKS5 upstream rotation, smart routing with `.ir`
 *   bypass, geo lookup, WireGuard and WARP services, Telegram channel/bot (forbidden by the task), node server, panel self-update,
 *   panel backup/restore. Reasons, per feature: they would add a second storage/UI model that contradicts "GOONIX wins", or need
 *   external services/bindings the task forbids, or cannot be implemented honestly without servers and certificates that are not
 *   part of either source.
 *   DEFECTS FOUND WHILE BUILDING THIS FILE (each is now covered by a test that ran; the two marked * were found in a real browser):
 *       * the admin page's inline client script had a syntax error that made the entire panel dead in a browser while the outer
 *         file still passed `node --check` — the inline blocks are now extracted and checked separately as part of this evidence;
 *       * the Radar view threw before first paint (a port checkbox was read before that node existed) and showed only "An
 *         unexpected error occurred";
 *       - inbound binary WebSocket frames arrive as Blob on current compatibility dates, not ArrayBuffer (both handled, in order);
 *       - the protocol-header size cap also rejected a valid header followed by a >1 KB first payload (e.g. a TLS ClientHello);
 *       - the CSP blocked Radar's `<img>` probes (needs `img-src https:`, nothing else relaxed);
 *       - the subscription information page did not re-translate on an FA/EN switch;
 *       - vless/trojan path uniqueness was only checked inside a single request;
 *       - `cloudflare:sockets` was imported statically, so a runtime that cannot resolve that module would fail at start-up and
 *         report Error 1101 on EVERY route; it is now loaded on demand, which costs at most one connection (closed with 1011)
 *         while the panel and the subscription pages keep working;
 *       - the handshake timer and the WebSocket session kick-off are now exception-guarded, and the admin page has a static
 *         fallback page instead of a bare 500, so one failure cannot take down every route.
 *
 * ----------------------------------------------------------------------------------------------------------------------------------
 * 2. BINDINGS, SECRETS, DATABASE SETUP, COMPATIBILITY DATE
 * ----------------------------------------------------------------------------------------------------------------------------------
 *   Bindings (exact names, no optional services):
 *       D1 database binding  ............ DB
 *       KV namespace binding  ........... GOONIX_KV
 *   Secrets (Worker secrets, never in this file):
 *       SESSION_SECRET  ................. generated automatically on first request and persisted in GOONIX_KV
 *   The first visitor to the admin login screen creates the administrator password (12+ characters); it is stored as a PBKDF2 hash in D1.
 *   If a D1 or KV binding is missing, /api/* and the proxy/subscription paths answer 503 "not_configured"; nothing is
 *   silently disabled and there are no default credentials, account IDs, database IDs or back doors in this file (checked: no
 *   account_id / database_id / hard-coded password literals).
 *   FRESH DATABASE SETUP IS MANUAL AND ONE TIME. This build uses its own schema: back up anything you need, then create a new D1
 *   database (or recreate the old one), bind it as DB, copy the `D1_SCHEMA_SQL` template literal from this file and run it once in
 *   the D1 console (or save it to a .sql file and use `wrangler d1 execute`). Every statement is `IF NOT EXISTS`. The Worker never
 *   creates, migrates, drops or seeds tables and exposes no endpoint that would. KV needs nothing beyond creating the namespace.
 *   COMPATIBILITY DATE. No compatibility flags are required: `nodejs_compat` is not needed and `import ... from
 *   'cloudflare:sockets'` resolves without it. Recommendation: set the compatibility date to the date you deploy (2026-11-01 or
 *   later, the date of this build). Verified here on 2026-07-01 and again on 2026-07-30 (Miniflare 4.20260730.0): the server suite
 *   and the connection suite both pass unchanged on each. On both dates inbound binary frames are delivered as Blob, so do not
 *   copy WebSocket code that assumes ArrayBuffer.
 *   Serving note: clients connect to wss://<your-host><vless_path|trojan_path>. Whether your plan/hostname serves the non-443
 *   HTTPS ports offered in the port lists (8443, 2053, 2083, 2087, 2096) was NOT VERIFIED.
 *   Network egress from the Worker, disclosed in full: the proxy path opens connect() to the destination the client asked for; and
 *   only when the NAT64 fallback runs for a hostname target, one DNS-over-HTTPS A-record lookup goes to cloudflare-dns.com, with
 *   dns.google as the second entry of `DEFAULT_DOH` (edit that constant if you do not want either). No other outbound request is
 *   made, the panel loads no remote asset (logo and favicon are embedded, CSP allows nothing but the Radar <img> probes), and the
 *   dashboard's own health checks touch only D1 and KV.
 *
 * ----------------------------------------------------------------------------------------------------------------------------------
 * 3. FEATURE MATRIX  (requirement source -> decision -> status; statuses use only the agreed vocabulary)
 * ----------------------------------------------------------------------------------------------------------------------------------
 *   NE = NEXA upload, GO = GOONIX upload, TASK = the task statement.
 *
 *   VLESS v0 over WS (TCP CONNECT) ..................... GO+NE -> one implementation ............. IMPLEMENTED AND TESTED (real workerd:
 *       auth, byte-exact relay, 4 KiB first payload, split headers, clean teardown)
 *   Trojan over WS (SHA-224, never SHA-256) ............. GO+NE -> kept .......................... IMPLEMENTED AND TESTED (real workerd)
 *   Incremental header parsing, any frame split ........ NE -> re-implemented ..................... IMPLEMENTED AND TESTED (split at every
 *       byte, header boundary, 20k-input fuzz, Blob and ArrayBuffer frames)
 *   VLESS UDP (cmd 2) gating ........................... NE -> re-implemented ..................... IMPLEMENTED AND TESTED (off by default
 *       -> 1008; `block_quic` -> 1008 on UDP/443; allowed port attempted and refused cleanly; framing unit-tested at every split)
 *   VLESS UDP relay itself (DoH for port 53, datagram for others) NE -> re-implemented ........... IMPLEMENTED — NOT FULLY TESTED (the
 *       sandbox has neither UDP egress nor internet, so no UDP payload or DoH answer was ever carried end-to-end)
 *   cmd 3 (mux) / non-zero VLESS version / non-empty Flow, Trojan UDP ASSOCIATE/BIND rejected GO+NE -> kept ... IMPLEMENTED AND TESTED
 *       (close 1008/1003)
 *   connect + NAT64 fallback + teardown ................ NE -> re-implemented ..................... connect/teardown IMPLEMENTED AND TESTED;
 *       NAT64 mapping itself IMPLEMENTED AND TESTED (RFC 6052 §2.4 vectors + an independent implementation); the NAT64 *fallback
 *       connection* is IMPLEMENTED — NOT FULLY TESTED (no IPv6 egress in the sandbox)
 *   upstream write-retry reconnect ..................... NE -> implemented ......................... IMPLEMENTED — NOT FULLY TESTED (cannot be
 *       produced in Miniflare: an immediately-dead upstream surfaces as a socket close, not as a rejected write)
 *   Radar measurement / candidates / ranking / apply ... NE -> re-implemented ..................... IMPLEMENTED AND TESTED with a stub
 *       Image transport (3 measured candidates + 1 timeout, ranked, concurrency ≤ 12, no latency invented for timeouts)
 *   Radar against the real network ..................... GO+NE -> unchanged semantics ............. NOT RUN (sandbox has no SNI-capable
 *       raw-IP egress; see §5 for the probe that proves it, and never simulated)
 *   Client config + subscription generation ............. GO+NE -> kept, NEXA port/param rules ...... IMPLEMENTED AND TESTED (a config taken
 *       from the generated subscription authenticated and relayed real bytes; YAML parsed; no real VPN client run: MANUAL CHECK)
 *   SS-over-WS ......................................... TASK named it, NE -> not implemented ..... NOT FOUND IN PROVIDED SOURCES (NE only
 *       builds `ss://` links that assume a Shadowsocks server with the v2ray-plugin WebSocket transport; no Shadowsocks server
 *       exists anywhere in the NEXA file, so an `ss://` link to this Worker would not work) -> NOT IMPLEMENTED
 *   Profiles: create/update/disable/expire/rotate/delete . GO -> kept ............................. IMPLEMENTED AND TESTED
 *   Private subscription tokens (SHA-256 + AES-GCM copy, revoke/rotate) GO -> kept ................ IMPLEMENTED AND TESTED
 *   Raw subscription feed, UA AUTO, ?format, Userinfo ... GO -> kept ............................. IMPLEMENTED AND TESTED
 *   Browser information page (logo, watermark, FA/EN, QR) GO -> kept ............................. IMPLEMENTED AND TESTED
 *   QR generator ....................................... GO -> kept .............................. IMPLEMENTED AND TESTED (4 rendered
 *       canvases decoded by OpenCV equal the URL shown on screen; bit-identity against python-qrcode is Appendix A's claim and was
 *       not re-run in this build)
 *   Clean IP editor (+ per-profile override) ........... GO -> kept .............................. IMPLEMENTED AND TESTED
 *   NAT64 RFC 6052 mapping in configs .................. GO -> kept .............................. IMPLEMENTED AND TESTED
 *   Soft quota + additive usage accounting ............. GO -> kept .............................. IMPLEMENTED AND TESTED (exact under
 *       concurrency; not a hard enforcement, see §6)
 *   Kill switch ........................................ GO -> kept .............................. IMPLEMENTED AND TESTED
 *   Settings export / import (non-secret) .............. GO -> kept .............................. IMPLEMENTED AND TESTED
 *   D1 schema, manual setup only ....................... GO+TASK -> kept ......................... IMPLEMENTED AND TESTED
 *   KV snapshot role (never authoritative) ............. GO -> kept .............................. IMPLEMENTED AND TESTED (miss -> D1 fallback)
 *   Admin auth: signed __Host- cookie, server-side logout, CSRF+Origin, D1 throttling fail-closed GO -> kept ... IMPLEMENTED AND TESTED
 *   Nonce CSP, no unsafe-inline/eval, no inline styles, no innerHTML GO -> kept ................... IMPLEMENTED AND TESTED (0 CSP
 *       violations across every view, 0 inline style attributes)
 *   8 themes × light/dark, full tokens, restored before first paint ... GO -> kept ............... IMPLEMENTED AND TESTED (16/16 combos
 *       persisted across reload, 21 design tokens resolved in each)
 *   I18N fa/en, FA/EN label, lang+dir, every view re-translates ... GO -> kept .................... IMPLEMENTED AND TESTED
 *   Logo / watermark / info popup / 320 px ............. GO -> kept .............................. IMPLEMENTED AND TESTED
 *   Contrast of every theme × mode ..................... TASK -> measured ......................... IMPLEMENTED AND TESTED (2,624
 *       measurements, 0 failures over the 16 combinations; method in §5)
 *   Messaging integrations (Telegram and friends) ...... TASK forbids -> absent ................... NOT IMPLEMENTED (no such code)
 *   NEXA CDN proxy-IP relay chain, SOCKS5 rotation, smart routing with `.ir` bypass, geo lookup NE -> dropped ... NOT IMPLEMENTED
 *   NEXA WireGuard / WARP services ..................... NE -> dropped ............................ NOT FOUND IN PROVIDED SOURCES
 *       (only navigation labels and settings keys exist in the bundle; no service implementation) -> NOT IMPLEMENTED
 *   NEXA node server, panel self-update, panel backup .. NE -> dropped ........................... NOT IMPLEMENTED
 *   NOVA / NAHAN / BPB claims in Appendix A ............ GO's own provenance ...................... NOT VERIFIED here (those files were
 *       not provided to me in this task; Appendix A is reproduced as the source's statement, not as my finding)
 *   Production Workers runtime, real D1 console paste, real VPN clients, real-network Radar, NAT64 e2e, Firefox/Safari, screen
 *       readers, load and penetration testing .......................................................... NOT RUN (see §6)
 *
 * ----------------------------------------------------------------------------------------------------------------------------------
 * 4. SOURCE AND LICENSE NOTES
 * ----------------------------------------------------------------------------------------------------------------------------------
 *   uploads/worker(GOONIX).txt — 363,672 bytes, 2,703 CRLF lines, human-readable, includes the administrator page, the information
 *   page and its own 9-section header (reproduced as Appendix A). It is used as the base of this file, as the task instructs, so a
 *   large part of this file is GOONIX text. That source describes itself as an independent implementation that studied NOVA 4.9.3
 *   (PolyForm Noncommercial 1.0.0), NAHAN and BPB, and says no code was copied from them; that is the source file's statement and I
 *   could not check it, because none of those three projects was provided here. The GOONIX upload contains ZERO `// GOONIX-LOCAL:`
 *   markers (searched: 0 hits), so this file presents no inherited local edit as its own, and adds no markers of that kind.
 *   uploads/worker(NEXA).txt — 1,775,229 bytes on ONE line: a minified bundle holding its server code, its embedded admin UI, the
 *   end-user page, Tailwind CSS v3.4.16 (MIT) and inline flag-icons v7.5.0 SVGs together with that library's MIT licence text, so
 *   the only licence text present in the file belongs to those third-party assets. No licence banner, copyright line or version
 *   string for the NEXA project itself was found => the NEXA project's licence is NOT FOUND IN PROVIDED SOURCES, which is why only
 *   BEHAVIOUR was studied and nothing was copied. Searched for and NOT found: `eval(`, `new Function(`, `debugger`, integrity or
 *   tamper markers, base64-packed payloads — so the bundle has no anti-tamper mechanism that this work bypassed, and none was
 *   altered (the upload is untouched). The Tailwind/flag-icons MIT notices are not reproduced in this file because neither those
 *   CSS classes nor those SVGs are included here.
 *   NO CODE, MARKUP, TEXT OR ASSETS FROM NEXA ARE INCLUDED. Because that upload is a single minified line, a line-diff would prove
 *   nothing; instead this file contains none of NEXA's identifiers or feature strings (checked for distinctive tokens such as
 *   `chain_proxy`, `socks5_rotate_every`, `proxy_ips`, `cdn_proxy_mode`, `nav_ip_scanner`, `panel_logs`, `is_system`,
 *   `geoLookupSingle`: 0 occurrences here), no NEXA branding, and it makes no affiliation or endorsement claim for NEXA, GOONIX,
 *   NOVA, NAHAN or BPB.
 *   Logo: `data:image/jpeg;base64` of the supplied `GOONIX PHOTO.jpg`, embedded byte-for-byte (640×640, 58,920 bytes, unchanged —
 *   not redrawn, not cropped, not recompressed). Two small (2,128-byte) JPEG data URIs are favicons derived from the same image.
 *   Third-party code in this file: none. SHA-224, the QR encoder, the parsers, the protocol code, the UI and the CSS are all in this
 *   file, written for it. Node's crypto/hashlib, python-qrcode, PyYAML, OpenCV, Miniflare, ws, pngjs and Playwright were used only as
 *   external test tools and are not part of the deliverable.
 *
 * ----------------------------------------------------------------------------------------------------------------------------------
 * 5. VERIFICATION EVIDENCE — what actually ran against this exact file (temporary harnesses, none delivered)
 * ----------------------------------------------------------------------------------------------------------------------------------
 *   Environment: Node 20.20.2; workerd through Miniflare 4.20260730.0 with real D1 + KV; real WebSocket client (ws 8.22.1); a local
 *   TCP echo server as the outbound target; Chromium through Playwright 1.56.0; OpenCV for QR decoding; pngjs for pixel sampling.
 *
 *   PASS  static check — `tsc --noEmit --allowJs --checkJs` with @cloudflare/workers-types 4.x reports 0 errors on this file, so
 *         the editor diagnostics in VS Code (which read the same types) are clean; nothing in the file needs a `@ts-ignore`.
 *   PASS  syntax — `node --check worker.js`; and both inline <script> blocks extracted from the rendered HTML pass `node --check`
 *         (boot block 713 B; client block 160,859 characters = 166,463 bytes). The second check exists because the outer check
 *         cannot see them at all — the syntax error that once killed the whole panel was invisible to `node --check worker.js`.
 *   PASS  pure logic, `t/unit.mjs`: 439 assertions, 0 failures — SHA-224 against Node's crypto for 46 lengths plus unicode; RFC 6052
 *         §2.4 published vectors for all six prefix lengths plus an independent Python implementation; IPv6 parse/format; VLESS and
 *         Trojan parsers fed every possible split point of a valid header plus the header boundary plus a 20,000-input fuzz; cmd 2
 *         accepted, cmd 3 / bad version / non-empty flow rejected; uppercase and wrong-length digests rejected; UDP framing and
 *         overflow; DNS locator edge cases; destination and block list rules; VLESS/Trojan/Clash link builders; the Radar pure block.
 *   PASS  real runtime, `t/core.mjs`: 60 assertions, 0 failures — unauthenticated 401 sweep over the admin API; login, CSRF and
 *         Origin checks; login throttling (5 × 401 then 429 even with the right password); 4 KiB first payload accepted; a 3 MiB
 *         round trip SHA-256-identical in both directions; teardown initiated from either side; four rejection cases plus a wrong
 *         Trojan password (1008); disabled, expired, over-quota, rotated and kill-switch states; subscription privacy and formats
 *         (AUTO/plain/clash); a config taken from the generated subscription authenticating and relaying; token rotation; the
 *         information page (logo data URI, watermark, FA/EN, CSP header); KV snapshot present, secret-free, used on the live path
 *         and falling back to D1 on a miss; settings export/import including connection settings; audit log without secrets;
 *         logout killing the session server-side. Run twice: compatibility date 2026-07-01 and 2026-07-30.
 *   PASS  connection layer, `t/conn.mjs`: 17 assertions, 0 failures — handshake/auth success and failure, bounded concurrency,
 *         byte-exact bidirectional transfer, teardown both ways, dead upstream surfaced as a clean close, one connection per client.
 *         Also run on both compatibility dates.
 *   PASS  browser, `t/browser.mjs`: 112 assertions, 0 failures, Chromium — login view first; logo rendered (naturalWidth > 0,
 *         data:image/jpeg;base64); watermark text exactly "Developed by Saman" and visible on all six views; language button label
 *         exactly "FA/EN"; FA ⇄ EN switching lang/dir and re-translating all six views plus the information page; exactly 8 themes
 *         offered and an unknown stored theme falling back; all 16 theme × mode combinations resolving 21 design tokens and
 *         persisting across reload; popup naming the product, the developer and V 1.0.0 with no links or URLs; 320 px with no
 *         horizontal overflow, watermark visible and inside the viewport on every view; reduced motion honoured (blob and entrance
 *         animations off); zero CSP violations across every view and state; no console error apart from the browser's own log line
 *         for the 401 returned by the intentional pre-login session probe (`GET /api/session` — the only ≥ 400 response observed on
 *         the whole page, by design) and the favicon request; zero inline style attributes; Radar ranked with a stub Image
 *         transport (3 measured +
 *         1 timeout, timeout shown with 100 % loss and a "—" score, concurrency ≤ 12).
 *   PASS  QR, `t/qr.mjs`: 5 assertions, 0 failures — the three administrator QR canvases and the information-page canvas were
 *         decoded with OpenCV and equal the URL displayed on screen; the three subscription URLs are distinct.
 *   PASS  contrast, `t/contrast.mjs`: 2,624 measurements, 0 failures, all 16 theme × mode combinations × {dashboard, profiles,
 *         network, radar, settings, activity, info popup, subscription information page}. Buckets: 1,424 normal-text samples
 *         (threshold 4.5:1), 416 large-text (3:1), 784 controls/other (3:1). Method: foreground = computed `color`; background =
 *         the rendered pixel behind each glyph, taken from a second screenshot of the same element with all text and icon colours
 *         made transparent (CSSOM, because the page's own CSP refuses injected <style> elements — which is the point), compared only
 *         on pixels that actually differ between the two shots; worst pixel wins. Animations frozen, layout verified stable before
 *         every sample (0 unstable layouts). Lowest margins: normal text 5.70:1 (graphite/light, information page), large text
 *         6.85:1, controls 4.84:1. English layout only (colours are identical in Persian); hover, active, disabled, focus-ring and
 *         toast states were not measured.
 *   PASS  Radar real-network capability probe (the honest negative): plain HTTPS from this sandbox works for domain names
 *         (`https://example.com` → 200), but every raw-IP request fails at the TLS handshake (`https://104.16.1.2/cdn-cgi/trace` →
 *         curl error 35, and the browser's own `<img>` probe errors in 41 ms because the egress proxy needs SNI). Radar is
 *         IP-based by design, so no truthful real measurement could be produced here — hence "NOT RUN" above instead of a number.
 *   PASS  absence checks: no messaging-integration code, no NEXA identifiers, no account IDs, database IDs, default credentials or
 *         hard-coded secrets in this file.
 *
 * ----------------------------------------------------------------------------------------------------------------------------------
 * 6. NOT RUN, MANUAL CHECK REQUIRED, KNOWN LIMITATIONS
 * ----------------------------------------------------------------------------------------------------------------------------------
 *   NOT RUN: production Workers runtime (only local workerd); pasting D1_SCHEMA_SQL into the real D1 console in one go; any real VPN
 *   client (v2rayN/v2rayNG/Hiddify/Mihomo/Clash); real-network Radar; NAT64 fallback against a real IPv6 target; Firefox and Safari;
 *   screen readers; load/performance; penetration testing; the upstream write-retry reconnect path; the native
 *   crypto.subtle.timingSafeEqual path (the XOR fallback runs under Node, workerd provides the native one and the tests there did
 *   not exercise it separately).
 *   MANUAL CHECK REQUIRED ON DEPLOY: (1) apply D1_SCHEMA_SQL; (2) log in, create a profile, import its AUTO link into a real client
 *   and browse; (3) repeat with Trojan; (4) with the kill switch on, confirm new connections fail while the panel still works;
 *   (5) confirm the non-443 ports and the NAT64 fallback on your hostname and plan; (6) run Radar from a real network; (7) confirm
 *   your D1 accepts the parameter and `<<` forms used here (they ran on workerd's SQLite); (8) test sign-out replay and
 *   SESSION_SECRET rotation; (9) do a screen-reader pass.
 *   LIMITATIONS, stated plainly:
 *    - No receive-side backpressure on the inbound WebSocket (Workers API); a bounded 8 MiB backlog closes runaway sessions.
 *    - The soft quota is checked when a connection opens and accounted when it closes: concurrent sessions can overshoot, and an
 *      abrupt Worker termination can lose the final flush. Usage of still-open sessions is not visible in the panel.
 *    - Radar cannot tell a TLS error from a refused connection in a browser, and it measures `/cdn-cgi/trace` reachability, not an
 *      end-to-end proxy path: results are indicative and must not be presented as throughput or as proof of a working tunnel.
 *    - The upstream write-retry reconnect exists but could not be exercised (see §3), so its behaviour in production is unproven.
 *    - UDP is off by default and its relay is unproven end-to-end (no UDP egress in the test environment): enable it only for the
 *      DNS/other ports you actually need, and expect QUIC/UDP-443 to be refused unless you turn `block_quic` off.
 *    - A single administrator, fixed 8-hour sessions, and per-client login throttling (so many source IPs get 5 guesses each).
 *    - No rate limiting on unauthenticated proxy handshakes; use Cloudflare rate-limiting/WAF rules if that matters to you.
 *    - Dashboard health covers the panel, D1 and KV only — it cannot see the proxy path on any particular network.
 *    - If Cloudflare's error page says "Error 1101 (Worker threw a JavaScript exception)", the reason is only in the logs
 *      (dashboard -> your Worker -> Logs -> Real-time, or `npx wrangler tail`): this file logs every caught failure as
 *      `[goonix] <where> <ErrorName>`, and an uncaught one means the deploy target or the pasted copy is wrong (see §2 notes).
 *    - SS-over-WS, the NEXA relay chain / SOCKS5 rotation / smart routing / WireGuard / WARP / Telegram / node server /
 *      self-update are absent by decision, not by accident; do not assume they are behind a flag.
 *
 * ==================================================================================================================================
 * APPENDIX A — HEADER OF THE GOONIX SOURCE FILE (inherited verbatim; documents the GOONIX build, not this merge)
 * MY NOTE ON IT: its statement that VLESS UDP (cmd 2) is rejected is out of date for this file — the code here relays VLESS UDP
 * behind the `udp_*` settings (see §3) — and its test counts belong to the GOONIX build, not to this merge.
 * ==================================================================================================================================
 */
/*
 * GOONIX VPN — V 1.0.0 — Developed by Saman
 * Single-file Cloudflare Worker: VLESS v0 + Trojan over WebSocket, D1-backed profiles, private subscriptions, QR, Clean IP,
 * Radar, NAT64, soft usage accounting, administrator panel (FA/EN, light/dark, 8 accent themes).
 *
 * ======================================================================
 * 0. READ THIS FIRST — WHAT THIS FILE IS AND IS NOT
 * ======================================================================
 *  - This is an INDEPENDENT implementation. It is NOT a modified copy of the NOVA 4.9.3 Worker (see section 7: NOVA is a
 *    minified "protected release" under PolyForm Noncommercial 1.0.0 with integrity markers; editing it would mean altering
 *    a protected artifact). NOVA, NAHAN and BPB were inspected only to learn WHAT their features do. The panel mirrors
 *    NOVA's information architecture (Dashboard, Subscriptions, Network/Clean IP, Radar, Settings, Activity; a separate
 *    user page with a copy-link box, Radar card and QR) but it is not NOVA's code, markup or look, and it is not affiliated
 *    with or endorsed by NOVA, NAHAN, BPB or any other project.
 *  - Inbound is WebSocket only. There is no raw-TCP listener and no UDP. cloudflare:sockets connect() is only the outbound leg.
 *  - Supported protocols: exactly VLESS v0 (TCP CONNECT) and Trojan (CONNECT), each over WebSocket+TLS.
 *  - Everything below marked "tested" was executed; see section 8 for exactly what ran, in which environment, and what did not.
 *
 * ======================================================================
 * 1. REQUIRED BINDINGS AND SECRETS (no optional services; no messaging integrations of any kind)
 * ======================================================================
 *   D1 binding ........... DB            exact name
 *   KV namespace binding . GOONIX_KV     exact name
 *   Runtime secret ........ SESSION_SECRET is generated and persisted automatically in GOONIX_KV (no manual secret required).
 * If any is missing/short, the admin/subscription/proxy routes answer 503 "not_configured" (nothing is silently disabled).
 * Never put IDs, secrets or tokens in this file. Set secrets in the dashboard (Worker -> Settings -> Variables and Secrets) or
 * with `wrangler secret put NAME` (dashboard labels / commands not re-verified in this session — MANUAL CHECK REQUIRED).
 *
 * ======================================================================
 * 2. FRESH DATABASE SETUP (MANUAL, ONE TIME)
 * ======================================================================
 * This version uses a NEW schema and does not migrate the earlier metadata-only application. Back up anything you need, delete
 * and recreate that D1 database (or use a new one), bind it as DB, then copy the SQL inside the D1_SCHEMA_SQL template literal and
 * run it once in the D1 console (or save it to your own .sql file and use `wrangler d1 execute`). All statements are
 * IF NOT EXISTS. The Worker never executes the schema, never drops/recreates tables, and exposes no migration endpoint.
 * KV needs no setup beyond creating a namespace and binding it as GOONIX_KV.
 * (Whether the dashboard console accepts all statements in one paste was NOT verified. The test harness applied them one by one.)
 *
 * ======================================================================
 * 3. DEPLOYMENT NOTES
 * ======================================================================
 *  - HTTPS only. Session cookie "__Host-goonix_sid" is Secure/HttpOnly/SameSite=Strict, Path=/ (forced by the __Host- prefix).
 *  - Compatibility date: no compatibility flags are required (nodejs_compat NOT needed; `import { connect } from
 *    'cloudflare:sockets'` worked without flags). Cloudflare's docs say to set the compatibility date to the current date for
 *    new projects (2026-10-18 when researched). This file cannot set it: configure it in the dashboard or your existing
 *    deployment configuration. IMPORTANT, FOUND BY TESTING: with compatibility date 2026-07-01 the runtime delivers inbound
 *    WebSocket binary frames as Blob (standard binaryType default). This code handles Blob and ArrayBuffer explicitly, so
 *    older and newer dates both work, but do not copy WebSocket code that assumes ArrayBuffer.
 *  - Proxy clients connect to wss://<your-host><vless_path | trojan_path> (defaults /vl and /tr, editable in Network).
 *    Whether a given Cloudflare plan/hostname serves the non-443 HTTPS ports (8443, 2053, 2083, 2087, 2096) offered in the
 *    Radar and subscription port list was NOT verified.
 *  - Known platform behaviour (NOT re-verified here): a Worker's outbound connect() may be refused for destinations on
 *    Cloudflare's own network. The NAT64 fallback exists for such cases but its success against real targets is MANUAL CHECK REQUIRED.
 *
 * ======================================================================
 * 4. ARCHITECTURE (as implemented)
 * ======================================================================
 *  Inbound WSS -> incremental header parsing (VLESS v0 / Trojan; headers may span any number of WebSocket frames) -> profile
 *  lookup in D1 (UUID, or hex(SHA-224(password))) -> checks: kill switch, enabled, protocol enabled, expiry, soft quota ->
 *  destination validation (no loopback/private/link-local/metadata/multicast targets by default; port 25 blocked; numeric/hex
 *  hostname forms rejected; self-loop guard) -> connect() with timeout -> (if it fails and NAT64 prefixes are configured) retry
 *  via RFC 6052 mapped address -> bidirectional piping; the first VLESS response chunk is prefixed with [0,0] -> cleanup on any
 *  close/error -> additive usage flush to D1 once, via ctx.waitUntil.
 *  Not reported as connected until connect() resolved. Handshake timeout 10 s; connect timeout 8 s; receive backlog cap 8 MiB.
 *  Rejections close the WebSocket with 1008/1003/1011 and return no data.
 *  VLESS: version must be 0; non-empty addons are parsed and a non-empty Flow (e.g. XTLS Vision) is REJECTED; UDP (cmd 2) and
 *  mux (cmd 3) are rejected. Trojan: SHA-224 (own implementation, verified against hashlib and NIST vectors); UDP ASSOCIATE/BIND rejected.
 *  Soft quota: checked when a connection opens; measured payload bytes (both directions) are added when it closes.
 *  Concurrent sessions can overshoot a quota and an abrupt Worker termination can lose the final flush. Not strict enforcement.
 *  Storage: D1 is authoritative for profiles, credentials, token hashes, sessions, rate limits, settings, usage, audit.
 *  KV holds only a rebuildable, non-secret snapshot of network settings (key snap:net:v1, TTL 300 s, rewritten on every network
 *  setting change, falls back to D1 on a miss). KV is never used for revocation, quota or login limits (eventually consistent).
 *  Subscription tokens: 256-bit random; D1 stores SHA-256(token) for authorization plus an AES-GCM copy (key derived from
 *  SESSION_SECRET) so the admin can re-display the URL; rotating SESSION_SECRET makes stored copies undecryptable (rotate the
 *  token once) but does not affect lookups. Rotation/revocation takes effect immediately because lookups read D1.
 *  Subscriptions: /sub/<token> (raw) and /s/<token> (browser page) are different endpoints. Raw formats: AUTO (default: Clash
 *  YAML for Clash/Mihomo/Stash/Verge User-Agents, Base64 otherwise), ?format=base64|plain|clash, Subscription-Userinfo header
 *  with MEASURED upload/download (+ total/expire only when set). Inactive profiles get 403 with no configs.
 *  Admin security (carried over, re-tested on real D1): signed 8 h sessions, server-side invalidation, CSRF token + Origin check,
 *  per-client persistent login throttling (5 free attempts, 15 s doubling to 15 min, reserved before verification so concurrent
 *  guesses cannot exceed the budget, fail-closed), bodies bounded while streaming, parameterised SQL only, strict nonce CSP
 *  (no unsafe-inline/eval; img-src allows https: only so Radar can probe endpoints), no inline style attributes, no innerHTML.
 *  Rate limiting is NOT applied to unauthenticated proxy handshakes (each costs one D1 read); use Cloudflare rate-limiting/WAF rules.
 *
 * ======================================================================
 * 5. FEATURE MATRIX (source -> decision -> status)
 * ======================================================================
 *  VLESS v0 over WS ............ NOVA/NAHAN/BPB all have it -> implemented from the spec ........ IMPLEMENTED AND TESTED (real workerd)
 *  Trojan over WS (SHA-224) .... same ......................................................... IMPLEMENTED AND TESTED (real workerd)
 *  Incremental header parsing .. -> split at every byte, fuzzed ................................. IMPLEMENTED AND TESTED
 *  D1 auth, disable/expire/revoke/rotate/kill switch ........................................... IMPLEMENTED AND TESTED
 *  Soft quota + additive usage ................................................................. IMPLEMENTED AND TESTED (25 parallel sessions exact)
 *  Profiles (create/update/disable/expire/rotate/delete), per-profile Clean IP override ........ IMPLEMENTED AND TESTED
 *  Private subscriptions, separate info page, Subscription-Userinfo ............................ IMPLEMENTED AND TESTED
 *  AUTO (UA-based for Clash family, else Base64) + explicit ?format ............................ IMPLEMENTED — NOT FULLY TESTED (no real Clash/v2ray client run: MANUAL CHECK REQUIRED)
 *  Clash/Mihomo YAML .......................................................................... IMPLEMENTED — structure validated by PyYAML only
 *  QR code (own encoder, byte mode, v1-20, EC M/L) ............................................. IMPLEMENTED AND TESTED (bit-identical to python-qrcode on 80 cases; decoded by OpenCV; admin+info page decode equals the shown URL)
 *  Clean IP management (IP#Name, v4/v6, dedupe, bounds, per-profile) ........................... IMPLEMENTED AND TESTED
 *  NOVA-style Radar (browser-side /cdn-cgi/trace timing, bounded concurrency, timeouts, rank, apply) IMPLEMENTED — logic tested with a simulated Image; real-network results NOT RUN (sandbox has no public internet)
 *  NAT64: RFC 6052 mapping (/32 /40 /48 /56 /64 /96), prefix validation, subscription variants . IMPLEMENTED AND TESTED (RFC vectors + independent Python implementation)
 *  NAT64 outbound fallback (IPv4 literal or DoH-resolved A record -> mapped IPv6) ................ IMPLEMENTED — end-to-end connection NOT RUN (sandbox has no IPv6)
 *  D1 + KV (real, separated roles) ............................................................. IMPLEMENTED AND TESTED
 *  Admin auth/session/CSRF/rate limit, audit, settings export/import (non-secret only) ......... IMPLEMENTED AND TESTED
 *  Logo (attached image, embedded base64 JPEG 384x384), watermark, FA/EN toggle labelled FA/EN ... IMPLEMENTED AND TESTED
 *  Themes: Aurora, Sunset, Ocean, Neon, Midnight, Forest + Blossom, Graphite (added on request) . IMPLEMENTED AND TESTED
 *  Messaging integrations ...................................................................... REMOVED / none present (source scan test)
 *  NOT IMPLEMENTED (not in scope or not safe to approximate): proxy-IP relay chains, SOCKS5/HTTP upstream proxies, WireGuard/WARP,
 *  VMess/Shadowsocks, UDP, mux, XTLS Vision/flow, early-data (?ed=) WebSocket optimisation, self-update, multi-worker linking,
 *  traffic charts by day, per-user device/IP limits, NOVA's resistance-policy engine and guide pages.
 *  NOT FOUND IN PROVIDED SOURCES: a documented soft-quota model (this follows the task's own specification).
 *
 * ======================================================================
 * 6. SOURCES
 * ======================================================================
 *  Cloudflare docs read in an earlier session (2026-10-18): "Compatibility dates" (developers.cloudflare.com/workers/configuration/
 *  compatibility-dates/), D1 Workers Binding API (developers.cloudflare.com/d1/worker-api/d1-database/ — via search excerpts/mirror),
 *  "Using timingSafeEqual" (developers.cloudflare.com/workers/examples/protect-against-timing-attacks/ — via mirror), "Cloudflare HTTP
 *  headers" (developers.cloudflare.com/fundamentals/reference/http-headers/).
 *  NOT FETCHED in this session: the TCP sockets, WebSockets and KV documentation pages named in the task. Their behaviour was verified
 *  EMPIRICALLY against local workerd (Miniflare 4.20260730.0) instead; platform limits listed above remain unverified against production.
 *  Protocol references (VLESS v0 spec, Trojan protocol.md, RFC 6052): used from knowledge, NOT FETCHED; implementations were checked
 *  against independent implementations (Node crypto, Python hashlib/ipaddress/qrcode) and RFC 6052's published vectors.
 *  Public GitHub repositories (IRNova/Nova-Proxy, itsyebekhe/nahan, bia-pain-bache/BPB-Worker-Panel): NOT FETCHED. YouTube: NOT VERIFIED.
 *  The "Pasted text.txt" requirements arrived as the task message and were used as the spec.
 *
 * ======================================================================
 * 7. SOURCE-USE AND LICENSE NOTES
 * ======================================================================
 *  Supplied files were inspected structurally (not line-by-line; ~2.1 MB combined):
 *   - NOVA 4.9.3: one minified bundle; banner "PolyForm Noncommercial 1.0.0"; markers (e.g. NOVA_BUILD, a `const Version =` check)
 *     used by its own update/integrity logic. Its embedded login/admin/user pages were rendered offline to study layout. No code,
 *     markup, text, assets, comments or identifiers were copied; no required-notice text is reproduced because no NOVA code is included.
 *     If you intend to reuse NOVA code itself you must comply with that license yourself (including its noncommercial limit).
 *   - NAHAN 3.0.4 and BPB: structure/function inventories only; license status UNKNOWN (no license text found/examined). Their NAT64
 *     helper was naive /96 string concatenation; this file implements RFC 6052 instead. Nothing copied.
 *  Third-party code in this file: none. The QR encoder, SHA-224, parsers and everything else are original. python-qrcode, PyYAML,
 *  OpenCV, Playwright and Miniflare were used only as external test tools and are not included.
 *  The embedded logo is the image attached by the owner (resized to 384x384 and recompressed; mean pixel difference 1.7/255; not redrawn).
 *
 * ======================================================================
 * 8. VERIFICATION EVIDENCE (this exact file) — temporary harnesses, none delivered
 * ======================================================================
 *  PASS  syntax: node --check worker.js.
 *  PASS  unit tests (Node 22, pure core extracted from this file): 49/49 — SHA-224 vs hashlib (300+ vectors) and NIST vectors; NAT64 vs RFC 6052
 *        vectors and an independent Python implementation (240 random prefix/IPv4 pairs, all 6 lengths); IPv6 parse/format vs ipaddress;
 *        destination filter table; VLESS/Trojan parsers (every prefix says "need more", byte-at-a-time, rejection cases, 20k-input fuzz);
 *        Clean IP validation; link generation; Clash YAML parsed by PyYAML.
 *  PASS  real-runtime integration, workerd via Miniflare 4.20260730.0, real D1 + KV, real WebSocket client, TCP echo as the outbound target: 129/129 —
 *        VLESS and Trojan auth + outbound connect + echo; split headers; header + 4 KB first payload in one frame; 3 MiB / 2 MiB byte-exact
 *        round trips; remote-initiated and client-initiated close propagation; rejection of wrong credential, version, UDP, mux, Vision flow,
 *        SHA-256-instead-of-SHA-224, uppercase digest, SMTP port, private targets; no outbound socket opened for rejected requests;
 *        disabled/expired/protocol-disabled/kill switch/rotation/delete/quota enforcement; usage flush exact (25 parallel sessions x 200000 bytes
 *        -> used_up == used_down == 5,000,000 with no lost updates); subscription feeds (Base64/plain/Clash/UA AUTO), privacy headers, token
 *        revocation/rotation, other profiles never leaked; configs taken FROM the subscription authenticate and relay data; KV snapshot, fallback,
 *        invalidation and no secrets in KV; profile/settings validation; all 17 admin routes 401 when unauthenticated; CSRF/Origin; login
 *        throttling incl. 40 concurrent attempts <= 5 verified; audit privacy; handshake timeout; no messaging-integration code in the source.
 *  PASS  browser (Chromium, Playwright 1.56.0): 34/34 — 8 themes listed (EN and FA names), complete token set for all 16 theme x mode combinations,
 *        new themes visually distinct, all 16 combinations selectable and persisted across reload, unknown theme falls back, logo loaded on
 *        login/header/info page, FA/EN label exact, watermark exact, info popup content (no external links), profile creation without HTML
 *        injection, admin QR and info-page QR decoded by OpenCV equal the displayed AUTO URL, info page translates and keeps FA/EN, Radar
 *        ranking/timeouts with a simulated Image, 320 px no horizontal overflow for both new themes on all 6 views, no CSP violations.
 *  PASS  QR: 80 generated codes (17 versions) are bit-identical to python-qrcode's matrices for the same version/level/mask; every one decoded by
 *        OpenCV (72/80 by the default detector at one scale, 80/80 with the ArUco detector / other scales).
 *  PASS  contrast: Chromium, all 16 theme x mode combinations (the original 12 plus Blossom and Graphite), 105 element/state checks each across login, dashboard,
 *        profiles, network, radar results, settings, activity, subscription dialog, profile dialog, info popover and the subscription info page:
 *        1,680 measurements, 0 failures (420 of them for Blossom/Graphite). Method: foreground = computed style colour; background = rendered pixels with text
 *        hidden, animations frozen and layout verified stable, using the worst of the lightest/darkest sampled pixel (conservative). Thresholds: 4.5:1 normal
 *        text, 3:1 large text and non-text. Lowest margins: text 4.66:1 (aurora/light primary button), non-text 3.76:1 (midnight/light info-button border).
 *        English layout only (colours are identical in Persian); hover, disabled and toast states were not measured. An earlier run produced intermittent
 *        false failures because the harness sampled while layout was still settling; the harness was fixed and the figures above are from the fixed run.
 *  Defects found by this testing and fixed: inbound WebSocket frames arrive as Blob under the 2026 compatibility date; the header-size cap
 *  wrongly rejected a valid header followed by >1 KB of first payload (e.g. a TLS ClientHello); CSP blocked Radar's probes (reporting fake
 *  "answered 1 ms"); inline style attributes were refused by the CSP; the info page did not re-render on FA/EN; vless/trojan path
 *  uniqueness was only checked within one request.
 *
 *  NOT RUN  production Workers runtime, real D1 console schema paste, native crypto.subtle.timingSafeEqual path (XOR fallback ran under Node;
 *           workerd provides the native one but the tests there did not exercise it separately), real Radar measurements, NAT64 e2e (no IPv6),
 *           any real VPN client (v2rayN/v2rayNG/Hiddify/Mihomo...), Firefox/Safari, screen readers, load/performance, penetration test.
 *  MANUAL CHECK REQUIRED  1) apply D1_SCHEMA_SQL; 2) deploy, log in, create a profile, import the AUTO link into a real client and browse;
 *           3) repeat with Trojan; 4) with the kill switch on, confirm new connections fail while the panel still works; 5) confirm
 *           non-443 ports and NAT64 fallback on your hostname/plan; 6) run Radar from your real network; 7) check D1 accepts ?1.. parameters
 *           and the << operator (both ran on workerd's SQLite); 8) test sign-out replay and SESSION_SECRET rotation; 9) screen-reader pass.
 *
 *  KNOWN LIMITATIONS
 *   - No receive-side backpressure on the inbound WebSocket (Workers API); a bounded 8 MiB backlog closes runaway sessions.
 *   - Soft quota semantics as described; usage of still-open sessions is not visible until they close.
 *   - Radar cannot distinguish a TLS error from a refused connection in a browser; "answered" is indicative only and it is not an end-to-end proxy test.
 *   - A single administrator, fixed 8 h sessions, per-client login throttling (many IPs get 5 guesses each).
 *   - Dashboard health covers the panel, D1 and KV only, not the proxy path on any particular network.
 */

/* ---- cloudflare:sockets is loaded on demand ON PURPOSE. A static import that the runtime cannot resolve fails at module
 * start-up, and Cloudflare reports a start-up failure as Error 1101 on EVERY route. Loaded lazily, a missing/broken sockets
 * module costs one connection (closed with 1011) while the panel and the subscription pages keep working. ---- */
let connectImpl = null;
async function getConnect() {
  if (!connectImpl) { const mod = await import('cloudflare:sockets'); connectImpl = mod.connect; }
  return connectImpl;
}
// ==== PURE-BEGIN (no runtime bindings below this line until PURE-END; unit-tested in isolation) ====
const enc = new TextEncoder();
const hex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');
const hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

/* ---- SHA-224 (FIPS 180-4). WebCrypto has no SHA-224, and Trojan requires it (never SHA-256). ---- */
const SHA_K = (() => {
  const k = [];
  for (let n = 2; k.length < 64; n++) {
    let prime = true;
    for (let d = 2; d * d <= n; d++) if (n % d === 0) { prime = false; break; }
    if (prime) k.push(Math.floor((Math.cbrt(n) % 1) * 4294967296) >>> 0);
  }
  return k;
})();
function sha224Bytes(input) {
  const msg = typeof input === 'string' ? enc.encode(input) : input;
  const bitLen = msg.length * 8;
  const padded = new Uint8Array(((msg.length + 9 + 63) >> 6) << 6);
  padded.set(msg);
  padded[msg.length] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setUint32(padded.length - 8, Math.floor(bitLen / 4294967296));
  dv.setUint32(padded.length - 4, bitLen >>> 0);
  const H = [0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4];
  const w = new Uint32Array(64);
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA_K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const mj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + mj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
  }
  const out = new Uint8Array(28);
  const odv = new DataView(out.buffer);
  for (let i = 0; i < 7; i++) odv.setUint32(i * 4, H[i]);
  return out;
}
const sha224Hex = (s) => hex(sha224Bytes(s));

/* ---- IP parsing / formatting ---- */
function parseIPv4(s) {
  if (typeof s !== 'string') return null;
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (!m) return null;
  const out = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    if (m[i + 1].length > 1 && m[i + 1][0] === '0') return null; // no leading zeros (avoids octal ambiguity)
    const n = Number(m[i + 1]);
    if (n > 255) return null;
    out[i] = n;
  }
  return out;
}
function parseIPv6(s) {
  if (typeof s !== 'string' || s.length < 2 || s.length > 45 || !/^[0-9a-fA-F:.]+$/.test(s)) return null;
  let v4tail = null;
  if (s.includes('.')) {
    const i = s.lastIndexOf(':');
    if (i < 0) return null;
    v4tail = parseIPv4(s.slice(i + 1));
    if (!v4tail) return null;
    s = s.slice(0, i + 1) + '0:0';
  }
  const dbl = s.split('::');
  if (dbl.length > 2) return null;
  const toGroups = (p) => (p === '' ? [] : p.split(':'));
  const head = toGroups(dbl[0]);
  const tail = dbl.length === 2 ? toGroups(dbl[1]) : [];
  if (dbl.length === 1 && head.length !== 8) return null;
  if (dbl.length === 2 && head.length + tail.length > 7) return null;
  const groups = dbl.length === 2 ? head.concat(Array(8 - head.length - tail.length).fill('0'), tail) : head;
  const out = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(groups[i])) return null;
    const n = parseInt(groups[i], 16);
    out[i * 2] = n >> 8; out[i * 2 + 1] = n & 255;
  }
  if (v4tail) out.set(v4tail, 12);
  return out;
}
function formatIPv6(b) { // RFC 5952 canonical text
  const g = [];
  for (let i = 0; i < 8; i++) g.push((b[i * 2] << 8) | b[i * 2 + 1]);
  let bestS = -1, bestL = 0;
  for (let i = 0; i < 8;) {
    if (g[i] !== 0) { i++; continue; }
    let j = i; while (j < 8 && g[j] === 0) j++;
    if (j - i > bestL) { bestS = i; bestL = j - i; }
    i = j;
  }
  if (bestL < 2) return g.map((x) => x.toString(16)).join(':');
  const l = g.slice(0, bestS).map((x) => x.toString(16)).join(':');
  const r = g.slice(bestS + bestL).map((x) => x.toString(16)).join(':');
  return l + '::' + r;
}
const formatIPv4 = (b) => Array.from(b).join('.');

/* ---- NAT64 (RFC 6052 section 2.2): prefix lengths 32/40/48/56/64/96, bits 64-71 ("u" octet) always zero ---- */
const NAT64_LENGTHS = [32, 40, 48, 56, 64, 96];
function parseNat64Prefix(text) {
  if (typeof text !== 'string') return { error: 'invalid' };
  const m = /^([0-9a-fA-F:.]+)\/(\d{2})$/.exec(text.trim());
  if (!m) return { error: 'invalid' };
  const len = Number(m[2]);
  if (!NAT64_LENGTHS.includes(len)) return { error: 'bad_length' };
  const bytes = parseIPv6(m[1]);
  if (!bytes) return { error: 'invalid' };
  for (let bit = len; bit < 128; bit++) if (bytes[bit >> 3] & (0x80 >> (bit & 7))) return { error: 'not_aligned' }; // host bits must be zero
  return { bytes, len, text: formatIPv6(bytes) + '/' + len };
}
function mapIPv4ToNat64(v4, prefix) {
  const out = new Uint8Array(16);
  out.set(prefix.bytes.subarray(0, prefix.len >> 3));
  let idx = prefix.len >> 3;
  for (let i = 0; i < 4; i++) {
    if (idx === 8) idx = 9; // skip the reserved "u" octet
    out[idx++] = v4[i];
  }
  return formatIPv6(out);
}

/* ---- destination safety (applies to client-requested targets; no open relay to internal ranges) ---- */
function ipv4Blocked(b) {
  const [a, c] = b;
  return a === 0 || a === 10 || a === 127 || (a === 100 && c >= 64 && c <= 127) || (a === 169 && c === 254) || (a === 172 && c >= 16 && c <= 31) ||
    (a === 192 && c === 0 && b[2] === 0) || (a === 192 && c === 0 && b[2] === 2) || (a === 192 && c === 168) || (a === 198 && (c === 18 || c === 19)) ||
    (a === 198 && c === 51 && b[2] === 100) || (a === 203 && c === 0 && b[2] === 113) || a >= 224;
}
function ipv6Blocked(b) {
  let zeros = true;
  for (let i = 0; i < 15; i++) if (b[i] !== 0) { zeros = false; break; }
  if (zeros && (b[15] === 0 || b[15] === 1)) return true;                       // :: and ::1
  if ((b[0] & 0xfe) === 0xfc) return true;                                       // fc00::/7
  if (b[0] === 0xfe && (b[1] & 0xc0) === 0x80) return true;                      // fe80::/10
  if (b[0] === 0xff) return true;                                                // multicast
  if (b[0] === 0x20 && b[1] === 0x01 && b[2] === 0x0d && b[3] === 0xb8) return true; // documentation
  const embedded = (off) => ipv4Blocked(b.subarray(off, off + 4));
  let mapped = true; for (let i = 0; i < 10; i++) if (b[i] !== 0) { mapped = false; break; }
  if (mapped && b[10] === 0xff && b[11] === 0xff) return embedded(12);          // ::ffff:a.b.c.d
  if (mapped && b[10] === 0 && b[11] === 0) return embedded(12);                 // ::a.b.c.d (deprecated)
  if (b[0] === 0x00 && b[1] === 0x64 && b[2] === 0xff && b[3] === 0x9b) { let w = true; for (let i = 4; i < 12; i++) if (b[i] !== 0) { w = false; break; } if (w) return embedded(12); } // 64:ff9b::/96
  return false;
}
const SELF_PORTS = [80, 443, 2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096, 8080, 8443]; // ports a Cloudflare-proxied Worker hostname is served on
const BLOCKED_SUFFIXES = ['.local', '.localhost', '.internal', '.localdomain', '.lan', '.home', '.corp', '.intranet', '.home.arpa'];
// Returns null if allowed, otherwise a short reason code. allowPrivate is an explicit admin setting (default false).
function checkDestination(host, port, allowPrivate, selfHosts) {
  if (!Number.isInteger(port) || port < 1 || port > 65535) return 'bad_port';
  if (port === 25) return 'port_blocked';
  if (typeof host !== 'string' || host.length === 0 || host.length > 253) return 'bad_host';
  const h = host.toLowerCase().replace(/\.$/, '');
  if (selfHosts && selfHosts.includes(h) && SELF_PORTS.includes(port)) return 'self'; // avoid proxy loops back into this Worker
  const v4 = parseIPv4(h);
  if (v4) return allowPrivate || !ipv4Blocked(v4) ? null : 'private';
  if (h.includes(':')) {
    const v6 = parseIPv6(h);
    if (!v6) return 'bad_host';
    return allowPrivate || !ipv6Blocked(v6) ? null : 'private';
  }
  if (!/^[a-z0-9_]([a-z0-9_.-]*[a-z0-9_])?$/.test(h) || h.includes('..')) return 'bad_host';
  const last = h.slice(h.lastIndexOf('.') + 1);
  if (/^(0x[0-9a-f]*|\d+)$/.test(last)) return 'bad_host'; // numeric/hex forms like 2130706433 or 0x7f.1 that resolvers read as IPv4
  if (!allowPrivate && (h === 'localhost' || BLOCKED_SUFFIXES.some((s) => h.endsWith(s)) || h === 'metadata.google.internal')) return 'private';
  return null;
}

/* ---- VLESS v0 request header (incremental). Returns {status:'need'} | {status:'error',code} | {status:'ok',...} ---- */
const VLESS_MAX_HEADER = 1024;
function uuidFromBytes(b) {
  const h = hex(b);
  return h.slice(0, 8) + '-' + h.slice(8, 12) + '-' + h.slice(12, 16) + '-' + h.slice(16, 20) + '-' + h.slice(20);
}
function parseVlessHeader(buf) {
  if (buf.length < 1) return { status: 'need' };
  if (buf[0] !== 0) return { status: 'error', code: 'version' };
  if (buf.length < 18) return { status: 'need' };
  const uuid = uuidFromBytes(buf.subarray(1, 17));
  const addonLen = buf[17];
  let p = 18 + addonLen;
  if (buf.length < p + 1) return { status: 'need' };
  if (addonLen > 0) { // addons are protobuf; a non-empty Flow (e.g. XTLS Vision) cannot be honoured here -> reject, never silently ignore
    const a = buf.subarray(18, 18 + addonLen);
    let i = 0;
    while (i < a.length) {
      const tag = a[i++];
      if ((tag & 7) !== 2) return { status: 'error', code: 'addon' };
      let len = 0, shift = 0, b;
      do { if (i >= a.length || shift > 14) return { status: 'error', code: 'addon' }; b = a[i++]; len |= (b & 127) << shift; shift += 7; } while (b & 128);
      if (i + len > a.length) return { status: 'error', code: 'addon' };
      if (tag === 0x0a && len > 0) return { status: 'error', code: 'flow_unsupported' };
      i += len;
    }
  }
  const cmd = buf[p++];
  if (cmd !== 1 && cmd !== 2) return { status: 'error', code: 'command' }; // cmd 2 = UDP is handled by the data plane, which decides from settings
  if (buf.length < p + 3) return { status: 'need' };
  const port = (buf[p] << 8) | buf[p + 1]; p += 2;
  const atype = buf[p++];
  let host;
  if (atype === 1) {
    if (buf.length < p + 4) return { status: 'need' };
    host = formatIPv4(buf.subarray(p, p + 4)); p += 4;
  } else if (atype === 2) {
    if (buf.length < p + 1) return { status: 'need' };
    const n = buf[p++];
    if (n === 0) return { status: 'error', code: 'address' };
    if (buf.length < p + n) return { status: 'need' };
    host = new TextDecoder('utf-8').decode(buf.subarray(p, p + n)); p += n;
  } else if (atype === 3) {
    if (buf.length < p + 16) return { status: 'need' };
    host = formatIPv6(buf.subarray(p, p + 16)); p += 16;
  } else return { status: 'error', code: 'atype' };
  return { status: 'ok', kind: 'vless', credential: uuid, cmd, version: buf[0], host, port, payload: buf.subarray(p) };
}

/* ---- Trojan request (incremental): hex(SHA224(password)) CRLF  CMD ATYP ADDR PORT CRLF  payload ---- */
const TROJAN_MAX_HEADER = 512;
function parseTrojanHeader(buf) {
  const AUTH = 56;
  const n = Math.min(buf.length, AUTH);
  for (let i = 0; i < n; i++) { const c = buf[i]; if (!((c >= 48 && c <= 57) || (c >= 97 && c <= 102))) return { status: 'error', code: 'auth_format' }; }
  if (buf.length < AUTH + 2) return { status: 'need' };
  if (buf[AUTH] !== 13 || buf[AUTH + 1] !== 10) return { status: 'error', code: 'delimiter' };
  const credential = String.fromCharCode.apply(null, Array.from(buf.subarray(0, AUTH)));
  let p = AUTH + 2;
  if (buf.length < p + 2) return { status: 'need' };
  const cmd = buf[p++];
  if (cmd !== 1) return { status: 'error', code: cmd === 3 ? 'udp_unsupported' : 'command' };
  const atyp = buf[p++];
  let host;
  if (atyp === 1) {
    if (buf.length < p + 4) return { status: 'need' };
    host = formatIPv4(buf.subarray(p, p + 4)); p += 4;
  } else if (atyp === 3) {
    if (buf.length < p + 1) return { status: 'need' };
    const len = buf[p++];
    if (len === 0) return { status: 'error', code: 'address' };
    if (buf.length < p + len) return { status: 'need' };
    host = new TextDecoder('utf-8').decode(buf.subarray(p, p + len)); p += len;
  } else if (atyp === 4) {
    if (buf.length < p + 16) return { status: 'need' };
    host = formatIPv6(buf.subarray(p, p + 16)); p += 16;
  } else return { status: 'error', code: 'atype' };
  if (buf.length < p + 4) return { status: 'need' };
  const port = (buf[p] << 8) | buf[p + 1]; p += 2;
  if (buf[p] !== 13 || buf[p + 1] !== 10) return { status: 'error', code: 'delimiter' };
  p += 2;
  return { status: 'ok', kind: 'trojan', credential, cmd, version: 0, host, port, payload: buf.subarray(p) };
}

/* ---- Clean IP / endpoint list validation ---- */
function parseCleanIpEntry(entry) {
  let ip, label = '';
  if (typeof entry === 'string') { const i = entry.indexOf('#'); ip = (i < 0 ? entry : entry.slice(0, i)).trim(); label = i < 0 ? '' : entry.slice(i + 1).trim(); }
  else if (entry && typeof entry === 'object') { ip = typeof entry.ip === 'string' ? entry.ip.trim() : ''; label = typeof entry.label === 'string' ? entry.label.trim() : ''; }
  else return null;
  ip = ip.replace(/^\[|\]$/g, '');
  const v4 = parseIPv4(ip);
  const v6 = v4 ? null : parseIPv6(ip);
  if (!v4 && !v6) return null;
  if (Array.from(label).length > 32 || /[\u0000-\u001f\u007f-\u009f#\u202a-\u202e\u2066-\u2069]/.test(label)) return null;
  return { ip: v4 ? formatIPv4(v4) : formatIPv6(v6), v: v4 ? 4 : 6, label };
}
function normalizeCleanIps(list, max) {
  const out = [], seen = new Set();
  for (const e of list) {
    const p = parseCleanIpEntry(e);
    if (!p) return { error: 'invalid' };
    if (seen.has(p.ip)) continue;
    seen.add(p.ip); out.push({ ip: p.ip, label: p.label });
  }
  if (out.length > max) return { error: 'too_many' };
  return { list: out };
}

/* ---- subscription link generation ---- */
const ALLOWED_PORTS = [443, 8443, 2053, 2083, 2087, 2096];
const hostPart = (addr) => (addr.includes(':') ? '[' + addr + ']' : addr);
function buildLinks(p, net, host) {
  // p: profile row-like object; net: network snapshot; host: public worker hostname
  const targets = [];
  const ips = p.clean_ips && p.clean_ips.length ? p.clean_ips : net.clean_ips;
  const prefixes = net.nat64_prefixes.map(parseNat64Prefix).filter((x) => x.bytes);
  const ports = net.ports.length ? net.ports : [443];
  if (p.use_clean_ips && ips.length) {
    for (const c of ips) for (const port of ports) {
      targets.push({ addr: c.ip, port, label: (c.label || c.ip) });
      if (p.use_nat64 && !c.ip.includes(':')) {
        const v4 = parseIPv4(c.ip);
        for (const pf of prefixes) targets.push({ addr: mapIPv4ToNat64(v4, pf), port, label: (c.label || c.ip) + ' NAT64' });
      }
    }
  } else for (const port of ports) targets.push({ addr: host, port, label: host });
  const out = [];
  const q = (o) => Object.keys(o).map((k) => k + '=' + encodeURIComponent(o[k])).join('&');
  for (const t of targets.slice(0, 240)) {
    const common = { security: 'tls', sni: host, fp: net.fp, alpn: 'http/1.1', type: 'ws', host };
    if (p.vless_enabled) out.push({ proto: 'vless', name: p.name + ' | VLESS | ' + t.label + ':' + t.port, addr: t.addr, port: t.port,
      uri: 'vless://' + p.uuid + '@' + hostPart(t.addr) + ':' + t.port + '?' + q(Object.assign({ encryption: 'none' }, common, { path: net.vless_path })) + '#' + encodeURIComponent(p.name + ' | VLESS | ' + t.label + ':' + t.port) });
    if (p.trojan_enabled) out.push({ proto: 'trojan', name: p.name + ' | Trojan | ' + t.label + ':' + t.port, addr: t.addr, port: t.port,
      uri: 'trojan://' + encodeURIComponent(p.trojan_password) + '@' + hostPart(t.addr) + ':' + t.port + '?' + q(Object.assign({}, common, { path: net.trojan_path })) + '#' + encodeURIComponent(p.name + ' | Trojan | ' + t.label + ':' + t.port) });
  }
  return out;
}
function buildClash(p, net, host, links) {
  const y = (s) => JSON.stringify(String(s));
  const lines = ['# GOONIX VPN — profile ' + y(p.name).slice(1, -1).replace(/[\r\n]/g, ' '), 'mixed-port: 7890', 'allow-lan: false', 'mode: rule', 'log-level: warning', 'proxies:'];
  const names = [], seen = new Set();
  for (const l of links) {
    let name = l.name, i = 2; while (seen.has(name)) name = l.name + ' #' + i++;
    seen.add(name); names.push(name);
    lines.push('  - name: ' + y(name), '    type: ' + l.proto, '    server: ' + y(l.addr), '    port: ' + l.port);
    if (l.proto === 'vless') lines.push('    uuid: ' + y(p.uuid), '    udp: false', '    tls: true', '    servername: ' + y(host), '    client-fingerprint: ' + y(net.fp), '    network: ws', '    ws-opts:', '      path: ' + y(net.vless_path), '      headers:', '        Host: ' + y(host));
    else lines.push('    password: ' + y(p.trojan_password), '    udp: false', '    sni: ' + y(host), '    client-fingerprint: ' + y(net.fp), '    network: ws', '    ws-opts:', '      path: ' + y(net.trojan_path), '      headers:', '        Host: ' + y(host));
  }
  lines.push('proxy-groups:', '  - name: "GOONIX"', '    type: select', '    proxies:');
  for (const n of names) lines.push('      - ' + y(n));
  lines.push('rules:', '  - MATCH,GOONIX', '');
  return lines.join('\n');
}
/* ---- VLESS UDP framing (RFC-less, but every v2ray-family client uses it): a UDP payload is [len:2][data], concatenated.
   A frame whose length field does not fit the remainder is "need more"; impossible lengths are an error, never a guess. ---- */
const UDP_MAX_DATAGRAM = 8192;
const UDP_MAX_BUFFER = 65536;
function encodeUdpFrame(payload) {
  const n = payload.byteLength;
  const out = new Uint8Array(2 + n);
  out[0] = (n >> 8) & 255; out[1] = n & 255;
  out.set(payload, 2);
  return out;
}
// Returns { frames: Uint8Array[], rest: Uint8Array, overflow: boolean }. Never throws.
function decodeUdpFrames(buf) {
  const frames = [];
  let off = 0;
  while (buf.length - off >= 2) {
    const n = (buf[off] << 8) | buf[off + 1];
    if (n === 0 || n > UDP_MAX_DATAGRAM) return { frames: [], rest: new Uint8Array(0), overflow: true };
    if (buf.length - off - 2 < n) break;
    frames.push(buf.subarray(off + 2, off + 2 + n));
    off += 2 + n;
  }
  const rest = buf.subarray(off);
  if (rest.length + (frames.length ? 0 : 0) > UDP_MAX_BUFFER) return { frames: [], rest: new Uint8Array(0), overflow: true };
  return { frames, rest, overflow: false };
}
/* ---- DNS message locator: a VLESS UDP payload for port 53 may carry the query at offset 0 or behind a small prefix.
   Validate strictly (query bit clear, opcode 0, 1..4 questions, no other sections, well-formed names) so that arbitrary
   bytes are never posted to a resolver. Same offsets probed as the reference: 0 and 16..21. ---- */
function isDnsMessageAt(b, n) {
  if (!b || b.length < n + 13) return false;
  const u16 = (i) => (b[i] << 8) | b[i + 1];
  if (u16(n + 2) & 0x8000) return false;      // QR must be 0 (a query)
  if ((u16(n + 2) >> 11) & 15) return false;  // opcode must be QUERY
  const qd = u16(n + 4);
  if (qd < 1 || qd > 4) return false;
  if (u16(n + 6) !== 0) return false;         // ANCOUNT of a query is 0
  let i = n + 12;
  for (let q = 0; q < qd; q++) {
    for (;;) {
      if (i >= b.length) return false;
      const len = b[i];
      if (len === 0) { i++; break; }
      if (len & 0xc0) return false;           // no compression pointers inside a question name
      if (i + len >= b.length) return false;
      i += len + 1;
    }
    i += 4;                                   // QTYPE + QCLASS
    if (i > b.length) return false;
  }
  return true;
}
function findDnsMessage(payload) {
  if (!payload || !payload.length) return null;
  for (const off of [0, 16, 17, 18, 19, 20, 21]) if (isDnsMessageAt(payload, off)) return payload.subarray(off);
  return null;
}
/* ---- admin-managed destination blocklist (exact host or any subdomain) ---- */
function blockedDomainMatch(host, list) {
  if (!list || !list.length) return false;
  const h = String(host || '').toLowerCase().replace(/\.$/, '');
  for (const d of list) { const x = String(d || '').toLowerCase(); if (x && (h === x || h.endsWith('.' + x))) return true; }
  return false;
}
function toBase64(bytes) { let s = ''; for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]); return btoa(s); }
// ==== PURE-END ====

/* ======================================================================
 * SECTION 1 — CONSTANTS AND D1 SCHEMA
 * ====================================================================== */
const PRODUCT = 'GOONIX VPN';
const VERSION_LABEL = 'V 1.0.0';
const COOKIE_NAME = '__Host-goonix_sid';
const SESSION_TTL_S = 8 * 3600;
const MAX_ACTIVE_SESSIONS = 20;
const LOGIN_FREE_ATTEMPTS = 5;
const LOGIN_WINDOW_S = 3600;
const LOGIN_BASE_BLOCK_S = 15;
const LOGIN_MAX_BLOCK_S = 900;
const BODY_MAX = 16 * 1024;
const LOGIN_BODY_MAX = 2048;
const PASSWORD_MAX_CHARS = 256;
const MAX_PROFILES = 2000;
const MAX_CLEAN_IPS = 100;
const MAX_PROFILE_CLEAN_IPS = 20;
const MAX_NAT64_PREFIXES = 8;
const QUOTA_MAX_BYTES = 1000000000000000;
const KV_NET_KEY = 'snap:net:v1';
const KV_NET_TTL_S = 300;
const HANDSHAKE_TIMEOUT_MS = 10000;
const CONNECT_TIMEOUT_MS = 8000;
const MAX_PENDING_BYTES = 8 * 1024 * 1024;
const FP_VALUES = ['chrome', 'firefox', 'safari', 'ios', 'android', 'edge', 'randomized', 'random'];
/* connection-layer limits (behaviours re-implemented from worker(NEXA).txt; see SECTION 9 and the header) */
const USAGE_FLUSH_BYTES = 1024 * 1024;        // flush measured bytes in 1 MiB deltas while a session is open
const DOH_TIMEOUT_MS = 4000;                  // one DNS-over-HTTPS attempt
const MAX_DNS_MESSAGE = 8192;                 // largest DNS answer accepted from a resolver
const MAX_UDP_PORTS = 16;                     // UDP destination ports an administrator can allow
const MAX_BLOCKED_DOMAINS = 100;              // destination blocklist size
const MAX_DOH_ENDPOINTS = 3;                  // resolvers tried in order for the DNS relay
const DEFAULT_DOH = ['https://cloudflare-dns.com/dns-query', 'https://dns.google/dns-query'];

// Applied manually by the owner into a FRESH D1 database (see header). Never executed by the Worker.
const D1_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS profiles (
  id TEXT PRIMARY KEY CHECK (length(id) = 32),
  name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 48),
  uuid TEXT NOT NULL UNIQUE CHECK (length(uuid) = 36),
  trojan_password TEXT NOT NULL CHECK (length(trojan_password) >= 16),
  trojan_hash TEXT NOT NULL UNIQUE CHECK (length(trojan_hash) = 56),
  vless_enabled INTEGER NOT NULL DEFAULT 1 CHECK (vless_enabled IN (0,1)),
  trojan_enabled INTEGER NOT NULL DEFAULT 1 CHECK (trojan_enabled IN (0,1)),
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  expires_at TEXT,
  quota_bytes INTEGER NOT NULL DEFAULT 0 CHECK (quota_bytes >= 0),
  used_up INTEGER NOT NULL DEFAULT 0 CHECK (used_up >= 0),
  used_down INTEGER NOT NULL DEFAULT 0 CHECK (used_down >= 0),
  use_clean_ips INTEGER NOT NULL DEFAULT 1 CHECK (use_clean_ips IN (0,1)),
  use_nat64 INTEGER NOT NULL DEFAULT 0 CHECK (use_nat64 IN (0,1)),
  clean_ips TEXT NOT NULL DEFAULT '[]',
  sub_token_hash TEXT NOT NULL UNIQUE CHECK (length(sub_token_hash) = 64),
  sub_token_enc TEXT NOT NULL,
  notes TEXT NOT NULL DEFAULT '' CHECK (length(notes) <= 200),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_profiles_created ON profiles (created_at DESC, id DESC);
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT,
  outcome TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events (ts);
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_exp ON sessions (expires_at);
CREATE TABLE IF NOT EXISTS login_attempts (
  k TEXT PRIMARY KEY,
  n INTEGER NOT NULL,
  blocked_until INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_login_updated ON login_attempts (updated_at);
`;

const HOST_RE = /^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;
const SETTINGS_DEFS = {
  kill_switch: { type: 'bool', def: false },
  block_private_dest: { type: 'bool', def: true },
  public_host: { type: 'host', def: '' },
  vless_path: { type: 'path', def: '/vl' },
  trojan_path: { type: 'path', def: '/tr' },
  ports: { type: 'ports', def: [443] },
  fp: { type: 'enum', values: FP_VALUES, def: 'chrome' },
  clean_ips: { type: 'cleanips', def: [] },
  nat64_prefixes: { type: 'nat64', def: [] },
  audit_retention_days: { type: 'int', min: 7, max: 365, def: 90 },
  // connection layer (taken from worker(NEXA).txt as behaviour, re-implemented here)
  udp_enabled: { type: 'bool', def: false },
  udp_ports: { type: 'udpports', def: [] },
  block_quic: { type: 'bool', def: true },
  blocked_domains: { type: 'domains', def: [] },
  session_recheck_s: { type: 'int', min: 5, max: 600, def: 60 },
  upstream_retries: { type: 'int', min: 0, max: 2, def: 1 },
  doh_endpoints: { type: 'doh', def: DEFAULT_DOH },
};
const NET_KEYS = ['public_host', 'vless_path', 'trojan_path', 'ports', 'fp', 'clean_ips', 'nat64_prefixes'];

/* ======================================================================
 * SECTION 2 — ERRORS, RESPONSES, SECURITY HEADERS
 * ====================================================================== */
class HttpError extends Error {
  constructor(status, code, fields, extra) { super(code); this.status = status; this.code = code; this.fields = fields || null; this.extra = extra || null; }
}
const ERR_MESSAGES = {
  bad_request: 'The request was invalid.', unauthorized: 'Authentication required.', forbidden: 'The request was rejected.', not_found: 'Not found.',
  method_not_allowed: 'Method not allowed.', conflict: 'The resource was changed by another request.', validation: 'One or more fields are invalid.',
  too_large: 'The request body is too large.', unsupported_media: 'Unsupported content type.', rate_limited: 'Too many attempts. Try again later.',
  limit_reached: 'A resource limit has been reached.', not_configured: 'The panel is not fully configured.', unavailable: 'The service is temporarily unavailable.',
  internal: 'An unexpected error occurred.',
};
const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer', 'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin', 'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
  'Strict-Transport-Security': 'max-age=31536000', 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex, nofollow',
};
function jsonResponse(status, payload, headers) {
  const h = new Headers(SECURITY_HEADERS);
  h.set('Content-Type', 'application/json; charset=utf-8');
  if (headers) for (const k of Object.keys(headers)) h.append(k, headers[k]);
  return new Response(JSON.stringify(payload), { status, headers: h });
}
const ok = (data, status, headers) => jsonResponse(status || 200, { ok: true, data }, headers);
function errorResponse(e) {
  const err = e instanceof HttpError ? e : new HttpError(500, 'internal');
  const body = { code: err.code, message: ERR_MESSAGES[err.code] || ERR_MESSAGES.internal };
  if (err.fields) body.fields = err.fields;
  const headers = {};
  if (err.extra && err.extra.retryAfter) { body.retry_after = err.extra.retryAfter; headers['Retry-After'] = String(err.extra.retryAfter); }
  if (err.extra && err.extra.allow) headers.Allow = err.extra.allow;
  return jsonResponse(err.status, { ok: false, error: body }, headers);
}
function textResponse(status, text, extra) {
  const h = new Headers(SECURITY_HEADERS);
  h.set('Content-Type', 'text/plain; charset=utf-8');
  if (extra) for (const k of Object.keys(extra)) h.set(k, extra[k]);
  return new Response(text, { status, headers: h });
}

/* ======================================================================
 * SECTION 3 — GENERIC UTILITIES (crypto, bodies, validation)
 * ====================================================================== */
function b64url(buf) {
  let s = '';
  const a = new Uint8Array(buf);
  for (let i = 0; i < a.length; i++) s += String.fromCharCode(a[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64urlDecode(s) {
  const t = s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4);
  const bin = atob(t);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function randomHex(bytes) { return hex(crypto.getRandomValues(new Uint8Array(bytes))); }
function randomB64u(bytes) { return b64url(crypto.getRandomValues(new Uint8Array(bytes))); }
async function sha256Hex(s) { return hex(await crypto.subtle.digest('SHA-256', enc.encode(s))); }
async function hashAdminPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 120000, hash: 'SHA-256' }, key, 256);
  return { v: 1, salt: b64url(salt), hash: b64url(bits) };
}
async function verifyAdminPassword(password, stored) {
  try {
    const record = JSON.parse(stored);
    if (!record || record.v !== 1 || typeof record.salt !== 'string' || typeof record.hash !== 'string') return false;
    const salt = b64urlDecode(record.salt);
    const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 120000, hash: 'SHA-256' }, key, 256);
    return await safeEqualStr('admin-password-verify-v1', b64url(bits), record.hash);
  } catch (_) { return false; }
}
async function hmacRaw(secret, msg) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return crypto.subtle.sign('HMAC', key, enc.encode(msg));
}
async function hmacB64u(secret, msg) { return b64url(await hmacRaw(secret, msg)); }
function safeEqualBytes(a, b) {
  if (a.byteLength !== b.byteLength) return false;
  if (crypto.subtle && typeof crypto.subtle.timingSafeEqual === 'function') return crypto.subtle.timingSafeEqual(a, b);
  const x = new Uint8Array(a), y = new Uint8Array(b);
  let d = 0;
  for (let i = 0; i < x.length; i++) d |= x[i] ^ y[i];
  return d === 0;
}
async function safeEqualStr(secret, a, b) {
  const [da, db] = await Promise.all([hmacRaw(secret, 'cmp:' + a), hmacRaw(secret, 'cmp:' + b)]);
  return safeEqualBytes(da, db);
}
// Subscription tokens are stored as SHA-256 (for lookup/authorization) AND AES-GCM encrypted under a key derived from
// SESSION_SECRET (so the administrator can re-display the URL). Rotating SESSION_SECRET makes stored tokens undecryptable
// (admin must rotate the token); lookups by hash are unaffected.
async function tokenKey(env) {
  return crypto.subtle.importKey('raw', await hmacRaw(env.SESSION_SECRET, 'enc:subtoken:v1'), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}
async function encryptToken(env, token) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await tokenKey(env), enc.encode(token)));
  const out = new Uint8Array(12 + ct.length); out.set(iv); out.set(ct, 12);
  return b64url(out);
}
async function decryptToken(env, blob) {
  try {
    const raw = b64urlDecode(blob);
    return new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.subarray(0, 12) }, await tokenKey(env), raw.subarray(12)));
  } catch (_) { return null; }
}
async function readBytesLimited(stream, max) {
  if (!stream) return new Uint8Array(0);
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) { try { await reader.cancel(); } catch (_) { /* ignore */ } throw new HttpError(413, 'too_large'); }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { out.set(c, off); off += c.byteLength; }
  return out;
}
async function readJsonBody(request, max) {
  const ct = (request.headers.get('content-type') || '').toLowerCase().replace(/\s+/g, '');
  if (ct !== 'application/json' && ct !== 'application/json;charset=utf-8') throw new HttpError(415, 'unsupported_media');
  const cl = request.headers.get('content-length');
  if (cl !== null) {
    const n = Number(cl);
    if (!Number.isFinite(n) || n < 0) throw new HttpError(400, 'bad_request');
    if (n > max) throw new HttpError(413, 'too_large');
  }
  const bytes = await readBytesLimited(request.body, max);
  let parsed;
  try {
  parsed = JSON.parse(
    new TextDecoder('utf-8', {
      fatal: true,
      ignoreBOM: false
    }).decode(bytes)
  );
} catch (_) {
  throw new HttpError(400, 'bad_request');
}
  return parsed;
}
function getCookie(request, name) {
  const h = request.headers.get('cookie');
  if (!h) return null;
  for (const part of h.split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}
const nowS = () => Math.floor(Date.now() / 1000);
const nowIso = () => new Date().toISOString();
const CTRL_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/;
const cpLen = (s) => Array.from(s).length;
function parseIntParam(raw, def, min, max) {
  if (raw === null || raw === '') return def;
  if (!/^\d{1,9}$/.test(raw)) throw new HttpError(400, 'bad_request');
  const n = Number(raw);
  if (n < min || n > max) throw new HttpError(400, 'bad_request');
  return n;
}
function parseExpiry(v) { // null | 'YYYY-MM-DD' (valid through end of that UTC day) | full ISO-8601 UTC
  if (v === null || v === '') return { value: null };
  if (typeof v !== 'string') return { error: 'invalid' };
  const dateOnly = /^\d{4}-\d{2}-\d{2}$/.test(v);
  const full = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/.test(v);
  if (!dateOnly && !full) return { error: 'invalid' };
  const d = new Date(dateOnly ? v + 'T23:59:59.000Z' : v);
  if (Number.isNaN(d.getTime()) || d.toISOString().slice(0, 10) !== v.slice(0, 10)) return { error: 'invalid' };
  if (d.getUTCFullYear() < 2000 || d.getUTCFullYear() > 2100) return { error: 'out_of_range' };
  return { value: d.toISOString() };
}
function validateSettings(obj, { requireAll }) {
  const errors = {}, out = {};
  for (const k of Object.keys(obj)) if (!hasOwn(SETTINGS_DEFS, k)) errors[k] = 'unknown_field';
  for (const [k, d] of Object.entries(SETTINGS_DEFS)) {
    if (!hasOwn(obj, k)) { if (requireAll) errors[k] = 'required'; continue; }
    const v = obj[k];
    if (d.type === 'bool') { if (typeof v !== 'boolean') errors[k] = 'invalid'; else out[k] = v; }
    else if (d.type === 'enum') { if (typeof v !== 'string' || !d.values.includes(v)) errors[k] = 'invalid'; else out[k] = v; }
    else if (d.type === 'int') { if (!Number.isInteger(v)) errors[k] = 'invalid'; else if (v < d.min || v > d.max) errors[k] = 'out_of_range'; else out[k] = v; }
    else if (d.type === 'host') { const h = typeof v === 'string' ? v.trim().toLowerCase() : null; if (h === null) errors[k] = 'invalid'; else if (h === '' || (HOST_RE.test(h) && !/^\d+$/.test(h.slice(h.lastIndexOf('.') + 1)))) out[k] = h; else errors[k] = 'invalid'; }
    else if (d.type === 'path') {
      if (typeof v !== 'string' || !/^\/[A-Za-z0-9._~\/-]{1,63}$/.test(v) || v.includes('//') || v.includes('..') || /^\/(api|sub|s)(\/|$)/.test(v) || v === '/') errors[k] = 'invalid'; else out[k] = v;
    }
    else if (d.type === 'ports') {
      if (!Array.isArray(v) || v.length < 1 || v.length > ALLOWED_PORTS.length || v.some((p) => !ALLOWED_PORTS.includes(p))) errors[k] = 'invalid'; else out[k] = Array.from(new Set(v)).sort((a, b) => a - b);
    }
    else if (d.type === 'cleanips') {
      if (!Array.isArray(v)) errors[k] = 'invalid'; else { const n = normalizeCleanIps(v, MAX_CLEAN_IPS); if (n.error) errors[k] = n.error === 'too_many' ? 'too_long' : 'invalid'; else out[k] = n.list; }
    }
    else if (d.type === 'udpports') {
      if (!Array.isArray(v) || v.length > MAX_UDP_PORTS) errors[k] = 'too_long';
      else if (v.some((p) => !Number.isInteger(p) || p < 1 || p > 65535)) errors[k] = 'invalid';
      else out[k] = Array.from(new Set(v)).sort((a, b) => a - b);
    }
    else if (d.type === 'domains') {
      if (!Array.isArray(v)) errors[k] = 'invalid';
      else if (v.length > MAX_BLOCKED_DOMAINS) errors[k] = 'too_long';
      else {
        const list = []; let bad = false;
        for (const x of v) {
          const h = typeof x === 'string' ? x.trim().toLowerCase().replace(/\.$/, '') : null;
          if (h === null || h === '' || h.length > 253 || !HOST_RE.test(h) || list.includes(h)) { bad = true; break; }
          list.push(h);
        }
        if (bad) errors[k] = 'invalid'; else out[k] = list;
      }
    }
    else if (d.type === 'doh') {
      if (!Array.isArray(v) || v.length < 1 || v.length > MAX_DOH_ENDPOINTS) errors[k] = 'too_long';
      else {
        const list = []; let bad = false;
        for (const x of v) {
          let u = null;
          try { u = new URL(String(x)); } catch (_) { u = null; }
          if (!u || u.protocol !== 'https:' || u.username || u.password || u.hash || String(x).length > 200) { bad = true; break; }
          if (!list.includes(u.href)) list.push(u.href);
        }
        if (bad) errors[k] = 'invalid'; else out[k] = list;
      }
    }
    else if (d.type === 'nat64') {
      if (!Array.isArray(v) || v.length > MAX_NAT64_PREFIXES) errors[k] = 'too_long';
      else { const list = []; let bad = false; for (const x of v) { const p = parseNat64Prefix(x); if (p.error) { bad = true; break; } if (!list.includes(p.text)) list.push(p.text); } if (bad) errors[k] = 'invalid'; else out[k] = list; }
    }
  }
  if (out.vless_path && out.trojan_path && out.vless_path === out.trojan_path) errors.trojan_path = 'invalid';
  if (Object.keys(errors).length) throw new HttpError(422, 'validation', errors);
  return out;
}

/* ======================================================================
 * SECTION 4 — DATABASE, SETTINGS, KV SNAPSHOT
 * ====================================================================== */
function logError(where, e) {
  try { console.error('[goonix]', where, e && e.name ? e.name : 'Error'); } catch (_) { /* ignore */ }
}
async function dbRun(env, sql, params) {
  try { return await env.DB.prepare(sql).bind(...(params || [])).run(); }
  catch (e) { logError('db', e); throw new HttpError(503, 'unavailable'); }
}
async function dbAll(env, sql, params) { return (await dbRun(env, sql, params)).results || []; }
async function dbBatch(env, stmts) {
  try { return await env.DB.batch(stmts.map(([sql, params]) => env.DB.prepare(sql).bind(...(params || [])))); }
  catch (e) { logError('db', e); throw new HttpError(503, 'unavailable'); }
}
async function audit(env, action, target) {
  try {
    await env.DB.prepare('INSERT INTO audit_events (ts, actor, action, target, outcome) VALUES (?, ?, ?, ?, ?)').bind(nowIso(), 'admin', action, target || null, 'ok').run();
    return true;
  } catch (e) { logError('audit', e); return false; }
}
function settingsFromRows(rows) {
  const s = {};
  for (const [k, d] of Object.entries(SETTINGS_DEFS)) s[k] = d.def;
  for (const r of rows) {
    if (!hasOwn(SETTINGS_DEFS, r.key)) continue;
    try { s[r.key] = validateSettings({ [r.key]: JSON.parse(r.value) }, { requireAll: false })[r.key]; } catch (_) { /* keep default */ }
  }
  return s;
}
async function loadSettings(env) { return settingsFromRows(await dbAll(env, 'SELECT key, value FROM settings')); }
const netFromSettings = (s) => ({ public_host: s.public_host, vless_path: s.vless_path, trojan_path: s.trojan_path, ports: s.ports, fp: s.fp, clean_ips: s.clean_ips, nat64_prefixes: s.nat64_prefixes });
function validNetShape(n) {
  return n && typeof n === 'object' && typeof n.vless_path === 'string' && typeof n.trojan_path === 'string' && Array.isArray(n.ports) && Array.isArray(n.clean_ips) && Array.isArray(n.nat64_prefixes) && typeof n.fp === 'string' && typeof n.public_host === 'string';
}
// KV holds a rebuildable, NON-secret snapshot of network settings (D1 stays authoritative). Read-through with TTL;
// invalidated/overwritten after every network-setting write. KV is NEVER consulted for revocation, quota or rate limits.
async function getNet(env) {
  try {
    const v = await env.GOONIX_KV.get(KV_NET_KEY, 'json');
    if (v && v.schema === 1 && validNetShape(v.net)) return v.net;
  } catch (e) { logError('kv-get', e); }
  const net = netFromSettings(await loadSettings(env));
  try { await env.GOONIX_KV.put(KV_NET_KEY, JSON.stringify({ schema: 1, net }), { expirationTtl: KV_NET_TTL_S }); } catch (e) { logError('kv-put', e); }
  return net;
}
async function refreshNetSnapshot(env) {
  try { await env.GOONIX_KV.delete(KV_NET_KEY); } catch (e) { logError('kv-del', e); }
  try { await env.GOONIX_KV.put(KV_NET_KEY, JSON.stringify({ schema: 1, net: netFromSettings(await loadSettings(env)) }), { expirationTtl: KV_NET_TTL_S }); return true; } catch (e) { logError('kv-put', e); return false; }
}
async function addUsage(env, id, up, down) {
  try { await env.DB.prepare('UPDATE profiles SET used_up = used_up + ?, used_down = used_down + ? WHERE id = ?').bind(up, down, id).run(); }
  catch (e) { logError('usage', e); }
}

/* ======================================================================
 * SECTION 5 — CONFIGURATION, SESSIONS, CSRF, LOGIN RATE LIMITING
 * ====================================================================== */
function configError(env) {
  const okDb = env && env.DB && typeof env.DB.prepare === 'function';
  const okKv = env && env.GOONIX_KV && typeof env.GOONIX_KV.get === 'function';
  const sec = env && typeof env.SESSION_SECRET === 'string' && env.SESSION_SECRET.length >= 32;
  return okDb && okKv && sec ? null : new HttpError(503, 'not_configured');
}
function checkSameOrigin(request, url) {
  const origin = request.headers.get('origin');
  if (origin !== null) { if (origin !== url.origin) throw new HttpError(403, 'forbidden'); return; }
  if (request.headers.get('sec-fetch-site') === 'same-origin') return;
  throw new HttpError(403, 'forbidden');
}
function sessionCookie(token, maxAge) { return COOKIE_NAME + '=' + token + '; Max-Age=' + maxAge + '; Path=/; Secure; HttpOnly; SameSite=Strict'; }
async function csrfFor(env, sid) { return hmacB64u(env.SESSION_SECRET, 'csrf:' + sid); }
async function authenticate(request, env) {
  const raw = getCookie(request, COOKIE_NAME);
  if (!raw || raw.length > 200) throw new HttpError(401, 'unauthorized');
  const parts = raw.split('.');
  if (parts.length !== 3 || !/^[A-Za-z0-9_-]{32}$/.test(parts[0]) || !/^\d{1,12}$/.test(parts[1])) throw new HttpError(401, 'unauthorized');
  const [sid, exp, sig] = parts;
  const expect = await hmacB64u(env.SESSION_SECRET, 'sess:' + sid + '.' + exp);
  if (!(await safeEqualStr(env.SESSION_SECRET, sig, expect))) throw new HttpError(401, 'unauthorized');
  const now = nowS();
  if (Number(exp) <= now) throw new HttpError(401, 'unauthorized');
  const rows = await dbAll(env, 'SELECT id, expires_at FROM sessions WHERE id = ? AND expires_at > ?', [await sha256Hex(sid), now]);
  if (!rows.length) throw new HttpError(401, 'unauthorized');
  return { sid, exp: Number(rows[0].expires_at), idHash: rows[0].id };
}
function ipPrefix64(ip) {
  const [h, t] = ip.split('::');
  const head = h ? h.split(':') : [];
  const tail = t ? t.split(':') : [];
  const fill = t === undefined ? [] : Array(Math.max(8 - head.length - tail.length, 0)).fill('0');
  const parts = head.concat(fill, tail);
  return parts.length >= 4 ? parts.slice(0, 4).map((x) => x.padStart(4, '0').toLowerCase()).join(':') : ip.toLowerCase();
}
async function clientBucket(request, env) {
  let ip = request.headers.get('cf-connecting-ip') || ''; // only the Cloudflare-set header; X-Forwarded-For etc. are ignored
  if (!/^[0-9a-fA-F:.]{2,45}$/.test(ip)) ip = 'no-ip';
  else if (ip.includes(':')) ip = ipPrefix64(ip);
  return (await hmacB64u(env.SESSION_SECRET, 'rl:' + ip)).slice(0, 32);
}
async function reserveLoginAttempt(env, key) {
  const now = nowS();
  const res = await dbBatch(env, [
    ['INSERT INTO login_attempts (k, n, blocked_until, updated_at) VALUES (?1, 0, 0, ?2) ON CONFLICT(k) DO UPDATE SET n = CASE WHEN ?2 - updated_at > ?3 AND blocked_until <= ?2 THEN 0 ELSE n END', [key, now, LOGIN_WINDOW_S]],
    ['UPDATE login_attempts SET n = n + 1, updated_at = ?2, blocked_until = CASE WHEN n + 1 >= ?3 THEN ?2 + MIN(?5, ?4 * (1 << MIN(6, n + 1 - ?3))) ELSE blocked_until END WHERE k = ?1 AND blocked_until <= ?2', [key, now, LOGIN_FREE_ATTEMPTS, LOGIN_BASE_BLOCK_S, LOGIN_MAX_BLOCK_S]],
    ['SELECT n, blocked_until FROM login_attempts WHERE k = ?1', [key]],
  ]);
  const reserved = (res[1].meta && res[1].meta.changes) === 1;
  const row = (res[2].results || [])[0] || { n: 0, blocked_until: 0 };
  if (!reserved) throw new HttpError(429, 'rate_limited', null, { retryAfter: Math.max(1, Number(row.blocked_until) - now) });
  return { n: Number(row.n) };
}


/* ======================================================================
 * SECTION 6 — PROFILES (CRUD, credentials, subscription tokens)
 * ====================================================================== */
const PROFILE_COLS = 'id, name, uuid, trojan_password, trojan_hash, vless_enabled, trojan_enabled, enabled, expires_at, quota_bytes, used_up, used_down, use_clean_ips, use_nat64, clean_ips, sub_token_hash, sub_token_enc, notes, created_at, updated_at';
function profileStatus(r, now) {
  if (!r.enabled) return 'disabled';
  if (r.expires_at && r.expires_at <= now) return 'expired';
  if (r.quota_bytes > 0 && Number(r.used_up) + Number(r.used_down) >= r.quota_bytes) return 'quota';
  if (!r.vless_enabled && !r.trojan_enabled) return 'no_protocol';
  return 'active';
}
function parseJsonList(s) { try { const v = JSON.parse(s); return Array.isArray(v) ? v : []; } catch (_) { return []; } }
const publicBase = (net, url) => (net.public_host ? 'https://' + net.public_host : url.origin);
async function profileOut(env, r, base) {
  const token = await decryptToken(env, r.sub_token_enc);
  return {
    id: r.id, name: r.name, uuid: r.uuid, enabled: !!r.enabled, vless_enabled: !!r.vless_enabled, trojan_enabled: !!r.trojan_enabled,
    expires_at: r.expires_at || null, quota_bytes: Number(r.quota_bytes), used_up: Number(r.used_up), used_down: Number(r.used_down),
    use_clean_ips: !!r.use_clean_ips, use_nat64: !!r.use_nat64, clean_ips: parseJsonList(r.clean_ips), notes: r.notes || '',
    status: profileStatus(r, nowIso()), created_at: r.created_at, updated_at: r.updated_at,
    sub_url: token ? base + '/sub/' + token : null, info_url: token ? base + '/s/' + token : null,
  };
}
const profileForLinks = (r) => ({ name: r.name, uuid: r.uuid, trojan_password: r.trojan_password, vless_enabled: !!r.vless_enabled, trojan_enabled: !!r.trojan_enabled, use_clean_ips: !!r.use_clean_ips, use_nat64: !!r.use_nat64, clean_ips: parseJsonList(r.clean_ips) });
async function getProfile(env, id) {
  const rows = await dbAll(env, 'SELECT ' + PROFILE_COLS + ' FROM profiles WHERE id = ?', [id]);
  return rows[0] || null;
}
function validateProfile(body, { create }) {
  const errors = {}, out = {};
  const allowed = ['name', 'enabled', 'vless_enabled', 'trojan_enabled', 'expires_at', 'quota_bytes', 'use_clean_ips', 'use_nat64', 'clean_ips', 'notes', 'expected_updated_at'];
  for (const k of Object.keys(body)) if (!allowed.includes(k)) errors[k] = 'unknown_field';
  if (hasOwn(body, 'name') || create) {
    const v = body.name;
    if (typeof v !== 'string') errors.name = 'required';
    else { const s = v.trim(); if (!s) errors.name = 'required'; else if (cpLen(s) > 48) errors.name = 'too_long'; else if (CTRL_RE.test(s)) errors.name = 'control_chars'; else out.name = s; }
  }
  for (const k of ['enabled', 'vless_enabled', 'trojan_enabled', 'use_clean_ips', 'use_nat64']) {
    if (hasOwn(body, k)) { if (typeof body[k] !== 'boolean') errors[k] = 'invalid'; else out[k] = body[k] ? 1 : 0; }
  }
  if (hasOwn(body, 'expires_at')) { const e = parseExpiry(body.expires_at); if (e.error) errors.expires_at = e.error; else out.expires_at = e.value; }
  if (hasOwn(body, 'quota_bytes')) {
    const v = body.quota_bytes;
    if (typeof v !== 'number' || !Number.isSafeInteger(v)) errors.quota_bytes = 'invalid'; else if (v < 0 || v > QUOTA_MAX_BYTES) errors.quota_bytes = 'out_of_range'; else out.quota_bytes = v;
  }
  if (hasOwn(body, 'clean_ips')) {
    if (!Array.isArray(body.clean_ips)) errors.clean_ips = 'invalid';
    else { const n = normalizeCleanIps(body.clean_ips, MAX_PROFILE_CLEAN_IPS); if (n.error) errors.clean_ips = n.error === 'too_many' ? 'too_long' : 'invalid'; else out.clean_ips = JSON.stringify(n.list); }
  }
  if (hasOwn(body, 'notes')) {
    const v = body.notes;
    if (typeof v !== 'string') errors.notes = 'invalid'; else { const s = v.replace(/\r\n?/g, '\n').trim(); if (cpLen(s) > 200) errors.notes = 'too_long'; else if (/[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/.test(s)) errors.notes = 'control_chars'; else out.notes = s; }
  }
  if (hasOwn(body, 'expected_updated_at')) {
    if (typeof body.expected_updated_at !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(body.expected_updated_at)) errors.expected_updated_at = 'invalid'; else out.expected_updated_at = body.expected_updated_at;
  }
  if (Object.keys(errors).length) throw new HttpError(422, 'validation', errors);
  return out;
}
async function hProfList(request, env, url) {
  const p = url.searchParams;
  const page = parseIntParam(p.get('page'), 1, 1, 100000);
  const size = parseIntParam(p.get('page_size'), 25, 1, 50);
  const q = (p.get('q') || '').trim();
  if (cpLen(q) > 48 || CTRL_RE.test(q)) throw new HttpError(400, 'bad_request');
  const where = q ? " WHERE name LIKE ? ESCAPE '\\'" : '';
  const params = q ? ['%' + q.replace(/[\\%_]/g, '\\$&') + '%'] : [];
  const res = await dbBatch(env, [
    ['SELECT COUNT(*) AS c FROM profiles' + where, params],
    ['SELECT ' + PROFILE_COLS + ' FROM profiles' + where + ' ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?', params.concat([size, (page - 1) * size])],
  ]);
  const base = publicBase(await getNet(env), url);
  const items = [];
  for (const r of res[1].results || []) items.push(await profileOut(env, r, base));
  return ok({ items, total: Number(res[0].results[0].c), page, page_size: size });
}
async function hProfGet(request, env, url, sess, m) {
  const r = await getProfile(env, m[1]);
  if (!r) throw new HttpError(404, 'not_found');
  return ok(await profileOut(env, r, publicBase(await getNet(env), url)));
}
async function hProfCreate(request, env, url) {
  const v = validateProfile(await readJsonBody(request, BODY_MAX), { create: true });
  const id = randomHex(16), uuid = crypto.randomUUID(), pw = randomB64u(24), token = randomB64u(32);
  const ts = nowIso();
  const r = await dbRun(env, 'INSERT INTO profiles (id, name, uuid, trojan_password, trojan_hash, vless_enabled, trojan_enabled, enabled, expires_at, quota_bytes, use_clean_ips, use_nat64, clean_ips, sub_token_hash, sub_token_enc, notes, created_at, updated_at) SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE (SELECT COUNT(*) FROM profiles) < ?',
    [id, v.name, uuid, pw, sha224Hex(pw), hasOwn(v, 'vless_enabled') ? v.vless_enabled : 1, hasOwn(v, 'trojan_enabled') ? v.trojan_enabled : 1, hasOwn(v, 'enabled') ? v.enabled : 1, v.expires_at || null, v.quota_bytes || 0,
      hasOwn(v, 'use_clean_ips') ? v.use_clean_ips : 1, hasOwn(v, 'use_nat64') ? v.use_nat64 : 0, v.clean_ips || '[]', await sha256Hex(token), await encryptToken(env, token), v.notes || '', ts, ts, MAX_PROFILES]);
  if (!r.meta || r.meta.changes !== 1) throw new HttpError(409, 'limit_reached');
  const row = await getProfile(env, id);
  if (!row) throw new HttpError(503, 'unavailable');
  const audited = await audit(env, 'profile.create', id);
  return ok({ profile: await profileOut(env, row, publicBase(await getNet(env), url)), audit_recorded: audited }, 201);
}
const PROFILE_SET_COLS = ['name', 'enabled', 'vless_enabled', 'trojan_enabled', 'expires_at', 'quota_bytes', 'use_clean_ips', 'use_nat64', 'clean_ips', 'notes'];
async function hProfUpdate(request, env, url, sess, m) {
  const v = validateProfile(await readJsonBody(request, BODY_MAX), { create: false });
  const cols = PROFILE_SET_COLS.filter((c) => hasOwn(v, c));
  if (!cols.length) throw new HttpError(400, 'bad_request');
  const expected = v.expected_updated_at || null;
  const r = await dbRun(env, 'UPDATE profiles SET ' + cols.map((c) => c + ' = ?').join(', ') + ', updated_at = ? WHERE id = ? AND (? IS NULL OR updated_at = ?)',
    cols.map((c) => v[c]).concat([nowIso(), m[1], expected, expected]));
  if (!r.meta || r.meta.changes !== 1) { const ex = await getProfile(env, m[1]); throw ex ? new HttpError(409, 'conflict') : new HttpError(404, 'not_found'); }
  const row = await getProfile(env, m[1]);
  if (!row) throw new HttpError(503, 'unavailable');
  const audited = await audit(env, 'profile.update', m[1]);
  return ok({ profile: await profileOut(env, row, publicBase(await getNet(env), url)), audit_recorded: audited });
}
async function hProfDelete(request, env, url, sess, m) {
  const r = await dbRun(env, 'DELETE FROM profiles WHERE id = ?', [m[1]]);
  if (!r.meta || r.meta.changes !== 1) throw new HttpError(404, 'not_found');
  return ok({ deleted: true, audit_recorded: await audit(env, 'profile.delete', m[1]) });
}
async function hProfRotate(request, env, url, sess, m) {
  const body = await readJsonBody(request, 256);
  const what = body.what;
  if (!['token', 'uuid', 'trojan', 'all'].includes(what) || Object.keys(body).length !== 1) throw new HttpError(422, 'validation', { what: 'invalid' });
  const sets = [], params = [];
  if (what === 'token' || what === 'all') { const t = randomB64u(32); sets.push('sub_token_hash = ?', 'sub_token_enc = ?'); params.push(await sha256Hex(t), await encryptToken(env, t)); }
  if (what === 'uuid' || what === 'all') { sets.push('uuid = ?'); params.push(crypto.randomUUID()); }
  if (what === 'trojan' || what === 'all') { const pw = randomB64u(24); sets.push('trojan_password = ?', 'trojan_hash = ?'); params.push(pw, sha224Hex(pw)); }
  const r = await dbRun(env, 'UPDATE profiles SET ' + sets.join(', ') + ', updated_at = ? WHERE id = ?', params.concat([nowIso(), m[1]]));
  if (!r.meta || r.meta.changes !== 1) throw new HttpError(404, 'not_found');
  const row = await getProfile(env, m[1]);
  const audited = await audit(env, 'profile.rotate', m[1] + ':' + what);
  return ok({ profile: await profileOut(env, row, publicBase(await getNet(env), url)), audit_recorded: audited });
}
async function hProfResetUsage(request, env, url, sess, m) {
  await readJsonBody(request, 64);
  const r = await dbRun(env, 'UPDATE profiles SET used_up = 0, used_down = 0, updated_at = ? WHERE id = ?', [nowIso(), m[1]]);
  if (!r.meta || r.meta.changes !== 1) throw new HttpError(404, 'not_found');
  const row = await getProfile(env, m[1]);
  return ok({ profile: await profileOut(env, row, publicBase(await getNet(env), url)), audit_recorded: await audit(env, 'profile.reset_usage', m[1]) });
}
async function hProfLinks(request, env, url, sess, m) {
  const r = await getProfile(env, m[1]);
  if (!r) throw new HttpError(404, 'not_found');
  const net = await getNet(env);
  const links = buildLinks(profileForLinks(r), net, net.public_host || url.hostname);
  return ok({ links: links.map((l) => ({ proto: l.proto, name: l.name, uri: l.uri })), count: links.length });
}

/* ======================================================================
 * SECTION 7 — SETTINGS, NAT64 PREVIEW, DASHBOARD, AUDIT, SESSION ENDPOINTS
 * ====================================================================== */
async function hHealth() { return ok({ status: 'ok', version: VERSION_LABEL }); }
async function hLogin(request, env) {
  const body = await readJsonBody(request, LOGIN_BODY_MAX);
  const pw = body.password;
  if (typeof pw !== 'string' || pw.length === 0 || cpLen(pw) > PASSWORD_MAX_CHARS || Object.keys(body).length !== 1) throw new HttpError(400, 'bad_request');
  const key = await clientBucket(request, env);
  const attempt = await reserveLoginAttempt(env, key);
  let saved = await dbAll(env, 'SELECT value FROM settings WHERE key = ?', ['admin_password_hash']);
  if (!saved.length) {
    // First login initializes the admin password. INSERT OR IGNORE makes the first successful initializer win.
    if (pw.length < 12) throw new HttpError(422, 'password_too_short');
    const initialHash = await hashAdminPassword(pw);
    await dbRun(env, 'INSERT OR IGNORE INTO settings (key, value, updated_at) VALUES (?, ?, ?)', ['admin_password_hash', JSON.stringify(initialHash), nowIso()]);
    saved = await dbAll(env, 'SELECT value FROM settings WHERE key = ?', ['admin_password_hash']);
  }
  const good = saved.length > 0 && await verifyAdminPassword(pw, saved[0].value);
  if (!good) { if (attempt.n >= LOGIN_FREE_ATTEMPTS) await audit(env, 'session.throttled', null); throw new HttpError(401, 'unauthorized'); }
  const sid = randomB64u(24), now = nowS(), exp = now + SESSION_TTL_S;
  const settings = await loadSettings(env);
  const cutoff = new Date(Date.now() - settings.audit_retention_days * 86400000).toISOString();
  await dbBatch(env, [
    ['INSERT INTO sessions (id, created_at, expires_at) VALUES (?, ?, ?)', [await sha256Hex(sid), now, exp]],
    ['DELETE FROM login_attempts WHERE k = ?', [key]],
    ['DELETE FROM sessions WHERE expires_at <= ?', [now]],
    ['DELETE FROM sessions WHERE id NOT IN (SELECT id FROM sessions ORDER BY created_at DESC, id LIMIT ?)', [MAX_ACTIVE_SESSIONS]],
    ['DELETE FROM login_attempts WHERE updated_at < ?', [now - 86400]],
    ['DELETE FROM audit_events WHERE id IN (SELECT id FROM audit_events WHERE ts < ? ORDER BY id LIMIT 200)', [cutoff]],
  ]);
  await audit(env, 'session.login', null);
  const token = sid + '.' + exp + '.' + await hmacB64u(env.SESSION_SECRET, 'sess:' + sid + '.' + exp);
  return ok({ csrf: await csrfFor(env, sid), expires_at: new Date(exp * 1000).toISOString() }, 200, { 'Set-Cookie': sessionCookie(token, SESSION_TTL_S) });
}
async function hSession(request, env, url, sess) {
  return ok({ authenticated: true, csrf: await csrfFor(env, sess.sid), expires_at: new Date(sess.exp * 1000).toISOString(), version: VERSION_LABEL });
}
async function hLogout(request, env, url, sess) {
  const r = await dbRun(env, 'DELETE FROM sessions WHERE id = ?', [sess.idHash]);
  if (!r.meta || r.meta.changes < 1) throw new HttpError(503, 'unavailable');
  await audit(env, 'session.logout', null);
  return ok({ signed_out: true }, 200, { 'Set-Cookie': sessionCookie('', 0) });
}
async function hDashboard(request, env, url) {
  const t0 = Date.now(), now = nowIso();
  const res = await dbBatch(env, [
    ['SELECT COUNT(*) AS total, COALESCE(SUM(used_up),0) AS up, COALESCE(SUM(used_down),0) AS down, COALESCE(SUM(CASE WHEN enabled = 0 THEN 1 ELSE 0 END),0) AS disabled, COALESCE(SUM(CASE WHEN enabled = 1 AND expires_at IS NOT NULL AND expires_at <= ?1 THEN 1 ELSE 0 END),0) AS expired, COALESCE(SUM(CASE WHEN enabled = 1 AND (expires_at IS NULL OR expires_at > ?1) AND quota_bytes > 0 AND used_up + used_down >= quota_bytes THEN 1 ELSE 0 END),0) AS quota, COALESCE(SUM(CASE WHEN enabled = 1 AND (expires_at IS NULL OR expires_at > ?1) AND (quota_bytes = 0 OR used_up + used_down < quota_bytes) AND (vless_enabled = 1 OR trojan_enabled = 1) THEN 1 ELSE 0 END),0) AS active FROM profiles', [now]],
    ['SELECT id, ts, action, target FROM audit_events ORDER BY id DESC LIMIT 8', []],
    ['SELECT key, value FROM settings', []],
  ]);
  const dbMs = Date.now() - t0;
  const settings = settingsFromRows(res[2].results || []);
  let kv = 'ok';
  const t1 = Date.now();
  try { await env.GOONIX_KV.get('health:probe'); } catch (_) { kv = 'error'; }
  const a = res[0].results[0];
  return ok({
    panel: { status: 'ok', version: VERSION_LABEL, time: now },
    database: { status: 'ok', latency_ms: dbMs }, kv: { status: kv, latency_ms: Date.now() - t1 },
    profiles: { total: Number(a.total), active: Number(a.active), disabled: Number(a.disabled), expired: Number(a.expired), quota: Number(a.quota) },
    traffic: { up: Number(a.up), down: Number(a.down), note: 'measured proxied payload bytes, flushed when connections close' },
    proxy: { kill_switch: settings.kill_switch, block_private_dest: settings.block_private_dest, vless_path: settings.vless_path, trojan_path: settings.trojan_path, nat64_prefixes: settings.nat64_prefixes.length, clean_ips: settings.clean_ips.length, udp_enabled: settings.udp_enabled, udp_ports: settings.udp_ports.length, block_quic: settings.block_quic, session_recheck_s: settings.session_recheck_s },
    recent: (res[1].results || []).map((x) => ({ id: Number(x.id), ts: x.ts, action: x.action, target: x.target || null })),
    config: { session_hours: SESSION_TTL_S / 3600, audit_retention_days: settings.audit_retention_days },
  });
}
async function hSettingsGet(request, env) { return ok({ settings: await loadSettings(env) }); }
async function writeSettings(env, vals) {
  const ts = nowIso();
  const res = await dbBatch(env, Object.keys(vals).map((k) => ['INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at', [k, JSON.stringify(vals[k]), ts]]));
  if (res.some((r) => !r.meta || r.meta.changes < 1)) throw new HttpError(503, 'unavailable');
  if (Object.keys(vals).some((k) => NET_KEYS.includes(k))) await refreshNetSnapshot(env);
}
async function hSettingsPut(request, env) {
  const vals = validateSettings(await readJsonBody(request, BODY_MAX), { requireAll: false });
  if (!Object.keys(vals).length) throw new HttpError(400, 'bad_request');
  if (hasOwn(vals, 'vless_path') || hasOwn(vals, 'trojan_path')) { // the two WebSocket paths must stay distinct even when only one is being changed
    const cur = await loadSettings(env);
    const m = /** @type {Record<string, any>} */ (Object.assign({}, cur, vals));
    if (m.vless_path === m.trojan_path) throw new HttpError(422, 'validation', { [hasOwn(vals, 'trojan_path') ? 'trojan_path' : 'vless_path']: 'invalid' });
  }
  await writeSettings(env, vals);
  const audited = await audit(env, 'settings.update', null);
  if (hasOwn(vals, 'kill_switch')) await audit(env, vals.kill_switch ? 'proxy.kill_switch_on' : 'proxy.kill_switch_off', null);
  return ok({ settings: await loadSettings(env), audit_recorded: audited });
}
async function hAdminPasswordChange(request, env, url, sess) {
  const body = await readJsonBody(request, LOGIN_BODY_MAX);
  if (Object.keys(body).sort().join(',') !== 'current_password,new_password' || typeof body.current_password !== 'string' || typeof body.new_password !== 'string' || body.new_password.length < 12 || cpLen(body.new_password) > PASSWORD_MAX_CHARS) throw new HttpError(400, 'bad_request');
  const saved = await dbAll(env, 'SELECT value FROM settings WHERE key = ?', ['admin_password_hash']);
  const currentOk = saved.length > 0 && await verifyAdminPassword(body.current_password, saved[0].value);
  if (!currentOk) throw new HttpError(401, 'unauthorized');
  const nextHash = await hashAdminPassword(body.new_password);
  await dbRun(env, 'INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at', ['admin_password_hash', JSON.stringify(nextHash), nowIso()]);
  // Keep the current session alive, revoke every other admin session.
  await dbRun(env, 'DELETE FROM sessions WHERE id <> ?', [sess.idHash]);
  await audit(env, 'admin.password_change', null);
  return ok({ changed: true, message: 'password_changed' });
}
async function hSettingsExport(request, env) { return ok({ schema: 'goonix-vpn.settings', version: 1, settings: await loadSettings(env) }); }
async function hSettingsImport(request, env) {
  const body = await readJsonBody(request, BODY_MAX);
  const errors = {};
  for (const k of Object.keys(body)) if (!['schema', 'version', 'settings'].includes(k)) errors[k] = 'unknown_field';
  if (body.schema !== 'goonix-vpn.settings') errors.schema = 'invalid';
  if (body.version !== 1) errors.version = 'invalid';
  if (body.settings === null || typeof body.settings !== 'object' || Array.isArray(body.settings)) errors.settings = 'invalid';
  if (Object.keys(errors).length) throw new HttpError(422, 'validation', errors);
  const vals = validateSettings(body.settings, { requireAll: true });
  await writeSettings(env, vals);
  return ok({ imported: true, audit_recorded: await audit(env, 'settings.import', null) });
}
async function hNat64Preview(request, env) {
  const body = await readJsonBody(request, 512);
  const errors = {};
  const pf = parseNat64Prefix(body.prefix);
  if (pf.error) errors.prefix = pf.error === 'invalid' ? 'invalid' : 'invalid';
  const v4 = parseIPv4(body.ipv4);
  if (!v4) errors.ipv4 = 'invalid';
  if (Object.keys(errors).length) throw new HttpError(422, 'validation', errors);
  return ok({ prefix: pf.text, ipv4: formatIPv4(v4), mapped: mapIPv4ToNat64(v4, pf) });
}
async function hAudit(request, env, url) {
  const limit = parseIntParam(url.searchParams.get('limit'), 25, 1, 50);
  const before = parseIntParam(url.searchParams.get('before'), 0, 1, 2147483647);
  const rows = await dbAll(env, 'SELECT id, ts, action, target FROM audit_events' + (before ? ' WHERE id < ?' : '') + ' ORDER BY id DESC LIMIT ?', before ? [before, limit + 1] : [limit + 1]);
  const items = rows.slice(0, limit).map((a) => ({ id: Number(a.id), ts: a.ts, action: a.action, target: a.target || null }));
  return ok({ items, next_cursor: rows.length > limit ? items[items.length - 1].id : null });
}

const PROFILE_ID = /^\/api\/profiles\/([0-9a-f]{32})$/;
const PROFILE_SUB = /^\/api\/profiles\/([0-9a-f]{32})\/(rotate|reset-usage|links)$/;
const ROUTES = [
  { m: 'GET', p: '/api/health', auth: false, cfg: false, h: hHealth },
  { m: 'POST', p: '/api/login', auth: false, h: hLogin },
  { m: 'GET', p: '/api/session', auth: true, h: hSession },
  { m: 'POST', p: '/api/logout', auth: true, h: hLogout },
  { m: 'POST', p: '/api/admin/password', auth: true, h: hAdminPasswordChange },
  { m: 'GET', p: '/api/dashboard', auth: true, h: hDashboard },
  { m: 'GET', p: '/api/profiles', auth: true, h: hProfList },
  { m: 'POST', p: '/api/profiles', auth: true, h: hProfCreate },
  { m: 'GET', re: PROFILE_ID, auth: true, h: hProfGet },
  { m: 'PUT', re: PROFILE_ID, auth: true, h: hProfUpdate },
  { m: 'DELETE', re: PROFILE_ID, auth: true, h: hProfDelete },
  { m: 'POST', re: PROFILE_SUB, sub: 'rotate', auth: true, h: hProfRotate },
  { m: 'POST', re: PROFILE_SUB, sub: 'reset-usage', auth: true, h: hProfResetUsage },
  { m: 'GET', re: PROFILE_SUB, sub: 'links', auth: true, h: hProfLinks },
  { m: 'GET', p: '/api/settings', auth: true, h: hSettingsGet },
  { m: 'PUT', p: '/api/settings', auth: true, h: hSettingsPut },
  { m: 'GET', p: '/api/settings/export', auth: true, h: hSettingsExport },
  { m: 'POST', p: '/api/settings/import', auth: true, h: hSettingsImport },
  { m: 'POST', p: '/api/nat64/preview', auth: true, h: hNat64Preview },
  { m: 'GET', p: '/api/audit', auth: true, h: hAudit },
];
async function handleApi(request, env, url) {
  const method = request.method;
  const matches = [];
  for (const r of ROUTES) {
    const mm = r.re ? r.re.exec(url.pathname) : (r.p === url.pathname ? [url.pathname] : null);
    if (mm && (!r.sub || mm[2] === r.sub)) matches.push({ r, mm });
    else if (mm && r.sub && mm[2] !== r.sub) continue;
  }
  const anyPath = ROUTES.some((r) => (r.re ? r.re.test(url.pathname) : r.p === url.pathname));
  if (!anyPath) throw new HttpError(404, 'not_found');
  const hit = matches.find((x) => x.r.m === method);
  if (!hit) {
    const allow = matches.map((x) => x.r.m);
    if (!allow.length) throw new HttpError(404, 'not_found');
    throw new HttpError(405, 'method_not_allowed', null, { allow: Array.from(new Set(allow)).join(', ') });
  }
  const { r, mm } = hit;
  if (r.cfg !== false) { const ce = configError(env); if (ce) throw ce; }
  const unsafe = method !== 'GET' && method !== 'HEAD';
  if (unsafe) checkSameOrigin(request, url);
  let sess = null;
  if (r.auth) {
    sess = await authenticate(request, env);
    if (unsafe) {
      const tok = request.headers.get('x-csrf-token') || '';
      if (!tok || !(await safeEqualStr(env.SESSION_SECRET, tok, await csrfFor(env, sess.sid)))) throw new HttpError(403, 'forbidden');
    }
  }
  return r.h(request, env, url, sess, mm);
}

/* ======================================================================
 * SECTION 8 — SUBSCRIPTION ENDPOINTS (token-authorised, separate from admin auth)
 * ====================================================================== */
const TOKEN_RE = /^[A-Za-z0-9_-]{43}$/;
async function profileByToken(env, token) {
  if (!TOKEN_RE.test(token)) return null;
  const rows = await dbAll(env, 'SELECT ' + PROFILE_COLS + ' FROM profiles WHERE sub_token_hash = ?', [await sha256Hex(token)]);
  return rows[0] || null;
}
function userinfoHeader(r) {
  let v = 'upload=' + Number(r.used_up) + '; download=' + Number(r.used_down);
  if (r.quota_bytes > 0) v += '; total=' + Number(r.quota_bytes);
  if (r.expires_at) v += '; expire=' + Math.floor(Date.parse(r.expires_at) / 1000);
  return v;
}
async function hSub(request, env, url, token) {
  const r = await profileByToken(env, token);
  if (!r) return textResponse(404, 'Not found', { 'Referrer-Policy': 'no-referrer' });
  const hdr = { 'Subscription-Userinfo': userinfoHeader(r), 'Profile-Title': 'GOONIX VPN', 'Profile-Update-Interval': '6' };
  if (profileStatus(r, nowIso()) !== 'active') return textResponse(403, 'Subscription inactive', hdr);
  const net = await getNet(env);
  const host = net.public_host || url.hostname;
  const p = profileForLinks(r);
  const links = buildLinks(p, net, host);
  let format = url.searchParams.get('format');
  if (format !== null && !['base64', 'plain', 'clash'].includes(format)) return textResponse(400, 'Unknown format', hdr);
  if (format === null) format = /clash|mihomo|stash|verge/i.test(request.headers.get('user-agent') || '') ? 'clash' : 'base64'; // AUTO
  if (format === 'clash') return textResponse(200, buildClash(p, net, host, links), Object.assign({}, hdr, { 'Content-Type': 'text/yaml; charset=utf-8' }));
  const body = links.map((l) => l.uri).join('\n');
  return textResponse(200, format === 'plain' ? body : toBase64(enc.encode(body)), hdr);
}
function linkTemplate(r, net, host, proto) {
  const p = Object.assign(profileForLinks(r), { use_clean_ips: false, vless_enabled: proto === 'vless', trojan_enabled: proto === 'trojan' });
  const l = buildLinks(p, Object.assign({}, net, { ports: [443] }), host)[0];
  if (!l) return null;
  return l.uri.replace('@' + host + ':443?', '@__ADDR__:__PORT__?').replace(/#.*$/, '#__NAME__');
}
async function hInfo(request, env, url, token) {
  const r = await profileByToken(env, token);
  if (!r) return textResponse(404, 'Not found');
  const net = await getNet(env);
  const host = net.public_host || url.hostname;
  const base = publicBase(net, url);
  const status = profileStatus(r, nowIso());
  const cands = r.use_clean_ips ? (parseJsonList(r.clean_ips).length ? parseJsonList(r.clean_ips) : net.clean_ips) : [];
  const boot = {
    v: VERSION_LABEL, name: r.name, status, expires_at: r.expires_at || null, quota_bytes: Number(r.quota_bytes), used_up: Number(r.used_up), used_down: Number(r.used_down), host,
    urls: { auto: base + '/sub/' + token, base64: base + '/sub/' + token + '?format=base64', plain: base + '/sub/' + token + '?format=plain', clash: base + '/sub/' + token + '?format=clash' },
    protocols: [r.vless_enabled ? 'vless' : null, r.trojan_enabled ? 'trojan' : null].filter(Boolean), ports: net.ports, candidates: cands,
    tpl: { vless: r.vless_enabled ? linkTemplate(r, net, host, 'vless') : null, trojan: r.trojan_enabled ? linkTemplate(r, net, host, 'trojan') : null },
  };
  const nonce = randomB64u(16);
  return new Response(renderUserPage(nonce, boot), { status: 200, headers: pageHeaders(nonce) });
}

/* ======================================================================
 * SECTION 9 — PROXY DATA PLANE: WSS -> VLESS v0 (TCP cmd 1 / UDP cmd 2) or Trojan (TCP) -> D1 auth -> connect() -> pipe
 * (inbound is WebSocket only; there is no raw-TCP or UDP listener. connect() is only the outbound leg.)
 *
 * Connection layer: the behaviours below were re-implemented from worker(NEXA).txt (see the header, section 6/7):
 *   - candidate resolution + racing connect   (NEXA: Lt/wt — DoH A records, up to two candidates connected in parallel, waiter
 *     that loses the race is closed) — GOONIX's own NAT64 (/32../96) fallback is kept and runs after the race fails, sequentially.
 *   - retry on upstream write failure         (NEXA: the write queue's allowRetry/retryConnect) — a chunk whose write throws is
 *     retried once on a freshly opened socket; the VLESS response header is never re-sent.
 *   - live session revalidation               (NEXA: the 15 s keepalive loop that re-reads the account) — every
 *     session_recheck_s seconds the profile row and the kill switch are re-read from D1 and the session is closed if it no longer
 *     authorises (disabled, expired, over quota, protocol off, deleted, kill switch on).
 *   - incremental usage flush                 (NEXA: batch at 10 MB / 60 s) — measured bytes are flushed in 1 MiB deltas while the
 *     session is open, then the remainder at teardown, so usage survives an abrupt Worker termination.
 *   - VLESS UDP (cmd 2)                       (NEXA: port 53 -> DoH relay, other ports -> datagram socket relay with a port
 *     allowlist and a QUIC block) — DNS is answered by POSTing application/dns-message to a DoH endpoint; other allowed ports use
 *     connect({transport:'datagrams'}); everything else is refused.
 * NOT taken from NEXA: its CDN "proxy IP" relay chain (a second hop through another Cloudflare address), its smart/direct route
 * selection and its .ir domestic bypass. They need a proxy-IP pool and a public network to be meaningful, and a relay chain is a
 * feature this file deliberately does not carry (no open relay, no unverifiable hop). See the header matrix.
 * ====================================================================== */
const concatBytes = (a, b) => { const o = new Uint8Array(a.length + b.length); o.set(a); o.set(b, a.length); return o; };
function withTimeout(promise, ms, tag) {
  let t;
  return Promise.race([promise, new Promise((_, rej) => { t = setTimeout(() => rej(new Error(tag || 'timeout')), ms); })]).finally(() => clearTimeout(t));
}
async function resolveA(host, allowPrivate) {
  try {
    const res = await fetch('https://cloudflare-dns.com/dns-query?name=' + encodeURIComponent(host) + '&type=A', { headers: { accept: 'application/dns-json' }, signal: AbortSignal.timeout(3000), redirect: 'manual' });
    if (!res.ok) return [];
    const j = JSON.parse(new TextDecoder().decode(await readBytesLimited(res.body, 16384)));
    return (j.Answer || []).filter((a) => a && a.type === 1 && parseIPv4(a.data) && checkDestination(a.data, 443, allowPrivate) === null).map((a) => a.data).slice(0, 2);
  } catch (_) { return []; }
}
async function openSocket(hostname, port) {
  const c = await getConnect();
  const s = c({ hostname, port });
  try { await withTimeout(s.opened, CONNECT_TIMEOUT_MS, 'connect_timeout'); }
  catch (e) { try { s.close(); } catch (_) { /* ignore */ } throw e; }
  return s;
}
const isIpLiteral = (h) => !!parseIPv4(h) || (h.includes(':') && !!parseIPv6(h));
// Connect with candidate racing: an IP literal is its own single candidate; a hostname is resolved over DoH and up to two A
// records are dialled in parallel, the first socket to open wins and the loser is closed. Falls back to handing the hostname to
// the runtime when resolution yields nothing.
async function connectRaced(host, port, allowPrivate) {
  const list = isIpLiteral(host) ? [host] : (await resolveA(host, allowPrivate)).slice(0, 2);
  const cands = list.length ? list : [host];
  if (cands.length === 1) { const s = await openSocket(cands[0], port); return { socket: s, via: cands[0] }; }
  const attempts = cands.map((c) => openSocket(c, port).then((s) => ({ socket: s, via: c })));
  const hit = await Promise.any(attempts);
  for (const a of attempts) a.then((r) => { if (r.socket !== hit.socket) { try { r.socket.close(); } catch (_) { /* ignore */ } } }).catch(() => { /* loser failed: nothing to close */ });
  return hit;
}
async function connectOutbound(host, port, prefixes, allowPrivate) {
  try { return await connectRaced(host, port, allowPrivate); } catch (e) {
    if (!prefixes.length) throw e;
    const v4s = parseIPv4(host) ? [host] : (host.includes(':') ? [] : await resolveA(host, allowPrivate));
    for (const v4 of v4s) for (const pf of prefixes) { // sequential RFC 6052 fallback: bounded socket count, last error wins
      try { const s = await openSocket(mapIPv4ToNat64(parseIPv4(v4), pf), port); return { socket: s, via: 'nat64:' + pf.text }; } catch (_) { /* try next */ }
    }
    throw e;
  }
}
const UPDATABLE_AUTH_KEYS = "'kill_switch', 'block_private_dest', 'nat64_prefixes', 'udp_enabled', 'udp_ports', 'block_quic', 'blocked_domains', 'session_recheck_s', 'upstream_retries', 'doh_endpoints'";
function authContext(s) {
  return {
    allowPrivate: !s.block_private_dest,
    prefixes: s.nat64_prefixes.map(parseNat64Prefix).filter((x) => x.bytes),
    udpOn: !!s.udp_enabled, udpPorts: s.udp_ports, blockQuic: !!s.block_quic, blockedDomains: s.blocked_domains,
    recheckMs: Math.max(5, s.session_recheck_s) * 1000, retries: s.upstream_retries, doh: s.doh_endpoints,
  };
}
function profileDenial(p, kind) {
  if (!p) return 'credential';
  if (!p.enabled) return 'disabled';
  if (!(kind === 'vless' ? p.vless_enabled : p.trojan_enabled)) return 'protocol_disabled';
  if (p.expires_at && p.expires_at <= nowIso()) return 'expired';
  if (p.quota_bytes > 0 && Number(p.used_up) + Number(p.used_down) >= p.quota_bytes) return 'quota';
  return null;
}
async function authorizeSession(env, parsed) {
  const col = parsed.kind === 'vless' ? 'uuid' : 'trojan_hash';
  const res = await dbBatch(env, [
    ['SELECT id, enabled, vless_enabled, trojan_enabled, expires_at, quota_bytes, used_up, used_down FROM profiles WHERE ' + col + ' = ?', [parsed.credential]],
    ['SELECT key, value FROM settings WHERE key IN (' + UPDATABLE_AUTH_KEYS + ')', []],
  ]);
  const s = settingsFromRows(res[1].results || []);
  const p = (res[0].results || [])[0];
  if (s.kill_switch) return { deny: 'kill_switch' };
  const deny = profileDenial(p, parsed.kind);
  if (deny) return { deny };
  return Object.assign({ profileId: p.id }, authContext(s));
}
// Re-read for a live session (no credential needed: the session already authenticated once).
async function reauthorizeSession(env, profileId, kind) {
  const res = await dbBatch(env, [
    ['SELECT id, enabled, vless_enabled, trojan_enabled, expires_at, quota_bytes, used_up, used_down FROM profiles WHERE id = ?', [profileId]],
    ['SELECT key, value FROM settings WHERE key IN (\'kill_switch\')', []],
  ]);
  const s = settingsFromRows(res[1].results || []);
  if (s.kill_switch) return { deny: 'kill_switch' };
  const deny = profileDenial((res[0].results || [])[0], kind);
  return deny ? { deny } : { ok: true };
}
function runProxySession(ws, env, ctx, kind, selfHosts) {
  let buf = new Uint8Array(0), phase = 'header', socket = null, writer = null, profileId = null;
  let up = 0, down = 0, closed = false, pending = 0, chain = Promise.resolve();
  let opts = null, headerSent = kind !== 'vless', retriesUsed = 0, recheckTimer = null, version = 0;
  /** @type {any} */ let udpState = null; // tagged union: {mode:'doh'} | {mode:'dgram', socket, writer, buf, pump, close} // only VLESS has a response header
  let flUp = 0, flDown = 0;
  const maxHeader = kind === 'vless' ? VLESS_MAX_HEADER : TROJAN_MAX_HEADER;
  const timer = setTimeout(() => { try { finish(1008); } catch (e) { logError('handshake-timer', e); } }, HANDSHAKE_TIMEOUT_MS);
  function flushUsage() {
    if (!profileId) return;
    const du = up - flUp, dd = down - flDown;
    if (du <= 0 && dd <= 0) return;
    flUp = up; flDown = down; // markers advance before the await so a concurrent flush can never send the same bytes twice
    ctx.waitUntil(addUsage(env, profileId, du, dd));
  }
  function finish(code) {
    if (closed) return;
    closed = true;
    clearTimeout(timer);
    if (recheckTimer) { clearInterval(recheckTimer); recheckTimer = null; }
    if (udpState) { try { udpState.close(); } catch (_) { /* ignore */ } udpState = null; }
    try { if (writer) writer.releaseLock(); } catch (_) { /* ignore */ }
    try { if (socket) socket.close(); } catch (_) { /* ignore */ }
    try { ws.close(code || 1000); } catch (_) { /* ignore */ }
    flushUsage(); // additive: only the bytes not yet reported
  }
  function send(chunk) { try { if (ws.readyState === 1) { ws.send(chunk); return true; } } catch (_) { /* ignore */ } return false; }
  function downPayload(chunk) {
    if (closed) return;
    down += chunk.byteLength;
    if (down - flDown >= USAGE_FLUSH_BYTES) flushUsage();
    if (headerSent) send(chunk); else { headerSent = true; send(concatBytes(new Uint8Array([version, 0]), chunk)); }
  }
  function attachReader(s) {
    s.readable.pipeTo(new WritableStream({
      write(chunk) { downPayload(chunk); },
      close() { finish(1000); },
      abort() { finish(1011); },
    })).catch(() => finish(1011));
  }
  // Retry on upstream write failure: only the failing chunk is retried, and only on a brand-new socket.
  async function writeUp(chunk) {
    if (!writer) throw new Error('no_writer');
    try { await writer.write(chunk); return; } catch (e) {
      if (closed || retriesUsed >= (opts ? opts.retries : 0) || !socket) throw e;
      retriesUsed++;
      const target = sessionTarget;
      try { writer.releaseLock(); } catch (_) { /* ignore */ }
      try { socket.close(); } catch (_) { /* ignore */ }
      writer = null; socket = null;
      const s = await connectOutbound(target.host, target.port, target.prefixes, target.allowPrivate);
      if (closed) { try { s.socket.close(); } catch (_) { /* ignore */ } throw e; }
      socket = s.socket; writer = socket.writable.getWriter();
      socket.closed.then(() => finish(1000), () => finish(1011));
      attachReader(socket); // the VLESS/Trojan response header is not repeated
      await writer.write(chunk);
    }
  }
  let sessionTarget = null;
  // ---- VLESS UDP ------------------------------------------------------------------------------------------------
  async function startUdp(parsed, auth) {
    if (!auth.udpOn) return finish(1008);
    if (parsed.port === 53) {
      udpState = { mode: 'doh', buf: new Uint8Array(0), close: () => { /* nothing to close: every query is a fetch */ } };
      phase = 'udp'; clearTimeout(timer);
      if (parsed.payload.length) await onUdpData(parsed.payload);
      return;
    }
    if (!auth.udpPorts.includes(parsed.port)) return finish(1008);
    if (auth.blockQuic && parsed.port === 443) return finish(1008);
    try {
      const c = await getConnect();
      const s = c(/** @type {any} */ ({ hostname: parsed.host, port: parsed.port, transport: 'datagrams' }));
      await withTimeout(s.opened, CONNECT_TIMEOUT_MS, 'udp_open_timeout');
      if (closed) { try { s.close(); } catch (_) { /* ignore */ } return; }
      udpState = { mode: 'dgram', socket: s, writer: s.writable.getWriter(), buf: new Uint8Array(0) };
      udpState.pump = (async () => {
        const rd = s.readable.getReader();
        try { for (;;) { const { done, value } = await rd.read(); if (done) break; if (value && value.byteLength) downPayload(encodeUdpFrame(value)); } }
        catch (_) { /* ignore */ } finally { try { rd.releaseLock(); } catch (_) { /* ignore */ } finish(1000); }
      })();
      udpState.close = () => { try { udpState.writer.releaseLock(); } catch (_) { /* ignore */ } try { s.close(); } catch (_) { /* ignore */ } };
      phase = 'udp';
      clearTimeout(timer);
      if (parsed.payload.length) await onUdpData(parsed.payload);
    } catch (_) { return finish(1011); }
  }
  async function dohResolve(payload) {
    const msg = findDnsMessage(payload);
    if (!msg) return null;
    for (const ep of (opts && opts.doh && opts.doh.length ? opts.doh : DEFAULT_DOH)) {
      try {
        const res = await fetch(ep, {
          method: 'POST', headers: { 'content-type': 'application/dns-message', accept: 'application/dns-message' },
          body: msg, signal: AbortSignal.timeout(DOH_TIMEOUT_MS), redirect: 'manual',
        });
        if (!res.ok) continue;
        const ans = await readBytesLimited(res.body, MAX_DNS_MESSAGE);
        if (ans.length) return ans;
      } catch (_) { /* try the next endpoint */ }
    }
    return null;
  }
  async function onUdpData(chunk) {
    if (closed || !udpState) return;
    if (udpState.mode === 'doh') {
      udpState.buf = concatBytes(udpState.buf, chunk);
      const d = decodeUdpFrames(udpState.buf);
      if (d.overflow) return finish(1008);
      udpState.buf = d.rest;
      for (const q of d.frames) {
        if (closed) return;
        up += q.byteLength;
        if (up - flUp >= USAGE_FLUSH_BYTES) flushUsage();
        const ans = await dohResolve(q);
        if (ans) downPayload(encodeUdpFrame(ans)); else return finish(1011); // no resolver answered: fail the session, never invent a reply
      }
      return;
    }
    udpState.buf = concatBytes(udpState.buf, chunk);
    const d = decodeUdpFrames(udpState.buf);
    if (d.overflow) return finish(1008);
    udpState.buf = d.rest;
    for (const p of d.frames) {
      if (closed || !udpState || !udpState.writer) return;
      up += p.byteLength;
      if (up - flUp >= USAGE_FLUSH_BYTES) flushUsage();
      try { await udpState.writer.write(p); } catch (_) { return finish(1011); }
    }
  }
  // ---- TCP ------------------------------------------------------------------------------------------------------
  async function establish(parsed) {
    const auth = await authorizeSession(env, parsed);
    if (auth.deny) return finish(1008);
    opts = auth;
    const bad = checkDestination(parsed.host, parsed.port, auth.allowPrivate, selfHosts);
    if (bad) return finish(1008);
    if (auth.blockedDomains.length && blockedDomainMatch(parsed.host, auth.blockedDomains)) return finish(1008);
    profileId = auth.profileId;
    version = parsed.version || 0;
    if (parsed.cmd === 2) return startUdp(parsed, auth);
    let s;
    sessionTarget = { host: parsed.host, port: parsed.port, prefixes: auth.prefixes, allowPrivate: auth.allowPrivate };
    try { s = await connectOutbound(parsed.host, parsed.port, auth.prefixes, auth.allowPrivate); } catch (_) { return finish(1011); }
    if (closed) { try { s.socket.close(); } catch (_) { /* ignore */ } return; }
    socket = s.socket;
    writer = socket.writable.getWriter();
    socket.closed.then(() => finish(1000), () => finish(1011));
    attachReader(socket);
    if (parsed.payload.length) { up += parsed.payload.length; try { await writer.write(parsed.payload); } catch (_) { return finish(1011); } }
    phase = 'stream';
    if (auth.recheckMs > 0) recheckTimer = setInterval(() => { // live revocation: NEXA re-reads the account while the socket is open
      reauthorizeSession(env, profileId, kind).then((r) => { if (r.deny) { flushUsage(); finish(1008); } }, () => { /* transient D1 error: keep the session, the next tick retries */ });
    }, auth.recheckMs);
  }
  async function onData(chunk) {
    if (closed) return;
    if (phase === 'stream') { up += chunk.byteLength; if (up - flUp >= USAGE_FLUSH_BYTES) flushUsage(); await writeUp(chunk); return; }
    if (phase === 'udp') { await onUdpData(chunk); return; }
    buf = concatBytes(buf, chunk);
    const r = kind === 'vless' ? parseVlessHeader(buf) : parseTrojanHeader(buf);
    if (r.status === 'need') { if (buf.length > maxHeader) finish(1008); return; } // cap applies only while the header is still incomplete; a complete header may be followed by any amount of first payload
    if (r.status === 'error') return finish(1008);
    phase = 'connecting';
    clearTimeout(timer);
    await establish(r);
  }
  // With recent compatibility dates, binary frames are delivered as Blob (standard binaryType default); request ArrayBuffer when
  // supported and still handle Blob/ArrayBuffer/views explicitly. Ordering is preserved because conversion happens inside the chain.
  try { ws.binaryType = 'arraybuffer'; } catch (_) { /* older runtimes */ }
  ws.addEventListener('message', (ev) => {
    if (closed) return;
    const d = ev.data;
    if (typeof d === 'string') return finish(1003);
    const size = d.byteLength !== undefined ? d.byteLength : d.size;
    if (typeof size !== 'number') return finish(1003);
    pending += size;
    if (pending > MAX_PENDING_BYTES) return finish(1008); // bounded in-memory backlog (Workers WebSocket has no receive-side pause)
    chain = chain.then(async () => {
      const chunk = d instanceof ArrayBuffer ? new Uint8Array(d) : ArrayBuffer.isView(d) ? new Uint8Array(d.buffer, d.byteOffset, d.byteLength) : new Uint8Array(await d.arrayBuffer());
      await onData(chunk);
    }).catch(() => finish(1011)).finally(() => { pending -= size; });
  });
  ws.addEventListener('close', () => finish(1000));
  ws.addEventListener('error', () => finish(1011));
}
function handleProxy(request, env, ctx, kind, url) {
  if ((request.headers.get('upgrade') || '').toLowerCase() !== 'websocket') return textResponse(404, 'Not found');
  const ce = configError(env);
  if (ce) return textResponse(503, 'Unavailable');
  const pair = new WebSocketPair();
  const client = pair[0], server = pair[1];
  server.accept();
  try { runProxySession(server, env, ctx, kind, [url.hostname.toLowerCase()]); }
  catch (e) { logError('proxy-session', e); try { server.close(1011); } catch (_) { /* ignore */ } }
  return new Response(null, { status: 101, webSocket: client });
}

/* ======================================================================
 * SECTION 10 — PAGES AND ENTRY POINT
 * ====================================================================== */
const LOGO_SRC = "data:image/jpeg;base64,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";
const LOGO_JSON = JSON.stringify(LOGO_SRC);
const ADMIN_TEMPLATE = String.raw`<!doctype html>
<html lang="en" dir="ltr" data-mode="light" data-theme="aurora">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="light dark">
<meta name="referrer" content="no-referrer">
<title>GOONIX VPN V 1.0.0</title>
<link rel="icon" href="data:image/jpeg;base64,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">
<script nonce="__NONCE__">(function(){try{var d=document.documentElement,L=null,M=null,T=null;try{L=localStorage.getItem('goonix.lang');M=localStorage.getItem('goonix.mode');T=localStorage.getItem('goonix.theme')}catch(e){}var themes=['aurora','sunset','ocean','neon','midnight','forest','blossom','graphite'];if(L!=='fa'&&L!=='en'){var nl=(navigator.languages&&navigator.languages[0])||navigator.language||'';L=/^fa(-|_|$)/i.test(nl)?'fa':'en'}if(M!=='light'&&M!=='dark')M=(window.matchMedia&&matchMedia('(prefers-color-scheme: dark)').matches)?'dark':'light';if(themes.indexOf(T)<0)T='aurora';d.setAttribute('lang',L);d.setAttribute('dir',L==='fa'?'rtl':'ltr');d.setAttribute('data-mode',M);d.setAttribute('data-theme',T)}catch(e){}})();</script>
<style nonce="__NONCE__">
:root{--ease-spring:cubic-bezier(0.34,1.56,0.64,1);--ease-out:cubic-bezier(0.22,1,0.36,1);--ease-in-out:cubic-bezier(0.65,0,0.35,1);--dur-fast:140ms;--dur-base:220ms;--dur-slow:380ms;--dur-sheet:480ms;--r:28px;--r-md:22px;--r-sm:20px;--pill:999px;--tap:48px}
[data-mode="light"]{color-scheme:light;--text:#0f1424;--muted:#39425c;--glass:rgba(255,255,255,.64);--glass-border:rgba(255,255,255,.8);--hl:rgba(255,255,255,.95);--surface-solid:#f6f8ff;--field:rgba(255,255,255,.82);--field-border:#58628a;--shadow:0 10px 30px rgba(30,40,90,.14);--track:rgba(15,20,36,.14)}
[data-mode="dark"]{color-scheme:dark;--text:#f2f4ff;--muted:#bdc4e2;--glass:rgba(20,24,48,.6);--glass-border:rgba(255,255,255,.16);--hl:rgba(255,255,255,.2);--surface-solid:#12162b;--field:rgba(8,11,28,.55);--field-border:#8f99c0;--shadow:0 12px 34px rgba(0,0,0,.45);--track:rgba(255,255,255,.16)}
[data-theme="aurora"][data-mode="light"]{--bg1:#dcfbf1;--bg2:#e4e8ff;--bg3:#f1e4ff;--accent:#0a6f61;--accent2:#0f8472;--accent-ink:#ffffff;--glow:rgba(20,184,166,.35);--tint:rgba(20,184,166,.12);--ok:#0a6a39;--warn:#7f4a00;--err:#a80f20;--focus:#0a6f61}
[data-theme="aurora"][data-mode="dark"]{--bg1:#03201e;--bg2:#0a0f2e;--bg3:#1b0a33;--accent:#5eead4;--accent2:#34cdb8;--accent-ink:#031612;--glow:rgba(94,234,212,.35);--tint:rgba(94,234,212,.1);--ok:#6ee7a5;--warn:#ffc857;--err:#ff9090;--focus:#5eead4}
[data-theme="sunset"][data-mode="light"]{--bg1:#ffe9d6;--bg2:#ffdce6;--bg3:#ffefc4;--accent:#a63a05;--accent2:#bd4a0e;--accent-ink:#ffffff;--glow:rgba(249,115,22,.35);--tint:rgba(249,115,22,.12);--ok:#0b6a3a;--warn:#7a4600;--err:#a50d27;--focus:#a63a05}
[data-theme="sunset"][data-mode="dark"]{--bg1:#2b0f12;--bg2:#3a1021;--bg3:#2c1707;--accent:#ffab74;--accent2:#ff9055;--accent-ink:#2a0d02;--glow:rgba(255,144,85,.35);--tint:rgba(255,144,85,.1);--ok:#72e5a0;--warn:#ffd166;--err:#ff9a9a;--focus:#ffab74}
[data-theme="ocean"][data-mode="light"]{--bg1:#def1ff;--bg2:#d9f6ff;--bg3:#e6e9ff;--accent:#0a589b;--accent2:#0f6cb8;--accent-ink:#ffffff;--glow:rgba(14,165,233,.35);--tint:rgba(14,165,233,.12);--ok:#0a6b3c;--warn:#7e4b00;--err:#a90f1f;--focus:#0a589b}
[data-theme="ocean"][data-mode="dark"]{--bg1:#031b30;--bg2:#052a42;--bg3:#0a1233;--accent:#7accff;--accent2:#52b8f5;--accent-ink:#03182a;--glow:rgba(82,184,245,.35);--tint:rgba(82,184,245,.1);--ok:#6fe8a8;--warn:#ffc95a;--err:#ff9393;--focus:#7accff}
[data-theme="neon"][data-mode="light"]{--bg1:#f7e6ff;--bg2:#e2fff1;--bg3:#fff6d6;--accent:#9d0f80;--accent2:#b3159a;--accent-ink:#ffffff;--glow:rgba(217,70,239,.38);--tint:rgba(217,70,239,.12);--ok:#09693a;--warn:#7b4800;--err:#ab0d22;--focus:#9d0f80}
[data-theme="neon"][data-mode="dark"]{--bg1:#0d0216;--bg2:#05161c;--bg3:#16031f;--accent:#ff7ee0;--accent2:#ff5fd5;--accent-ink:#240420;--glow:rgba(255,95,213,.4);--tint:rgba(255,95,213,.1);--ok:#7dffb2;--warn:#ffe066;--err:#ff9aa8;--focus:#7dfcff}
[data-theme="midnight"][data-mode="light"]{--bg1:#e7eaff;--bg2:#eceffc;--bg3:#e1e4f6;--accent:#343fc0;--accent2:#4650d6;--accent-ink:#ffffff;--glow:rgba(99,102,241,.35);--tint:rgba(99,102,241,.12);--ok:#0b6a3a;--warn:#7c4900;--err:#a80f22;--focus:#343fc0}
[data-theme="midnight"][data-mode="dark"]{--bg1:#04050e;--bg2:#090c23;--bg3:#0d1131;--accent:#9aa7ff;--accent2:#7f8dff;--accent-ink:#070a24;--glow:rgba(127,141,255,.35);--tint:rgba(127,141,255,.1);--ok:#74e6a6;--warn:#ffc65c;--err:#ff9595;--focus:#9aa7ff}
[data-theme="forest"][data-mode="light"]{--bg1:#e3f6e6;--bg2:#eef6df;--bg3:#e0f2ec;--accent:#1b6430;--accent2:#237a3b;--accent-ink:#ffffff;--glow:rgba(34,197,94,.33);--tint:rgba(34,197,94,.12);--ok:#0b6c35;--warn:#7a4800;--err:#a60e1f;--focus:#1b6430}
[data-theme="forest"][data-mode="dark"]{--bg1:#03130a;--bg2:#0a1f11;--bg3:#0e1c10;--accent:#86e8a0;--accent2:#5fd47f;--accent-ink:#04170a;--glow:rgba(95,212,127,.33);--tint:rgba(95,212,127,.1);--ok:#7cf0a8;--warn:#ffd067;--err:#ff9c9c;--focus:#86e8a0}
[data-theme="blossom"][data-mode="light"]{--bg1:#ffe3ee;--bg2:#ffe9f5;--bg3:#f9e6ff;--accent:#a50f49;--accent2:#bb1a5a;--accent-ink:#ffffff;--glow:rgba(244,63,125,.34);--tint:rgba(244,63,125,.12);--ok:#0a6a3a;--warn:#7b4700;--err:#a30d1c;--focus:#a50f49}
[data-theme="blossom"][data-mode="dark"]{--bg1:#2b0a19;--bg2:#3a0f27;--bg3:#290a2b;--accent:#ff93bd;--accent2:#ff72a6;--accent-ink:#2a0514;--glow:rgba(255,114,166,.36);--tint:rgba(255,114,166,.1);--ok:#72e8a6;--warn:#ffd166;--err:#ffa0a0;--focus:#ffb8d4}
[data-theme="graphite"][data-mode="light"]{--bg1:#eceef1;--bg2:#e3e6ea;--bg3:#f2f3f5;--accent:#3b4655;--accent2:#4a5668;--accent-ink:#ffffff;--glow:rgba(100,116,139,.32);--tint:rgba(100,116,139,.1);--ok:#0b6a3a;--warn:#7a4800;--err:#a60e1f;--focus:#2d3746}
[data-theme="graphite"][data-mode="dark"]{--bg1:#0b0d11;--bg2:#14171d;--bg3:#101318;--accent:#c6cdd9;--accent2:#aeb7c6;--accent-ink:#0a0d12;--glow:rgba(174,183,198,.28);--tint:rgba(174,183,198,.08);--ok:#7cf0a8;--warn:#ffd067;--err:#ff9c9c;--focus:#dde3ec}
*,*::before,*::after{box-sizing:border-box}
html{-webkit-text-size-adjust:100%;text-size-adjust:100%}
body{margin:0;min-height:100dvh;color:var(--text);font:16px/1.55 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Tahoma,"Noto Sans Arabic","Noto Sans",Arial,sans-serif;background:linear-gradient(135deg,var(--bg1),var(--bg2) 55%,var(--bg3));background-attachment:fixed;overflow-x:hidden;padding-block-end:calc(92px + env(safe-area-inset-bottom,0px))}
h1,h2,h3,p{margin:0}
h1{font-size:clamp(1.5rem,5vw,2rem);line-height:1.25}
h2{font-size:1.25rem;line-height:1.3}
h3{font-size:1.05rem;line-height:1.35}
a{color:var(--accent);text-underline-offset:3px}
[hidden]{display:none!important}
:focus-visible{outline:3px solid var(--focus);outline-offset:3px;border-radius:8px}
.sr{position:absolute;inline-size:1px;block-size:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
.skip{position:fixed;inset-block-start:8px;inset-inline-start:8px;z-index:100;padding:12px 18px;border-radius:var(--r-sm);background:var(--surface-solid);color:var(--text);transform:translateY(-200%)}
.skip:focus{transform:none}
.blobs{position:fixed;inset:0;overflow:hidden;pointer-events:none;z-index:0}
.blob{position:absolute;inline-size:min(60vw,420px);block-size:min(60vw,420px);border-radius:50%;background:radial-gradient(circle at 30% 30%,var(--glow),transparent 70%);opacity:.75;will-change:transform;animation:drift 26s var(--ease-in-out) infinite alternate}
.blob:nth-child(1){inset-block-start:-8%;inset-inline-start:-6%}
.blob:nth-child(2){inset-block-start:12%;inset-inline-end:-10%;animation-duration:32s;animation-delay:-6s}
.blob:nth-child(3){inset-block-end:-10%;inset-inline-start:18%;animation-duration:29s;animation-delay:-11s}
.blob:nth-child(4){inset-block-end:8%;inset-inline-end:6%;inline-size:min(40vw,280px);block-size:min(40vw,280px);animation-duration:35s;animation-delay:-3s}
.blob:nth-child(5){inset-block-start:42%;inset-inline-start:40%;inline-size:min(34vw,240px);block-size:min(34vw,240px);animation-duration:38s;animation-delay:-15s;opacity:.5}
@keyframes drift{from{transform:translate3d(0,0,0) scale(1)}to{transform:translate3d(6vw,4vh,0) scale(1.18)}}
html[data-paused="1"] .blob{animation-play-state:paused}
.glass{position:relative;background:linear-gradient(135deg,var(--tint),transparent 62%),var(--glass);-webkit-backdrop-filter:blur(24px) saturate(1.8);backdrop-filter:blur(24px) saturate(1.8);border:1px solid var(--glass-border);border-radius:var(--r);box-shadow:var(--shadow),inset 0 1px 0 var(--hl)}
@supports not ((backdrop-filter:blur(1px)) or (-webkit-backdrop-filter:blur(1px))){.glass,.infopop,dialog{background:var(--surface-solid)}}
.app{position:relative;z-index:1;inline-size:min(1120px,100%);margin-inline:auto;padding:16px;padding-inline:max(16px,env(safe-area-inset-left,0px),env(safe-area-inset-right,0px));display:flex;flex-direction:column;gap:16px}
.toolbar{display:flex;flex-wrap:wrap;align-items:center;gap:10px;padding:10px 14px;border-radius:var(--r)}
.brand{display:flex;align-items:center;gap:10px;margin-inline-end:auto;font-weight:700;letter-spacing:.2px}
.logo{inline-size:40px;block-size:40px;border-radius:14px;display:grid;place-items:center;background:linear-gradient(135deg,var(--accent2),var(--accent));color:var(--accent-ink);font-weight:800;box-shadow:0 0 18px var(--glow)}
.ver{font-size:.78rem;color:var(--muted);font-weight:600}
.tools{display:flex;flex-wrap:wrap;align-items:center;gap:8px}
.btn,.iconbtn,select,input,textarea{font:inherit;color:var(--text)}
.btn{min-block-size:var(--tap);padding:10px 22px;border-radius:var(--r-sm);border:1px solid var(--field-border);background:var(--field);cursor:pointer;display:inline-flex;align-items:center;justify-content:center;gap:8px;font-weight:600;text-decoration:none;transition:background-color var(--dur-base) var(--ease-out),border-color var(--dur-base) var(--ease-out),box-shadow var(--dur-base) var(--ease-out),transform var(--dur-fast) var(--ease-out),opacity var(--dur-base) var(--ease-out)}
.btn:hover{box-shadow:0 0 0 3px var(--glow)}
.btn:active{transform:scale(.97)}
.btn.primary{background:linear-gradient(135deg,var(--accent2),var(--accent));color:var(--accent-ink);border-color:transparent;box-shadow:0 6px 18px var(--glow),inset 0 1px 0 var(--hl)}
.btn.danger{border-color:var(--err);color:var(--err)}
.btn.sm{min-block-size:44px;padding:8px 16px}
.btn:disabled,.iconbtn:disabled,select:disabled,input:disabled{opacity:.55;cursor:not-allowed;box-shadow:none;transform:none}
.iconbtn{inline-size:44px;block-size:44px;border-radius:50%;border:1px solid var(--field-border);background:var(--field);display:inline-grid;place-items:center;cursor:pointer;padding:0;transition:background-color var(--dur-base) var(--ease-out),box-shadow var(--dur-base) var(--ease-out),transform var(--dur-fast) var(--ease-out)}
.iconbtn:hover{box-shadow:0 0 0 3px var(--glow)}
.iconbtn:active{transform:scale(.94)}
.iconbtn svg{inline-size:20px;block-size:20px;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
.lang-btn{inline-size:auto;border-radius:var(--r-sm);padding-inline:14px;font-weight:700}
select,input[type=text],input[type=password],input[type=number],input[type=date],input[type=search],textarea{inline-size:100%;min-block-size:var(--tap);padding:10px 16px;border-radius:var(--r-sm);border:1px solid var(--field-border);background:var(--field);transition:border-color var(--dur-base) var(--ease-out),box-shadow var(--dur-base) var(--ease-out)}
.toolbar select{inline-size:auto;min-inline-size:120px;padding-inline-end:12px}
textarea{resize:vertical;min-block-size:96px}
input::placeholder,textarea::placeholder{color:var(--muted);opacity:1}
[aria-invalid="true"]{border-color:var(--err)!important}
label{font-weight:600;font-size:.92rem}
.field{display:flex;flex-direction:column;gap:6px}
.field .help,.help{font-size:.84rem;color:var(--muted)}
.field .ferr{font-size:.84rem;color:var(--err);font-weight:600}
.nav{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:6px;padding:6px;border-radius:var(--r)}
.nav button{min-block-size:var(--tap);border:1px solid transparent;border-radius:var(--r-sm);background:transparent;color:var(--text);font-weight:600;cursor:pointer;padding:8px 6px;transition:background-color var(--dur-base) var(--ease-out),color var(--dur-base) var(--ease-out),box-shadow var(--dur-base) var(--ease-out)}
.nav button:hover{background:var(--tint)}
.nav button[aria-current="page"]{background:var(--field);color:var(--accent);border-color:var(--accent);box-shadow:0 0 14px var(--glow)}
.view{display:flex;flex-direction:column;gap:16px;animation:rise var(--dur-slow) var(--ease-out) both}
@keyframes rise{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}
.card{padding:20px;display:flex;flex-direction:column;gap:14px}
.grid{display:grid;gap:16px;grid-template-columns:repeat(auto-fit,minmax(min(100%,240px),1fr))}
.head{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between}
.kpi{display:flex;flex-direction:column;gap:6px}
.kpi .v{font-size:1.9rem;font-weight:800;line-height:1.1}
.kpi .l{color:var(--muted);font-size:.9rem;font-weight:600}
.badge{display:inline-flex;align-items:center;gap:6px;padding:3px 12px;border-radius:var(--pill);border:1px solid currentColor;font-size:.82rem;font-weight:700;background:var(--field)}
.badge::before{content:"";inline-size:8px;block-size:8px;border-radius:50%;background:currentColor}
.s-active,.s-ok{color:var(--ok)}.s-pending,.s-warn{color:var(--warn)}.s-disabled{color:var(--muted)}.s-expired,.s-err{color:var(--err)}
.bar{display:flex;block-size:14px;border-radius:var(--pill);overflow:hidden;background:var(--track);border:1px solid var(--field-border)}
.bar i{display:block;block-size:100%;flex:var(--w,0) 0 0;min-inline-size:0}
.bar .b-active{background:var(--ok)}.bar .b-pending{background:var(--warn)}.bar .b-disabled{background:var(--muted)}.bar .b-expired{background:var(--err)}
.legend{display:flex;flex-wrap:wrap;gap:8px 16px;font-size:.88rem}
.rows{display:flex;flex-direction:column;gap:10px}
.row{display:flex;flex-wrap:wrap;gap:6px 14px;align-items:center;justify-content:space-between;padding:10px 0;border-block-end:1px solid var(--track)}
.row:last-child{border-block-end:0}
.row .k{color:var(--muted);font-weight:600}
.recs{display:grid;gap:14px;grid-template-columns:repeat(auto-fill,minmax(min(100%,320px),1fr))}
.rec{padding:18px;display:flex;flex-direction:column;gap:10px;min-inline-size:0}
.rec h3{overflow-wrap:anywhere}
.rec .meta{display:grid;grid-template-columns:auto 1fr;gap:4px 12px;font-size:.9rem}
.rec .meta dt{color:var(--muted);font-weight:600}.rec .meta dd{margin:0;overflow-wrap:anywhere}
.rec .notes{font-size:.9rem;color:var(--muted);white-space:pre-wrap;overflow-wrap:anywhere;display:-webkit-box;-webkit-line-clamp:3;-webkit-box-orient:vertical;overflow:hidden}
.acts{display:flex;gap:8px;flex-wrap:wrap;margin-block-start:auto}
.filters{display:grid;gap:10px;grid-template-columns:minmax(0,2fr) minmax(0,1fr) auto}
.pager{display:flex;align-items:center;justify-content:center;gap:12px;flex-wrap:wrap}
.banner{padding:12px 16px;border-radius:var(--r-sm);border:1px solid currentColor;background:var(--field);font-weight:600}
.banner.ok{color:var(--ok)}.banner.warn{color:var(--warn)}.banner.err{color:var(--err)}
.empty{text-align:center;padding:36px 16px;display:flex;flex-direction:column;gap:10px;align-items:center}
.skeleton{position:relative;overflow:hidden;border-radius:var(--r-md);background:var(--track);min-block-size:90px}
.skeleton::after{content:"";position:absolute;inset:0;background:linear-gradient(90deg,transparent,var(--hl),transparent);opacity:.5;transform:translateX(-100%);animation:shimmer 1.4s var(--ease-in-out) infinite}
[dir="rtl"] .skeleton::after{animation-direction:reverse}
@keyframes shimmer{to{transform:translateX(100%)}}
.spinner{inline-size:18px;block-size:18px;border-radius:50%;border:3px solid currentColor;border-inline-end-color:transparent;animation:spin .8s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
.switch{display:flex;align-items:center;gap:12px;min-block-size:var(--tap);cursor:pointer}
.switch input{appearance:none;-webkit-appearance:none;inline-size:54px;block-size:32px;min-block-size:0;padding:0;border-radius:var(--pill);border:1px solid var(--field-border);background:var(--track);position:relative;flex:none;cursor:pointer;transition:background-color var(--dur-base) var(--ease-out)}
.switch input::after{content:"";position:absolute;inset-block-start:3px;inset-inline-start:3px;inline-size:24px;block-size:24px;border-radius:50%;background:var(--text);transition:transform var(--dur-base) var(--ease-spring)}
.switch input:checked{background:var(--accent)}
.switch input:checked::after{transform:translateX(22px);background:var(--accent-ink)}
[dir="rtl"] .switch input:checked::after{transform:translateX(-22px)}
.login{inline-size:min(440px,100%);margin:6vh auto 0;padding:28px;display:flex;flex-direction:column;gap:18px}
.audit{display:flex;flex-direction:column}
.audit .row .a{font-weight:700}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.85rem;overflow-wrap:anywhere}
dialog{color:var(--text);background:var(--surface-solid);border:1px solid var(--glass-border);border-radius:var(--r);padding:0;inline-size:min(520px,calc(100vw - 24px));max-block-size:calc(100dvh - 24px);box-shadow:var(--shadow)}
dialog::backdrop{background:rgba(5,8,20,.45)}
dialog[open]{animation:sheet var(--dur-sheet) var(--ease-spring) both}
@keyframes sheet{from{opacity:0;transform:translateY(24px) scale(.96)}to{opacity:1;transform:none}}
dialog form,.dlg{padding:22px;display:flex;flex-direction:column;gap:14px}
.dlg-acts{display:flex;gap:10px;justify-content:flex-end;flex-wrap:wrap}
.toasts{position:fixed;inset-inline:12px;inset-block-start:calc(12px + env(safe-area-inset-top,0px));z-index:60;display:flex;flex-direction:column;align-items:center;gap:8px;pointer-events:none}
.toast{pointer-events:auto;max-inline-size:min(520px,100%);padding:12px 18px;border-radius:var(--r-sm);background:var(--surface-solid);border:1px solid currentColor;font-weight:600;box-shadow:var(--shadow);animation:rise var(--dur-base) var(--ease-out) both}
.toast.ok{color:var(--ok)}.toast.err{color:var(--err)}.toast.warn{color:var(--warn)}
.toast span{color:var(--text)}
.wm{position:fixed;inset-inline:0;inset-block-end:calc(14px + env(safe-area-inset-bottom,0px));margin-inline:auto;inline-size:max-content;max-inline-size:calc(100vw - 140px);white-space:nowrap;z-index:40;padding:8px 18px;border-radius:var(--pill);background:var(--surface-solid);border:1px solid var(--glass-border);color:var(--text);font-size:.85rem;font-weight:700;letter-spacing:.3px;text-align:center;direction:ltr;box-shadow:var(--shadow)}
.infobtn{position:fixed;inset-inline-end:max(14px,env(safe-area-inset-right,0px));inset-block-end:calc(10px + env(safe-area-inset-bottom,0px));z-index:50;inline-size:48px;block-size:48px;background:var(--surface-solid);font-weight:800;font-size:1.2rem;box-shadow:var(--shadow),0 0 14px var(--glow)}
.infopop{position:fixed;inset-inline-end:max(14px,env(safe-area-inset-right,0px));inset-block-end:calc(70px + env(safe-area-inset-bottom,0px));z-index:55;inline-size:min(340px,calc(100vw - 28px));max-block-size:calc(100dvh - 100px);overflow:auto;padding:20px;border-radius:var(--r);background:var(--surface-solid);border:1px solid var(--glass-border);box-shadow:var(--shadow),0 0 24px var(--glow);display:flex;flex-direction:column;gap:12px;transform-origin:bottom right;animation:pop var(--dur-base) var(--ease-spring) both}
[dir="rtl"] .infopop{transform-origin:bottom left}
@keyframes pop{from{opacity:0;transform:scale(.9) translateY(8px)}to{opacity:1;transform:none}}
.infopop .ln{display:flex;align-items:center;gap:10px;min-block-size:44px;font-weight:600}
.tg svg{inline-size:20px;block-size:20px;fill:currentColor;flex:none}
.sep{border:0;border-block-start:1px solid var(--track);margin:0}
[dir="rtl"] .flip{transform:scaleX(-1)}
@media (max-width:560px){.filters{grid-template-columns:1fr}.toolbar{padding:10px}.nav button{font-size:.88rem}.card{padding:16px}.login{padding:20px}.tools .lbl{display:none}}
@media (prefers-reduced-motion:reduce){.blob,.view,.skeleton::after,.spinner,dialog[open],.infopop,.toast{animation:none!important}.btn,.iconbtn,.nav button,.switch input,.switch input::after{transition:none!important}.skeleton::after{display:none}.spinner{border-inline-end-color:currentColor}}
[data-mode="light"] .i-sun{display:none}[data-mode="dark"] .i-moon{display:none}
.pwrow{display:flex;gap:8px;align-items:center}.pwrow input{flex:1;min-inline-size:0}
.stack{display:flex;flex-direction:column;gap:14px}
@media (max-width:420px){.wm{font-size:.76rem;padding:8px 12px;letter-spacing:0}.nav button{font-size:.8rem;padding-inline:2px;overflow-wrap:anywhere}}
.logo-img{display:block;object-fit:contain;border-radius:14px;background:transparent}
.brand .logo-img{inline-size:40px;block-size:40px;box-shadow:0 0 18px var(--glow)}
.login .logo-img{inline-size:88px;block-size:88px;margin-inline:auto;box-shadow:0 0 28px var(--glow)}
.uhead .logo-img{inline-size:52px;block-size:52px;box-shadow:0 0 20px var(--glow)}
.nav{grid-template-columns:repeat(6,minmax(0,1fr))}
@media (max-width:860px){.nav{grid-template-columns:repeat(3,minmax(0,1fr))}}
.sub{color:var(--muted);font-size:.92rem;margin-block-start:-6px}
.proto-badges{display:flex;gap:6px;flex-wrap:wrap}
.proto{font-size:.72rem;font-weight:700;padding:2px 8px;border-radius:var(--pill);border:1px solid var(--field-border);background:var(--field)}
.subcard{padding:18px;display:flex;flex-direction:column;gap:12px}
.linkrow{display:flex;gap:8px;align-items:stretch;flex-wrap:wrap}
.linkrow .mono{flex:1;min-inline-size:160px;padding:10px 14px;border-radius:var(--r-sm);background:var(--field);border:1px solid var(--field-border);overflow-wrap:anywhere;direction:ltr;text-align:start}
.fmtlist{display:flex;gap:8px;flex-wrap:wrap}
.qrbox{display:flex;justify-content:center;padding:14px;background:#fff;border-radius:var(--r-md)}
.qrbox canvas{image-rendering:pixelated;max-inline-size:min(72vw,288px);max-block-size:min(72vw,288px)}
.cfglist{display:flex;flex-direction:column;gap:8px;max-block-size:260px;overflow-y:auto;overflow-x:auto}
.cfgrow{display:flex;gap:8px;align-items:center;padding:8px 10px;border-radius:var(--r-sm);background:var(--field);border:1px solid var(--track)}
.cfgrow .mono{flex:1;min-inline-size:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;direction:ltr;text-align:start}
.rtable{display:flex;flex-direction:column;gap:4px;font-size:.9rem}
.rrow{display:grid;grid-template-columns:28px 32px 1fr 56px 78px 70px 60px 66px 104px;gap:8px;align-items:center;padding:6px 4px;border-block-end:1px solid var(--track)}
.rrow.rhead{font-weight:700;color:var(--muted);font-size:.8rem;border-block-end:2px solid var(--field-border)}
.rrow input[type=checkbox]{inline-size:20px;block-size:20px}
.rk{color:var(--muted)}
@media (max-width:620px){.rrow{grid-template-columns:24px 24px 1fr 50px 66px 92px}.rrow span:nth-child(6),.rrow span:nth-child(7),.rrow span:nth-child(8){display:none}.rrow.rhead span:nth-child(6),.rrow.rhead span:nth-child(7),.rrow.rhead span:nth-child(8){display:none}}
.radarform{display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(min(100%,220px),1fr))}
.chiplist{display:flex;flex-wrap:wrap;gap:6px}
.chip{font-size:.8rem;padding:3px 10px;border-radius:var(--pill);border:1px solid var(--field-border);background:var(--field)}
.protorow{display:flex;gap:16px;flex-wrap:wrap}
.protorow label{display:flex;align-items:center;gap:8px;font-weight:600;min-block-size:32px}
.uwrap{inline-size:min(620px,100%);margin-inline:auto;display:flex;flex-direction:column;gap:16px}
.uhead{display:flex;align-items:center;gap:12px;justify-content:center;text-align:center;flex-direction:column}
.usteps{display:flex;flex-direction:column;gap:10px}
.ustep{display:flex;gap:12px;align-items:flex-start}
.ustep .n{inline-size:28px;block-size:28px;border-radius:50%;background:var(--field);border:1px solid var(--field-border);display:grid;place-items:center;font-weight:700;flex:none}
textarea.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;direction:ltr;text-align:start}
.chipcb{display:inline-flex;align-items:center;gap:6px}
.center{text-align:center}
.toolbar-end{justify-content:flex-end}
.colacts{flex-direction:column;align-items:stretch}
</style>
</head>
<body>
<a class="skip" href="#main" data-i18n="skip">Skip to main content</a>
<div class="blobs" aria-hidden="true"><div class="blob"></div><div class="blob"></div><div class="blob"></div><div class="blob"></div><div class="blob"></div></div>
<div class="app">
<header class="toolbar glass">
<div class="brand"><img class="logo-img" src="${LOGO_SRC}" alt="GOONIX VPN" width="40" height="40"><span><span data-i18n="appName">GOONIX VPN</span> <span class="ver" data-i18n="version">V 1.0.0</span></span></div>
<div class="tools" role="group" data-i18n-aria="toolbarLabel" aria-label="Toolbar">
<button id="modeBtn" class="iconbtn" type="button"><svg class="i-sun" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg><svg class="i-moon" viewBox="0 0 24 24" aria-hidden="true"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg></button>
<button id="langBtn" class="iconbtn lang-btn" type="button"><span>FA/EN</span></button>
<label class="sr" for="themeSel" data-i18n="themeLabel">Accent theme</label>
<select id="themeSel"></select>
<button id="logoutBtn" class="btn sm" type="button" hidden data-i18n="logout">Sign out</button>
</div>
</header>
<nav id="nav" class="nav glass" hidden data-i18n-aria="navLabel" aria-label="Main navigation">
<button type="button" data-view="dashboard" data-i18n="navDashboard">Dashboard</button>
<button type="button" data-view="profiles" data-i18n="navProfiles">Profiles</button>
<button type="button" data-view="network" data-i18n="navNetwork">Network</button>
<button type="button" data-view="radar" data-i18n="navRadar">Radar</button>
<button type="button" data-view="settings" data-i18n="navSettings">Settings</button>
<button type="button" data-view="audit" data-i18n="navActivity">Activity</button>
</nav>
<main id="main" tabindex="-1">
<section id="loginView" class="login glass" aria-labelledby="loginH">
<img class="logo-img" src="${LOGO_SRC}" alt="GOONIX VPN" width="88" height="88">
<h1 id="loginH" data-i18n="loginTitle">Sign in</h1>
<p class="help" data-i18n="loginSub">Sign in to manage profiles and settings.</p>
<form id="loginForm" class="stack" novalidate>
<div class="field"><label for="pw" data-i18n="password">Administrator password</label>
<div class="pwrow"><input id="pw" type="password" autocomplete="current-password" maxlength="256" dir="ltr" required>
<button id="showPw" class="iconbtn" type="button"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg></button></div></div>
<div id="loginErr" class="banner err" role="alert" hidden></div>
<button id="loginBtn" class="btn primary" type="submit" data-i18n="signIn">Sign in</button>
</form>
<p class="help" data-i18n="loginNote"></p>
</section>
<div id="appView" hidden><div id="view"></div></div>
</main>
</div>
<div class="toasts" id="toasts" role="region" aria-live="polite"></div>
<dialog id="profDlg" aria-labelledby="profDlgTitle">
<form id="profForm" novalidate>
<h2 id="profDlgTitle"></h2>
<div class="field"><label for="pfName" data-i18n="fName">Name</label><input id="pfName" type="text" maxlength="48" autocomplete="off" aria-describedby="pfNameErr"><span id="pfNameErr" class="ferr" role="alert" hidden></span></div>
<div class="protorow"><label><input id="pfVless" type="checkbox"><span data-i18n="fVless">VLESS</span></label><label><input id="pfTrojan" type="checkbox"><span data-i18n="fTrojan">Trojan</span></label><label><input id="pfEnabled" type="checkbox"><span data-i18n="fEnabled">Enabled</span></label></div>
<div class="field"><label for="pfExpiry" data-i18n="fExpiry">Expiry</label><input id="pfExpiry" type="date" min="2000-01-01" max="2100-12-31" dir="ltr" aria-describedby="pfExpiryErr"><span id="pfExpiryErr" class="ferr" role="alert" hidden></span></div>
<div class="field"><label for="pfQuota" data-i18n="fQuota">Quota GB</label><input id="pfQuota" type="number" min="0" step="0.1" inputmode="decimal" dir="ltr" aria-describedby="pfQuotaErr"><span id="pfQuotaErr" class="ferr" role="alert" hidden></span></div>
<div class="protorow"><label><input id="pfCleanIps" type="checkbox"><span data-i18n="fCleanIps">Use Clean IPs</span></label><label><input id="pfNat64" type="checkbox"><span data-i18n="fNat64">NAT64</span></label></div>
<div class="field"><label for="pfOwnIps" data-i18n="fProfileIps">This profile's Clean IPs</label><textarea id="pfOwnIps" rows="2" class="mono" dir="ltr" spellcheck="false" aria-describedby="pfOwnIpsErr"></textarea><span id="pfOwnIpsErr" class="ferr" role="alert" hidden></span></div>
<div class="field"><label for="pfNotes" data-i18n="fNotes">Notes</label><textarea id="pfNotes" rows="2" maxlength="200" aria-describedby="pfNotesErr"></textarea><span id="pfNotesErr" class="ferr" role="alert" hidden></span></div>
<div id="profFormErr" class="banner err" role="alert" hidden></div>
<div class="dlg-acts"><button id="profCancel" class="btn" type="button" data-i18n="cancel">Cancel</button><button id="profSave" class="btn primary" type="submit" data-i18n="save">Save</button></div>
</form>
</dialog>
<dialog id="subDlg" aria-labelledby="subDlgTitle">
<div class="dlg"><div class="head"><h2 id="subDlgTitle"></h2><button id="subClose" class="iconbtn" type="button" data-i18n-aria="close" aria-label="Close"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg></button></div><div id="subBody"></div></div>
</dialog>
<dialog id="rotDlg" aria-labelledby="rotTitle">
<div class="dlg"><h2 id="rotTitle" data-i18n="rotTitle">Rotate credentials</h2><p data-i18n="rotBody"></p>
<div class="acts colacts">
<button id="rotToken" class="btn" type="button" data-i18n="rotToken">Subscription link only</button>
<button id="rotUuid" class="btn" type="button" data-i18n="rotUuid">UUID only</button>
<button id="rotTrojan" class="btn" type="button" data-i18n="rotTrojan">Trojan password only</button>
<button id="rotAll" class="btn danger" type="button" data-i18n="rotAll">Everything</button>
</div>
<div class="dlg-acts"><button id="rotCancel" class="btn" type="button" data-i18n="cancel">Cancel</button></div></div>
</dialog>
<dialog id="cfDlg" aria-labelledby="cfTitle">
<div class="dlg"><h2 id="cfTitle"></h2><p id="cfBody"></p>
<div class="dlg-acts"><button id="cfCancel" class="btn" type="button" data-i18n="cancel">Cancel</button><button id="cfOk" class="btn danger" type="button"></button></div></div>
</dialog>
<div class="wm" id="wm">Developed by Saman</div>
<button id="infoBtn" class="iconbtn infobtn" type="button" aria-haspopup="dialog" aria-expanded="false" aria-controls="infoPop" data-i18n-aria="infoBtn" aria-label="About this app">ⓘ</button>
<div id="infoPop" class="infopop" role="dialog" aria-labelledby="infoTitle" hidden>
<div class="head"><h2 id="infoTitle" data-i18n="infoTitle">About GOONIX VPN</h2><button id="infoClose" class="iconbtn" type="button" data-i18n-aria="close" aria-label="Close"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg></button></div>
<p><strong>GOONIX VPN</strong></p>
<p data-i18n="infoDesc"></p>
<p>Developed by Saman</p>
<p><span data-i18n="versionLabel">Version</span>: <bdi>V 1.0.0</bdi></p>
</div>
<script nonce="__NONCE__">
(function(){'use strict';
var LOGO_DATA_URI=${LOGO_JSON};
var FP_VALUES=['chrome','firefox','safari','ios','android','edge','randomized'];
var I18N={
fa:{
appName:'GOONIX VPN',version:'V 1.0.0',watermark:'Developed by Saman',skip:'پرش به محتوای اصلی',
modeToDark:'تغییر به حالت تیره',modeToLight:'تغییر به حالت روشن',langAria:'تغییر زبان (فارسی / انگلیسی)',themeLabel:'پوسته رنگی',
theme_aurora:'شفق',theme_sunset:'غروب',theme_ocean:'اقیانوس',theme_neon:'نئون',theme_midnight:'نیمه‌شب',theme_forest:'جنگل',theme_blossom:'شکوفه',theme_graphite:'گرافیت',
infoBtn:'اطلاعات برنامه',infoTitle:'درباره GOONIX VPN',close:'بستن',developedBy:'Developed by Saman',versionLabel:'نسخه',
infoDesc:'پنل مدیریت و اشتراک‌گذاری خصوصی برای VLESS و Trojan روی WebSocket.',
loading:'در حال بارگذاری…',retry:'تلاش دوباره',copy:'کپی',copied:'کپی شد.',copyLink:'کپی لینک',qrCode:'کد QR',auto:'AUTO',save:'ذخیره',saving:'در حال ذخیره…',cancel:'انصراف',none:'—',refresh:'تازه‌سازی',
loginTitle:'ورود به پنل مدیریت',loginSub:'اگر اولین بار است، رمز مدیر را همین‌جا بسازید؛ در دفعات بعد با همان رمز وارد شوید.',password:'گذرواژه مدیر',showPw:'نمایش گذرواژه',hidePw:'پنهان کردن گذرواژه',signIn:'ورود',signingIn:'در حال ورود…',loginNote:'در اولین ورود، یک رمز دلخواه حداقل ۱۲ نویسه‌ای بسازید. این رمز برای ورودهای بعدی شماست.',adminPwTitle:'تغییر رمز ورود پنل',adminPwHelp:'رمز جدید باید حداقل ۱۲ نویسه داشته باشد.',adminPwCurrent:'رمز فعلی',adminPwNew:'رمز جدید',adminPwConfirm:'تکرار رمز جدید',adminPwSave:'ذخیره رمز جدید',adminPwShort:'رمز جدید باید حداقل ۱۲ نویسه باشد.',adminPwMismatch:'رمزهای جدید یکسان نیستند.',adminPwChanged:'رمز ورود پنل تغییر کرد.',
navLabel:'ناوبری اصلی',navDashboard:'داشبورد',navProfiles:'پروفایل‌ها و اشتراک‌ها',navNetwork:'شبکه (Clean IP و NAT64)',navRadar:'رادار',navSettings:'تنظیمات',navActivity:'فعالیت‌ها',logout:'خروج',
subDashboard:'وضعیت زندهٔ پنل و داده‌های اندازه‌گیری‌شده',subProfiles:'ساخت پروفایل، لینک اشتراک و QR',subNetwork:'فهرست Clean IP، پورت‌ها، NAT64 و مسیرها',subRadar:'اندازه‌گیری تأخیر نقاط پایانی در مرورگر',subSettings:'کلید قطع، سیاست مقصد و پشتیبان تنظیمات',subActivity:'گزارش رویدادهای مدیریتی',
okPanel:'پنل فعال است',degradedPanel:'پنل مشکل دارد',
st_active:'فعال',st_disabled:'غیرفعال',st_expired:'منقضی',st_quota:'سهمیه تمام شده',st_no_protocol:'بدون پروتکل',
kProfiles:'پروفایل‌ها',kActive:'فعال',kInactive:'غیرفعال / منقضی / سهمیه',kTraffic:'ترافیک اندازه‌گیری‌شده',kKill:'کلید قطع',killOn:'فعال — اتصال‌های جدید رد می‌شوند',killOff:'خاموش',panelHealth:'سلامت پنل',dbHealth:'پایگاه داده (D1)',kvHealth:'KV',healthy:'سالم',degraded:'مشکل دارد',latency:'تأخیر',ms:'میلی‌ثانیه',
endpoints:'مسیرهای WebSocket',cleanCount:'تعداد Clean IP',nat64Count:'پیشوندهای NAT64',recentActivity:'فعالیت‌های اخیر',noActivity:'هنوز فعالیتی ثبت نشده است.',
measuredNote:'ترافیک فقط بایت‌های واقعاً عبوری است و هنگام بسته شدن هر اتصال ثبت می‌شود؛ نشست‌های باز هنوز شمرده نشده‌اند. سلامت پنل به معنی سلامت مسیر پروکسی در شبکهٔ شما نیست؛ با یک کلاینت واقعی آزمایش کنید.',
addProfile:'افزودن پروفایل',searchPh:'جستجو در نام…',fName:'نام پروفایل',fExpiry:'تاریخ انقضا (آخر آن روز، UTC)',fQuota:'سهمیه به گیگابایت (۰ = نامحدود)',fProtocols:'پروتکل‌ها',fVless:'VLESS روی WebSocket',fTrojan:'Trojan روی WebSocket',fEnabled:'فعال',fCleanIps:'استفاده از Clean IP',fNat64:'افزودن گونه‌های NAT64',fNotes:'یادداشت',fProfileIps:'Clean IP اختصاصی این پروفایل (اختیاری، هر خط IP#نام)',
usage:'مصرف',created:'ایجاد',prev:'قبلی',next:'بعدی',pageOf:'صفحه {p} از {n}',unlimited:'نامحدود',never:'بدون انقضا',noProfiles:'پروفایلی وجود ندارد.',noProfilesHint:'با «افزودن پروفایل» اولین کاربر را بسازید.',edit:'ویرایش',del:'حذف',subscription:'اشتراک',configs:'کانفیگ‌ها',rotate:'چرخش اعتبارنامه',resetUsage:'صفر کردن مصرف',enable:'فعال‌سازی',disable:'غیرفعال‌سازی',
newProfile:'پروفایل جدید',editProfile:'ویرایش پروفایل',
delTitle:'حذف این پروفایل؟',delBody:'پروفایل و لینک‌های اشتراک آن برای همیشه حذف می‌شوند و اتصال‌های جدید رد می‌شوند.',
rotTitle:'چرخش اعتبارنامه',rotBody:'چه چیزی تغییر کند؟ مقدار قبلی بلافاصله از کار می‌افتد و کاربران باید اشتراک را به‌روز کنند.',rotToken:'فقط لینک اشتراک',rotUuid:'فقط UUID (VLESS)',rotTrojan:'فقط گذرواژهٔ Trojan',rotAll:'همه',rotDone:'اعتبارنامه تغییر کرد.',
resetBody:'مصرف ثبت‌شدهٔ این پروفایل صفر شود؟',
subTitle:'اشتراک خصوصی',autoLink:'لینک AUTO (قابل تازه‌سازی)',infoPage:'صفحهٔ اطلاعات مرورگر',openPage:'باز کردن',otherFormats:'قالب‌های دیگر',fmtBase64:'Base64',fmtPlain:'متن ساده',fmtClash:'Clash / Mihomo',qrTitle:'کد QR اشتراک',qrHelp:'این QR دقیقاً لینک AUTO را رمز می‌کند. برای کلاینت‌ها اسکن کنید.',qrFail:'ساخت QR ممکن نشد.',tokenLost:'لینک قابل نمایش نیست (کلید Session تغییر کرده). یک بار «چرخش لینک اشتراک» را بزنید.',
cfgTitle:'کانفیگ‌های مستقیم',cfgCount:'{n} کانفیگ',copyAll:'کپی همه',
netTitle:'شبکه',cleanIps:'فهرست Clean IP سراسری',cleanIpsHelp:'هر خط: IP یا IP#نام. فقط IPv4/IPv6؛ نحو بررسی می‌شود اما در دسترس بودن آزمایش نمی‌شود.',ports:'پورت‌های TLS در اشتراک',
nat64Title:'پیشوندهای NAT64',nat64Help:'هر خط یک پیشوند مثل 64:ff9b::/96 (طول‌های ۳۲، ۴۰، ۴۸، ۵۶، ۶۴ یا ۹۶، مطابق RFC 6052). برای هر Clean IP نسخهٔ IPv6 نگاشت‌شده به اشتراک افزوده می‌شود و Worker هنگام شکست اتصال مستقیم از آن استفاده می‌کند.',
nat64Preview:'پیش‌نمایش نگاشت',previewIpv4:'IPv4 آزمایشی',previewPrefix:'پیشوند',previewRun:'محاسبه',previewResult:'نتیجه',
publicHost:'نام میزبان عمومی (اختیاری)',publicHostHelp:'اگر خالی باشد از میزبان درخواست استفاده می‌شود.',vlessPath:'مسیر VLESS',trojanPath:'مسیر Trojan',fp:'اثر انگشت TLS کلاینت',saved:'ذخیره شد.',
radarPrecision:'دقت اسکن',radarPrecisionHelp:'تعداد نمونه، مهلت و هم‌زمانی هر سطح: سریع ۲ نمونه / ۱۵۰۰ میلی‌ثانیه، متعادل ۳ / ۲۰۰۰، عمیق ۴ / ۲۸۰۰.',prec_fast:'سریع',prec_balanced:'متعادل',prec_deep:'عمیق',radarBudget:'حداکثر {n} نشانی برای {p} پورت اسکن می‌شود (سقف ۶۰۰ تقسیم بر تعداد پورت‌ها، مانند مرجع).',connTitle:'لایهٔ اتصال',connDesc:'رفتار اتصال (رلهٔ UDP و DNS، امتیازدهی رادار، تلاش دوبارهٔ نوشتن و بازبینی زندهٔ نشست) از worker(NEXA).txt به‌صورت مستقل بازنویسی شده است.',udpEnabled:'رلهٔ UDP برای VLESS (cmd 2)',udpEnabledHelp:'روشن: پورت ۵۳ از راه DNS-over-HTTPS پاسخ می‌گیرد و پورت‌های مجاز دیگر با سوکت داده‌ای منتقل می‌شوند. خاموش: هر درخواست UDP رد می‌شود.',udpPorts:'پورت‌های مجاز UDP',udpPortsHelp:'با کاما جدا کنید، حداکثر ۱۶ پورت. پورت ۵۳ همیشه از مسیر DoH پاسخ می‌گیرد.',blockQuic:'بستن QUIC (UDP/443)',blockQuicHelp:'UDP روی ۴۴۳ مسدود می‌شود تا کلاینت به TCP+TLS برگردد.',blockedDomains:'دامنه‌های مسدود مقصد',blockedDomainsHelp:'هر خط یک دامنه؛ خود دامنه و همهٔ زیردامنه‌ها رد می‌شوند (حداکثر ۱۰۰).',sessionRecheck:'بازبینی نشست فعال (ثانیه)',sessionRecheckHelp:'هر این چند ثانیه پروفایل و کلید قطع از D1 دوباره خوانده می‌شود و نشست غیرمجاز بسته می‌شود.',upstreamRetries:'تلاش دوباره هنگام خطای نوشتن',upstreamRetriesHelp:'اگر نوشتن روی سوکت خروجی شکست بخورد، همان قطعه یک‌بار روی اتصال تازه تکرار می‌شود (۰ = خاموش).',dohEndpoints:'نشانی‌های DNS-over-HTTPS',dohEndpointsHelp:'هر خط یک نشانی https؛ به ترتیب امتحان می‌شوند (حداکثر ۳).',radarTitle:'رادار',radarDesc:'اندازه‌گیری در مرورگر شما: زمان پاسخ هر IP روی /cdn-cgi/trace. این آزمایش پروکسی سرتاسری نیست و خطاهای TLS و اتصال ردشده را نمی‌تواند از هم جدا کند؛ نتایج فقط راهنما هستند.',
radarSource:'منبع',radarFromList:'فهرست Clean IP سراسری',radarCustom:'IPهای دلخواه اضافه (هر خط یکی)',radarPorts:'پورت‌ها',radarTimeout:'مهلت هر آزمایش',radarSamples:'تعداد نمونه',scan:'شروع اسکن',stopScan:'توقف',scanning:'در حال اسکن {d} از {n}…',scanDone:'اسکن تمام شد.',scanStopped:'اسکن متوقف شد.',nothingToScan:'چیزی برای اسکن نیست.',
colRank:'#',colIp:'IP',colPort:'پورت',colLatency:'تأخیر',colJitter:'نوسان',colLoss:'افت',colScore:'امتیاز',colState:'وضعیت',rs_ok:'بارگذاری شد',rs_answered:'پاسخ/خطا',rs_timeout:'مهلت تمام شد',rs_cancelled:'لغو شد',
applyGlobal:'جایگزینی فهرست سراسری با انتخاب‌شده‌ها',applyAdd:'افزودن انتخاب‌شده‌ها به فهرست',applyProfile:'اعمال بر پروفایل',applyPorts:'پورت‌های انتخاب‌شده هم ذخیره شود',pickProfile:'یک پروفایل انتخاب کنید',selectedCount:'{n} انتخاب',applied:'اعمال شد.',
copyVless:'کپی کانفیگ VLESS',copyTrojan:'کپی کانفیگ Trojan',
setTitle:'تنظیمات',killSwitch:'کلید قطع (Kill switch)',killHelp:'وقتی روشن باشد همهٔ اتصال‌های پروکسی جدید رد می‌شوند. اتصال‌های باز تا بسته شدن ادامه می‌یابند.',blockPrivate:'مسدودسازی مقصدهای داخلی',blockPrivateHelp:'پیش‌فرض روشن. خاموش کردن به کاربران اجازه می‌دهد به شبکه‌های خصوصی و localhost وصل شوند؛ فقط برای آزمایش.',retention:'نگهداری گزارش فعالیت (روز)',
softTitle:'مدل سهمیهٔ نرم',softBody:'سهمیه فقط هنگام باز شدن اتصال بررسی می‌شود و مصرف هنگام بسته شدن اتصال به‌صورت جمعی ثبت می‌شود. اتصال‌های هم‌زمان ممکن است از سهمیه عبور کنند و قطع ناگهانی Worker می‌تواند ثبت نهایی را از بین ببرد.',
expTitle:'برون‌بری و درون‌ریزی',expHelp:'فقط تنظیمات غیرمخفی. پروفایل‌ها، اعتبارنامه‌ها، نشست‌ها و گزارش‌ها شامل نمی‌شوند.',exportBtn:'برون‌بری تنظیمات',importLabel:'JSON تنظیمات',importPh:'JSON را اینجا بچسبانید…',importFile:'انتخاب فایل',importBtn:'درون‌ریزی',importConfirmTitle:'درون‌ریزی تنظیمات؟',importConfirmBody:'تنظیمات فعلی با مقادیر فایل جایگزین می‌شوند.',importConfirm:'درون‌ریزی',
auditTitle:'فعالیت‌ها',colTime:'زمان',loadMore:'بارگذاری بیشتر',noAudit:'گزارشی ثبت نشده است.',
'a.session.login':'ورود به پنل','a.session.logout':'خروج از پنل','a.session.throttled':'تلاش ورود محدود شد','a.profile.create':'ساخت پروفایل','a.profile.update':'ویرایش پروفایل','a.profile.delete':'حذف پروفایل','a.profile.rotate':'چرخش اعتبارنامه','a.profile.reset_usage':'صفر کردن مصرف','a.settings.update':'به‌روزرسانی تنظیمات','a.settings.import':'درون‌ریزی تنظیمات','a.proxy.kill_switch_on':'کلید قطع روشن شد','a.proxy.kill_switch_off':'کلید قطع خاموش شد',
tSaved:'ذخیره شد.',tCreated:'پروفایل ساخته شد.',tDeleted:'حذف شد.',tImported:'تنظیمات درون‌ریزی شد.',tExported:'فایل تنظیمات آماده شد.',tLoggedOut:'خارج شدید.',tExpired:'نشست شما به پایان رسید. دوباره وارد شوید.',tReset:'مصرف صفر شد.',
'e.bad_request':'درخواست نامعتبر است.','e.unauthorized':'ابتدا وارد شوید.','e.login_failed':'ورود ناموفق بود. گذرواژه را بررسی کنید.','e.forbidden':'درخواست رد شد. صفحه را تازه‌سازی کنید.','e.not_found':'مورد یافت نشد.','e.conflict':'این مورد در جای دیگری تغییر کرده است. دوباره باز کنید.','e.validation':'برخی فیلدها نامعتبرند.','e.too_large':'درخواست بیش از حد بزرگ است.','e.unsupported_media':'نوع محتوا پشتیبانی نمی‌شود.','e.rate_limited':'تلاش‌های زیاد. {s} ثانیه دیگر دوباره امتحان کنید.','e.unavailable':'سرویس موقتاً در دسترس نیست.','e.not_configured':'پنل هنوز کامل پیکربندی نشده است (D1، KV و Secretها). یادداشت‌های استقرار را ببینید.','e.method_not_allowed':'روش درخواست مجاز نیست.','e.limit_reached':'به سقف تعداد رسیده‌اید.','e.network':'ارتباط با سرور برقرار نشد.','e.internal':'خطای غیرمنتظره رخ داد.','e.bad_json':'JSON نامعتبر است.','e.file_large':'فایل بیش از حد بزرگ است.',
'v.required':'این فیلد الزامی است.','v.too_long':'بیش از حد طولانی است.','v.invalid':'مقدار نامعتبر است.','v.out_of_range':'مقدار خارج از محدوده است.','v.control_chars':'نویسه‌های غیرمجاز دارد.','v.unknown_field':'فیلد ناشناخته.',
uTitle:'اشتراک شما',uStatus:'وضعیت',uExpires:'انقضا',uUsage:'مصرف اندازه‌گیری‌شده',uUsageNone:'هنوز ترافیکی ثبت نشده است.',uQuota:'سهمیه',uProtocols:'پروتکل‌ها',uSubLink:'لینک اشتراک (AUTO)',uAutoCard:'AUTO — پیشنهادی',uAutoHelp:'لینک پایدار و قابل تازه‌سازی برای بیشتر برنامه‌ها.',uFormats:'قالب‌های دیگر',
uHowTitle:'راهنمای افزودن به برنامه',uHow1:'لینک AUTO را کپی کنید یا QR را اسکن کنید.',uHow2:'در برنامهٔ کلاینت گزینهٔ افزودن اشتراک (Subscription) را بزنید و لینک را بچسبانید.',uHow3:'اشتراک را به‌روز کنید و یکی از کانفیگ‌ها را انتخاب کنید. هر برنامه‌ای که اشتراک VLESS یا Trojan روی WebSocket را بپذیرد کار می‌کند.',uHow4:'اگر برنامه Clash / Mihomo است از قالب Clash استفاده کنید.',
uInactive:'این اشتراک اکنون فعال نیست. با مدیر تماس بگیرید.',uPrivacy:'این صفحه فقط اطلاعات پروفایل شما را نشان می‌دهد. لینک را با کسی به اشتراک نگذارید.',uRadarApply:'پس از اسکن یک IP را انتخاب و کانفیگ را کپی کنید.',uNoCandidates:'مدیر هنوز Clean IP تعریف نکرده؛ IP دلخواه خود را بالا اضافه کنید.'
},
en:{
appName:'GOONIX VPN',version:'V 1.0.0',watermark:'Developed by Saman',skip:'Skip to main content',
modeToDark:'Switch to dark mode',modeToLight:'Switch to light mode',langAria:'Switch language (Persian / English)',themeLabel:'Accent theme',
theme_aurora:'Aurora',theme_sunset:'Sunset',theme_ocean:'Ocean',theme_neon:'Neon',theme_midnight:'Midnight',theme_forest:'Forest',theme_blossom:'Blossom',theme_graphite:'Graphite',
infoBtn:'About this app',infoTitle:'About GOONIX VPN',close:'Close',developedBy:'Developed by Saman',versionLabel:'Version',
infoDesc:'Private management and subscription panel for VLESS and Trojan over WebSocket.',
loading:'Loading…',retry:'Try again',copy:'Copy',copied:'Copied.',copyLink:'COPY LINK',qrCode:'QR CODE',auto:'AUTO',save:'Save',saving:'Saving…',cancel:'Cancel',none:'—',refresh:'Refresh',
loginTitle:'Sign in to the admin panel',loginSub:'On your first visit, create your admin password here. Use it to sign in next time.',password:'Administrator password',showPw:'Show password',hidePw:'Hide password',signIn:'Sign in',signingIn:'Signing in…',loginNote:'On first visit, create your own password (at least 12 characters). Use it for future sign-ins.',adminPwTitle:'Change admin password',adminPwHelp:'Your new password must be at least 12 characters.',adminPwCurrent:'Current password',adminPwNew:'New password',adminPwConfirm:'Confirm new password',adminPwSave:'Save new password',adminPwShort:'The new password must be at least 12 characters.',adminPwMismatch:'The new passwords do not match.',adminPwChanged:'Admin password changed.',
navLabel:'Main navigation',navDashboard:'Dashboard',navProfiles:'Profiles & subscriptions',navNetwork:'Network (Clean IP & NAT64)',navRadar:'Radar',navSettings:'Settings',navActivity:'Activity',logout:'Sign out',
subDashboard:'Live panel status and measured data',subProfiles:'Create profiles, subscription links and QR codes',subNetwork:'Clean IP list, ports, NAT64 and paths',subRadar:'Browser-side endpoint latency measurements',subSettings:'Kill switch, destination policy and settings backup',subActivity:'Administrative event log',
okPanel:'Panel operational',degradedPanel:'Panel degraded',
st_active:'Active',st_disabled:'Disabled',st_expired:'Expired',st_quota:'Quota reached',st_no_protocol:'No protocol',
kProfiles:'Profiles',kActive:'Active',kInactive:'Disabled / expired / over quota',kTraffic:'Measured traffic',kKill:'Kill switch',killOn:'ON — new connections are refused',killOff:'Off',panelHealth:'Panel health',dbHealth:'Database (D1)',kvHealth:'KV',healthy:'Healthy',degraded:'Unhealthy',latency:'Latency',ms:'ms',
endpoints:'WebSocket endpoints',cleanCount:'Clean IPs',nat64Count:'NAT64 prefixes',recentActivity:'Recent activity',noActivity:'No activity recorded yet.',
measuredNote:'Traffic counts only real proxied payload bytes and is recorded when each connection closes, so open sessions are not counted yet. Panel health is not proxy-path health on your network; test with a real client.',
addProfile:'Add profile',searchPh:'Search by name…',fName:'Profile name',fExpiry:'Expiry date (end of that day, UTC)',fQuota:'Quota in GB (0 = unlimited)',fProtocols:'Protocols',fVless:'VLESS over WebSocket',fTrojan:'Trojan over WebSocket',fEnabled:'Enabled',fCleanIps:'Use Clean IPs',fNat64:'Add NAT64 variants',fNotes:'Notes',fProfileIps:'This profile\'s own Clean IPs (optional, one IP#Name per line)',
usage:'Usage',created:'Created',prev:'Previous',next:'Next',pageOf:'Page {p} of {n}',unlimited:'Unlimited',never:'No expiry',noProfiles:'No profiles yet.',noProfilesHint:'Use “Add profile” to create the first user.',edit:'Edit',del:'Delete',subscription:'Subscription',configs:'Configs',rotate:'Rotate credentials',resetUsage:'Reset usage',enable:'Enable',disable:'Disable',
newProfile:'New profile',editProfile:'Edit profile',
delTitle:'Delete this profile?',delBody:'The profile and its subscription links are deleted permanently and new connections are refused.',
rotTitle:'Rotate credentials',rotBody:'What should change? The old value stops working immediately and users must refresh their subscription.',rotToken:'Subscription link only',rotUuid:'UUID only (VLESS)',rotTrojan:'Trojan password only',rotAll:'Everything',rotDone:'Credentials rotated.',
resetBody:'Reset this profile\'s recorded usage to zero?',
subTitle:'Private subscription',autoLink:'AUTO link (refreshable)',infoPage:'Browser information page',openPage:'Open',otherFormats:'Other formats',fmtBase64:'Base64',fmtPlain:'Plain text',fmtClash:'Clash / Mihomo',qrTitle:'Subscription QR code',qrHelp:'This QR encodes exactly the AUTO link. Scan it with a client app.',qrFail:'Could not generate the QR code.',tokenLost:'The link cannot be shown (the session secret changed). Use “Subscription link only” rotation once.',
cfgTitle:'Direct configs',cfgCount:'{n} configs',copyAll:'Copy all',
netTitle:'Network',cleanIps:'Global Clean IP list',cleanIpsHelp:'One per line: IP or IP#Name. IPv4/IPv6 only; syntax is validated, reachability is not tested.',ports:'TLS ports in subscriptions',
nat64Title:'NAT64 prefixes',nat64Help:'One prefix per line, e.g. 64:ff9b::/96 (length 32, 40, 48, 56, 64 or 96, per RFC 6052). Each Clean IPv4 gains a mapped IPv6 variant in subscriptions, and the Worker uses these prefixes as an outbound fallback when a direct connection fails.',
nat64Preview:'Mapping preview',previewIpv4:'Test IPv4',previewPrefix:'Prefix',previewRun:'Compute',previewResult:'Result',
publicHost:'Public hostname (optional)',publicHostHelp:'If empty, the request host is used.',vlessPath:'VLESS path',trojanPath:'Trojan path',fp:'Client TLS fingerprint',saved:'Saved.',
radarPrecision:'Scan precision',radarPrecisionHelp:'Probes, timeout and concurrency per level: fast 2 / 1500 ms, balanced 3 / 2000 ms, deep 4 / 2800 ms.',prec_fast:'Fast',prec_balanced:'Balanced',prec_deep:'Deep',radarBudget:'At most {n} addresses are scanned for {p} port(s) (budget 600 divided by the port count, as in the reference).',connTitle:'Connection layer',connDesc:'Connection behaviour (UDP and DNS relay, Radar scoring, write retry and live session revalidation) was re-implemented independently from worker(NEXA).txt.',udpEnabled:'UDP relay for VLESS (cmd 2)',udpEnabledHelp:'On: port 53 is answered over DNS-over-HTTPS and other allowed ports are relayed over datagram sockets. Off: every UDP request is refused.',udpPorts:'Allowed UDP ports',udpPortsHelp:'Comma separated, at most 16 ports. Port 53 always goes through DoH.',blockQuic:'Block QUIC (UDP/443)',blockQuicHelp:'UDP to port 443 is refused so clients fall back to TCP+TLS.',blockedDomains:'Blocked destination domains',blockedDomainsHelp:'One domain per line; the domain and all of its subdomains are refused (max 100).',sessionRecheck:'Live session re-check (seconds)',sessionRecheckHelp:'How often the profile and the kill switch are re-read from D1; a session that no longer authorises is closed.',upstreamRetries:'Retry on upstream write failure',upstreamRetriesHelp:'If a write to the outbound socket fails, that chunk is retried once on a fresh connection (0 = off).',dohEndpoints:'DNS-over-HTTPS endpoints',dohEndpointsHelp:'One https URL per line, tried in order (max 3).',radarTitle:'Radar',radarDesc:'Measured in your browser: response time of each IP on /cdn-cgi/trace. This is not an end-to-end proxy test, and browsers cannot tell a TLS error from a refused connection, so results are indicative only.',
radarSource:'Source',radarFromList:'Global Clean IP list',radarCustom:'Extra custom IPs (one per line)',radarPorts:'Ports',radarTimeout:'Timeout per probe',radarSamples:'Samples',scan:'Start scan',stopScan:'Stop',scanning:'Scanning {d} of {n}…',scanDone:'Scan finished.',scanStopped:'Scan stopped.',nothingToScan:'Nothing to scan.',
colRank:'#',colIp:'IP',colPort:'Port',colLatency:'Latency',colJitter:'Jitter',colLoss:'Loss',colScore:'Score',colState:'State',rs_ok:'Loaded',rs_answered:'Answered/error',rs_timeout:'Timed out',rs_cancelled:'Cancelled',
applyGlobal:'Replace global list with selected',applyAdd:'Add selected to the list',applyProfile:'Apply to profile',applyPorts:'Also save the selected ports',pickProfile:'Choose a profile',selectedCount:'{n} selected',applied:'Applied.',
copyVless:'Copy VLESS config',copyTrojan:'Copy Trojan config',
setTitle:'Settings',killSwitch:'Kill switch',killHelp:'When on, every new proxy connection is refused. Connections already open continue until they close.',blockPrivate:'Block internal destinations',blockPrivateHelp:'On by default. Turning it off lets users reach private networks and localhost; for testing only.',retention:'Audit retention (days)',
softTitle:'Soft quota model',softBody:'Quota is checked only when a connection opens, and usage is added when the connection closes. Concurrent sessions can overshoot a quota, and an abrupt Worker termination can lose the final flush.',
expTitle:'Export and import',expHelp:'Non-secret settings only. Profiles, credentials, sessions and logs are never included.',exportBtn:'Export settings',importLabel:'Settings JSON',importPh:'Paste JSON here…',importFile:'Choose file',importBtn:'Import',importConfirmTitle:'Import settings?',importConfirmBody:'Current settings will be replaced by the values in the file.',importConfirm:'Import',
auditTitle:'Activity',colTime:'Time',loadMore:'Load more',noAudit:'No events recorded.',
'a.session.login':'Signed in','a.session.logout':'Signed out','a.session.throttled':'Login attempt throttled','a.profile.create':'Profile created','a.profile.update':'Profile updated','a.profile.delete':'Profile deleted','a.profile.rotate':'Credentials rotated','a.profile.reset_usage':'Usage reset','a.settings.update':'Settings updated','a.settings.import':'Settings imported','a.proxy.kill_switch_on':'Kill switch turned on','a.proxy.kill_switch_off':'Kill switch turned off',
tSaved:'Saved.',tCreated:'Profile created.',tDeleted:'Deleted.',tImported:'Settings imported.',tExported:'Settings file ready.',tLoggedOut:'You have been signed out.',tExpired:'Your session ended. Please sign in again.',tReset:'Usage reset.',
'e.bad_request':'The request was invalid.','e.unauthorized':'Please sign in first.','e.login_failed':'Sign-in failed. Check the password and try again.','e.forbidden':'Request rejected. Reload the page and try again.','e.not_found':'Item not found.','e.conflict':'This item was changed elsewhere. Reopen it.','e.validation':'Some fields are invalid.','e.too_large':'The request is too large.','e.unsupported_media':'Unsupported content type.','e.rate_limited':'Too many attempts. Try again in {s} seconds.','e.unavailable':'The service is temporarily unavailable.','e.not_configured':'The panel is not fully configured yet (D1, KV and Secrets). See the deployment notes.','e.method_not_allowed':'Method not allowed.','e.limit_reached':'A limit has been reached.','e.network':'Could not reach the server.','e.internal':'An unexpected error occurred.','e.bad_json':'Invalid JSON.','e.file_large':'The file is too large.',
'v.required':'This field is required.','v.too_long':'Too long.','v.invalid':'Invalid value.','v.out_of_range':'Out of range.','v.control_chars':'Contains disallowed characters.','v.unknown_field':'Unknown field.',
uTitle:'Your subscription',uStatus:'Status',uExpires:'Expires',uUsage:'Measured usage',uUsageNone:'No traffic recorded yet.',uQuota:'Quota',uProtocols:'Protocols',uSubLink:'Subscription link (AUTO)',uAutoCard:'AUTO — recommended',uAutoHelp:'A stable, refreshable link that works with most apps.',uFormats:'Other formats',
uHowTitle:'How to import',uHow1:'Copy the AUTO link or scan the QR code.',uHow2:'In your client app choose Add subscription and paste the link.',uHow3:'Update the subscription and pick one of the configs. Any app that accepts VLESS or Trojan over WebSocket subscriptions will work.',uHow4:'If your app is Clash / Mihomo, use the Clash format.',
uInactive:'This subscription is not active right now. Contact your administrator.',uPrivacy:'This page shows only your own profile. Do not share the link with anyone.',uRadarApply:'After scanning, pick an IP and copy the config.',uNoCandidates:'The administrator has not defined Clean IPs yet; add your own above.'
}};
var HTML=document.documentElement;
var THEMES=['aurora','sunset','ocean','neon','midnight','forest','blossom','graphite'];
var GB=1073741824;
var LS={get:function(k){try{return window.localStorage.getItem(k)}catch(e){return null}},set:function(k,v){try{window.localStorage.setItem(k,v)}catch(e){}}};
var S={lang:HTML.getAttribute('lang')==='fa'?'fa':'en',mode:HTML.getAttribute('data-mode')==='dark'?'dark':'light',theme:HTML.getAttribute('data-theme')||'aurora',onLang:null};
function $(id){return document.getElementById(id)}
function t(k,v){var s=I18N[S.lang][k];if(s===undefined)s=I18N.en[k];if(s===undefined)return k;if(v){for(var x in v)s=s.split('{'+x+'}').join(String(v[x]))}return s}
function h(tag,props){var el=document.createElement(tag),k,i;if(props){for(k in props){var v=props[k];if(v===null||v===undefined||v===false)continue;if(k==='class')el.className=v;else if(k==='text')el.textContent=v;else if(k.slice(0,2)==='on')el.addEventListener(k.slice(2),v);else el.setAttribute(k,v===true?'':String(v))}}
for(i=2;i<arguments.length;i++)add(el,arguments[i]);return el}
function add(el,c){if(c===null||c===undefined||c===false)return;if(Array.isArray(c)){for(var i=0;i<c.length;i++)add(el,c[i])}else if(typeof c==='string'||typeof c==='number')el.appendChild(document.createTextNode(String(c)));else el.appendChild(c)}
function clear(el){while(el.firstChild)el.removeChild(el.firstChild)}
function loc(){return S.lang==='fa'?'fa-IR':'en-US'}
function fmtNum(n,o){if(typeof n!=='number'||!isFinite(n))return t('none');try{return new Intl.NumberFormat(loc(),o||{maximumFractionDigits:2}).format(n)}catch(e){return String(n)}}
function fmtInt(n){return fmtNum(n,{maximumFractionDigits:0})}
function fmtBytes(b){if(typeof b!=='number'||!isFinite(b)||b<0)return t('none');var u=S.lang==='fa'?['بایت','کیلوبایت','مگابایت','گیگابایت','ترابایت','پتابایت']:['B','KB','MB','GB','TB','PB'];var i=0;while(b>=1024&&i<u.length-1){b/=1024;i++}return fmtNum(b,{maximumFractionDigits:i?2:0})+' '+u[i]}
function fmtDate(iso,withTime){if(!iso)return t('none');var d=new Date(iso);if(isNaN(d.getTime()))return t('none');try{var o=withTime?{dateStyle:'medium',timeStyle:'short'}:{dateStyle:'medium',timeZone:'UTC'};return new Intl.DateTimeFormat(S.lang==='fa'?'fa-IR-u-ca-gregory':'en-US',o).format(d)}catch(e){return iso}}
/* ---- preferences (only UI preferences are stored; never credentials, tokens or subscription URLs) ---- */
function applyI18n(){var i,n;document.title=t('appName')+' '+t('version');
n=document.querySelectorAll('[data-i18n]');for(i=0;i<n.length;i++)n[i].textContent=t(n[i].getAttribute('data-i18n'));
n=document.querySelectorAll('[data-i18n-aria]');for(i=0;i<n.length;i++)n[i].setAttribute('aria-label',t(n[i].getAttribute('data-i18n-aria')));
n=document.querySelectorAll('[data-i18n-ph]');for(i=0;i<n.length;i++)n[i].setAttribute('placeholder',t(n[i].getAttribute('data-i18n-ph')));
n=document.querySelectorAll('[data-i18n-title]');for(i=0;i<n.length;i++)n[i].setAttribute('title',t(n[i].getAttribute('data-i18n-title')));
var sel=$('themeSel');if(sel){clear(sel);THEMES.forEach(function(x){var o=h('option',{value:x,text:t('theme_'+x)});if(x===S.theme)o.selected=true;sel.appendChild(o)})}
var lb=$('langBtn');if(lb){lb.setAttribute('aria-label',t('langAria'));lb.setAttribute('title',t('langAria'))}
var mb=$('modeBtn');if(mb){var ml=S.mode==='dark'?t('modeToLight'):t('modeToDark');mb.setAttribute('aria-label',ml);mb.setAttribute('title',ml)}}
function setLang(l){clear($('toasts'));S.lang=l==='fa'?'fa':'en';LS.set('goonix.lang',S.lang);HTML.setAttribute('lang',S.lang);HTML.setAttribute('dir',S.lang==='fa'?'rtl':'ltr');applyI18n();if(S.onLang)S.onLang()}
function setMode(m){S.mode=m==='dark'?'dark':'light';LS.set('goonix.mode',S.mode);HTML.setAttribute('data-mode',S.mode);applyI18n()}
function setTheme(x){if(THEMES.indexOf(x)<0)return;S.theme=x;LS.set('goonix.theme',x);HTML.setAttribute('data-theme',x)}
function toast(msg,kind){var box=$('toasts'),el=h('div',{class:'toast '+(kind||'ok'),role:kind==='err'?'alert':'status'},h('span',{text:msg}));box.appendChild(el);setTimeout(function(){if(el.parentNode)el.parentNode.removeChild(el)},kind==='err'?7500:4500)}
function copyText(text){var done=function(){toast(t('copied'))};
if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(text).then(done,function(){legacyCopy(text,done)})}else legacyCopy(text,done)}
function legacyCopy(text,done){var ta=h('textarea',{class:'sr',readonly:true});ta.value=text;document.body.appendChild(ta);ta.select();try{document.execCommand('copy');done()}catch(e){}document.body.removeChild(ta)}
/* ---- info popover (no external links) ---- */
var infoOpen=false;
function trapKeys(ev){if(ev.key!=='Tab')return;var f=$('infoPop').querySelectorAll('button:not([disabled])');if(!f.length)return;var first=f[0],last=f[f.length-1];if(ev.shiftKey&&document.activeElement===first){ev.preventDefault();last.focus()}else if(!ev.shiftKey&&document.activeElement===last){ev.preventDefault();first.focus()}}
function openInfo(){infoOpen=true;$('infoPop').hidden=false;$('infoBtn').setAttribute('aria-expanded','true');$('infoClose').focus()}
function closeInfo(restore){if(!infoOpen)return;infoOpen=false;$('infoPop').hidden=true;$('infoBtn').setAttribute('aria-expanded','false');if(restore)$('infoBtn').focus()}
function bindCommon(){
$('modeBtn').addEventListener('click',function(){setMode(S.mode==='dark'?'light':'dark')});
$('langBtn').addEventListener('click',function(){setLang(S.lang==='fa'?'en':'fa')});
$('themeSel').addEventListener('change',function(e){setTheme(e.target.value)});
$('infoBtn').addEventListener('click',function(){infoOpen?closeInfo(true):openInfo()});
$('infoClose').addEventListener('click',function(){closeInfo(true)});
$('infoPop').addEventListener('keydown',trapKeys);
document.addEventListener('keydown',function(e){if(e.key==='Escape'&&infoOpen&&!document.querySelector('dialog[open]')){e.preventDefault();closeInfo(true)}});
document.addEventListener('pointerdown',function(e){if(infoOpen&&!$('infoPop').contains(e.target)&&!$('infoBtn').contains(e.target))closeInfo(false)});
document.addEventListener('visibilitychange',function(){HTML.setAttribute('data-paused',document.hidden?'1':'0')})}
/* ======================================================================
 * QR code encoder (ISO/IEC 18004, byte mode, versions 1-20, EC level M then L). Self-contained; no network, no library.
 * ====================================================================== */
var QR=(function(){
var ECC=[[0,7,10,15,20,26,18,20,24,30,18,20,24,26,30,22,24,28,30,28,28],[0,10,16,26,18,24,16,18,22,22,26,30,22,22,24,24,28,28,26,26,26]];
var BLK=[[0,1,1,1,1,1,2,2,2,2,4,4,4,4,4,6,6,6,6,7,8],[0,1,1,1,2,2,4,4,4,5,5,5,8,9,9,10,10,11,13,14,16]];
var FMT=[1,0];
function utf8(s){var o=[],i,c;s=unescape(encodeURIComponent(s));for(i=0;i<s.length;i++){c=s.charCodeAt(i);o.push(c)}return o}
function rawModules(v){var r=(16*v+128)*v+64;if(v>=2){var na=Math.floor(v/7)+2;r-=(25*na-10)*na-55;if(v>=7)r-=36}return r}
function dataCw(v,e){return Math.floor(rawModules(v)/8)-ECC[e][v]*BLK[e][v]}
function gmul(x,y){var z=0,i;for(i=7;i>=0;i--){z=(z<<1)^((z>>>7)*0x11D);z^=((y>>>i)&1)*x}return z&255}
function rsGen(d){var r=[],i,j,root=1;for(i=0;i<d-1;i++)r.push(0);r.push(1);for(i=0;i<d;i++){for(j=0;j<r.length;j++){r[j]=gmul(r[j],root);if(j+1<r.length)r[j]^=r[j+1]}root=gmul(root,2)}return r}
function rsRem(data,gen){var res=gen.map(function(){return 0});data.forEach(function(b){var f=b^res.shift();res.push(0);gen.forEach(function(c,i){res[i]^=gmul(c,f)})});return res}
function addEcc(data,v,e){var nb=BLK[e][v],el=ECC[e][v],raw=Math.floor(rawModules(v)/8),ns=nb-raw%nb,sl=Math.floor(raw/nb),blocks=[],gen=rsGen(el),k=0,i,j,res=[];
for(i=0;i<nb;i++){var dat=data.slice(k,k+sl-el+(i<ns?0:1));k+=dat.length;var ecc=rsRem(dat,gen);if(i<ns)dat.push(0);blocks.push(dat.concat(ecc))}
for(i=0;i<blocks[0].length;i++)for(j=0;j<nb;j++)if(i!==sl-el||j>=ns)res.push(blocks[j][i]);return res}
function alignPos(v){if(v===1)return[];var n=Math.floor(v/7)+2,step=v===32?26:Math.ceil((v*4+4)/(n*2-2))*2,r=[6],p;for(p=v*4+10;r.length<n;p-=step)r.splice(1,0,p);return r}
function bit(x,i){return((x>>>i)&1)!==0}
function encode(text){var bytes=utf8(text),e,v,bits;
for(e=1;e>=0;e--){for(v=1;v<=20;v++){if(4+(v<10?8:16)+8*bytes.length<=dataCw(v,e)*8)break}if(v<=20)break}
if(v>20)return null;
bits=[];function put(val,len){for(var i=len-1;i>=0;i--)bits.push((val>>>i)&1)}
put(4,4);put(bytes.length,v<10?8:16);bytes.forEach(function(b){put(b,8)});
var cap=dataCw(v,e)*8;put(0,Math.min(4,cap-bits.length));put(0,(8-bits.length%8)%8);
for(var pad=0xEC;bits.length<cap;pad^=0xEC^0x11)put(pad,8);
var data=[];for(var i=0;i<bits.length;i+=8){var b=0;for(var j=0;j<8;j++)b=(b<<1)|bits[i+j];data.push(b)}
var all=addEcc(data,v,e),size=v*4+17,m=[],fn=[],y,x;
for(y=0;y<size;y++){m.push(new Array(size).fill(false));fn.push(new Array(size).fill(false))}
function setF(x,y,d){m[y][x]=d;fn[y][x]=true}
for(i=0;i<size;i++){setF(6,i,i%2===0);setF(i,6,i%2===0)}
function finder(cx,cy){for(var dy=-4;dy<=4;dy++)for(var dx=-4;dx<=4;dx++){var d=Math.max(Math.abs(dx),Math.abs(dy)),xx=cx+dx,yy=cy+dy;if(xx>=0&&xx<size&&yy>=0&&yy<size)setF(xx,yy,d!==2&&d!==4)}}
finder(3,3);finder(size-4,3);finder(3,size-4);
var ap=alignPos(v);for(i=0;i<ap.length;i++)for(j=0;j<ap.length;j++){if((i===0&&j===0)||(i===0&&j===ap.length-1)||(i===ap.length-1&&j===0))continue;for(var dy=-2;dy<=2;dy++)for(var dx=-2;dx<=2;dx++)setF(ap[i]+dx,ap[j]+dy,Math.max(Math.abs(dx),Math.abs(dy))!==1)}
function drawFormat(mask){var d=(FMT[e]<<3)|mask,r=d,k;for(k=0;k<10;k++)r=(r<<1)^((r>>>9)*0x537);var bs=((d<<10)|r)^0x5412;
for(k=0;k<=5;k++)setF(8,k,bit(bs,k));setF(8,7,bit(bs,6));setF(8,8,bit(bs,7));setF(7,8,bit(bs,8));for(k=9;k<15;k++)setF(14-k,8,bit(bs,k));
for(k=0;k<8;k++)setF(size-1-k,8,bit(bs,k));for(k=8;k<15;k++)setF(8,size-15+k,bit(bs,k));setF(8,size-8,true)}
drawFormat(0);
if(v>=7){var r2=v;for(i=0;i<12;i++)r2=(r2<<1)^((r2>>>11)*0x1F25);var vb=(v<<12)|r2;for(i=0;i<18;i++){var bb=bit(vb,i),a=size-11+i%3,c=Math.floor(i/3);setF(a,c,bb);setF(c,a,bb)}}
var k2=0;for(var right=size-1;right>=1;right-=2){if(right===6)right=5;for(var vert=0;vert<size;vert++)for(j=0;j<2;j++){x=right-j;var up=((right+1)&2)===0;y=up?size-1-vert:vert;if(!fn[y][x]&&k2<all.length*8){m[y][x]=bit(all[k2>>>3],7-(k2&7));k2++}}}
function applyMask(mk){for(var yy=0;yy<size;yy++)for(var xx=0;xx<size;xx++){var inv;switch(mk){case 0:inv=(xx+yy)%2===0;break;case 1:inv=yy%2===0;break;case 2:inv=xx%3===0;break;case 3:inv=(xx+yy)%3===0;break;case 4:inv=(Math.floor(xx/3)+Math.floor(yy/2))%2===0;break;case 5:inv=xx*yy%2+xx*yy%3===0;break;case 6:inv=(xx*yy%2+xx*yy%3)%2===0;break;default:inv=((xx+yy)%2+xx*yy%3)%2===0}if(!fn[yy][xx]&&inv)m[yy][xx]=!m[yy][xx]}}
function penalty(){var res=0,yy,xx,k,run,col,dark=0;
function line(get){var runC=get(0),rl=1,p=0,hist=[];for(var q=1;q<size;q++){if(get(q)===runC)rl++;else{if(rl>=5)p+=3+rl-5;runC=get(q);rl=1}}if(rl>=5)p+=3+rl-5;
var s='';for(q=0;q<size;q++)s+=get(q)?'1':'0';var idx=-1;while((idx=s.indexOf('10111010000',idx+1))>=0)p+=40;idx=-1;while((idx=s.indexOf('00001011101',idx+1))>=0)p+=40;return p}
for(yy=0;yy<size;yy++){(function(y2){res+=line(function(q){return m[y2][q]})})(yy);(function(x2){res+=line(function(q){return m[q][x2]})})(yy)}
for(yy=0;yy<size-1;yy++)for(xx=0;xx<size-1;xx++){var c=m[yy][xx];if(c===m[yy][xx+1]&&c===m[yy+1][xx]&&c===m[yy+1][xx+1])res+=3}
for(yy=0;yy<size;yy++)for(xx=0;xx<size;xx++)if(m[yy][xx])dark++;var tot=size*size;res+=(Math.ceil(Math.abs(dark*20-tot*10)/tot)-1)*10;return res}
var best=0,bp=1e9;for(var mk=0;mk<8;mk++){applyMask(mk);drawFormat(mk);var p=penalty();if(p<bp){bp=p;best=mk}applyMask(mk)}
applyMask(best);drawFormat(best);
return{size:size,version:v,level:e?'M':'L',mask:best,modules:m}}
function draw(canvas,text,px){var q=encode(text);if(!q)return null;var quiet=4,scale=Math.max(3,Math.floor(px/(q.size+quiet*2))),dim=(q.size+quiet*2)*scale,ctx=canvas.getContext('2d');canvas.width=dim;canvas.height=dim;ctx.fillStyle='#ffffff';ctx.fillRect(0,0,dim,dim);ctx.fillStyle='#000000';
for(var y=0;y<q.size;y++)for(var x=0;x<q.size;x++)if(q.modules[y][x])ctx.fillRect((x+quiet)*scale,(y+quiet)*scale,scale,scale);return q}
return{encode:encode,draw:draw}})();
function qrBox(text,label){var c=h('canvas',{class:'qrcanvas',role:'img','aria-label':label});var q=QR.draw(c,text,288);if(!q)return h('p',{class:'banner err',role:'alert',text:t('qrFail')});return h('div',{class:'qrbox'},c)}
/* ======================================================================
 * Radar engine: browser-side timing of https://IP[:port]/cdn-cgi/trace via an <img> load (same technique class as the reference
 * panel). Result states: ok = onload, answered = onerror before the timeout (the browser hides TLS-vs-refused), timeout.
 * ====================================================================== */
function isIp(s){return isV4(s)||isV6(s)}
function isV4(s){var m=/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);if(!m)return false;for(var i=1;i<5;i++){if(m[i].length>1&&m[i][0]==='0')return false;if(Number(m[i])>255)return false}return true}
function isV6(s){if(!/^[0-9a-fA-F:]{2,39}$/.test(s)||s.indexOf(':::')>=0)return false;var d=s.split('::');if(d.length>2)return false;var hd=d[0]?d[0].split(':'):[],tl=d.length===2&&d[1]?d[1].split(':'):[];var all=hd.concat(tl);for(var i=0;i<all.length;i++)if(!/^[0-9a-fA-F]{1,4}$/.test(all[i]))return false;return d.length===2?all.length<=7:all.length===8}
function parseLines(text,max){var out=[],seen={},bad=[];String(text||'').split(/\r?\n/).forEach(function(line){line=line.trim();if(!line)return;var i=line.indexOf('#'),ip=(i<0?line:line.slice(0,i)).trim().replace(/^\[|\]$/g,''),label=i<0?'':line.slice(i+1).trim();if(!isIp(ip)){bad.push(line);return}if(seen[ip])return;seen[ip]=1;out.push({ip:ip,label:label})});return{list:out.slice(0,max||1000),bad:bad,over:out.length>(max||1000)}}
/* ======================================================================
 * Radar engine — measurement and ranking re-implemented from worker(NEXA).txt (its "IP Scan", which is itself documented there as
 * mirrored from another panel's radar: probes per address, precision profiles, score = average + jitter*0.5 + loss*20, a curated
 * Cloudflare-edge pool topped up with random edge addresses, /24 interleaving, and a 600/ports address budget).
 * What is GOONIX's own: the probe itself is still https://IP[:port]/cdn-cgi/trace loaded through an <img>, and the result states
 * (ok = onload, answered = onerror before the timeout) stay as they were, because a browser cannot distinguish a TLS error from a
 * refused connection. No measurement is ever invented: a candidate that never answers is reported as a timeout, not as a latency.
 * The block below is pure (no DOM, no clock); the unit tests slice it out of this file verbatim and exercise it with a fake RNG.
 * ====================================================================== */
/* RADAR-PURE-BEGIN */
var RADAR_PRECISION={fast:{probes:2,timeout:1500,conc:24},balanced:{probes:3,timeout:2000,conc:12},deep:{probes:4,timeout:2800,conc:10}};
// Cloudflare's published edge ranges (the same 15 blocks the reference pool is built on).
var CF_EDGE_CIDRS=[['173.245.48.0',20],['103.21.244.0',22],['103.22.200.0',22],['103.31.4.0',22],['141.101.64.0',18],['108.162.192.0',18],['190.93.240.0',20],['188.114.96.0',20],['197.234.240.0',22],['198.41.128.0',17],['162.158.0.0',15],['104.16.0.0',13],['104.24.0.0',14],['172.64.0.0',13],['131.0.72.0',22]];
function radarIpToInt(ip){var p=String(ip||'').split('.');if(p.length!==4)return null;var v=0,i,n;for(i=0;i<4;i++){if(!/^\d{1,3}$/.test(p[i]))return null;n=Number(p[i]);if(n>255)return null;v=v*256+n}return v}
function cfEdgeContains(ip){var v=radarIpToInt(ip);if(v===null)return false;for(var i=0;i<CF_EDGE_CIDRS.length;i++){var base=radarIpToInt(CF_EDGE_CIDRS[i][0]),bits=CF_EDGE_CIDRS[i][1];if(base===null)continue;var size=Math.pow(2,32-bits);if(v>=base&&v<base+size)return true}return false}
function radarScore(samples){var ok=[],i,n=samples?samples.length:0;
for(i=0;i<n;i++){var s=samples[i];if(s&&s.state!=='timeout'&&typeof s.ms==='number'&&isFinite(s.ms)&&s.ms>=0)ok.push(s.ms)}
var loss=n?Math.round((1-ok.length/n)*100):100;
if(!ok.length)return{avg:null,jitter:null,loss:100,score:null};
var sum=0;for(i=0;i<ok.length;i++)sum+=ok[i];
var avg=sum/ok.length,jit=0;
for(i=1;i<ok.length;i++)jit+=Math.abs(ok[i]-ok[i-1]);
var jitter=ok.length>1?Math.round(jit/(ok.length-1)):0;
return{avg:Math.round(avg),jitter:jitter,loss:loss,score:Math.round(avg+jitter*0.5+loss*20)}}
function radarBudget(portCount,requested){var ports=Math.max(1,Math.floor(portCount)||1);var cap=Math.max(20,Math.floor(600/ports));return Math.min(Math.max(0,Math.floor(requested)||0),cap)}
function radarSubnet(ip){return String(ip||'').split('.').slice(0,3).join('.')}
function radarShuffle(list,rand){var a=list.slice(),i,j,t;for(i=a.length-1;i>0;i--){j=Math.floor(rand()*(i+1));t=a[i];a[i]=a[j];a[j]=t}return a}
function radarInterleave(list,rand){var buckets={},keys=[],i;for(i=0;i<list.length;i++){var k=radarSubnet(list[i]);if(!buckets[k]){buckets[k]=[];keys.push(k)}buckets[k].push(list[i])}
var sk=radarShuffle(keys,rand);for(i=0;i<sk.length;i++)buckets[sk[i]]=radarShuffle(buckets[sk[i]],rand);
var out=[],more=true,round=0;while(more&&round<list.length+1){more=false;for(i=0;i<sk.length;i++){if(round<buckets[sk[i]].length){out.push(buckets[sk[i]][round]);more=true}}round++}return out}
function radarCfIp(rand){var b=CF_EDGE_CIDRS[Math.floor(rand()*CF_EDGE_CIDRS.length)];var base=radarIpToInt(b[0]),size=Math.pow(2,32-b[1]),v=base+Math.floor(rand()*size);
return [Math.floor(v/16777216)%256,Math.floor(v/65536)%256,Math.floor(v/256)%256,v%256].join('.')}
function radarCandidates(pool,need,rand){var rnd=rand||Math.random,seen={},curated=[],i;
for(i=0;i<(pool?pool.length:0);i++){var ip=String(pool[i]==null?'':pool[i]).trim();if(!ip||seen[ip]||!cfEdgeContains(ip))continue;seen[ip]=1;curated.push(ip)}
var out=radarInterleave(curated,rnd),guard=0;
while(out.length<need&&guard<need*10){guard++;var c=radarCfIp(rnd);if(seen[c])continue;seen[c]=1;out.push(c)}
return out.slice(0,Math.max(0,need))}
function radarRankRows(rows){var order={ok:0,answered:1,timeout:2,cancelled:3,pending:4};return rows.slice().sort(function(a,b){
var sa=order[a.state]===undefined?9:order[a.state],sb=order[b.state]===undefined?9:order[b.state];if(sa!==sb)return sa-sb;
var x=(a.score===null||a.score===undefined)?1e9:a.score,y=(b.score===null||b.score===undefined)?1e9:b.score;if(x!==y)return x-y;
if(a.ip===b.ip)return a.port-b.port;return a.ip<b.ip?-1:1})}
/* RADAR-PURE-END */
function probeOnce(ip,port,timeout){return new Promise(function(resolve){var t0=performance.now(),done=false,img=new Image(),host=ip.indexOf(':')>=0?'['+ip+']':ip;
function fin(state){if(done)return;done=true;clearTimeout(timer);img.onload=img.onerror=null;resolve({state:state,ms:state==='timeout'?null:Math.round(performance.now()-t0)})}
var timer=setTimeout(function(){fin('timeout')},timeout);img.onload=function(){fin('ok')};img.onerror=function(){fin('answered')};
img.src='https://'+host+(port===443?'':':'+port)+'/cdn-cgi/trace?r='+Math.random().toString(36).slice(2)})}
function Radar(opts){this.opts=opts||{};this.precision=RADAR_PRECISION[this.opts.precision]||RADAR_PRECISION.balanced;this.cancelled=false;this.results=[]}
Radar.prototype.run=function(targets,onProgress){var self=this,idx=0,doneN=0,total=targets.length,P=self.precision,conc=Math.max(1,Math.min(64,P.conc));
self.results=targets.map(function(x){return{ip:x.ip,label:x.label||'',port:x.port,state:'pending',ms:null,avg:null,jitter:null,loss:100,score:null,probes:0}});
function worker(){return new Promise(function(res){function next(){if(self.cancelled||idx>=total){res();return}var i=idx++,tg=targets[i],samples=[],n=0;
function sample(){if(self.cancelled){self.results[i].state='cancelled';finish();return}
probeOnce(tg.ip,tg.port,P.timeout).then(function(r){samples.push(r);n++;if(n<P.probes&&r.state!=='timeout')sample();else finish()})}
function finish(){if(self.results[i].state!=='cancelled'){var sc=radarScore(samples),oks=0,k;
for(k=0;k<samples.length;k++)if(samples[k].state==='ok')oks++;
self.results[i].probes=samples.length;self.results[i].avg=sc.avg;self.results[i].jitter=sc.jitter;self.results[i].loss=sc.loss;self.results[i].score=sc.score;
self.results[i].ms=sc.avg;self.results[i].state=sc.avg===null?'timeout':(oks?'ok':'answered')}doneN++;onProgress&&onProgress(doneN,total);next()}
sample()}next()})}
var ws=[];for(var w=0;w<conc;w++)ws.push(worker());return Promise.all(ws).then(function(){self.results.forEach(function(r){if(r.state==='pending')r.state='cancelled'});return Radar.rank(self.results)})};
Radar.prototype.cancel=function(){this.cancelled=true};
Radar.rank=function(list){return radarRankRows(list)};
function radarTable(results,selected,onToggle){var rows=results.map(function(r,i){var cb=h('input',{type:'checkbox','aria-label':r.ip+':'+r.port,disabled:r.state==='timeout'||r.state==='cancelled'||r.state==='pending'});cb.checked=!!selected[r.ip+'|'+r.port];cb.addEventListener('change',function(){onToggle(r,cb.checked)});
var lat=r.avg===null||r.avg===undefined?t('none'):fmtInt(r.avg)+' '+t('ms');
var jit=r.jitter===null||r.jitter===undefined?t('none'):fmtInt(r.jitter)+' '+t('ms');
return h('div',{class:'rrow s-'+r.state},cb,h('span',{class:'rk',text:fmtInt(i+1)}),h('span',{class:'mono',dir:'ltr',text:(r.label?r.label+' · ':'')+r.ip}),h('span',{class:'mono',dir:'ltr',text:String(r.port)}),h('span',{class:'lat',text:lat}),h('span',{class:'lat',text:jit}),h('span',{class:'lat',text:fmtInt(r.loss)+'%'}),h('span',{class:'lat',text:r.score===null||r.score===undefined?t('none'):fmtInt(r.score)}),h('span',{class:'badge s-'+(r.state==='ok'?'ok':r.state==='answered'?'warn':'err')},t('rs_'+r.state)))});
return h('div',{class:'rtable',role:'table','aria-label':t('radarTitle')},h('div',{class:'rrow rhead',role:'row'},h('span'),h('span',{text:t('colRank')}),h('span',{text:t('colIp')}),h('span',{text:t('colPort')}),h('span',{text:t('colLatency')}),h('span',{text:t('colJitter')}),h('span',{text:t('colLoss')}),h('span',{text:t('colScore')}),h('span',{text:t('colState')})),rows)}
var A={authed:false,view:'dashboard',seq:0,csrf:null,prof:{page:1,q:''},audit:{items:[],next:null},settingsCache:null,radar:null,radarSel:{}};
function ApiError(status,code,fields,retry){this.status=status;this.code=code;this.fields=fields||null;this.retry=retry||0}
function api(method,path,body){var o={method:method,credentials:'same-origin',headers:{Accept:'application/json'},cache:'no-store'};
if(body!==undefined){o.headers['Content-Type']='application/json';o.body=JSON.stringify(body)}
if(method!=='GET'&&A.csrf)o.headers['X-CSRF-Token']=A.csrf;
return fetch(path,o).then(function(r){return r.text().then(function(tx){var j=null;try{j=JSON.parse(tx)}catch(e){}
if(r.ok&&j&&j.ok===true)return j.data;
var e=j&&j.error?j.error:{};var err=new ApiError(r.status,typeof e.code==='string'?e.code:'internal',e.fields,Number(e.retry_after)||0);
if(r.status===401&&A.authed&&path!=='/api/login')sessionEnded();
throw err})},function(){throw new ApiError(0,'network')})}
function errText(e){if(!(e instanceof ApiError))return t('e.internal');var k='e.'+e.code;if(e.code==='unauthorized'&&!A.authed)k='e.login_failed';var s=t(k);if(s===k)s=t('e.internal');return e.code==='rate_limited'?s.split('{s}').join(fmtInt(e.retry||1)):s}
function sessionEnded(){A.authed=false;A.csrf=null;showLogin();toast(t('tExpired'),'warn')}
function showLogin(){$('loginView').hidden=false;$('appView').hidden=true;$('nav').hidden=true;$('logoutBtn').hidden=true;var p=$('pw');if(p){p.value='';p.type='password'}applyI18n()}
function showApp(){$('loginView').hidden=true;$('appView').hidden=false;$('nav').hidden=false;$('logoutBtn').hidden=false;routeFromHash()}
function routeFromHash(){var v=(location.hash||'').replace('#/','');if(['dashboard','profiles','network','radar','settings','audit'].indexOf(v)<0)v='dashboard';A.view=v;renderView(false)}
function renderView(keep){var n=$('nav').querySelectorAll('button'),i;for(i=0;i<n.length;i++){if(n[i].getAttribute('data-view')===A.view)n[i].setAttribute('aria-current','page');else n[i].removeAttribute('aria-current')}
var c=$('view'),seq=++A.seq;if(!keep||!c.firstChild){clear(c);c.appendChild(skeleton())}
var f={dashboard:viewDashboard,profiles:viewProfiles,network:viewNetwork,radar:viewRadar,settings:viewSettings,audit:viewAudit}[A.view];
f(seq).catch(function(e){if(seq!==A.seq)return;clear(c);c.appendChild(errorBox(e,function(){renderView(false)}))})}
function skeleton(){return h('div',{class:'view','aria-busy':'true'},h('span',{class:'sr',role:'status',text:t('loading')}),h('div',{class:'skeleton glass'}),h('div',{class:'skeleton glass'}))}
function errorBox(e,retry){return h('div',{class:'view'},h('div',{class:'banner err glass',role:'alert',text:errText(e)}),h('div',{class:'acts'},h('button',{class:'btn',type:'button',onclick:retry,text:t('retry')})))}
function mount(seq,node){if(seq!==A.seq)return false;var c=$('view');clear(c);c.appendChild(node);if(A.refocus){A.refocus=false;var ti=$('pageTitle');if(ti)ti.focus({preventScroll:true})}return true}
function pageHead(key,sub,extra){return h('div',{class:'head'},h('div',null,h('h1',{id:'pageTitle',tabindex:'-1',text:t(key)}),sub?h('p',{class:'sub',text:t(sub)}):null),extra||null)}
function kv(k,v,cls){return h('div',{class:'row'},h('span',{class:'k',text:k}),h('span',{class:cls||'',text:v}))}
function statusBadge(s){return h('span',{class:'badge s-'+(s==='active'?'active':s==='disabled'?'disabled':'expired')},t('st_'+s))}
/* ---- dashboard ---- */
function viewDashboard(seq){return api('GET','/api/dashboard').then(function(d){
var okp=d.panel.status==='ok',okd=d.database.status==='ok',okk=d.kv.status==='ok';
var recent=d.recent.length?h('div',{class:'rows'},d.recent.map(function(a){return h('div',{class:'row'},h('span',{class:'a',text:actLabel(a.action)}),h('span',{class:'help',text:fmtDate(a.ts,true)}))})):h('p',{class:'help',text:t('noActivity')});
var node=h('div',{class:'view'},pageHead('navDashboard','subDashboard',h('button',{class:'btn sm',type:'button',onclick:function(){renderView(true)},text:t('refresh')})),
h('div',{class:'grid'},
h('section',{class:'card glass'},h('h2',{class:'k',text:t('kProfiles')}),h('div',{class:'kpi'},h('span',{class:'v',text:fmtInt(d.profiles.total)}),h('span',{class:'l',text:t('kActive')+': '+fmtInt(d.profiles.active)}))),
h('section',{class:'card glass'},h('h2',{class:'k',text:t('kInactive')}),h('div',{class:'kpi'},h('span',{class:'v',text:fmtInt(d.profiles.disabled+d.profiles.expired+d.profiles.quota)}))),
h('section',{class:'card glass'},h('h2',{class:'k',text:t('kTraffic')}),h('div',{class:'kpi'},h('span',{class:'v',text:fmtBytes(d.traffic.up+d.traffic.down)}),h('span',{class:'l',text:'↑'+fmtBytes(d.traffic.up)+' ↓'+fmtBytes(d.traffic.down)}))),
h('section',{class:'card glass'},h('h2',{class:'k',text:t('kKill')}),h('div',{class:'kpi'},h('span',{class:'badge '+(d.proxy.kill_switch?'s-expired':'s-active')},d.proxy.kill_switch?t('killOn'):t('killOff'))))),
h('div',{class:'grid'},
h('section',{class:'card glass'},h('h2',{text:t('panelHealth')}),h('div',{class:'rows'},kv(t('panelHealth'),'',''),h('span',{class:'badge '+(okp?'s-ok':'s-err')},okp?t('healthy'):t('degraded')),kv(t('dbHealth'),fmtInt(d.database.latency_ms)+' '+t('ms'),''),h('span',{class:'badge '+(okd?'s-ok':'s-err')},okd?t('healthy'):t('degraded')),kv(t('kvHealth'),fmtInt(d.kv.latency_ms)+' '+t('ms'),''),h('span',{class:'badge '+(okk?'s-ok':'s-err')},okk?t('healthy'):t('degraded'))),h('p',{class:'help',text:t('measuredNote')})),
h('section',{class:'card glass'},h('h2',{text:t('endpoints')}),h('div',{class:'rows'},kv('VLESS',d.proxy.vless_path,'mono'),kv('Trojan',d.proxy.trojan_path,'mono'),kv(t('cleanCount'),fmtInt(d.proxy.clean_ips)),kv(t('nat64Count'),fmtInt(d.proxy.nat64_prefixes)))),
h('section',{class:'card glass'},h('h2',{text:t('recentActivity')}),recent)));
mount(seq,node)})}
function actLabel(a){var k='a.'+a,s=t(k);return s===k?a:s}
/* ---- profiles ---- */
function viewProfiles(seq){var P=A.prof;return Promise.all([api('GET','/api/profiles?page='+P.page+'&page_size=10&q='+encodeURIComponent(P.q)),A.settingsCache?Promise.resolve({settings:A.settingsCache}):api('GET','/api/settings')]).then(function(res){var d=res[0];A.settingsCache=res[1].settings;
var pages=Math.max(1,Math.ceil(d.total/d.page_size));
var q=h('input',{type:'search',id:'pqText',value:P.q,maxlength:'48','data-i18n-ph':'searchPh',placeholder:t('searchPh'),'aria-label':t('searchPh')});
var timer=null;q.addEventListener('input',function(){clearTimeout(timer);timer=setTimeout(function(){P.q=q.value.trim();P.page=1;refreshProfiles(q)},320)});
var list=d.items.length?h('div',{class:'recs'},d.items.map(profCard)):h('div',{class:'empty glass card'},h('h2',{text:t('noProfiles')}),h('p',{class:'help',text:t('noProfilesHint')}));
var pager=h('div',{class:'pager'},h('button',{class:'btn sm',type:'button',disabled:P.page<=1,onclick:function(){P.page--;refreshProfiles()}},t('prev')),
h('span',{text:t('pageOf',{p:fmtInt(P.page),n:fmtInt(pages)})}),
h('button',{class:'btn sm',type:'button',disabled:P.page>=pages,onclick:function(){P.page++;refreshProfiles()}},t('next')));
var node=h('div',{class:'view'},pageHead('navProfiles','subProfiles',h('button',{class:'btn primary',type:'button',onclick:function(){openEditor(null)},text:t('addProfile')})),
h('div',{class:'filters glass card'},q),list,pager);
mount(seq,node)})}
function refreshProfiles(focusEl){var id=focusEl?focusEl.id:null;renderView(true);if(id)setTimeout(function(){var e=$(id);if(e)e.focus()},100)}
function profCard(p){var used=p.used_up+p.used_down,usageStr=(p.quota_bytes>0?fmtBytes(used)+' / '+fmtBytes(p.quota_bytes):fmtBytes(used)+' / '+t('unlimited'));
var protos=[];if(p.vless_enabled)protos.push(h('span',{class:'proto',text:'VLESS'}));if(p.trojan_enabled)protos.push(h('span',{class:'proto',text:'Trojan'}));
return h('article',{class:'rec glass','aria-label':p.name},
h('div',{class:'head'},h('h3',{text:p.name}),statusBadge(p.status)),
h('div',{class:'proto-badges'},protos.length?protos:h('span',{class:'help',text:t('st_no_protocol')})),
h('dl',{class:'meta'},h('dt',{text:t('usage')}),h('dd',{text:usageStr}),h('dt',{text:t('fExpiry')}),h('dd',{text:p.expires_at?fmtDate(p.expires_at,false):t('never')}),h('dt',{text:t('created')||'—'}),h('dd',{text:fmtDate(p.created_at,true)})),
h('div',{class:'acts'},
h('button',{class:'btn sm',type:'button',onclick:function(ev){openSub(p,ev.currentTarget)},text:t('subscription')},),
h('button',{class:'btn sm',type:'button',onclick:function(ev){openEditor(p,ev.currentTarget)},text:t('edit')}),
h('button',{class:'btn sm',type:'button',onclick:function(ev){openRotate(p,ev.currentTarget)},text:t('rotate')}),
h('button',{class:'btn sm danger',type:'button',onclick:function(ev){askDelete(p,ev.currentTarget)},text:t('del')})))}
/* ---- profile editor ---- */
var editing=null;
function setErr(id,msg){var e=$(id+'Err'),i=$(id);if(e){e.textContent=msg||'';e.hidden=!msg}if(i){if(msg)i.setAttribute('aria-invalid','true');else i.removeAttribute('aria-invalid')}}
function openEditor(p,opener){editing=p;var d=$('profDlg');d._opener=opener||null;$('profDlgTitle').textContent=t(p?'editProfile':'newProfile');
$('pfName').value=p?p.name:'';$('pfVless').checked=p?p.vless_enabled:true;$('pfTrojan').checked=p?p.trojan_enabled:true;$('pfEnabled').checked=p?p.enabled:true;
$('pfExpiry').value=p&&p.expires_at?p.expires_at.slice(0,10):'';$('pfQuota').value=p&&p.quota_bytes>0?String(Number((p.quota_bytes/GB).toFixed(2))):'';
$('pfCleanIps').checked=p?p.use_clean_ips:true;$('pfNat64').checked=p?p.use_nat64:false;$('pfNotes').value=p?p.notes:'';
$('pfOwnIps').value=p&&p.clean_ips.length?p.clean_ips.map(function(c){return c.label?c.ip+'#'+c.label:c.ip}).join('\n'):'';
['pfName','pfExpiry','pfQuota','pfOwnIps','pfNotes'].forEach(function(i){setErr(i,'')});$('profFormErr').hidden=true;
$('profSave').disabled=false;$('profSave').textContent=t('save');d.showModal();$('pfName').focus()}
function fieldMap(f){return{name:'pfName',expires_at:'pfExpiry',quota_bytes:'pfQuota',clean_ips:'pfOwnIps',notes:'pfNotes'}[f]}
function closeDlg(d){if(d.open)d.close();var o=d._opener;if(o&&document.contains(o))o.focus()}
function parseIpLines(text){return text.split('\n').map(function(l){return l.trim()}).filter(Boolean)}
function submitEditor(ev){ev.preventDefault();var btn=$('profSave');
var qv=$('pfQuota').value.trim(),quota=0;if(qv!==''){var n=Number(qv);if(!isFinite(n)||n<0){setErr('pfQuota',t('v.invalid'));return}quota=Math.round(n*GB)}
var body={name:$('pfName').value,vless_enabled:$('pfVless').checked,trojan_enabled:$('pfTrojan').checked,enabled:$('pfEnabled').checked,expires_at:$('pfExpiry').value||null,quota_bytes:quota,use_clean_ips:$('pfCleanIps').checked,use_nat64:$('pfNat64').checked,clean_ips:parseIpLines($('pfOwnIps').value),notes:$('pfNotes').value};
['pfName','pfExpiry','pfQuota','pfOwnIps','pfNotes'].forEach(function(i){setErr(i,'')});$('profFormErr').hidden=true;
btn.disabled=true;btn.textContent=t('saving');
var isNew=!editing;if(!isNew)body.expected_updated_at=editing.updated_at;
api(isNew?'POST':'PUT',isNew?'/api/profiles':'/api/profiles/'+editing.id,body).then(function(){closeDlg($('profDlg'));toast(t(isNew?'tCreated':'tSaved'));A.refocus=true;renderView(true)},function(e){btn.disabled=false;btn.textContent=t('save');
if(e.fields){for(var f in e.fields){var id=fieldMap(f);if(id)setErr(id,t('v.'+e.fields[f]))}}
var m=$('profFormErr');m.textContent=errText(e);m.hidden=false})}
function confirmAsk(o,opener){return new Promise(function(res){var d=$('cfDlg');d._opener=opener||null;$('cfTitle').textContent=o.title;$('cfBody').textContent=o.body;var ok=$('cfOk');ok.textContent=o.ok;ok.disabled=false;ok.className='btn '+(o.danger?'danger':'primary');d._res=res;d.showModal();$('cfCancel').focus()})}
function askDelete(p,opener){confirmAsk({title:t('delTitle'),body:t('delBody'),ok:t('del'),danger:true},opener).then(function(yes){if(!yes)return;api('DELETE','/api/profiles/'+p.id).then(function(){toast(t('tDeleted'));A.refocus=true;renderView(true)},function(e){toast(errText(e),'err')})})}
/* ---- rotate ---- */
function openRotate(p,opener){var d=$('rotDlg');d._opener=opener||null;d._pid=p.id;d.showModal();$('rotCancel').focus()}
function doRotate(what){var d=$('rotDlg');api('POST','/api/profiles/'+d._pid+'/rotate',{what:what}).then(function(){closeDlg(d);toast(t('rotDone'));A.refocus=true;renderView(true)},function(e){toast(errText(e),'err')})}
/* ---- subscription panel ---- */
function openSub(p,opener){var d=$('subDlg');d._opener=opener||null;$('subDlgTitle').textContent=p.name;var body=$('subBody');clear(body);body.appendChild(h('p',{class:'help',text:t('loading')}));d.showModal();$('subClose').focus();
Promise.all([api('GET','/api/profiles/'+p.id),api('GET','/api/profiles/'+p.id+'/links')]).then(function(res){clear(body);body.appendChild(renderSubBody(res[0],res[1].links,d))},function(e){clear(body);body.appendChild(h('div',{class:'banner err',role:'alert',text:errText(e)}))})}
function renderSubBody(p,links,dlg){var wrap=h('div',{class:'stack'});
if(p.status!=='active')wrap.appendChild(h('div',{class:'banner warn',role:'status'},statusBadge(p.status)));
if(!p.sub_url){wrap.appendChild(h('div',{class:'banner err',role:'alert',text:t('tokenLost')}));return wrap}
var auto=h('section',{class:'subcard glass'},h('h3',{text:t('autoLink')}),h('div',{class:'linkrow'},h('span',{class:'mono',text:p.sub_url}),h('button',{class:'btn sm',type:'button',onclick:function(){copyText(p.sub_url)},text:t('copyLink')})),
h('div',{class:'linkrow'},h('a',{class:'btn sm',href:p.info_url,target:'_blank',rel:'noopener noreferrer'},t('infoPage')+' ↗')),
qrBox(p.sub_url,t('qrTitle')+': '+p.name));
var fmts=h('section',{class:'subcard glass'},h('h3',{text:t('otherFormats')}),h('div',{class:'fmtlist'},
h('button',{class:'btn sm',type:'button',onclick:function(){copyText(p.sub_url+'?format=base64')},text:t('fmtBase64')}),
h('button',{class:'btn sm',type:'button',onclick:function(){copyText(p.sub_url+'?format=plain')},text:t('fmtPlain')}),
h('button',{class:'btn sm',type:'button',onclick:function(){copyText(p.sub_url+'?format=clash')},text:t('fmtClash')})));
var cfgs=h('section',{class:'subcard glass'},h('div',{class:'head'},h('h3',{text:t('cfgTitle')+' ('+t('cfgCount',{n:fmtInt(links.length)})+')'}),h('button',{class:'btn sm',type:'button',onclick:function(){copyText(links.map(function(l){return l.uri}).join('\n'))},text:t('copyAll')})),
h('div',{class:'cfglist'},links.slice(0,50).map(function(l){return h('div',{class:'cfgrow'},h('span',{class:'proto',text:l.proto==='vless'?'VLESS':'Trojan'}),h('span',{class:'mono',title:l.uri,text:l.uri}),h('button',{class:'btn sm',type:'button',onclick:function(){copyText(l.uri)},text:t('copy')}))})));
wrap.appendChild(auto);wrap.appendChild(fmts);wrap.appendChild(cfgs);return wrap}
/* ---- network ---- */
function viewNetwork(seq){return api('GET','/api/settings').then(function(d){A.settingsCache=d.settings;var s=d.settings;
var cleanIpsTa=h('textarea',{id:'nCleanIps',rows:'6',class:'mono',dir:'ltr',spellcheck:'false',value:s.clean_ips.map(function(c){return c.label?c.ip+'#'+c.label:c.ip}).join('\n')});
var portBoxes=[443,8443,2053,2083,2087,2096].map(function(p){var cb=h('input',{type:'checkbox',id:'port'+p});cb.checked=s.ports.includes(p);return h('label',{class:'chip chipcb'},cb,String(p))});
var nat64Ta=h('textarea',{id:'nNat64',rows:'3',class:'mono',dir:'ltr',spellcheck:'false',value:s.nat64_prefixes.join('\n')});
var hostIn=h('input',{type:'text',id:'nHost',dir:'ltr',value:s.public_host,maxlength:'253'});
var vlessIn=h('input',{type:'text',id:'nVless',dir:'ltr',value:s.vless_path,maxlength:'64'});
var trojanIn=h('input',{type:'text',id:'nTrojan',dir:'ltr',value:s.trojan_path,maxlength:'64'});
var fpSel=h('select',{id:'nFp'},FP_VALUES.map(function(f){var o=h('option',{value:f,text:f});if(f===s.fp)o.selected=true;return o}));
var err=h('div',{class:'banner err',role:'alert',hidden:true});
/* connection layer (settings added with the NEXA-derived data plane) */
var udpOn=h('input',{type:'checkbox',id:'nUdp',role:'switch'});udpOn.checked=s.udp_enabled;
var quicOn=h('input',{type:'checkbox',id:'nQuic',role:'switch'});quicOn.checked=s.block_quic;
var udpPortsIn=h('input',{type:'text',id:'nUdpPorts',dir:'ltr',value:s.udp_ports.join(', '),placeholder:'53, 123'});
var blockedTa=h('textarea',{id:'nBlocked',rows:'3',class:'mono',dir:'ltr',spellcheck:'false',value:s.blocked_domains.join('\n')});
var dohTa=h('textarea',{id:'nDoh',rows:'2',class:'mono',dir:'ltr',spellcheck:'false',value:s.doh_endpoints.join('\n')});
var recheckIn=h('input',{type:'number',id:'nRecheck',min:'5',max:'600',step:'5',value:String(s.session_recheck_s)});
var retriesSel=h('select',{id:'nRetries'},[0,1,2].map(function(v){var o=h('option',{value:String(v),text:String(v)});if(v===s.upstream_retries)o.selected=true;return o}));
function numList(text){var out=[],seen={};String(text||'').split(/[\s,]+/).forEach(function(p){if(!p)return;var n=Number(p);if(isFinite(n)&&Math.floor(n)===n&&n>=1&&n<=65535&&!seen[n]){seen[n]=1;out.push(n)}});return out.sort(function(a,b){return a-b})}
function lineList(text){var out=[],seen={};String(text||'').split(/\r?\n/).forEach(function(x){x=x.trim().toLowerCase();if(x&&!seen[x]){seen[x]=1;out.push(x)}});return out}
var form=h('form',{class:'card glass',novalidate:true},h('h2',{text:t('netTitle')}),
h('div',{class:'field'},h('label',{for:'nHost',text:t('publicHost')}),hostIn,h('span',{class:'help',text:t('publicHostHelp')}),h('span',{class:'ferr',id:'nHostErr',hidden:true})),
h('div',{class:'field'},h('label',{for:'nVless',text:t('vlessPath')}),vlessIn,h('span',{class:'ferr',id:'nVlessErr',hidden:true})),
h('div',{class:'field'},h('label',{for:'nTrojan',text:t('trojanPath')}),trojanIn,h('span',{class:'ferr',id:'nTrojanErr',hidden:true})),
h('div',{class:'field'},h('label',{text:t('ports')}),h('div',{class:'chiplist'},portBoxes)),
h('div',{class:'field'},h('label',{for:'nFp',text:t('fp')}),fpSel),
h('div',{class:'field'},h('label',{for:'nCleanIps',text:t('cleanIps')}),cleanIpsTa,h('span',{class:'help',text:t('cleanIpsHelp')}),h('span',{class:'ferr',id:'nCleanIpsErr',hidden:true})),
h('div',{class:'field'},h('label',{for:'nNat64',text:t('nat64Title')}),nat64Ta,h('span',{class:'help',text:t('nat64Help')}),h('span',{class:'ferr',id:'nNat64Err',hidden:true})),
err,h('div',{class:'acts'},h('button',{class:'btn primary',type:'submit',id:'nSave',text:t('save')})));
form.addEventListener('submit',function(ev){ev.preventDefault();var b=$('nSave');b.disabled=true;b.textContent=t('saving');err.hidden=true;['nHost','nVless','nTrojan','nCleanIps','nNat64','nUdpPorts','nBlocked','nDoh','nRecheck','nRetries'].forEach(function(i){setErr(i,'')});
var ports=[443,8443,2053,2083,2087,2096].filter(function(p){return $('port'+p).checked});
api('PUT','/api/settings',{public_host:hostIn.value.trim().toLowerCase(),vless_path:vlessIn.value.trim(),trojan_path:trojanIn.value.trim(),fp:fpSel.value,ports:ports,clean_ips:parseIpLines(cleanIpsTa.value),nat64_prefixes:parseIpLines(nat64Ta.value)}).then(function(){toast(t('saved'));A.settingsCache=null;A.refocus=true;renderView(true)},function(e){b.disabled=false;b.textContent=t('save');
if(e.fields){var map={public_host:'nHost',vless_path:'nVless',trojan_path:'nTrojan',clean_ips:'nCleanIps',nat64_prefixes:'nNat64',ports:'nCleanIps'};for(var f in e.fields){var id=map[f];if(id)setErr(id,t('v.'+(e.fields[f]==='too_long'?'too_long':'invalid')))}}err.textContent=errText(e);err.hidden=false})});
/* the connection-layer form is separate so a rejected UDP/DoH value cannot block the network form above */
var cErr=h('div',{class:'banner err',role:'alert',hidden:true});
var cForm=h('form',{class:'card glass',novalidate:true},h('h2',{text:t('connTitle')}),h('p',{class:'help',text:t('connDesc')}),
h('div',{class:'field'},h('label',{class:'switch',for:'nUdp'},udpOn,h('span',{text:t('udpEnabled')})),h('span',{class:'help',text:t('udpEnabledHelp')})),
h('div',{class:'field'},h('label',{for:'nUdpPorts',text:t('udpPorts')}),udpPortsIn,h('span',{class:'help',text:t('udpPortsHelp')}),h('span',{class:'ferr',id:'nUdpPortsErr',hidden:true})),
h('div',{class:'field'},h('label',{class:'switch',for:'nQuic'},quicOn,h('span',{text:t('blockQuic')})),h('span',{class:'help',text:t('blockQuicHelp')})),
h('div',{class:'field'},h('label',{for:'nBlocked',text:t('blockedDomains')}),blockedTa,h('span',{class:'help',text:t('blockedDomainsHelp')}),h('span',{class:'ferr',id:'nBlockedErr',hidden:true})),
h('div',{class:'field'},h('label',{for:'nRecheck',text:t('sessionRecheck')}),recheckIn,h('span',{class:'help',text:t('sessionRecheckHelp')}),h('span',{class:'ferr',id:'nRecheckErr',hidden:true})),
h('div',{class:'field'},h('label',{for:'nRetries',text:t('upstreamRetries')}),retriesSel,h('span',{class:'help',text:t('upstreamRetriesHelp')}),h('span',{class:'ferr',id:'nRetriesErr',hidden:true})),
h('div',{class:'field'},h('label',{for:'nDoh',text:t('dohEndpoints')}),dohTa,h('span',{class:'help',text:t('dohEndpointsHelp')}),h('span',{class:'ferr',id:'nDohErr',hidden:true})),
cErr,h('div',{class:'acts'},h('button',{class:'btn primary',type:'submit',id:'cSave',text:t('save')})));
cForm.addEventListener('submit',function(ev){ev.preventDefault();var b=$('cSave');b.disabled=true;b.textContent=t('saving');cErr.hidden=true;['nUdpPorts','nBlocked','nDoh','nRecheck','nRetries'].forEach(function(i){setErr(i,'')});
api('PUT','/api/settings',{udp_enabled:udpOn.checked,udp_ports:numList(udpPortsIn.value),block_quic:quicOn.checked,blocked_domains:lineList(blockedTa.value),session_recheck_s:Number(recheckIn.value),upstream_retries:Number(retriesSel.value),doh_endpoints:lineList(dohTa.value)}).then(function(){toast(t('saved'));A.settingsCache=null;renderView(true)},function(e){b.disabled=false;b.textContent=t('save');
if(e.fields){var map={udp_ports:'nUdpPorts',blocked_domains:'nBlocked',doh_endpoints:'nDoh',session_recheck_s:'nRecheck',upstream_retries:'nRetries'};for(var f in e.fields){var id=map[f];if(id)setErr(id,t('v.'+(e.fields[f]==='too_long'?'too_long':'invalid')))}}cErr.textContent=errText(e);cErr.hidden=false})});
var prevIp=h('input',{type:'text',id:'pvIp',dir:'ltr',placeholder:'192.0.2.33'});
var prevPrefix=h('input',{type:'text',id:'pvPrefix',dir:'ltr',placeholder:'64:ff9b::/96'});
var prevOut=h('p',{class:'mono',id:'pvOut',dir:'ltr'});
var prevForm=h('section',{class:'card glass'},h('h2',{text:t('nat64Preview')}),h('div',{class:'radarform'},
h('div',{class:'field'},h('label',{for:'pvIp',text:t('previewIpv4')}),prevIp),
h('div',{class:'field'},h('label',{for:'pvPrefix',text:t('previewPrefix')}),prevPrefix)),
h('div',{class:'acts'},h('button',{class:'btn sm',type:'button',onclick:function(){api('POST','/api/nat64/preview',{ipv4:prevIp.value.trim(),prefix:prevPrefix.value.trim()}).then(function(d){prevOut.textContent=t('previewResult')+': '+d.mapped},function(e){prevOut.textContent=errText(e)})},text:t('previewRun')})),prevOut);
mount(seq,h('div',{class:'view'},pageHead('navNetwork','subNetwork'),form,cForm,prevForm))})}
/* ---- radar ---- */
function viewRadar(seq){return Promise.all([api('GET','/api/settings'),api('GET','/api/profiles?page=1&page_size=50')]).then(function(res){var s=res[0].settings;A.settingsCache=s;var profiles=res[1].items;
var customTa=h('textarea',{id:'rCustom',rows:'3',class:'mono',dir:'ltr',spellcheck:'false'});
var portsSel=[443,8443,2053,2083,2087,2096].map(function(p){var cb=h('input',{type:'checkbox',id:'rp'+p});cb.checked=p===443;return h('label',{class:'chip chipcb'},cb,String(p))});
var precSel=h('select',{id:'rPrec'},['fast','balanced','deep'].map(function(k){var o=h('option',{value:k,text:t('prec_'+k)});if(k==='balanced')o.selected=true;return o}));
var budgetNote=h('p',{class:'help',id:'rBudget'});
var status=h('p',{class:'help',id:'rStatus'});
var tableWrap=h('div',{id:'rTableWrap'});
var scanBtn=h('button',{class:'btn primary',type:'button',id:'rScan',text:t('scan')});
var applyWrap=h('div',{id:'rApply'});
function chosenPorts(){var p=[443,8443,2053,2083,2087,2096].filter(function(x){var el=$('rp'+x);return el&&el.checked});return p.length?p:[443]}
function showBudget(){var ports=chosenPorts(),n=radarBudget(ports.length,120);budgetNote.textContent=t('radarBudget',{n:fmtInt(n),p:fmtInt(ports.length)})}
showBudget();portsSel.forEach(function(lab){lab.firstChild.addEventListener('change',showBudget)});
scanBtn.addEventListener('click',function(){
if(A.radar&&A.radar.running){A.radar.cancel();status.textContent=t('scanStopped');scanBtn.textContent=t('scan');A.radar.running=false;return}
var extra=parseLines(customTa.value,200).list;
var ports=chosenPorts();
var need=radarBudget(ports.length,120);
var labels={};s.clean_ips.forEach(function(c){labels[c.ip]=c.label||''});
var picked=radarCandidates(s.clean_ips.map(function(c){return c.ip}),need,Math.random);
var targets=[];picked.forEach(function(ip){ports.forEach(function(p){targets.push({ip:ip,label:labels[ip]||'',port:p})})});
extra.forEach(function(c){ports.forEach(function(p){targets.push({ip:c.ip,label:c.label,port:p})})});
if(!targets.length){status.textContent=t('nothingToScan');return}
A.radarSel={};clear(applyWrap);
var r=new Radar({precision:precSel.value});A.radar=r;r.running=true;scanBtn.textContent=t('stopScan');
clear(tableWrap);tableWrap.appendChild(radarTable(r.results,A.radarSel,onToggle));status.textContent=t('scanning',{d:0,n:targets.length});
r.run(targets,function(done,total){status.textContent=t('scanning',{d:fmtInt(done),n:fmtInt(total)});clear(tableWrap);tableWrap.appendChild(radarTable(Radar.rank(r.results),A.radarSel,onToggle))}).then(function(ranked){r.running=false;scanBtn.textContent=t('scan');status.textContent=A.radar===r&&!r.cancelled?t('scanDone'):t('scanStopped');clear(tableWrap);tableWrap.appendChild(radarTable(ranked,A.radarSel,onToggle));renderApply(profiles)})});
function onToggle(r,checked){var k=r.ip+'|'+r.port;if(checked)A.radarSel[k]=r;else delete A.radarSel[k];renderApply(profiles)}
function renderApply(profiles){clear(applyWrap);var sel=Object.keys(A.radarSel).map(function(k){return A.radarSel[k]});if(!sel.length)return;
var profSel=h('select',{id:'rProfPick'},[h('option',{value:'',text:t('pickProfile')})].concat(profiles.map(function(p){return h('option',{value:p.id,text:p.name})})));
var savePorts=h('input',{type:'checkbox',id:'rSavePorts'});
applyWrap.appendChild(h('section',{class:'subcard glass'},h('p',{text:t('selectedCount',{n:fmtInt(sel.length)})}),
h('div',{class:'acts'},h('button',{class:'btn sm',type:'button',onclick:function(){applyToList(sel,false,savePorts.checked)},text:t('applyGlobal')}),h('button',{class:'btn sm',type:'button',onclick:function(){applyToList(sel,true,savePorts.checked)},text:t('applyAdd')})),
h('label',{class:'switch',for:'rSavePorts'},savePorts,h('span',{text:t('applyPorts')})),
h('div',{class:'field'},h('label',{for:'rProfPick',text:t('applyProfile')}),profSel,h('button',{class:'btn sm',type:'button',onclick:function(){if(profSel.value)applyToProfile(profSel.value,sel)},text:t('applyProfile')}))))}
function applyToList(sel,add,savePorts){var ips=sel.map(function(r){return{ip:r.ip,label:r.label}});var uniq=[];var seen={};(add?s.clean_ips.concat(ips):ips).forEach(function(c){if(!seen[c.ip]){seen[c.ip]=1;uniq.push(c)}});
var body={clean_ips:uniq.map(function(c){return c.label?c.ip+'#'+c.label:c.ip})};if(savePorts)body.ports=Array.from(new Set(sel.map(function(r){return r.port})));
api('PUT','/api/settings',body).then(function(){toast(t('applied'));A.settingsCache=null;renderView(false)},function(e){toast(errText(e),'err')})}
function applyToProfile(id,sel){var ips=sel.map(function(r){return r.label?r.ip+'#'+r.label:r.ip});
api('PUT','/api/profiles/'+id,{clean_ips:ips,use_clean_ips:true}).then(function(){toast(t('applied'))},function(e){toast(errText(e),'err')})}
var node=h('div',{class:'view'},pageHead('navRadar','subRadar'),
h('section',{class:'card glass'},h('p',{text:t('radarDesc')}),
h('div',{class:'radarform'},
h('div',{class:'field'},h('label',{text:t('radarFromList')}),h('p',{class:'help',text:t('selectedCount',{n:fmtInt(s.clean_ips.length)})})),
h('div',{class:'field'},h('label',{for:'rCustom',text:t('radarCustom')}),customTa),
h('div',{class:'field'},h('label',{text:t('radarPorts')}),h('div',{class:'chiplist'},portsSel)),
h('div',{class:'field'},h('label',{for:'rPrec',text:t('radarPrecision')}),precSel,h('span',{class:'help',text:t('radarPrecisionHelp')}))),
budgetNote,h('div',{class:'acts'},scanBtn),status),
h('section',{class:'card glass'},tableWrap),applyWrap);
mount(seq,node)})}
/* ---- settings ---- */
function viewSettings(seq){return api('GET','/api/settings').then(function(d){A.settingsCache=d.settings;var s=d.settings;
var kill=h('input',{type:'checkbox',id:'sKill',role:'switch'});kill.checked=s.kill_switch;
var blockPriv=h('input',{type:'checkbox',id:'sBlockPriv',role:'switch'});blockPriv.checked=s.block_private_dest;
var ret=h('input',{type:'number',id:'sRet',min:'7',max:'365',step:'1',value:String(s.audit_retention_days)});
var msg=h('div',{class:'banner err',role:'alert',hidden:true});
var form=h('form',{class:'card glass',novalidate:true},h('h2',{text:t('setTitle')}),
h('div',{class:'field'},h('label',{class:'switch',for:'sKill'},kill,h('span',{text:t('killSwitch')})),h('span',{class:'help',text:t('killHelp')})),
h('div',{class:'field'},h('label',{class:'switch',for:'sBlockPriv'},blockPriv,h('span',{text:t('blockPrivate')})),h('span',{class:'help',text:t('blockPrivateHelp')})),
h('div',{class:'field'},h('label',{for:'sRet',text:t('retention')}),ret,h('span',{class:'ferr',id:'sRetErr',hidden:true})),
msg,h('div',{class:'acts'},h('button',{class:'btn primary',type:'submit',id:'sSave',text:t('save')})));
form.addEventListener('submit',function(ev){ev.preventDefault();var b=$('sSave');b.disabled=true;b.textContent=t('saving');msg.hidden=true;setErr('sRet','');
api('PUT','/api/settings',{kill_switch:kill.checked,block_private_dest:blockPriv.checked,audit_retention_days:Number(ret.value)}).then(function(){toast(t('saved'));A.settingsCache=null;renderView(true)},function(e){b.disabled=false;b.textContent=t('save');if(e.fields&&e.fields.audit_retention_days)setErr('sRet',t('v.'+e.fields.audit_retention_days));msg.textContent=errText(e);msg.hidden=false})});
var curPw=h('input',{type:'password',id:'adminCurPw',maxlength:'256',autocomplete:'current-password',dir:'ltr'});
var newPw=h('input',{type:'password',id:'adminNewPw',maxlength:'256',minlength:'12',autocomplete:'new-password',dir:'ltr'});
var confirmPw=h('input',{type:'password',id:'adminConfirmPw',maxlength:'256',autocomplete:'new-password',dir:'ltr'});
var pwMsg=h('div',{class:'banner err',role:'alert',hidden:true});
var pwForm=h('form',{class:'card glass',novalidate:true},h('h2',{text:t('adminPwTitle')}),
 h('p',{class:'help',text:t('adminPwHelp')}),
 h('div',{class:'field'},h('label',{for:'adminCurPw',text:t('adminPwCurrent')}),curPw),
 h('div',{class:'field'},h('label',{for:'adminNewPw',text:t('adminPwNew')}),newPw),
 h('div',{class:'field'},h('label',{for:'adminConfirmPw',text:t('adminPwConfirm')}),confirmPw),pwMsg,
 h('div',{class:'acts'},h('button',{class:'btn primary',type:'submit',id:'adminPwSave',text:t('adminPwSave')})));
pwForm.addEventListener('submit',function(ev){ev.preventDefault();pwMsg.hidden=true;
 if(newPw.value.length<12){pwMsg.textContent=t('adminPwShort');pwMsg.hidden=false;return}
 if(newPw.value!==confirmPw.value){pwMsg.textContent=t('adminPwMismatch');pwMsg.hidden=false;return}
 var b=$('adminPwSave');b.disabled=true;b.textContent=t('saving');
 api('POST','/api/admin/password',{current_password:curPw.value,new_password:newPw.value}).then(function(){curPw.value='';newPw.value='';confirmPw.value='';b.disabled=false;b.textContent=t('adminPwSave');toast(t('adminPwChanged'))},function(e){b.disabled=false;b.textContent=t('adminPwSave');pwMsg.textContent=errText(e);pwMsg.hidden=false})});
var softNote=h('section',{class:'card glass banner warn'},h('h2',{text:t('softTitle')}),h('p',{text:t('softBody')}));
var imp=h('textarea',{id:'impTxt',rows:'6',dir:'ltr',spellcheck:'false','aria-label':t('importLabel'),placeholder:t('importPh')});var impErr=h('div',{class:'banner err',role:'alert',hidden:true});
var file=h('input',{type:'file',id:'impFile',accept:'application/json,.json',class:'sr',tabindex:'-1'});
file.addEventListener('change',function(){var f=file.files&&file.files[0];if(!f)return;impErr.hidden=true;if(f.size>16384){impErr.textContent=t('e.file_large');file.value='';impErr.hidden=false;return}f.text().then(function(tx){imp.value=tx;file.value=''})});
var expCard=h('section',{class:'card glass'},h('h2',{text:t('expTitle')}),h('p',{class:'help',text:t('expHelp')}),
h('div',{class:'acts'},h('button',{class:'btn',type:'button',onclick:doExport,text:t('exportBtn')})),
h('div',{class:'field'},h('label',{for:'impTxt',text:t('importLabel')}),imp),impErr,
h('div',{class:'acts'},h('button',{class:'btn',type:'button',onclick:function(){file.click()},text:t('importFile')}),file,h('button',{class:'btn primary',type:'button',onclick:function(ev){doImport(imp,impErr,ev.currentTarget)},text:t('importBtn')})));
mount(seq,h('div',{class:'view'},pageHead('navSettings','subSettings'),form,pwForm,softNote,expCard))})}
function doExport(){api('GET','/api/settings/export').then(function(d){var blob=new Blob([JSON.stringify(d,null,2)],{type:'application/json'});var u=URL.createObjectURL(blob);var a=h('a',{href:u,download:'goonix-settings.json'});document.body.appendChild(a);a.click();document.body.removeChild(a);setTimeout(function(){URL.revokeObjectURL(u)},4000);toast(t('tExported'))},function(e){toast(errText(e),'err')})}
function doImport(imp,box,opener){box.hidden=true;var raw=imp.value.trim(),obj;if(raw.length>16384){box.textContent=t('e.file_large');box.hidden=false;return}
try{obj=JSON.parse(raw)}catch(e){box.textContent=t('e.bad_json');box.hidden=false;return}
confirmAsk({title:t('importConfirmTitle'),body:t('importConfirmBody'),ok:t('importConfirm'),danger:false},opener).then(function(yes){if(!yes)return;api('POST','/api/settings/import',obj).then(function(){toast(t('tImported'));A.settingsCache=null;renderView(true)},function(e){box.textContent=errText(e);box.hidden=false})})}
/* ---- audit ---- */
function viewAudit(seq){A.audit.items=[];A.audit.next=null;return loadAudit(null).then(function(){drawAudit(seq)})}
function loadAudit(before){return api('GET','/api/audit?limit=25'+(before?'&before='+before:'')).then(function(d){A.audit.items=A.audit.items.concat(d.items);A.audit.next=d.next_cursor})}
function drawAudit(seq){var items=A.audit.items;var body=items.length?h('div',{class:'audit'},items.map(function(a){return h('div',{class:'row'},h('span',{class:'a',text:actLabel(a.action)}),h('span',{class:'help mono',dir:'ltr',text:a.target||''}),h('span',{class:'help',text:fmtDate(a.ts,true)}))})):h('p',{class:'help',text:t('noAudit')});
var more=A.audit.next?h('div',{class:'pager'},h('button',{class:'btn',type:'button',onclick:function(ev){var b=ev.currentTarget;b.disabled=true;loadAudit(A.audit.next).then(function(){if(seq===A.seq&&A.view==='audit')drawAudit(seq)},function(e){b.disabled=false;toast(errText(e),'err')})},text:t('loadMore')})):null;
mount(seq,h('div',{class:'view'},pageHead('navActivity','subActivity'),h('section',{class:'card glass'},body),more))}
/* ---- boot ---- */
function bind(){bindCommon();
$('logoutBtn').addEventListener('click',function(){var b=$('logoutBtn');b.disabled=true;api('POST','/api/logout',{}).then(function(){A.authed=false;A.csrf=null;showLogin();toast(t('tLoggedOut'))},function(e){toast(errText(e),'err')}).then(function(){b.disabled=false})});
$('nav').addEventListener('click',function(e){var b=e.target.closest('button[data-view]');if(!b)return;var v=b.getAttribute('data-view');if(location.hash==='#/'+v)routeFromHash();else location.hash='#/'+v});
window.addEventListener('hashchange',function(){if(A.authed)routeFromHash()});
$('showPw').addEventListener('click',function(){var p=$('pw');p.type=p.type==='password'?'text':'password';applyI18n()});
$('loginForm').addEventListener('submit',function(ev){ev.preventDefault();var b=$('loginBtn'),box=$('loginErr'),pw=$('pw');box.hidden=true;pw.removeAttribute('aria-invalid');
if(!pw.value){pw.setAttribute('aria-invalid','true');box.textContent=t('v.required');box.hidden=false;return}
b.disabled=true;b.textContent=t('signingIn');
api('POST','/api/login',{password:pw.value}).then(function(d){A.csrf=d.csrf;A.authed=true;pw.value='';pw.type='password';showApp()},function(e){pw.setAttribute('aria-invalid','true');box.textContent=errText(e);box.hidden=false;pw.focus()}).then(function(){b.disabled=false;b.textContent=t('signIn')})});
$('profForm').addEventListener('submit',submitEditor);
$('profCancel').addEventListener('click',function(){closeDlg($('profDlg'))});
$('subClose').addEventListener('click',function(){closeDlg($('subDlg'))});
$('rotCancel').addEventListener('click',function(){closeDlg($('rotDlg'))});
['rotToken','rotUuid','rotTrojan','rotAll'].forEach(function(id){$(id).addEventListener('click',function(){doRotate({rotToken:'token',rotUuid:'uuid',rotTrojan:'trojan',rotAll:'all'}[id])})});
$('cfDlg').addEventListener('close',function(){var d=$('cfDlg');if(d._res){var r=d._res;d._res=null;r(d.returnValue==='ok')}var o=d._opener;if(o&&document.contains(o))o.focus()});
$('cfOk').addEventListener('click',function(){$('cfDlg').close('ok')});$('cfCancel').addEventListener('click',function(){$('cfDlg').close('cancel')});
['profDlg','cfDlg','subDlg','rotDlg'].forEach(function(id){$(id).addEventListener('click',function(e){if(e.target===$(id)){if(id==='cfDlg')$(id).close('cancel');else closeDlg($(id))}})});
S.onLang=function(){if(A.authed)renderView(true)}}
function boot(){bind();applyI18n();
api('GET','/api/session').then(function(d){A.csrf=d.csrf;A.authed=true;showApp()},function(e){showLogin();if(e.code==='not_configured'||e.code==='unavailable'){var b=$('loginErr');b.textContent=errText(e);b.hidden=false;$('loginBtn').disabled=e.code==='not_configured'}})}
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',boot);else boot();
})();
</script>
</body>
</html>
`;
const USER_TEMPLATE = String.raw`<!doctype html>
<html lang="en" dir="ltr" data-mode="light" data-theme="aurora">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="light dark">
<meta name="referrer" content="no-referrer">
<title>GOONIX VPN</title>
<link rel="icon" href="data:image/jpeg;base64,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">
<script nonce="__NONCE__">(function(){try{var d=document.documentElement,L=null,M=null,T=null;try{L=localStorage.getItem('goonix.lang');M=localStorage.getItem('goonix.mode');T=localStorage.getItem('goonix.theme')}catch(e){}var themes=['aurora','sunset','ocean','neon','midnight','forest','blossom','graphite'];if(L!=='fa'&&L!=='en'){var nl=(navigator.languages&&navigator.languages[0])||navigator.language||'';L=/^fa(-|_|$)/i.test(nl)?'fa':'en'}if(M!=='light'&&M!=='dark')M=(window.matchMedia&&matchMedia('(prefers-color-scheme: dark)').matches)?'dark':'light';if(themes.indexOf(T)<0)T='aurora';d.setAttribute('lang',L);d.setAttribute('dir',L==='fa'?'rtl':'ltr');d.setAttribute('data-mode',M);d.setAttribute('data-theme',T)}catch(e){}})();</script>
<style nonce="__NONCE__">
:root{--ease-spring:cubic-bezier(0.34,1.56,0.64,1);--ease-out:cubic-bezier(0.22,1,0.36,1);--ease-in-out:cubic-bezier(0.65,0,0.35,1);--dur-fast:140ms;--dur-base:220ms;--dur-slow:380ms;--dur-sheet:480ms;--r:28px;--r-md:22px;--r-sm:20px;--pill:999px;--tap:48px}
[data-mode="light"]{color-scheme:light;--text:#0f1424;--muted:#39425c;--glass:rgba(255,255,255,.64);--glass-border:rgba(255,255,255,.8);--hl:rgba(255,255,255,.95);--surface-solid:#f6f8ff;--field:rgba(255,255,255,.82);--field-border:#58628a;--shadow:0 10px 30px rgba(30,40,90,.14);--track:rgba(15,20,36,.14)}
[data-mode="dark"]{color-scheme:dark;--text:#f2f4ff;--muted:#bdc4e2;--glass:rgba(20,24,48,.6);--glass-border:rgba(255,255,255,.16);--hl:rgba(255,255,255,.2);--surface-solid:#12162b;--field:rgba(8,11,28,.55);--field-border:#8f99c0;--shadow:0 12px 34px rgba(0,0,0,.45);--track:rgba(255,255,255,.16)}
[data-theme="aurora"][data-mode="light"]{--bg1:#dcfbf1;--bg2:#e4e8ff;--bg3:#f1e4ff;--accent:#0a6f61;--accent2:#0f8472;--accent-ink:#ffffff;--glow:rgba(20,184,166,.35);--tint:rgba(20,184,166,.12);--ok:#0a6a39;--warn:#7f4a00;--err:#a80f20;--focus:#0a6f61}
[data-theme="aurora"][data-mode="dark"]{--bg1:#03201e;--bg2:#0a0f2e;--bg3:#1b0a33;--accent:#5eead4;--accent2:#34cdb8;--accent-ink:#031612;--glow:rgba(94,234,212,.35);--tint:rgba(94,234,212,.1);--ok:#6ee7a5;--warn:#ffc857;--err:#ff9090;--focus:#5eead4}
[data-theme="sunset"][data-mode="light"]{--bg1:#ffe9d6;--bg2:#ffdce6;--bg3:#ffefc4;--accent:#a63a05;--accent2:#bd4a0e;--accent-ink:#ffffff;--glow:rgba(249,115,22,.35);--tint:rgba(249,115,22,.12);--ok:#0b6a3a;--warn:#7a4600;--err:#a50d27;--focus:#a63a05}
[data-theme="sunset"][data-mode="dark"]{--bg1:#2b0f12;--bg2:#3a1021;--bg3:#2c1707;--accent:#ffab74;--accent2:#ff9055;--accent-ink:#2a0d02;--glow:rgba(255,144,85,.35);--tint:rgba(255,144,85,.1);--ok:#72e5a0;--warn:#ffd166;--err:#ff9a9a;--focus:#ffab74}
[data-theme="ocean"][data-mode="light"]{--bg1:#def1ff;--bg2:#d9f6ff;--bg3:#e6e9ff;--accent:#0a589b;--accent2:#0f6cb8;--accent-ink:#ffffff;--glow:rgba(14,165,233,.35);--tint:rgba(14,165,233,.12);--ok:#0a6b3c;--warn:#7e4b00;--err:#a90f1f;--focus:#0a589b}
[data-theme="ocean"][data-mode="dark"]{--bg1:#031b30;--bg2:#052a42;--bg3:#0a1233;--accent:#7accff;--accent2:#52b8f5;--accent-ink:#03182a;--glow:rgba(82,184,245,.35);--tint:rgba(82,184,245,.1);--ok:#6fe8a8;--warn:#ffc95a;--err:#ff9393;--focus:#7accff}
[data-theme="neon"][data-mode="light"]{--bg1:#f7e6ff;--bg2:#e2fff1;--bg3:#fff6d6;--accent:#9d0f80;--accent2:#b3159a;--accent-ink:#ffffff;--glow:rgba(217,70,239,.38);--tint:rgba(217,70,239,.12);--ok:#09693a;--warn:#7b4800;--err:#ab0d22;--focus:#9d0f80}
[data-theme="neon"][data-mode="dark"]{--bg1:#0d0216;--bg2:#05161c;--bg3:#16031f;--accent:#ff7ee0;--accent2:#ff5fd5;--accent-ink:#240420;--glow:rgba(255,95,213,.4);--tint:rgba(255,95,213,.1);--ok:#7dffb2;--warn:#ffe066;--err:#ff9aa8;--focus:#7dfcff}
[data-theme="midnight"][data-mode="light"]{--bg1:#e7eaff;--bg2:#eceffc;--bg3:#e1e4f6;--accent:#343fc0;--accent2:#4650d6;--accent-ink:#ffffff;--glow:rgba(99,102,241,.35);--tint:rgba(99,102,241,.12);--ok:#0b6a3a;--warn:#7c4900;--err:#a80f22;--focus:#343fc0}
[data-theme="midnight"][data-mode="dark"]{--bg1:#04050e;--bg2:#090c23;--bg3:#0d1131;--accent:#9aa7ff;--accent2:#7f8dff;--accent-ink:#070a24;--glow:rgba(127,141,255,.35);--tint:rgba(127,141,255,.1);--ok:#74e6a6;--warn:#ffc65c;--err:#ff9595;--focus:#9aa7ff}
[data-theme="forest"][data-mode="light"]{--bg1:#e3f6e6;--bg2:#eef6df;--bg3:#e0f2ec;--accent:#1b6430;--accent2:#237a3b;--accent-ink:#ffffff;--glow:rgba(34,197,94,.33);--tint:rgba(34,197,94,.12);--ok:#0b6c35;--warn:#7a4800;--err:#a60e1f;--focus:#1b6430}
[data-theme="forest"][data-mode="dark"]{--bg1:#03130a;--bg2:#0a1f11;--bg3:#0e1c10;--accent:#86e8a0;--accent2:#5fd47f;--accent-ink:#04170a;--glow:rgba(95,212,127,.33);--tint:rgba(95,212,127,.1);--ok:#7cf0a8;--warn:#ffd067;--err:#ff9c9c;--focus:#86e8a0}
[data-theme="blossom"][data-mode="light"]{--bg1:#ffe3ee;--bg2:#ffe9f5;--bg3:#f9e6ff;--accent:#a50f49;--accent2:#bb1a5a;--accent-ink:#ffffff;--glow:rgba(244,63,125,.34);--tint:rgba(244,63,125,.12);--ok:#0a6a3a;--warn:#7b4700;--err:#a30d1c;--focus:#a50f49}
[data-theme="blossom"][data-mode="dark"]{--bg1:#2b0a19;--bg2:#3a0f27;--bg3:#290a2b;--accent:#ff93bd;--accent2:#ff72a6;--accent-ink:#2a0514;--glow:rgba(255,114,166,.36);--tint:rgba(255,114,166,.1);--ok:#72e8a6;--warn:#ffd166;--err:#ffa0a0;--focus:#ffb8d4}
[data-theme="graphite"][data-mode="light"]{--bg1:#eceef1;--bg2:#e3e6ea;--bg3:#f2f3f5;--accent:#3b4655;--accent2:#4a5668;--accent-ink:#ffffff;--glow:rgba(100,116,139,.32);--tint:rgba(100,116,139,.1);--ok:#0b6a3a;--warn:#7a4800;--err:#a60e1f;--focus:#2d3746}
[data-theme="graphite"][data-mode="dark"]{--bg1:#0b0d11;--bg2:#14171d;--bg3:#101318;--accent:#c6cdd9;--accent2:#aeb7c6;--accent-ink:#0a0d12;--glow:rgba(174,183,198,.28);--tint:rgba(174,183,198,.08);--ok:#7cf0a8;--warn:#ffd067;--err:#ff9c9c;--focus:#dde3ec}
*,*::before,*::after{box-sizing:border-box}
html{-webkit-text-size-adjust:100%;text-size-adjust:100%}
body{margin:0;min-height:100dvh;color:var(--text);font:16px/1.55 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Tahoma,"Noto Sans Arabic","Noto Sans",Arial,sans-serif;background:linear-gradient(135deg,var(--bg1),var(--bg2) 55%,var(--bg3));background-attachment:fixed;overflow-x:hidden;padding-block-end:calc(92px + env(safe-area-inset-bottom,0px))}
h1,h2,h3,p{margin:0}
h1{font-size:clamp(1.5rem,5vw,2rem);line-height:1.25}
h2{font-size:1.25rem;line-height:1.3}
h3{font-size:1.05rem;line-height:1.35}
a{color:var(--accent);text-underline-offset:3px}
[hidden]{display:none!important}
:focus-visible{outline:3px solid var(--focus);outline-offset:3px;border-radius:8px}
.sr{position:absolute;inline-size:1px;block-size:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
.skip{position:fixed;inset-block-start:8px;inset-inline-start:8px;z-index:100;padding:12px 18px;border-radius:var(--r-sm);background:var(--surface-solid);color:var(--text);transform:translateY(-200%)}
.skip:focus{transform:none}
.blobs{position:fixed;inset:0;overflow:hidden;pointer-events:none;z-index:0}
.blob{position:absolute;inline-size:min(60vw,420px);block-size:min(60vw,420px);border-radius:50%;background:radial-gradient(circle at 30% 30%,var(--glow),transparent 70%);opacity:.75;will-change:transform;animation:drift 26s var(--ease-in-out) infinite alternate}
.blob:nth-child(1){inset-block-start:-8%;inset-inline-start:-6%}
.blob:nth-child(2){inset-block-start:12%;inset-inline-end:-10%;animation-duration:32s;animation-delay:-6s}
.blob:nth-child(3){inset-block-end:-10%;inset-inline-start:18%;animation-duration:29s;animation-delay:-11s}
.blob:nth-child(4){inset-block-end:8%;inset-inline-end:6%;inline-size:min(40vw,280px);block-size:min(40vw,280px);animation-duration:35s;animation-delay:-3s}
.blob:nth-child(5){inset-block-start:42%;inset-inline-start:40%;inline-size:min(34vw,240px);block-size:min(34vw,240px);animation-duration:38s;animation-delay:-15s;opacity:.5}
@keyframes drift{from{transform:translate3d(0,0,0) scale(1)}to{transform:translate3d(6vw,4vh,0) scale(1.18)}}
html[data-paused="1"] .blob{animation-play-state:paused}
.glass{position:relative;background:linear-gradient(135deg,var(--tint),transparent 62%),var(--glass);-webkit-backdrop-filter:blur(24px) saturate(1.8);backdrop-filter:blur(24px) saturate(1.8);border:1px solid var(--glass-border);border-radius:var(--r);box-shadow:var(--shadow),inset 0 1px 0 var(--hl)}
@supports not ((backdrop-filter:blur(1px)) or (-webkit-backdrop-filter:blur(1px))){.glass,.infopop,dialog{background:var(--surface-solid)}}
.app{position:relative;z-index:1;inline-size:min(1120px,100%);margin-inline:auto;padding:16px;padding-inline:max(16px,env(safe-area-inset-left,0px),env(safe-area-inset-right,0px));display:flex;flex-direction:column;gap:16px}
.toolbar{display:flex;flex-wrap:wrap;align-items:center;gap:10px;padding:10px 14px;border-radius:var(--r)}
.brand{display:flex;align-items:center;gap:10px;margin-inline-end:auto;font-weight:700;letter-spacing:.2px}
.logo{inline-size:40px;block-size:40px;border-radius:14px;display:grid;place-items:center;background:linear-gradient(135deg,var(--accent2),var(--accent));color:var(--accent-ink);font-weight:800;box-shadow:0 0 18px var(--glow)}
.ver{font-size:.78rem;color:var(--muted);font-weight:600}
.tools{display:flex;flex-wrap:wrap;align-items:center;gap:8px}
.btn,.iconbtn,select,input,textarea{font:inherit;color:var(--text)}
.btn{min-block-size:var(--tap);padding:10px 22px;border-radius:var(--r-sm);border:1px solid var(--field-border);background:var(--field);cursor:pointer;display:inline-flex;align-items:center;justify-content:center;gap:8px;font-weight:600;text-decoration:none;transition:background-color var(--dur-base) var(--ease-out),border-color var(--dur-base) var(--ease-out),box-shadow var(--dur-base) var(--ease-out),transform var(--dur-fast) var(--ease-out),opacity var(--dur-base) var(--ease-out)}
.btn:hover{box-shadow:0 0 0 3px var(--glow)}
.btn:active{transform:scale(.97)}
.btn.primary{background:linear-gradient(135deg,var(--accent2),var(--accent));color:var(--accent-ink);border-color:transparent;box-shadow:0 6px 18px var(--glow),inset 0 1px 0 var(--hl)}
.btn.danger{border-color:var(--err);color:var(--err)}
.btn.sm{min-block-size:44px;padding:8px 16px}
.btn:disabled,.iconbtn:disabled,select:disabled,input:disabled{opacity:.55;cursor:not-allowed;box-shadow:none;transform:none}
.iconbtn{inline-size:44px;block-size:44px;border-radius:50%;border:1px solid var(--field-border);background:var(--field);display:inline-grid;place-items:center;cursor:pointer;padding:0;transition:background-color var(--dur-base) var(--ease-out),box-shadow var(--dur-base) var(--ease-out),transform var(--dur-fast) var(--ease-out)}
.iconbtn:hover{box-shadow:0 0 0 3px var(--glow)}
.iconbtn:active{transform:scale(.94)}
.iconbtn svg{inline-size:20px;block-size:20px;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
.lang-btn{inline-size:auto;border-radius:var(--r-sm);padding-inline:14px;font-weight:700}
select,input[type=text],input[type=password],input[type=number],input[type=date],input[type=search],textarea{inline-size:100%;min-block-size:var(--tap);padding:10px 16px;border-radius:var(--r-sm);border:1px solid var(--field-border);background:var(--field);transition:border-color var(--dur-base) var(--ease-out),box-shadow var(--dur-base) var(--ease-out)}
.toolbar select{inline-size:auto;min-inline-size:120px;padding-inline-end:12px}
textarea{resize:vertical;min-block-size:96px}
input::placeholder,textarea::placeholder{color:var(--muted);opacity:1}
[aria-invalid="true"]{border-color:var(--err)!important}
label{font-weight:600;font-size:.92rem}
.field{display:flex;flex-direction:column;gap:6px}
.field .help,.help{font-size:.84rem;color:var(--muted)}
.field .ferr{font-size:.84rem;color:var(--err);font-weight:600}
.nav{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:6px;padding:6px;border-radius:var(--r)}
.nav button{min-block-size:var(--tap);border:1px solid transparent;border-radius:var(--r-sm);background:transparent;color:var(--text);font-weight:600;cursor:pointer;padding:8px 6px;transition:background-color var(--dur-base) var(--ease-out),color var(--dur-base) var(--ease-out),box-shadow var(--dur-base) var(--ease-out)}
.nav button:hover{background:var(--tint)}
.nav button[aria-current="page"]{background:var(--field);color:var(--accent);border-color:var(--accent);box-shadow:0 0 14px var(--glow)}
.view{display:flex;flex-direction:column;gap:16px;animation:rise var(--dur-slow) var(--ease-out) both}
@keyframes rise{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}
.card{padding:20px;display:flex;flex-direction:column;gap:14px}
.grid{display:grid;gap:16px;grid-template-columns:repeat(auto-fit,minmax(min(100%,240px),1fr))}
.head{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between}
.kpi{display:flex;flex-direction:column;gap:6px}
.kpi .v{font-size:1.9rem;font-weight:800;line-height:1.1}
.kpi .l{color:var(--muted);font-size:.9rem;font-weight:600}
.badge{display:inline-flex;align-items:center;gap:6px;padding:3px 12px;border-radius:var(--pill);border:1px solid currentColor;font-size:.82rem;font-weight:700;background:var(--field)}
.badge::before{content:"";inline-size:8px;block-size:8px;border-radius:50%;background:currentColor}
.s-active,.s-ok{color:var(--ok)}.s-pending,.s-warn{color:var(--warn)}.s-disabled{color:var(--muted)}.s-expired,.s-err{color:var(--err)}
.bar{display:flex;block-size:14px;border-radius:var(--pill);overflow:hidden;background:var(--track);border:1px solid var(--field-border)}
.bar i{display:block;block-size:100%;flex:var(--w,0) 0 0;min-inline-size:0}
.bar .b-active{background:var(--ok)}.bar .b-pending{background:var(--warn)}.bar .b-disabled{background:var(--muted)}.bar .b-expired{background:var(--err)}
.legend{display:flex;flex-wrap:wrap;gap:8px 16px;font-size:.88rem}
.rows{display:flex;flex-direction:column;gap:10px}
.row{display:flex;flex-wrap:wrap;gap:6px 14px;align-items:center;justify-content:space-between;padding:10px 0;border-block-end:1px solid var(--track)}
.row:last-child{border-block-end:0}
.row .k{color:var(--muted);font-weight:600}
.recs{display:grid;gap:14px;grid-template-columns:repeat(auto-fill,minmax(min(100%,320px),1fr))}
.rec{padding:18px;display:flex;flex-direction:column;gap:10px;min-inline-size:0}
.rec h3{overflow-wrap:anywhere}
.rec .meta{display:grid;grid-template-columns:auto 1fr;gap:4px 12px;font-size:.9rem}
.rec .meta dt{color:var(--muted);font-weight:600}.rec .meta dd{margin:0;overflow-wrap:anywhere}
.rec .notes{font-size:.9rem;color:var(--muted);white-space:pre-wrap;overflow-wrap:anywhere;display:-webkit-box;-webkit-line-clamp:3;-webkit-box-orient:vertical;overflow:hidden}
.acts{display:flex;gap:8px;flex-wrap:wrap;margin-block-start:auto}
.filters{display:grid;gap:10px;grid-template-columns:minmax(0,2fr) minmax(0,1fr) auto}
.pager{display:flex;align-items:center;justify-content:center;gap:12px;flex-wrap:wrap}
.banner{padding:12px 16px;border-radius:var(--r-sm);border:1px solid currentColor;background:var(--field);font-weight:600}
.banner.ok{color:var(--ok)}.banner.warn{color:var(--warn)}.banner.err{color:var(--err)}
.empty{text-align:center;padding:36px 16px;display:flex;flex-direction:column;gap:10px;align-items:center}
.skeleton{position:relative;overflow:hidden;border-radius:var(--r-md);background:var(--track);min-block-size:90px}
.skeleton::after{content:"";position:absolute;inset:0;background:linear-gradient(90deg,transparent,var(--hl),transparent);opacity:.5;transform:translateX(-100%);animation:shimmer 1.4s var(--ease-in-out) infinite}
[dir="rtl"] .skeleton::after{animation-direction:reverse}
@keyframes shimmer{to{transform:translateX(100%)}}
.spinner{inline-size:18px;block-size:18px;border-radius:50%;border:3px solid currentColor;border-inline-end-color:transparent;animation:spin .8s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
.switch{display:flex;align-items:center;gap:12px;min-block-size:var(--tap);cursor:pointer}
.switch input{appearance:none;-webkit-appearance:none;inline-size:54px;block-size:32px;min-block-size:0;padding:0;border-radius:var(--pill);border:1px solid var(--field-border);background:var(--track);position:relative;flex:none;cursor:pointer;transition:background-color var(--dur-base) var(--ease-out)}
.switch input::after{content:"";position:absolute;inset-block-start:3px;inset-inline-start:3px;inline-size:24px;block-size:24px;border-radius:50%;background:var(--text);transition:transform var(--dur-base) var(--ease-spring)}
.switch input:checked{background:var(--accent)}
.switch input:checked::after{transform:translateX(22px);background:var(--accent-ink)}
[dir="rtl"] .switch input:checked::after{transform:translateX(-22px)}
.login{inline-size:min(440px,100%);margin:6vh auto 0;padding:28px;display:flex;flex-direction:column;gap:18px}
.audit{display:flex;flex-direction:column}
.audit .row .a{font-weight:700}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.85rem;overflow-wrap:anywhere}
dialog{color:var(--text);background:var(--surface-solid);border:1px solid var(--glass-border);border-radius:var(--r);padding:0;inline-size:min(520px,calc(100vw - 24px));max-block-size:calc(100dvh - 24px);box-shadow:var(--shadow)}
dialog::backdrop{background:rgba(5,8,20,.45)}
dialog[open]{animation:sheet var(--dur-sheet) var(--ease-spring) both}
@keyframes sheet{from{opacity:0;transform:translateY(24px) scale(.96)}to{opacity:1;transform:none}}
dialog form,.dlg{padding:22px;display:flex;flex-direction:column;gap:14px}
.dlg-acts{display:flex;gap:10px;justify-content:flex-end;flex-wrap:wrap}
.toasts{position:fixed;inset-inline:12px;inset-block-start:calc(12px + env(safe-area-inset-top,0px));z-index:60;display:flex;flex-direction:column;align-items:center;gap:8px;pointer-events:none}
.toast{pointer-events:auto;max-inline-size:min(520px,100%);padding:12px 18px;border-radius:var(--r-sm);background:var(--surface-solid);border:1px solid currentColor;font-weight:600;box-shadow:var(--shadow);animation:rise var(--dur-base) var(--ease-out) both}
.toast.ok{color:var(--ok)}.toast.err{color:var(--err)}.toast.warn{color:var(--warn)}
.toast span{color:var(--text)}
.wm{position:fixed;inset-inline:0;inset-block-end:calc(14px + env(safe-area-inset-bottom,0px));margin-inline:auto;inline-size:max-content;max-inline-size:calc(100vw - 140px);white-space:nowrap;z-index:40;padding:8px 18px;border-radius:var(--pill);background:var(--surface-solid);border:1px solid var(--glass-border);color:var(--text);font-size:.85rem;font-weight:700;letter-spacing:.3px;text-align:center;direction:ltr;box-shadow:var(--shadow)}
.infobtn{position:fixed;inset-inline-end:max(14px,env(safe-area-inset-right,0px));inset-block-end:calc(10px + env(safe-area-inset-bottom,0px));z-index:50;inline-size:48px;block-size:48px;background:var(--surface-solid);font-weight:800;font-size:1.2rem;box-shadow:var(--shadow),0 0 14px var(--glow)}
.infopop{position:fixed;inset-inline-end:max(14px,env(safe-area-inset-right,0px));inset-block-end:calc(70px + env(safe-area-inset-bottom,0px));z-index:55;inline-size:min(340px,calc(100vw - 28px));max-block-size:calc(100dvh - 100px);overflow:auto;padding:20px;border-radius:var(--r);background:var(--surface-solid);border:1px solid var(--glass-border);box-shadow:var(--shadow),0 0 24px var(--glow);display:flex;flex-direction:column;gap:12px;transform-origin:bottom right;animation:pop var(--dur-base) var(--ease-spring) both}
[dir="rtl"] .infopop{transform-origin:bottom left}
@keyframes pop{from{opacity:0;transform:scale(.9) translateY(8px)}to{opacity:1;transform:none}}
.infopop .ln{display:flex;align-items:center;gap:10px;min-block-size:44px;font-weight:600}
.tg svg{inline-size:20px;block-size:20px;fill:currentColor;flex:none}
.sep{border:0;border-block-start:1px solid var(--track);margin:0}
[dir="rtl"] .flip{transform:scaleX(-1)}
@media (max-width:560px){.filters{grid-template-columns:1fr}.toolbar{padding:10px}.nav button{font-size:.88rem}.card{padding:16px}.login{padding:20px}.tools .lbl{display:none}}
@media (prefers-reduced-motion:reduce){.blob,.view,.skeleton::after,.spinner,dialog[open],.infopop,.toast{animation:none!important}.btn,.iconbtn,.nav button,.switch input,.switch input::after{transition:none!important}.skeleton::after{display:none}.spinner{border-inline-end-color:currentColor}}
[data-mode="light"] .i-sun{display:none}[data-mode="dark"] .i-moon{display:none}
.pwrow{display:flex;gap:8px;align-items:center}.pwrow input{flex:1;min-inline-size:0}
.stack{display:flex;flex-direction:column;gap:14px}
@media (max-width:420px){.wm{font-size:.76rem;padding:8px 12px;letter-spacing:0}.nav button{font-size:.8rem;padding-inline:2px;overflow-wrap:anywhere}}
.logo-img{display:block;object-fit:contain;border-radius:14px;background:transparent}
.brand .logo-img{inline-size:40px;block-size:40px;box-shadow:0 0 18px var(--glow)}
.login .logo-img{inline-size:88px;block-size:88px;margin-inline:auto;box-shadow:0 0 28px var(--glow)}
.uhead .logo-img{inline-size:52px;block-size:52px;box-shadow:0 0 20px var(--glow)}
.nav{grid-template-columns:repeat(6,minmax(0,1fr))}
@media (max-width:860px){.nav{grid-template-columns:repeat(3,minmax(0,1fr))}}
.sub{color:var(--muted);font-size:.92rem;margin-block-start:-6px}
.proto-badges{display:flex;gap:6px;flex-wrap:wrap}
.proto{font-size:.72rem;font-weight:700;padding:2px 8px;border-radius:var(--pill);border:1px solid var(--field-border);background:var(--field)}
.subcard{padding:18px;display:flex;flex-direction:column;gap:12px}
.linkrow{display:flex;gap:8px;align-items:stretch;flex-wrap:wrap}
.linkrow .mono{flex:1;min-inline-size:160px;padding:10px 14px;border-radius:var(--r-sm);background:var(--field);border:1px solid var(--field-border);overflow-wrap:anywhere;direction:ltr;text-align:start}
.fmtlist{display:flex;gap:8px;flex-wrap:wrap}
.qrbox{display:flex;justify-content:center;padding:14px;background:#fff;border-radius:var(--r-md)}
.qrbox canvas{image-rendering:pixelated;max-inline-size:min(72vw,288px);max-block-size:min(72vw,288px)}
.cfglist{display:flex;flex-direction:column;gap:8px;max-block-size:260px;overflow-y:auto;overflow-x:auto}
.cfgrow{display:flex;gap:8px;align-items:center;padding:8px 10px;border-radius:var(--r-sm);background:var(--field);border:1px solid var(--track)}
.cfgrow .mono{flex:1;min-inline-size:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;direction:ltr;text-align:start}
.rtable{display:flex;flex-direction:column;gap:4px;font-size:.9rem}
.rrow{display:grid;grid-template-columns:28px 32px 1fr 56px 84px 100px;gap:8px;align-items:center;padding:6px 4px;border-block-end:1px solid var(--track)}
.rrow.rhead{font-weight:700;color:var(--muted);font-size:.8rem;border-block-end:2px solid var(--field-border)}
.rrow input[type=checkbox]{inline-size:20px;block-size:20px}
.rk{color:var(--muted)}
@media (max-width:620px){.rrow{grid-template-columns:24px 24px 1fr 52px 70px}.rrow span:nth-child(6){display:none}.rrow.rhead span:nth-child(6){display:none}}
.radarform{display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(min(100%,220px),1fr))}
.chiplist{display:flex;flex-wrap:wrap;gap:6px}
.chip{font-size:.8rem;padding:3px 10px;border-radius:var(--pill);border:1px solid var(--field-border);background:var(--field)}
.protorow{display:flex;gap:16px;flex-wrap:wrap}
.protorow label{display:flex;align-items:center;gap:8px;font-weight:600;min-block-size:32px}
.uwrap{inline-size:min(620px,100%);margin-inline:auto;display:flex;flex-direction:column;gap:16px}
.uhead{display:flex;align-items:center;gap:12px;justify-content:center;text-align:center;flex-direction:column}
.usteps{display:flex;flex-direction:column;gap:10px}
.ustep{display:flex;gap:12px;align-items:flex-start}
.ustep .n{inline-size:28px;block-size:28px;border-radius:50%;background:var(--field);border:1px solid var(--field-border);display:grid;place-items:center;font-weight:700;flex:none}
textarea.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;direction:ltr;text-align:start}
.chipcb{display:inline-flex;align-items:center;gap:6px}
.center{text-align:center}
.toolbar-end{justify-content:flex-end}
.colacts{flex-direction:column;align-items:stretch}
</style>
</head>
<body>
<div class="blobs" aria-hidden="true"><div class="blob"></div><div class="blob"></div><div class="blob"></div><div class="blob"></div><div class="blob"></div></div>
<div class="app">
<div class="toolbar glass toolbar-end">
<div class="tools" role="group" data-i18n-aria="toolbarLabel" aria-label="Toolbar">
<button id="modeBtn" class="iconbtn" type="button"><svg class="i-sun" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg><svg class="i-moon" viewBox="0 0 24 24" aria-hidden="true"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg></button>
<button id="langBtn" class="iconbtn lang-btn" type="button"><span>FA/EN</span></button>
<label class="sr" for="themeSel" data-i18n="themeLabel">Accent theme</label>
<select id="themeSel"></select>
</div>
</div>
<main id="main" tabindex="-1"><div id="uroot" class="uwrap"></div></main>
</div>
<div class="toasts" id="toasts" role="region" aria-live="polite"></div>
<div class="wm" id="wm">Developed by Saman</div>
<button id="infoBtn" class="iconbtn infobtn" type="button" aria-haspopup="dialog" aria-expanded="false" aria-controls="infoPop" data-i18n-aria="infoBtn" aria-label="About this app">ⓘ</button>
<div id="infoPop" class="infopop" role="dialog" aria-labelledby="infoTitle" hidden>
<div class="head"><h2 id="infoTitle" data-i18n="infoTitle">About GOONIX VPN</h2><button id="infoClose" class="iconbtn" type="button" data-i18n-aria="close" aria-label="Close"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg></button></div>
<p><strong>GOONIX VPN</strong></p>
<p data-i18n="infoDesc"></p>
<p>Developed by Saman</p>
<p><span data-i18n="versionLabel">Version</span>: <bdi>V 1.0.0</bdi></p>
</div>
<script nonce="__NONCE__" type="application/json">__BOOT_JSON__</script>
<script nonce="__NONCE__">
(function(){'use strict';
var LOGO_DATA_URI=${LOGO_JSON};
window.__GOONIX_BOOT__=JSON.parse(document.currentScript.previousElementSibling.textContent);
var I18N={
fa:{
appName:'GOONIX VPN',version:'V 1.0.0',watermark:'Developed by Saman',skip:'پرش به محتوای اصلی',
modeToDark:'تغییر به حالت تیره',modeToLight:'تغییر به حالت روشن',langAria:'تغییر زبان (فارسی / انگلیسی)',themeLabel:'پوسته رنگی',
theme_aurora:'شفق',theme_sunset:'غروب',theme_ocean:'اقیانوس',theme_neon:'نئون',theme_midnight:'نیمه‌شب',theme_forest:'جنگل',theme_blossom:'شکوفه',theme_graphite:'گرافیت',
infoBtn:'اطلاعات برنامه',infoTitle:'درباره GOONIX VPN',close:'بستن',developedBy:'Developed by Saman',versionLabel:'نسخه',
infoDesc:'پنل مدیریت و اشتراک‌گذاری خصوصی برای VLESS و Trojan روی WebSocket.',
loading:'در حال بارگذاری…',retry:'تلاش دوباره',copy:'کپی',copied:'کپی شد.',copyLink:'کپی لینک',qrCode:'کد QR',auto:'AUTO',save:'ذخیره',saving:'در حال ذخیره…',cancel:'انصراف',none:'—',refresh:'تازه‌سازی',
loginTitle:'ورود به پنل مدیریت',loginSub:'اگر اولین بار است، رمز مدیر را همین‌جا بسازید؛ در دفعات بعد با همان رمز وارد شوید.',password:'گذرواژه مدیر',showPw:'نمایش گذرواژه',hidePw:'پنهان کردن گذرواژه',signIn:'ورود',signingIn:'در حال ورود…',loginNote:'در اولین ورود، یک رمز دلخواه حداقل ۱۲ نویسه‌ای بسازید. این رمز برای ورودهای بعدی شماست.',adminPwTitle:'تغییر رمز ورود پنل',adminPwHelp:'رمز جدید باید حداقل ۱۲ نویسه داشته باشد.',adminPwCurrent:'رمز فعلی',adminPwNew:'رمز جدید',adminPwConfirm:'تکرار رمز جدید',adminPwSave:'ذخیره رمز جدید',adminPwShort:'رمز جدید باید حداقل ۱۲ نویسه باشد.',adminPwMismatch:'رمزهای جدید یکسان نیستند.',adminPwChanged:'رمز ورود پنل تغییر کرد.',
navLabel:'ناوبری اصلی',navDashboard:'داشبورد',navProfiles:'پروفایل‌ها و اشتراک‌ها',navNetwork:'شبکه (Clean IP و NAT64)',navRadar:'رادار',navSettings:'تنظیمات',navActivity:'فعالیت‌ها',logout:'خروج',
subDashboard:'وضعیت زندهٔ پنل و داده‌های اندازه‌گیری‌شده',subProfiles:'ساخت پروفایل، لینک اشتراک و QR',subNetwork:'فهرست Clean IP، پورت‌ها، NAT64 و مسیرها',subRadar:'اندازه‌گیری تأخیر نقاط پایانی در مرورگر',subSettings:'کلید قطع، سیاست مقصد و پشتیبان تنظیمات',subActivity:'گزارش رویدادهای مدیریتی',
okPanel:'پنل فعال است',degradedPanel:'پنل مشکل دارد',
st_active:'فعال',st_disabled:'غیرفعال',st_expired:'منقضی',st_quota:'سهمیه تمام شده',st_no_protocol:'بدون پروتکل',
kProfiles:'پروفایل‌ها',kActive:'فعال',kInactive:'غیرفعال / منقضی / سهمیه',kTraffic:'ترافیک اندازه‌گیری‌شده',kKill:'کلید قطع',killOn:'فعال — اتصال‌های جدید رد می‌شوند',killOff:'خاموش',panelHealth:'سلامت پنل',dbHealth:'پایگاه داده (D1)',kvHealth:'KV',healthy:'سالم',degraded:'مشکل دارد',latency:'تأخیر',ms:'میلی‌ثانیه',
endpoints:'مسیرهای WebSocket',cleanCount:'تعداد Clean IP',nat64Count:'پیشوندهای NAT64',recentActivity:'فعالیت‌های اخیر',noActivity:'هنوز فعالیتی ثبت نشده است.',
measuredNote:'ترافیک فقط بایت‌های واقعاً عبوری است و هنگام بسته شدن هر اتصال ثبت می‌شود؛ نشست‌های باز هنوز شمرده نشده‌اند. سلامت پنل به معنی سلامت مسیر پروکسی در شبکهٔ شما نیست؛ با یک کلاینت واقعی آزمایش کنید.',
addProfile:'افزودن پروفایل',searchPh:'جستجو در نام…',fName:'نام پروفایل',fExpiry:'تاریخ انقضا (آخر آن روز، UTC)',fQuota:'سهمیه به گیگابایت (۰ = نامحدود)',fProtocols:'پروتکل‌ها',fVless:'VLESS روی WebSocket',fTrojan:'Trojan روی WebSocket',fEnabled:'فعال',fCleanIps:'استفاده از Clean IP',fNat64:'افزودن گونه‌های NAT64',fNotes:'یادداشت',fProfileIps:'Clean IP اختصاصی این پروفایل (اختیاری، هر خط IP#نام)',
usage:'مصرف',created:'ایجاد',prev:'قبلی',next:'بعدی',pageOf:'صفحه {p} از {n}',unlimited:'نامحدود',never:'بدون انقضا',noProfiles:'پروفایلی وجود ندارد.',noProfilesHint:'با «افزودن پروفایل» اولین کاربر را بسازید.',edit:'ویرایش',del:'حذف',subscription:'اشتراک',configs:'کانفیگ‌ها',rotate:'چرخش اعتبارنامه',resetUsage:'صفر کردن مصرف',enable:'فعال‌سازی',disable:'غیرفعال‌سازی',
newProfile:'پروفایل جدید',editProfile:'ویرایش پروفایل',
delTitle:'حذف این پروفایل؟',delBody:'پروفایل و لینک‌های اشتراک آن برای همیشه حذف می‌شوند و اتصال‌های جدید رد می‌شوند.',
rotTitle:'چرخش اعتبارنامه',rotBody:'چه چیزی تغییر کند؟ مقدار قبلی بلافاصله از کار می‌افتد و کاربران باید اشتراک را به‌روز کنند.',rotToken:'فقط لینک اشتراک',rotUuid:'فقط UUID (VLESS)',rotTrojan:'فقط گذرواژهٔ Trojan',rotAll:'همه',rotDone:'اعتبارنامه تغییر کرد.',
resetBody:'مصرف ثبت‌شدهٔ این پروفایل صفر شود؟',
subTitle:'اشتراک خصوصی',autoLink:'لینک AUTO (قابل تازه‌سازی)',infoPage:'صفحهٔ اطلاعات مرورگر',openPage:'باز کردن',otherFormats:'قالب‌های دیگر',fmtBase64:'Base64',fmtPlain:'متن ساده',fmtClash:'Clash / Mihomo',qrTitle:'کد QR اشتراک',qrHelp:'این QR دقیقاً لینک AUTO را رمز می‌کند. برای کلاینت‌ها اسکن کنید.',qrFail:'ساخت QR ممکن نشد.',tokenLost:'لینک قابل نمایش نیست (کلید Session تغییر کرده). یک بار «چرخش لینک اشتراک» را بزنید.',
cfgTitle:'کانفیگ‌های مستقیم',cfgCount:'{n} کانفیگ',copyAll:'کپی همه',
netTitle:'شبکه',cleanIps:'فهرست Clean IP سراسری',cleanIpsHelp:'هر خط: IP یا IP#نام. فقط IPv4/IPv6؛ نحو بررسی می‌شود اما در دسترس بودن آزمایش نمی‌شود.',ports:'پورت‌های TLS در اشتراک',
nat64Title:'پیشوندهای NAT64',nat64Help:'هر خط یک پیشوند مثل 64:ff9b::/96 (طول‌های ۳۲، ۴۰، ۴۸، ۵۶، ۶۴ یا ۹۶، مطابق RFC 6052). برای هر Clean IP نسخهٔ IPv6 نگاشت‌شده به اشتراک افزوده می‌شود و Worker هنگام شکست اتصال مستقیم از آن استفاده می‌کند.',
nat64Preview:'پیش‌نمایش نگاشت',previewIpv4:'IPv4 آزمایشی',previewPrefix:'پیشوند',previewRun:'محاسبه',previewResult:'نتیجه',
publicHost:'نام میزبان عمومی (اختیاری)',publicHostHelp:'اگر خالی باشد از میزبان درخواست استفاده می‌شود.',vlessPath:'مسیر VLESS',trojanPath:'مسیر Trojan',fp:'اثر انگشت TLS کلاینت',saved:'ذخیره شد.',
radarTitle:'رادار',radarDesc:'اندازه‌گیری در مرورگر شما: زمان پاسخ هر IP روی /cdn-cgi/trace. این آزمایش پروکسی سرتاسری نیست و خطاهای TLS و اتصال ردشده را نمی‌تواند از هم جدا کند؛ نتایج فقط راهنما هستند.',
radarSource:'منبع',radarFromList:'فهرست Clean IP سراسری',radarCustom:'IPهای دلخواه اضافه (هر خط یکی)',radarPorts:'پورت‌ها',radarTimeout:'مهلت هر آزمایش',radarSamples:'تعداد نمونه',scan:'شروع اسکن',stopScan:'توقف',scanning:'در حال اسکن {d} از {n}…',scanDone:'اسکن تمام شد.',scanStopped:'اسکن متوقف شد.',nothingToScan:'چیزی برای اسکن نیست.',
colRank:'#',colIp:'IP',colPort:'پورت',colLatency:'تأخیر',colState:'وضعیت',rs_ok:'بارگذاری شد',rs_answered:'پاسخ/خطا',rs_timeout:'مهلت تمام شد',rs_cancelled:'لغو شد',
applyGlobal:'جایگزینی فهرست سراسری با انتخاب‌شده‌ها',applyAdd:'افزودن انتخاب‌شده‌ها به فهرست',applyProfile:'اعمال بر پروفایل',applyPorts:'پورت‌های انتخاب‌شده هم ذخیره شود',pickProfile:'یک پروفایل انتخاب کنید',selectedCount:'{n} انتخاب',applied:'اعمال شد.',
copyVless:'کپی کانفیگ VLESS',copyTrojan:'کپی کانفیگ Trojan',
setTitle:'تنظیمات',killSwitch:'کلید قطع (Kill switch)',killHelp:'وقتی روشن باشد همهٔ اتصال‌های پروکسی جدید رد می‌شوند. اتصال‌های باز تا بسته شدن ادامه می‌یابند.',blockPrivate:'مسدودسازی مقصدهای داخلی',blockPrivateHelp:'پیش‌فرض روشن. خاموش کردن به کاربران اجازه می‌دهد به شبکه‌های خصوصی و localhost وصل شوند؛ فقط برای آزمایش.',retention:'نگهداری گزارش فعالیت (روز)',
softTitle:'مدل سهمیهٔ نرم',softBody:'سهمیه فقط هنگام باز شدن اتصال بررسی می‌شود و مصرف هنگام بسته شدن اتصال به‌صورت جمعی ثبت می‌شود. اتصال‌های هم‌زمان ممکن است از سهمیه عبور کنند و قطع ناگهانی Worker می‌تواند ثبت نهایی را از بین ببرد.',
expTitle:'برون‌بری و درون‌ریزی',expHelp:'فقط تنظیمات غیرمخفی. پروفایل‌ها، اعتبارنامه‌ها، نشست‌ها و گزارش‌ها شامل نمی‌شوند.',exportBtn:'برون‌بری تنظیمات',importLabel:'JSON تنظیمات',importPh:'JSON را اینجا بچسبانید…',importFile:'انتخاب فایل',importBtn:'درون‌ریزی',importConfirmTitle:'درون‌ریزی تنظیمات؟',importConfirmBody:'تنظیمات فعلی با مقادیر فایل جایگزین می‌شوند.',importConfirm:'درون‌ریزی',
auditTitle:'فعالیت‌ها',colTime:'زمان',loadMore:'بارگذاری بیشتر',noAudit:'گزارشی ثبت نشده است.',
'a.session.login':'ورود به پنل','a.session.logout':'خروج از پنل','a.session.throttled':'تلاش ورود محدود شد','a.profile.create':'ساخت پروفایل','a.profile.update':'ویرایش پروفایل','a.profile.delete':'حذف پروفایل','a.profile.rotate':'چرخش اعتبارنامه','a.profile.reset_usage':'صفر کردن مصرف','a.settings.update':'به‌روزرسانی تنظیمات','a.settings.import':'درون‌ریزی تنظیمات','a.proxy.kill_switch_on':'کلید قطع روشن شد','a.proxy.kill_switch_off':'کلید قطع خاموش شد',
tSaved:'ذخیره شد.',tCreated:'پروفایل ساخته شد.',tDeleted:'حذف شد.',tImported:'تنظیمات درون‌ریزی شد.',tExported:'فایل تنظیمات آماده شد.',tLoggedOut:'خارج شدید.',tExpired:'نشست شما به پایان رسید. دوباره وارد شوید.',tReset:'مصرف صفر شد.',
'e.bad_request':'درخواست نامعتبر است.','e.unauthorized':'ابتدا وارد شوید.','e.login_failed':'ورود ناموفق بود. گذرواژه را بررسی کنید.','e.forbidden':'درخواست رد شد. صفحه را تازه‌سازی کنید.','e.not_found':'مورد یافت نشد.','e.conflict':'این مورد در جای دیگری تغییر کرده است. دوباره باز کنید.','e.validation':'برخی فیلدها نامعتبرند.','e.too_large':'درخواست بیش از حد بزرگ است.','e.unsupported_media':'نوع محتوا پشتیبانی نمی‌شود.','e.rate_limited':'تلاش‌های زیاد. {s} ثانیه دیگر دوباره امتحان کنید.','e.unavailable':'سرویس موقتاً در دسترس نیست.','e.not_configured':'پنل هنوز کامل پیکربندی نشده است (D1، KV و Secretها). یادداشت‌های استقرار را ببینید.','e.method_not_allowed':'روش درخواست مجاز نیست.','e.limit_reached':'به سقف تعداد رسیده‌اید.','e.network':'ارتباط با سرور برقرار نشد.','e.internal':'خطای غیرمنتظره رخ داد.','e.bad_json':'JSON نامعتبر است.','e.file_large':'فایل بیش از حد بزرگ است.',
'v.required':'این فیلد الزامی است.','v.too_long':'بیش از حد طولانی است.','v.invalid':'مقدار نامعتبر است.','v.out_of_range':'مقدار خارج از محدوده است.','v.control_chars':'نویسه‌های غیرمجاز دارد.','v.unknown_field':'فیلد ناشناخته.',
uTitle:'اشتراک شما',uStatus:'وضعیت',uExpires:'انقضا',uUsage:'مصرف اندازه‌گیری‌شده',uUsageNone:'هنوز ترافیکی ثبت نشده است.',uQuota:'سهمیه',uProtocols:'پروتکل‌ها',uSubLink:'لینک اشتراک (AUTO)',uAutoCard:'AUTO — پیشنهادی',uAutoHelp:'لینک پایدار و قابل تازه‌سازی برای بیشتر برنامه‌ها.',uFormats:'قالب‌های دیگر',
uHowTitle:'راهنمای افزودن به برنامه',uHow1:'لینک AUTO را کپی کنید یا QR را اسکن کنید.',uHow2:'در برنامهٔ کلاینت گزینهٔ افزودن اشتراک (Subscription) را بزنید و لینک را بچسبانید.',uHow3:'اشتراک را به‌روز کنید و یکی از کانفیگ‌ها را انتخاب کنید. هر برنامه‌ای که اشتراک VLESS یا Trojan روی WebSocket را بپذیرد کار می‌کند.',uHow4:'اگر برنامه Clash / Mihomo است از قالب Clash استفاده کنید.',
uInactive:'این اشتراک اکنون فعال نیست. با مدیر تماس بگیرید.',uPrivacy:'این صفحه فقط اطلاعات پروفایل شما را نشان می‌دهد. لینک را با کسی به اشتراک نگذارید.',uRadarApply:'پس از اسکن یک IP را انتخاب و کانفیگ را کپی کنید.',uNoCandidates:'مدیر هنوز Clean IP تعریف نکرده؛ IP دلخواه خود را بالا اضافه کنید.'
},
en:{
appName:'GOONIX VPN',version:'V 1.0.0',watermark:'Developed by Saman',skip:'Skip to main content',
modeToDark:'Switch to dark mode',modeToLight:'Switch to light mode',langAria:'Switch language (Persian / English)',themeLabel:'Accent theme',
theme_aurora:'Aurora',theme_sunset:'Sunset',theme_ocean:'Ocean',theme_neon:'Neon',theme_midnight:'Midnight',theme_forest:'Forest',theme_blossom:'Blossom',theme_graphite:'Graphite',
infoBtn:'About this app',infoTitle:'About GOONIX VPN',close:'Close',developedBy:'Developed by Saman',versionLabel:'Version',
infoDesc:'Private management and subscription panel for VLESS and Trojan over WebSocket.',
loading:'Loading…',retry:'Try again',copy:'Copy',copied:'Copied.',copyLink:'COPY LINK',qrCode:'QR CODE',auto:'AUTO',save:'Save',saving:'Saving…',cancel:'Cancel',none:'—',refresh:'Refresh',
loginTitle:'Sign in to the admin panel',loginSub:'On your first visit, create your admin password here. Use it to sign in next time.',password:'Administrator password',showPw:'Show password',hidePw:'Hide password',signIn:'Sign in',signingIn:'Signing in…',loginNote:'On first visit, create your own password (at least 12 characters). Use it for future sign-ins.',adminPwTitle:'Change admin password',adminPwHelp:'Your new password must be at least 12 characters.',adminPwCurrent:'Current password',adminPwNew:'New password',adminPwConfirm:'Confirm new password',adminPwSave:'Save new password',adminPwShort:'The new password must be at least 12 characters.',adminPwMismatch:'The new passwords do not match.',adminPwChanged:'Admin password changed.',
navLabel:'Main navigation',navDashboard:'Dashboard',navProfiles:'Profiles & subscriptions',navNetwork:'Network (Clean IP & NAT64)',navRadar:'Radar',navSettings:'Settings',navActivity:'Activity',logout:'Sign out',
subDashboard:'Live panel status and measured data',subProfiles:'Create profiles, subscription links and QR codes',subNetwork:'Clean IP list, ports, NAT64 and paths',subRadar:'Browser-side endpoint latency measurements',subSettings:'Kill switch, destination policy and settings backup',subActivity:'Administrative event log',
okPanel:'Panel operational',degradedPanel:'Panel degraded',
st_active:'Active',st_disabled:'Disabled',st_expired:'Expired',st_quota:'Quota reached',st_no_protocol:'No protocol',
kProfiles:'Profiles',kActive:'Active',kInactive:'Disabled / expired / over quota',kTraffic:'Measured traffic',kKill:'Kill switch',killOn:'ON — new connections are refused',killOff:'Off',panelHealth:'Panel health',dbHealth:'Database (D1)',kvHealth:'KV',healthy:'Healthy',degraded:'Unhealthy',latency:'Latency',ms:'ms',
endpoints:'WebSocket endpoints',cleanCount:'Clean IPs',nat64Count:'NAT64 prefixes',recentActivity:'Recent activity',noActivity:'No activity recorded yet.',
measuredNote:'Traffic counts only real proxied payload bytes and is recorded when each connection closes, so open sessions are not counted yet. Panel health is not proxy-path health on your network; test with a real client.',
addProfile:'Add profile',searchPh:'Search by name…',fName:'Profile name',fExpiry:'Expiry date (end of that day, UTC)',fQuota:'Quota in GB (0 = unlimited)',fProtocols:'Protocols',fVless:'VLESS over WebSocket',fTrojan:'Trojan over WebSocket',fEnabled:'Enabled',fCleanIps:'Use Clean IPs',fNat64:'Add NAT64 variants',fNotes:'Notes',fProfileIps:'This profile\'s own Clean IPs (optional, one IP#Name per line)',
usage:'Usage',created:'Created',prev:'Previous',next:'Next',pageOf:'Page {p} of {n}',unlimited:'Unlimited',never:'No expiry',noProfiles:'No profiles yet.',noProfilesHint:'Use “Add profile” to create the first user.',edit:'Edit',del:'Delete',subscription:'Subscription',configs:'Configs',rotate:'Rotate credentials',resetUsage:'Reset usage',enable:'Enable',disable:'Disable',
newProfile:'New profile',editProfile:'Edit profile',
delTitle:'Delete this profile?',delBody:'The profile and its subscription links are deleted permanently and new connections are refused.',
rotTitle:'Rotate credentials',rotBody:'What should change? The old value stops working immediately and users must refresh their subscription.',rotToken:'Subscription link only',rotUuid:'UUID only (VLESS)',rotTrojan:'Trojan password only',rotAll:'Everything',rotDone:'Credentials rotated.',
resetBody:'Reset this profile\'s recorded usage to zero?',
subTitle:'Private subscription',autoLink:'AUTO link (refreshable)',infoPage:'Browser information page',openPage:'Open',otherFormats:'Other formats',fmtBase64:'Base64',fmtPlain:'Plain text',fmtClash:'Clash / Mihomo',qrTitle:'Subscription QR code',qrHelp:'This QR encodes exactly the AUTO link. Scan it with a client app.',qrFail:'Could not generate the QR code.',tokenLost:'The link cannot be shown (the session secret changed). Use “Subscription link only” rotation once.',
cfgTitle:'Direct configs',cfgCount:'{n} configs',copyAll:'Copy all',
netTitle:'Network',cleanIps:'Global Clean IP list',cleanIpsHelp:'One per line: IP or IP#Name. IPv4/IPv6 only; syntax is validated, reachability is not tested.',ports:'TLS ports in subscriptions',
nat64Title:'NAT64 prefixes',nat64Help:'One prefix per line, e.g. 64:ff9b::/96 (length 32, 40, 48, 56, 64 or 96, per RFC 6052). Each Clean IPv4 gains a mapped IPv6 variant in subscriptions, and the Worker uses these prefixes as an outbound fallback when a direct connection fails.',
nat64Preview:'Mapping preview',previewIpv4:'Test IPv4',previewPrefix:'Prefix',previewRun:'Compute',previewResult:'Result',
publicHost:'Public hostname (optional)',publicHostHelp:'If empty, the request host is used.',vlessPath:'VLESS path',trojanPath:'Trojan path',fp:'Client TLS fingerprint',saved:'Saved.',
radarTitle:'Radar',radarDesc:'Measured in your browser: response time of each IP on /cdn-cgi/trace. This is not an end-to-end proxy test, and browsers cannot tell a TLS error from a refused connection, so results are indicative only.',
radarSource:'Source',radarFromList:'Global Clean IP list',radarCustom:'Extra custom IPs (one per line)',radarPorts:'Ports',radarTimeout:'Timeout per probe',radarSamples:'Samples',scan:'Start scan',stopScan:'Stop',scanning:'Scanning {d} of {n}…',scanDone:'Scan finished.',scanStopped:'Scan stopped.',nothingToScan:'Nothing to scan.',
colRank:'#',colIp:'IP',colPort:'Port',colLatency:'Latency',colState:'State',rs_ok:'Loaded',rs_answered:'Answered/error',rs_timeout:'Timed out',rs_cancelled:'Cancelled',
applyGlobal:'Replace global list with selected',applyAdd:'Add selected to the list',applyProfile:'Apply to profile',applyPorts:'Also save the selected ports',pickProfile:'Choose a profile',selectedCount:'{n} selected',applied:'Applied.',
copyVless:'Copy VLESS config',copyTrojan:'Copy Trojan config',
setTitle:'Settings',killSwitch:'Kill switch',killHelp:'When on, every new proxy connection is refused. Connections already open continue until they close.',blockPrivate:'Block internal destinations',blockPrivateHelp:'On by default. Turning it off lets users reach private networks and localhost; for testing only.',retention:'Audit retention (days)',
softTitle:'Soft quota model',softBody:'Quota is checked only when a connection opens, and usage is added when the connection closes. Concurrent sessions can overshoot a quota, and an abrupt Worker termination can lose the final flush.',
expTitle:'Export and import',expHelp:'Non-secret settings only. Profiles, credentials, sessions and logs are never included.',exportBtn:'Export settings',importLabel:'Settings JSON',importPh:'Paste JSON here…',importFile:'Choose file',importBtn:'Import',importConfirmTitle:'Import settings?',importConfirmBody:'Current settings will be replaced by the values in the file.',importConfirm:'Import',
auditTitle:'Activity',colTime:'Time',loadMore:'Load more',noAudit:'No events recorded.',
'a.session.login':'Signed in','a.session.logout':'Signed out','a.session.throttled':'Login attempt throttled','a.profile.create':'Profile created','a.profile.update':'Profile updated','a.profile.delete':'Profile deleted','a.profile.rotate':'Credentials rotated','a.profile.reset_usage':'Usage reset','a.settings.update':'Settings updated','a.settings.import':'Settings imported','a.proxy.kill_switch_on':'Kill switch turned on','a.proxy.kill_switch_off':'Kill switch turned off',
tSaved:'Saved.',tCreated:'Profile created.',tDeleted:'Deleted.',tImported:'Settings imported.',tExported:'Settings file ready.',tLoggedOut:'You have been signed out.',tExpired:'Your session ended. Please sign in again.',tReset:'Usage reset.',
'e.bad_request':'The request was invalid.','e.unauthorized':'Please sign in first.','e.login_failed':'Sign-in failed. Check the password and try again.','e.forbidden':'Request rejected. Reload the page and try again.','e.not_found':'Item not found.','e.conflict':'This item was changed elsewhere. Reopen it.','e.validation':'Some fields are invalid.','e.too_large':'The request is too large.','e.unsupported_media':'Unsupported content type.','e.rate_limited':'Too many attempts. Try again in {s} seconds.','e.unavailable':'The service is temporarily unavailable.','e.not_configured':'The panel is not fully configured yet (D1, KV and Secrets). See the deployment notes.','e.method_not_allowed':'Method not allowed.','e.limit_reached':'A limit has been reached.','e.network':'Could not reach the server.','e.internal':'An unexpected error occurred.','e.bad_json':'Invalid JSON.','e.file_large':'The file is too large.',
'v.required':'This field is required.','v.too_long':'Too long.','v.invalid':'Invalid value.','v.out_of_range':'Out of range.','v.control_chars':'Contains disallowed characters.','v.unknown_field':'Unknown field.',
uTitle:'Your subscription',uStatus:'Status',uExpires:'Expires',uUsage:'Measured usage',uUsageNone:'No traffic recorded yet.',uQuota:'Quota',uProtocols:'Protocols',uSubLink:'Subscription link (AUTO)',uAutoCard:'AUTO — recommended',uAutoHelp:'A stable, refreshable link that works with most apps.',uFormats:'Other formats',
uHowTitle:'How to import',uHow1:'Copy the AUTO link or scan the QR code.',uHow2:'In your client app choose Add subscription and paste the link.',uHow3:'Update the subscription and pick one of the configs. Any app that accepts VLESS or Trojan over WebSocket subscriptions will work.',uHow4:'If your app is Clash / Mihomo, use the Clash format.',
uInactive:'This subscription is not active right now. Contact your administrator.',uPrivacy:'This page shows only your own profile. Do not share the link with anyone.',uRadarApply:'After scanning, pick an IP and copy the config.',uNoCandidates:'The administrator has not defined Clean IPs yet; add your own above.'
}};
var HTML=document.documentElement;
var THEMES=['aurora','sunset','ocean','neon','midnight','forest','blossom','graphite'];
var GB=1073741824;
var LS={get:function(k){try{return window.localStorage.getItem(k)}catch(e){return null}},set:function(k,v){try{window.localStorage.setItem(k,v)}catch(e){}}};
var S={lang:HTML.getAttribute('lang')==='fa'?'fa':'en',mode:HTML.getAttribute('data-mode')==='dark'?'dark':'light',theme:HTML.getAttribute('data-theme')||'aurora',onLang:null};
function $(id){return document.getElementById(id)}
function t(k,v){var s=I18N[S.lang][k];if(s===undefined)s=I18N.en[k];if(s===undefined)return k;if(v){for(var x in v)s=s.split('{'+x+'}').join(String(v[x]))}return s}
function h(tag,props){var el=document.createElement(tag),k,i;if(props){for(k in props){var v=props[k];if(v===null||v===undefined||v===false)continue;if(k==='class')el.className=v;else if(k==='text')el.textContent=v;else if(k.slice(0,2)==='on')el.addEventListener(k.slice(2),v);else el.setAttribute(k,v===true?'':String(v))}}
for(i=2;i<arguments.length;i++)add(el,arguments[i]);return el}
function add(el,c){if(c===null||c===undefined||c===false)return;if(Array.isArray(c)){for(var i=0;i<c.length;i++)add(el,c[i])}else if(typeof c==='string'||typeof c==='number')el.appendChild(document.createTextNode(String(c)));else el.appendChild(c)}
function clear(el){while(el.firstChild)el.removeChild(el.firstChild)}
function loc(){return S.lang==='fa'?'fa-IR':'en-US'}
function fmtNum(n,o){if(typeof n!=='number'||!isFinite(n))return t('none');try{return new Intl.NumberFormat(loc(),o||{maximumFractionDigits:2}).format(n)}catch(e){return String(n)}}
function fmtInt(n){return fmtNum(n,{maximumFractionDigits:0})}
function fmtBytes(b){if(typeof b!=='number'||!isFinite(b)||b<0)return t('none');var u=S.lang==='fa'?['بایت','کیلوبایت','مگابایت','گیگابایت','ترابایت','پتابایت']:['B','KB','MB','GB','TB','PB'];var i=0;while(b>=1024&&i<u.length-1){b/=1024;i++}return fmtNum(b,{maximumFractionDigits:i?2:0})+' '+u[i]}
function fmtDate(iso,withTime){if(!iso)return t('none');var d=new Date(iso);if(isNaN(d.getTime()))return t('none');try{var o=withTime?{dateStyle:'medium',timeStyle:'short'}:{dateStyle:'medium',timeZone:'UTC'};return new Intl.DateTimeFormat(S.lang==='fa'?'fa-IR-u-ca-gregory':'en-US',o).format(d)}catch(e){return iso}}
/* ---- preferences (only UI preferences are stored; never credentials, tokens or subscription URLs) ---- */
function applyI18n(){var i,n;document.title=t('appName')+' '+t('version');
n=document.querySelectorAll('[data-i18n]');for(i=0;i<n.length;i++)n[i].textContent=t(n[i].getAttribute('data-i18n'));
n=document.querySelectorAll('[data-i18n-aria]');for(i=0;i<n.length;i++)n[i].setAttribute('aria-label',t(n[i].getAttribute('data-i18n-aria')));
n=document.querySelectorAll('[data-i18n-ph]');for(i=0;i<n.length;i++)n[i].setAttribute('placeholder',t(n[i].getAttribute('data-i18n-ph')));
n=document.querySelectorAll('[data-i18n-title]');for(i=0;i<n.length;i++)n[i].setAttribute('title',t(n[i].getAttribute('data-i18n-title')));
var sel=$('themeSel');if(sel){clear(sel);THEMES.forEach(function(x){var o=h('option',{value:x,text:t('theme_'+x)});if(x===S.theme)o.selected=true;sel.appendChild(o)})}
var lb=$('langBtn');if(lb){lb.setAttribute('aria-label',t('langAria'));lb.setAttribute('title',t('langAria'))}
var mb=$('modeBtn');if(mb){var ml=S.mode==='dark'?t('modeToLight'):t('modeToDark');mb.setAttribute('aria-label',ml);mb.setAttribute('title',ml)}}
function setLang(l){clear($('toasts'));S.lang=l==='fa'?'fa':'en';LS.set('goonix.lang',S.lang);HTML.setAttribute('lang',S.lang);HTML.setAttribute('dir',S.lang==='fa'?'rtl':'ltr');applyI18n();if(S.onLang)S.onLang()}
function setMode(m){S.mode=m==='dark'?'dark':'light';LS.set('goonix.mode',S.mode);HTML.setAttribute('data-mode',S.mode);applyI18n()}
function setTheme(x){if(THEMES.indexOf(x)<0)return;S.theme=x;LS.set('goonix.theme',x);HTML.setAttribute('data-theme',x)}
function toast(msg,kind){var box=$('toasts'),el=h('div',{class:'toast '+(kind||'ok'),role:kind==='err'?'alert':'status'},h('span',{text:msg}));box.appendChild(el);setTimeout(function(){if(el.parentNode)el.parentNode.removeChild(el)},kind==='err'?7500:4500)}
function copyText(text){var done=function(){toast(t('copied'))};
if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(text).then(done,function(){legacyCopy(text,done)})}else legacyCopy(text,done)}
function legacyCopy(text,done){var ta=h('textarea',{class:'sr',readonly:true});ta.value=text;document.body.appendChild(ta);ta.select();try{document.execCommand('copy');done()}catch(e){}document.body.removeChild(ta)}
/* ---- info popover (no external links) ---- */
var infoOpen=false;
function trapKeys(ev){if(ev.key!=='Tab')return;var f=$('infoPop').querySelectorAll('button:not([disabled])');if(!f.length)return;var first=f[0],last=f[f.length-1];if(ev.shiftKey&&document.activeElement===first){ev.preventDefault();last.focus()}else if(!ev.shiftKey&&document.activeElement===last){ev.preventDefault();first.focus()}}
function openInfo(){infoOpen=true;$('infoPop').hidden=false;$('infoBtn').setAttribute('aria-expanded','true');$('infoClose').focus()}
function closeInfo(restore){if(!infoOpen)return;infoOpen=false;$('infoPop').hidden=true;$('infoBtn').setAttribute('aria-expanded','false');if(restore)$('infoBtn').focus()}
function bindCommon(){
$('modeBtn').addEventListener('click',function(){setMode(S.mode==='dark'?'light':'dark')});
$('langBtn').addEventListener('click',function(){setLang(S.lang==='fa'?'en':'fa')});
$('themeSel').addEventListener('change',function(e){setTheme(e.target.value)});
$('infoBtn').addEventListener('click',function(){infoOpen?closeInfo(true):openInfo()});
$('infoClose').addEventListener('click',function(){closeInfo(true)});
$('infoPop').addEventListener('keydown',trapKeys);
document.addEventListener('keydown',function(e){if(e.key==='Escape'&&infoOpen&&!document.querySelector('dialog[open]')){e.preventDefault();closeInfo(true)}});
document.addEventListener('pointerdown',function(e){if(infoOpen&&!$('infoPop').contains(e.target)&&!$('infoBtn').contains(e.target))closeInfo(false)});
document.addEventListener('visibilitychange',function(){HTML.setAttribute('data-paused',document.hidden?'1':'0')})}
/* ======================================================================
 * QR code encoder (ISO/IEC 18004, byte mode, versions 1-20, EC level M then L). Self-contained; no network, no library.
 * ====================================================================== */
var QR=(function(){
var ECC=[[0,7,10,15,20,26,18,20,24,30,18,20,24,26,30,22,24,28,30,28,28],[0,10,16,26,18,24,16,18,22,22,26,30,22,22,24,24,28,28,26,26,26]];
var BLK=[[0,1,1,1,1,1,2,2,2,2,4,4,4,4,4,6,6,6,6,7,8],[0,1,1,1,2,2,4,4,4,5,5,5,8,9,9,10,10,11,13,14,16]];
var FMT=[1,0];
function utf8(s){var o=[],i,c;s=unescape(encodeURIComponent(s));for(i=0;i<s.length;i++){c=s.charCodeAt(i);o.push(c)}return o}
function rawModules(v){var r=(16*v+128)*v+64;if(v>=2){var na=Math.floor(v/7)+2;r-=(25*na-10)*na-55;if(v>=7)r-=36}return r}
function dataCw(v,e){return Math.floor(rawModules(v)/8)-ECC[e][v]*BLK[e][v]}
function gmul(x,y){var z=0,i;for(i=7;i>=0;i--){z=(z<<1)^((z>>>7)*0x11D);z^=((y>>>i)&1)*x}return z&255}
function rsGen(d){var r=[],i,j,root=1;for(i=0;i<d-1;i++)r.push(0);r.push(1);for(i=0;i<d;i++){for(j=0;j<r.length;j++){r[j]=gmul(r[j],root);if(j+1<r.length)r[j]^=r[j+1]}root=gmul(root,2)}return r}
function rsRem(data,gen){var res=gen.map(function(){return 0});data.forEach(function(b){var f=b^res.shift();res.push(0);gen.forEach(function(c,i){res[i]^=gmul(c,f)})});return res}
function addEcc(data,v,e){var nb=BLK[e][v],el=ECC[e][v],raw=Math.floor(rawModules(v)/8),ns=nb-raw%nb,sl=Math.floor(raw/nb),blocks=[],gen=rsGen(el),k=0,i,j,res=[];
for(i=0;i<nb;i++){var dat=data.slice(k,k+sl-el+(i<ns?0:1));k+=dat.length;var ecc=rsRem(dat,gen);if(i<ns)dat.push(0);blocks.push(dat.concat(ecc))}
for(i=0;i<blocks[0].length;i++)for(j=0;j<nb;j++)if(i!==sl-el||j>=ns)res.push(blocks[j][i]);return res}
function alignPos(v){if(v===1)return[];var n=Math.floor(v/7)+2,step=v===32?26:Math.ceil((v*4+4)/(n*2-2))*2,r=[6],p;for(p=v*4+10;r.length<n;p-=step)r.splice(1,0,p);return r}
function bit(x,i){return((x>>>i)&1)!==0}
function encode(text){var bytes=utf8(text),e,v,bits;
for(e=1;e>=0;e--){for(v=1;v<=20;v++){if(4+(v<10?8:16)+8*bytes.length<=dataCw(v,e)*8)break}if(v<=20)break}
if(v>20)return null;
bits=[];function put(val,len){for(var i=len-1;i>=0;i--)bits.push((val>>>i)&1)}
put(4,4);put(bytes.length,v<10?8:16);bytes.forEach(function(b){put(b,8)});
var cap=dataCw(v,e)*8;put(0,Math.min(4,cap-bits.length));put(0,(8-bits.length%8)%8);
for(var pad=0xEC;bits.length<cap;pad^=0xEC^0x11)put(pad,8);
var data=[];for(var i=0;i<bits.length;i+=8){var b=0;for(var j=0;j<8;j++)b=(b<<1)|bits[i+j];data.push(b)}
var all=addEcc(data,v,e),size=v*4+17,m=[],fn=[],y,x;
for(y=0;y<size;y++){m.push(new Array(size).fill(false));fn.push(new Array(size).fill(false))}
function setF(x,y,d){m[y][x]=d;fn[y][x]=true}
for(i=0;i<size;i++){setF(6,i,i%2===0);setF(i,6,i%2===0)}
function finder(cx,cy){for(var dy=-4;dy<=4;dy++)for(var dx=-4;dx<=4;dx++){var d=Math.max(Math.abs(dx),Math.abs(dy)),xx=cx+dx,yy=cy+dy;if(xx>=0&&xx<size&&yy>=0&&yy<size)setF(xx,yy,d!==2&&d!==4)}}
finder(3,3);finder(size-4,3);finder(3,size-4);
var ap=alignPos(v);for(i=0;i<ap.length;i++)for(j=0;j<ap.length;j++){if((i===0&&j===0)||(i===0&&j===ap.length-1)||(i===ap.length-1&&j===0))continue;for(var dy=-2;dy<=2;dy++)for(var dx=-2;dx<=2;dx++)setF(ap[i]+dx,ap[j]+dy,Math.max(Math.abs(dx),Math.abs(dy))!==1)}
function drawFormat(mask){var d=(FMT[e]<<3)|mask,r=d,k;for(k=0;k<10;k++)r=(r<<1)^((r>>>9)*0x537);var bs=((d<<10)|r)^0x5412;
for(k=0;k<=5;k++)setF(8,k,bit(bs,k));setF(8,7,bit(bs,6));setF(8,8,bit(bs,7));setF(7,8,bit(bs,8));for(k=9;k<15;k++)setF(14-k,8,bit(bs,k));
for(k=0;k<8;k++)setF(size-1-k,8,bit(bs,k));for(k=8;k<15;k++)setF(8,size-15+k,bit(bs,k));setF(8,size-8,true)}
drawFormat(0);
if(v>=7){var r2=v;for(i=0;i<12;i++)r2=(r2<<1)^((r2>>>11)*0x1F25);var vb=(v<<12)|r2;for(i=0;i<18;i++){var bb=bit(vb,i),a=size-11+i%3,c=Math.floor(i/3);setF(a,c,bb);setF(c,a,bb)}}
var k2=0;for(var right=size-1;right>=1;right-=2){if(right===6)right=5;for(var vert=0;vert<size;vert++)for(j=0;j<2;j++){x=right-j;var up=((right+1)&2)===0;y=up?size-1-vert:vert;if(!fn[y][x]&&k2<all.length*8){m[y][x]=bit(all[k2>>>3],7-(k2&7));k2++}}}
function applyMask(mk){for(var yy=0;yy<size;yy++)for(var xx=0;xx<size;xx++){var inv;switch(mk){case 0:inv=(xx+yy)%2===0;break;case 1:inv=yy%2===0;break;case 2:inv=xx%3===0;break;case 3:inv=(xx+yy)%3===0;break;case 4:inv=(Math.floor(xx/3)+Math.floor(yy/2))%2===0;break;case 5:inv=xx*yy%2+xx*yy%3===0;break;case 6:inv=(xx*yy%2+xx*yy%3)%2===0;break;default:inv=((xx+yy)%2+xx*yy%3)%2===0}if(!fn[yy][xx]&&inv)m[yy][xx]=!m[yy][xx]}}
function penalty(){var res=0,yy,xx,k,run,col,dark=0;
function line(get){var runC=get(0),rl=1,p=0,hist=[];for(var q=1;q<size;q++){if(get(q)===runC)rl++;else{if(rl>=5)p+=3+rl-5;runC=get(q);rl=1}}if(rl>=5)p+=3+rl-5;
var s='';for(q=0;q<size;q++)s+=get(q)?'1':'0';var idx=-1;while((idx=s.indexOf('10111010000',idx+1))>=0)p+=40;idx=-1;while((idx=s.indexOf('00001011101',idx+1))>=0)p+=40;return p}
for(yy=0;yy<size;yy++){(function(y2){res+=line(function(q){return m[y2][q]})})(yy);(function(x2){res+=line(function(q){return m[q][x2]})})(yy)}
for(yy=0;yy<size-1;yy++)for(xx=0;xx<size-1;xx++){var c=m[yy][xx];if(c===m[yy][xx+1]&&c===m[yy+1][xx]&&c===m[yy+1][xx+1])res+=3}
for(yy=0;yy<size;yy++)for(xx=0;xx<size;xx++)if(m[yy][xx])dark++;var tot=size*size;res+=(Math.ceil(Math.abs(dark*20-tot*10)/tot)-1)*10;return res}
var best=0,bp=1e9;for(var mk=0;mk<8;mk++){applyMask(mk);drawFormat(mk);var p=penalty();if(p<bp){bp=p;best=mk}applyMask(mk)}
applyMask(best);drawFormat(best);
return{size:size,version:v,level:e?'M':'L',mask:best,modules:m}}
function draw(canvas,text,px){var q=encode(text);if(!q)return null;var quiet=4,scale=Math.max(3,Math.floor(px/(q.size+quiet*2))),dim=(q.size+quiet*2)*scale,ctx=canvas.getContext('2d');canvas.width=dim;canvas.height=dim;ctx.fillStyle='#ffffff';ctx.fillRect(0,0,dim,dim);ctx.fillStyle='#000000';
for(var y=0;y<q.size;y++)for(var x=0;x<q.size;x++)if(q.modules[y][x])ctx.fillRect((x+quiet)*scale,(y+quiet)*scale,scale,scale);return q}
return{encode:encode,draw:draw}})();
function qrBox(text,label){var c=h('canvas',{class:'qrcanvas',role:'img','aria-label':label});var q=QR.draw(c,text,288);if(!q)return h('p',{class:'banner err',role:'alert',text:t('qrFail')});return h('div',{class:'qrbox'},c)}
/* ======================================================================
 * Radar engine: browser-side timing of https://IP[:port]/cdn-cgi/trace via an <img> load (same technique class as the reference
 * panel). Result states: ok = onload, answered = onerror before the timeout (the browser hides TLS-vs-refused), timeout.
 * ====================================================================== */
function isIp(s){return isV4(s)||isV6(s)}
function isV4(s){var m=/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);if(!m)return false;for(var i=1;i<5;i++){if(m[i].length>1&&m[i][0]==='0')return false;if(Number(m[i])>255)return false}return true}
function isV6(s){if(!/^[0-9a-fA-F:]{2,39}$/.test(s)||s.indexOf(':::')>=0)return false;var d=s.split('::');if(d.length>2)return false;var hd=d[0]?d[0].split(':'):[],tl=d.length===2&&d[1]?d[1].split(':'):[];var all=hd.concat(tl);for(var i=0;i<all.length;i++)if(!/^[0-9a-fA-F]{1,4}$/.test(all[i]))return false;return d.length===2?all.length<=7:all.length===8}
function parseLines(text,max){var out=[],seen={},bad=[];String(text||'').split(/\r?\n/).forEach(function(line){line=line.trim();if(!line)return;var i=line.indexOf('#'),ip=(i<0?line:line.slice(0,i)).trim().replace(/^\[|\]$/g,''),label=i<0?'':line.slice(i+1).trim();if(!isIp(ip)){bad.push(line);return}if(seen[ip])return;seen[ip]=1;out.push({ip:ip,label:label})});return{list:out.slice(0,max||1000),bad:bad,over:out.length>(max||1000)}}
/* ======================================================================
 * Radar engine — measurement and ranking re-implemented from worker(NEXA).txt (its "IP Scan", which is itself documented there as
 * mirrored from another panel's radar: probes per address, precision profiles, score = average + jitter*0.5 + loss*20, a curated
 * Cloudflare-edge pool topped up with random edge addresses, /24 interleaving, and a 600/ports address budget).
 * What is GOONIX's own: the probe itself is still https://IP[:port]/cdn-cgi/trace loaded through an <img>, and the result states
 * (ok = onload, answered = onerror before the timeout) stay as they were, because a browser cannot distinguish a TLS error from a
 * refused connection. No measurement is ever invented: a candidate that never answers is reported as a timeout, not as a latency.
 * The block below is pure (no DOM, no clock); the unit tests slice it out of this file verbatim and exercise it with a fake RNG.
 * ====================================================================== */
/* RADAR-PURE-BEGIN */
var RADAR_PRECISION={fast:{probes:2,timeout:1500,conc:24},balanced:{probes:3,timeout:2000,conc:12},deep:{probes:4,timeout:2800,conc:10}};
// Cloudflare's published edge ranges (the same 15 blocks the reference pool is built on).
var CF_EDGE_CIDRS=[['173.245.48.0',20],['103.21.244.0',22],['103.22.200.0',22],['103.31.4.0',22],['141.101.64.0',18],['108.162.192.0',18],['190.93.240.0',20],['188.114.96.0',20],['197.234.240.0',22],['198.41.128.0',17],['162.158.0.0',15],['104.16.0.0',13],['104.24.0.0',14],['172.64.0.0',13],['131.0.72.0',22]];
function radarIpToInt(ip){var p=String(ip||'').split('.');if(p.length!==4)return null;var v=0,i,n;for(i=0;i<4;i++){if(!/^\d{1,3}$/.test(p[i]))return null;n=Number(p[i]);if(n>255)return null;v=v*256+n}return v}
function cfEdgeContains(ip){var v=radarIpToInt(ip);if(v===null)return false;for(var i=0;i<CF_EDGE_CIDRS.length;i++){var base=radarIpToInt(CF_EDGE_CIDRS[i][0]),bits=CF_EDGE_CIDRS[i][1];if(base===null)continue;var size=Math.pow(2,32-bits);if(v>=base&&v<base+size)return true}return false}
function radarScore(samples){var ok=[],i,n=samples?samples.length:0;
for(i=0;i<n;i++){var s=samples[i];if(s&&s.state!=='timeout'&&typeof s.ms==='number'&&isFinite(s.ms)&&s.ms>=0)ok.push(s.ms)}
var loss=n?Math.round((1-ok.length/n)*100):100;
if(!ok.length)return{avg:null,jitter:null,loss:100,score:null};
var sum=0;for(i=0;i<ok.length;i++)sum+=ok[i];
var avg=sum/ok.length,jit=0;
for(i=1;i<ok.length;i++)jit+=Math.abs(ok[i]-ok[i-1]);
var jitter=ok.length>1?Math.round(jit/(ok.length-1)):0;
return{avg:Math.round(avg),jitter:jitter,loss:loss,score:Math.round(avg+jitter*0.5+loss*20)}}
function radarBudget(portCount,requested){var ports=Math.max(1,Math.floor(portCount)||1);var cap=Math.max(20,Math.floor(600/ports));return Math.min(Math.max(0,Math.floor(requested)||0),cap)}
function radarSubnet(ip){return String(ip||'').split('.').slice(0,3).join('.')}
function radarShuffle(list,rand){var a=list.slice(),i,j,t;for(i=a.length-1;i>0;i--){j=Math.floor(rand()*(i+1));t=a[i];a[i]=a[j];a[j]=t}return a}
function radarInterleave(list,rand){var buckets={},keys=[],i;for(i=0;i<list.length;i++){var k=radarSubnet(list[i]);if(!buckets[k]){buckets[k]=[];keys.push(k)}buckets[k].push(list[i])}
var sk=radarShuffle(keys,rand);for(i=0;i<sk.length;i++)buckets[sk[i]]=radarShuffle(buckets[sk[i]],rand);
var out=[],more=true,round=0;while(more&&round<list.length+1){more=false;for(i=0;i<sk.length;i++){if(round<buckets[sk[i]].length){out.push(buckets[sk[i]][round]);more=true}}round++}return out}
function radarCfIp(rand){var b=CF_EDGE_CIDRS[Math.floor(rand()*CF_EDGE_CIDRS.length)];var base=radarIpToInt(b[0]),size=Math.pow(2,32-b[1]),v=base+Math.floor(rand()*size);
return [Math.floor(v/16777216)%256,Math.floor(v/65536)%256,Math.floor(v/256)%256,v%256].join('.')}
function radarCandidates(pool,need,rand){var rnd=rand||Math.random,seen={},curated=[],i;
for(i=0;i<(pool?pool.length:0);i++){var ip=String(pool[i]==null?'':pool[i]).trim();if(!ip||seen[ip]||!cfEdgeContains(ip))continue;seen[ip]=1;curated.push(ip)}
var out=radarInterleave(curated,rnd),guard=0;
while(out.length<need&&guard<need*10){guard++;var c=radarCfIp(rnd);if(seen[c])continue;seen[c]=1;out.push(c)}
return out.slice(0,Math.max(0,need))}
function radarRankRows(rows){var order={ok:0,answered:1,timeout:2,cancelled:3,pending:4};return rows.slice().sort(function(a,b){
var sa=order[a.state]===undefined?9:order[a.state],sb=order[b.state]===undefined?9:order[b.state];if(sa!==sb)return sa-sb;
var x=(a.score===null||a.score===undefined)?1e9:a.score,y=(b.score===null||b.score===undefined)?1e9:b.score;if(x!==y)return x-y;
if(a.ip===b.ip)return a.port-b.port;return a.ip<b.ip?-1:1})}
/* RADAR-PURE-END */
function probeOnce(ip,port,timeout){return new Promise(function(resolve){var t0=performance.now(),done=false,img=new Image(),host=ip.indexOf(':')>=0?'['+ip+']':ip;
function fin(state){if(done)return;done=true;clearTimeout(timer);img.onload=img.onerror=null;resolve({state:state,ms:state==='timeout'?null:Math.round(performance.now()-t0)})}
var timer=setTimeout(function(){fin('timeout')},timeout);img.onload=function(){fin('ok')};img.onerror=function(){fin('answered')};
img.src='https://'+host+(port===443?'':':'+port)+'/cdn-cgi/trace?r='+Math.random().toString(36).slice(2)})}
function Radar(opts){this.opts=opts||{};this.precision=RADAR_PRECISION[this.opts.precision]||RADAR_PRECISION.balanced;this.cancelled=false;this.results=[]}
Radar.prototype.run=function(targets,onProgress){var self=this,idx=0,doneN=0,total=targets.length,P=self.precision,conc=Math.max(1,Math.min(64,P.conc));
self.results=targets.map(function(x){return{ip:x.ip,label:x.label||'',port:x.port,state:'pending',ms:null,avg:null,jitter:null,loss:100,score:null,probes:0}});
function worker(){return new Promise(function(res){function next(){if(self.cancelled||idx>=total){res();return}var i=idx++,tg=targets[i],samples=[],n=0;
function sample(){if(self.cancelled){self.results[i].state='cancelled';finish();return}
probeOnce(tg.ip,tg.port,P.timeout).then(function(r){samples.push(r);n++;if(n<P.probes&&r.state!=='timeout')sample();else finish()})}
function finish(){if(self.results[i].state!=='cancelled'){var sc=radarScore(samples),oks=0,k;
for(k=0;k<samples.length;k++)if(samples[k].state==='ok')oks++;
self.results[i].probes=samples.length;self.results[i].avg=sc.avg;self.results[i].jitter=sc.jitter;self.results[i].loss=sc.loss;self.results[i].score=sc.score;
self.results[i].ms=sc.avg;self.results[i].state=sc.avg===null?'timeout':(oks?'ok':'answered')}doneN++;onProgress&&onProgress(doneN,total);next()}
sample()}next()})}
var ws=[];for(var w=0;w<conc;w++)ws.push(worker());return Promise.all(ws).then(function(){self.results.forEach(function(r){if(r.state==='pending')r.state='cancelled'});return Radar.rank(self.results)})};
Radar.prototype.cancel=function(){this.cancelled=true};
Radar.rank=function(list){return radarRankRows(list)};
function radarTable(results,selected,onToggle){var rows=results.map(function(r,i){var cb=h('input',{type:'checkbox','aria-label':r.ip+':'+r.port,disabled:r.state==='timeout'||r.state==='cancelled'||r.state==='pending'});cb.checked=!!selected[r.ip+'|'+r.port];cb.addEventListener('change',function(){onToggle(r,cb.checked)});
return h('div',{class:'rrow s-'+r.state},cb,h('span',{class:'rk',text:fmtInt(i+1)}),h('span',{class:'mono',dir:'ltr',text:(r.label?r.label+' · ':'')+r.ip}),h('span',{class:'mono',dir:'ltr',text:String(r.port)}),h('span',{class:'lat',text:r.ms===null?t('none'):fmtInt(r.ms)+' '+t('ms')}),h('span',{class:'badge s-'+(r.state==='ok'?'ok':r.state==='answered'?'warn':'err')},t('rs_'+r.state)))});
return h('div',{class:'rtable',role:'table','aria-label':t('radarTitle')},h('div',{class:'rrow rhead',role:'row'},h('span'),h('span',{text:t('colRank')}),h('span',{text:t('colIp')}),h('span',{text:t('colPort')}),h('span',{text:t('colLatency')}),h('span',{text:t('colState')})),rows)}
var BOOT=window.__GOONIX_BOOT__;
function userBoot(){bindCommon();S.onLang=render;applyI18n();render()}
function render(){var b=BOOT;var root=$('uroot');clear(root);
var active=b.status==='active';
var head=h('div',{class:'uhead'},h('img',{class:'logo-img',src:LOGO_DATA_URI,alt:'GOONIX VPN',width:'64',height:'64'}),h('h1',{id:'pageTitle',tabindex:'-1',text:b.name}),h('span',{class:'badge s-'+(active?'active':'expired')},t('st_'+(b.status==='no_protocol'?'disabled':b.status))));
var cards=[];
if(!active)cards.push(h('div',{class:'banner err glass card',role:'alert',text:t('uInactive')}));
var usageStr=b.used_up+b.used_down>0?fmtBytes(b.used_up+b.used_down)+(b.quota_bytes>0?' / '+fmtBytes(b.quota_bytes):''):t('uUsageNone');
cards.push(h('section',{class:'card glass'},h('h2',{text:t('uStatus')}),h('div',{class:'rows'},
h('div',{class:'row'},h('span',{class:'k',text:t('uExpires')}),h('span',{text:b.expires_at?fmtDate(b.expires_at,false):t('never')})),
h('div',{class:'row'},h('span',{class:'k',text:t('uUsage')}),h('span',{text:usageStr})),
h('div',{class:'row'},h('span',{class:'k',text:t('uProtocols')}),h('span',{class:'proto-badges'},b.protocols.map(function(p){return h('span',{class:'proto',text:p==='vless'?'VLESS':'Trojan'})}))))));
if(active){
cards.push(h('section',{class:'subcard glass'},h('h2',{text:t('uAutoCard')}),h('p',{class:'help',text:t('uAutoHelp')}),
h('div',{class:'linkrow'},h('span',{class:'mono',text:b.urls.auto}),h('button',{class:'btn sm',type:'button',onclick:function(){copyText(b.urls.auto)},text:t('copyLink')})),
qrBox(b.urls.auto,t('qrTitle'))));
cards.push(h('section',{class:'subcard glass'},h('h2',{text:t('otherFormats')}),h('div',{class:'fmtlist'},
h('button',{class:'btn sm',type:'button',onclick:function(){copyText(b.urls.base64)},text:t('fmtBase64')}),
h('button',{class:'btn sm',type:'button',onclick:function(){copyText(b.urls.plain)},text:t('fmtPlain')}),
h('button',{class:'btn sm',type:'button',onclick:function(){copyText(b.urls.clash)},text:t('fmtClash')}))));
cards.push(h('section',{class:'card glass'},h('h2',{text:t('uHowTitle')}),h('div',{class:'usteps'},
h('div',{class:'ustep'},h('span',{class:'n',text:'1'}),h('p',{text:t('uHow1')})),
h('div',{class:'ustep'},h('span',{class:'n',text:'2'}),h('p',{text:t('uHow2')})),
h('div',{class:'ustep'},h('span',{class:'n',text:'3'}),h('p',{text:t('uHow3')})),
h('div',{class:'ustep'},h('span',{class:'n',text:'4'}),h('p',{text:t('uHow4')})))));
if(b.candidates&&b.candidates.length){
var customTa=h('textarea',{id:'rCustom',rows:'2',class:'mono',dir:'ltr',spellcheck:'false'});
var status=h('p',{class:'help'});var tableWrap=h('div');var sel={};
var scanBtn=h('button',{class:'btn sm',type:'button',text:t('scan')});
scanBtn.addEventListener('click',function(){
var extra=parseLines(customTa.value,50).list;var targets=[];b.candidates.concat(extra).forEach(function(c){(b.ports||[443]).slice(0,1).forEach(function(p){targets.push({ip:c.ip,label:c.label,port:p})})});
if(!targets.length){status.textContent=t('nothingToScan');return}
var r=new Radar({timeout:2500,samples:1,concurrency:6});scanBtn.disabled=true;status.textContent=t('scanning',{d:0,n:targets.length});
r.run(targets,function(done,total){status.textContent=t('scanning',{d:fmtInt(done),n:fmtInt(total)});clear(tableWrap);tableWrap.appendChild(radarTable(Radar.rank(r.results),sel,onToggle))}).then(function(ranked){scanBtn.disabled=false;status.textContent=t('scanDone');clear(tableWrap);tableWrap.appendChild(radarTable(ranked,sel,onToggle))})});
var out=h('div',{id:'uRadarOut'});
function onToggle(r,checked){clear(out);if(!checked)return;var proto=b.protocols[0];var tpl=b.tpl[proto];if(!tpl)return;var host=r.ip.indexOf(':')>=0?'['+r.ip+']':r.ip;var uri=tpl.replace('__ADDR__',host).replace('__PORT__',String(r.port)).replace('__NAME__',encodeURIComponent(b.name+' | '+r.ip));
out.appendChild(h('div',{class:'cfgrow'},h('span',{class:'mono',text:uri}),h('button',{class:'btn sm',type:'button',onclick:function(){copyText(uri)},text:t('copy')})))}
cards.push(h('section',{class:'card glass'},h('h2',{text:t('radarTitle')}),h('p',{class:'help',text:t('radarDesc')}),
h('div',{class:'field'},h('label',{for:'rCustom',text:t('radarCustom')}),customTa),
h('div',{class:'acts'},scanBtn),status,tableWrap,out,h('p',{class:'help',text:t('uRadarApply')})))}
}
cards.push(h('p',{class:'help center',text:t('uPrivacy')}));
add(root,[head].concat(cards))}
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',userBoot);else userBoot();
})();
</script>
</body>
</html>
`;

async function withGeneratedSessionSecret(env) {
  if (typeof env.SESSION_SECRET === 'string' && env.SESSION_SECRET.length >= 32) return env;
  if (!env.GOONIX_KV || typeof env.GOONIX_KV.get !== 'function' || typeof env.GOONIX_KV.put !== 'function') return env;
  const key = 'system:session_secret:v1';
  let secret = await env.GOONIX_KV.get(key);
  if (!secret || secret.length < 32) {
    secret = randomB64u(48);
    await env.GOONIX_KV.put(key, secret);
    // Read back the persisted value so concurrent first requests converge on the stored secret.
    secret = (await env.GOONIX_KV.get(key)) || secret;
  }
  return Object.assign({}, env, { SESSION_SECRET: secret });
}

function renderAdminPage(nonce) { return ADMIN_TEMPLATE.split('__NONCE__').join(nonce); }
function renderUserPage(nonce, boot) {
  const json = JSON.stringify(boot).replace(/</g, '\\u003c').replace(/>/g, '\\u003e').replace(/&/g, '\\u0026').replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029');
  return USER_TEMPLATE.split('__NONCE__').join(nonce).replace('__BOOT_JSON__', () => json);
}
function pageHeaders(nonce) {
  const h = new Headers(SECURITY_HEADERS);
  h.set('Content-Type', 'text/html; charset=utf-8');
  h.set('Content-Security-Policy', "default-src 'none'; script-src 'nonce-" + nonce + "'; style-src 'nonce-" + nonce + "'; img-src data: 'self' https:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'");
  return h;
}
export default {
  async fetch(request, env, ctx) {
    try {
      env = await withGeneratedSessionSecret(env);
      const url = new URL(request.url);
      const path = url.pathname;
      if ((request.headers.get('upgrade') || '').toLowerCase() === 'websocket') {
        if (configError(env)) return textResponse(503, 'Unavailable');
        const net = await getNet(env);
        if (path === net.vless_path) return handleProxy(request, env, ctx, 'vless', url);
        if (path === net.trojan_path) return handleProxy(request, env, ctx, 'trojan', url);
        return textResponse(404, 'Not found');
      }
      if (path === '/api' || path.startsWith('/api/')) {
        try { return await handleApi(request, env, url); }
        catch (e) { if (!(e instanceof HttpError)) logError('api', e); return errorResponse(e); }
      }
      const sub = /^\/(sub|s)\/([A-Za-z0-9_-]{1,64})$/.exec(path);
      if (sub) {
        if (request.method !== 'GET' && request.method !== 'HEAD') return textResponse(405, 'Method Not Allowed', { Allow: 'GET, HEAD' });
        if (configError(env)) return textResponse(503, 'Unavailable');
        try { return sub[1] === 'sub' ? await hSub(request, env, url, sub[2]) : await hInfo(request, env, url, sub[2]); }
        catch (e) { if (!(e instanceof HttpError)) logError('sub', e); return textResponse(e instanceof HttpError && e.status === 503 ? 503 : 500, 'Unavailable'); }
      }
      if (path === '/') {
        if (request.method !== 'GET' && request.method !== 'HEAD') return textResponse(405, 'Method Not Allowed', { Allow: 'GET, HEAD' });
        const nonce = randomB64u(16);
        let page;
        try { page = renderAdminPage(nonce); }
        catch (e) { // a template failure must not turn into an unexplained 500 page
          logError('render-admin', e);
          page = '<!doctype html><meta charset="utf-8"><title>GOONIX VPN</title><h1>GOONIX VPN</h1><p>The panel could not be rendered. Check the Worker logs.</p>';
        }
        return new Response(request.method === 'HEAD' ? null : page, { status: 200, headers: pageHeaders(nonce) });
      }
      if (path === '/favicon.ico') return new Response(null, { status: 204, headers: SECURITY_HEADERS });
      return textResponse(404, 'Not Found');
    } catch (e) {
      logError('fetch', e);
      return textResponse(500, 'Internal Server Error');
    }
  },
};
