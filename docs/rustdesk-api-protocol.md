# RustDesk client <-> API server wire protocol

Derived from source code of the official RustDesk client, **release tag `1.5.4`**
(published 2026-12-05), with the `libs/hbb_common` submodule at commit
`4aa4ed26519b15ede45ca3fa5b955c687b4cd3ae`. Nothing here is from memory; every claim
cites `file:line` in those trees (`rustdesk/...` paths are relative to the main repo,
`hbb_common/...` to the submodule). Statements the source could not confirm are marked
**UNCONFIRMED**.

Two clients exist in the tree:

* **Flutter UI** (`flutter/lib/...`). This is the current UI on all platforms and the one that matters.
* **Legacy Sciter UI** (`src/ui/*.tis`). It is old and still compiled for some builds. Where it differs, it is noted.

Background work (heartbeat, sysinfo, audit, OIDC, deploy, record upload) is done in Rust.
On desktop it runs in the **service/server process**, not the GUI.

---

## 0. Transport conventions (read this first)

### 0.1 Base URL
`<API>` below means the value of `get_api_server()` (see §12). It never has a trailing `/`
(`rustdesk/src/common.rs:1284-1286`). The client appends paths like `/api/login` directly.

### 0.2 Two HTTP stacks

**Rust `post_request`** (`rustdesk/src/common.rs:1691`, `post_request_` at `:1763`):
* It is always `POST`.
* It always sends `Content-Type: application/json` (`:1781`).
* It optionally adds one extra header passed as the string `"Name: value"`, split on `": "` (`:1775-1780`). The only use is `Authorization: Bearer <token>`.
* The timeout is 12 s per attempt (`:1782`).
* On a request error it retries with `danger_accept_invalid_cert`, then with native-tls (`:1810-1850`). Self-signed certificates are therefore accepted after a retry.
* It returns the **body text regardless of HTTP status** (`:1613-1630`, `:1682`). Callers that use it do not see the status code, except audit (§6), which uses `post_request_with_status` (`:1721`).

**Flutter `http_service.dart`** (`rustdesk/flutter/lib/utils/http_service.dart:11-47`):
* It uses the Dart `http` package, unless a proxy is configured or the local option `enable-flutter-http-on-rust` is set. In those cases it goes through Rust `http_request_sync` (`rustdesk/src/common.rs:2011`).
* Both paths expose the real status code and body.
* If the caller passes no headers, the default header is `Content-Type: application/json` (`http_service.dart:17`).
* The Dart path has a 30 s timeout (`:51`).

### 0.3 TCP-proxy fallback through hbbs (FYI)
If a request to the API host fails at the connection level or returns **5xx**, and WebSocket
mode is off, the Rust client retries the same request **through hbbs**
(`rustdesk/src/common.rs:1637-1682`, `tcp_proxy_request` at `:1475-1532`). It connects to
the rendezvous server on port 21116 (`:1464-1466`) and sends a protobuf
`RendezvousMessage.http_proxy_request {method, path(+query), headers[], body}`. It expects
`http_proxy_response {status, headers[], body, error}`
(`hbb_common/protos/rendezvous.proto:257-274,306-307`). The builtin option
`use-raw-tcp-for-api=Y` forces this path always (`common.rs:1404-1408`). 4xx responses are
**not** retried. A plain HTTP API server does not need to implement this, because that is
hbbs's job. Just be aware that 5xx triggers a second attempt.

### 0.4 Authentication
* Logged-in user calls send `Authorization: Bearer <access_token>`. The token comes from local option `access_token` (`rustdesk/flutter/lib/common.dart:2769-2773`; Sciter `src/ui/index.tis:1682-1684`).
* **Device-originated calls send NO auth header:** heartbeat, sysinfo, audit conn/file/alarm, legacy note, OIDC, switch-grant.
* Devices are identified in the body by `id` (RustDesk ID string) and `uuid`. `uuid` is the **standard base64** of the machine UID bytes (`crate::encode64(hbb_common::get_uuid())`, `rustdesk/src/common.rs:2156-2159`, `rustdesk/src/ui_interface.rs:890-892`).

### 0.5 Error convention the client understands
* An error is a JSON object with a string `error` key: `{"error": "message"}`. Most Flutter call sites check `json.containsKey('error')` **before** checking the status, and display the message (translated if it matches a translation key).
* HTTP **401** on currentUser, address book or group calls makes the client log out locally (clears `access_token` and `user_info`, and resets the AB and group caches).
* HTTP **404** on `/api/ab/personal` means "legacy AB server" (§8.1).
* Rust `HbbHttpResponse::parse` (`rustdesk/src/hbbs_http.rs:24-39`): if the body has key `error` and its value is a string, the response is an error. Otherwise the whole object is deserialized as data.

### 0.6 When the API server is "public"
`is_public(url)` is true when the host is `rustdesk.com` or ends in `.rustdesk.com` (`rustdesk/src/common.rs:1323-1334`). For a public API server the client **does not send heartbeat, sysinfo or audit** (`src/hbbs_http/sync.rs:306`, `common.rs:1384`).

### 0.7 Pagination convention (used by AB and group lists)
* Query `current=<1-based page>&pageSize=100`.
* Response `{"total": <int>, "data": [ ... ]}`.
* The client loops `do { current++ } while (current * pageSize < total)`. `total` is taken from the first page only (e.g. `rustdesk/flutter/lib/models/group_model.dart:107-149`). If `total` is missing, the page's `data` is ignored.

---

## 1. Login: `POST <API>/api/login`

Flutter `rustdesk/flutter/lib/models/user_model.dart:193-217`. Request model at
`rustdesk/flutter/lib/common/hbbs/hbbs.dart:133-178`.

**Headers:** none except the default `Content-Type: application/json`. There is no Authorization header.

**Body (password step).** `login.dart:848-854`:
```json
{
  "username": "alice",
  "password": "secret",
  "id": "123456789",          // RustDesk ID (string)
  "uuid": "base64...",         // see §0.4
  "autoLogin": true,
  "type": "account",
  "deviceInfo": {"os": "windows", "type": "client", "name": "<hostname>"}
}
```
* Keys are omitted when null (`hbbs.dart:157-167`).
* `deviceInfo` is always present. It is built from `get_login_device_info()` (`rustdesk/src/ui_interface.rs:1385-1397`):
  * `os` = Rust `std::env::consts::OS`, one of `windows|linux|macos|android|ios`
  * `type` = `"client"`
  * `name` = hostname
* Request `type` constants are defined in `hbbs.dart:10-20`: `account`, `mobile`, `sms_code`, `email_code`, `tfa_code`. Only `account` and `email_code` are actually sent.

**Body (verification-code step, used for BOTH email code and TOTP).** `rustdesk/flutter/lib/common/widgets/login.dart:1032-1040`:
```json
{
  "verificationCode": "123456",
  "tfaCode": "123456",          // ONLY present for TOTP (tfa) flow; omitted for email
  "secret": "<secret from previous response>",
  "username": "<user.name from previous response>",
  "id": "...", "uuid": "...", "autoLogin": true,
  "type": "email_code",          // always email_code, even for TOTP
  "deviceInfo": {...}
}
```
Sciter sends the same fields but always includes `tfaCode` (`''` for email) (`src/ui/index.tis:1597-1606`).

**Success response.** `LoginResponse.fromJson`, `hbbs.dart:180-197`:
```json
{
  "type": "access_token",
  "access_token": "<token>",
  "user": { ...UserPayload, see §3... }
}
```
The client stores `access_token`, plus `user_info` = `{"name","display_name","avatar","status"}` (`login.dart:782-795`, `user_model.dart:150-160`).

**Second-factor-required response.** `login.dart:796-823`:
```json
{
  "type": "email_check",
  "tfa_type": "email_check" | "tfa_check",   // null/absent => treated as email_check
  "secret": "<opaque, echoed back in next request>",
  "user": {"name": "alice", "email": "a***@x.com", ...}
}
```
* **Important:** `type` must be `"email_check"` for **both** email and TOTP. The value `"tfa_check"` is only recognised in `tfa_type`.
* A top-level `type: "tfa_check"` falls to the `default:` branch and shows "Failed, bad response from server" (`login.dart:820-822`).
* `user.name` is echoed back as `username` in the next request (`login.dart:1035`). Sciter also displays `user.email` (`index.tis:1579`).
* Any other `tfa_type` shows "Failed, bad tfa type from server".

**Errors** (`user_model.dart:198-214`):
* If the body is not JSON and status != 200, the client toasts `HTTP <code>`.
* If status != 200, the client shows `body.error` (or empty).
* If status 200 has an `error` key, the client shows `error`.

So an error response should be **any status** with `{"error":"..."}`. The text is passed through `translate()`.

---

## 2. Login options and OIDC

### 2.1 `GET <API>/api/login-options`
`user_model.dart:240-264`.
* No auth header.
* A non-2xx status raises an error.
* The response must be a **JSON array of strings**:
  * `"oidc/<name>"` adds a provider button with `{name: <name>}`.
  * `"common-oidc/<json>"`: if any element starts with this prefix, the rest of that string is parsed as JSON. It must be an array of `{"name": "...", "icon": "..."}`. This **replaces** the list. Used in `login.dart:883`.
  * Other strings are ignored.
  * Return `[]` for no OIDC.

The Rust side also hits this URL only to warm up and detect TLS settings (`src/hbbs_http/account.rs:149-158`, `src/hbbs_http/record_upload.rs:34`). Builtin option `hide-account-password-login=Y` hides the password form (`login.dart:723-724`).

### 2.2 `POST <API>/api/oidc/auth`
`src/hbbs_http/account.rs:160-177`.

**Headers:** no auth.

**Body:**
```json
{"op": "<provider name>", "id": "<rustdesk id>", "uuid": "<base64>",
 "deviceInfo": {"os","type","name"}, "apiDomain": "<API>"}
```

**Response:** `{"code": "<string>", "url": "<absolute URL to open in browser>"}`. Both are required, and `url` must parse as a URL (`account.rs:24-28`). The client opens `url` in a browser (`login.dart:312`).

**Error response:** `{"error": "..."}`.

### 2.3 `GET <API>/api/oidc/auth-query?code=<code>&id=<id>&uuid=<uuid>`
`account.rs:179-199`.
* The client polls every 1 s (`:17`) for up to 180 s (`:18`), `account.rs:291-346`.
* The error string containing `"No authed oidc is found"` means "keep polling" (`:327`). Any other `error` aborts.

**Success body** = `AuthBody` (`account.rs:99-108`):
```json
{"access_token": "...", "type": "access_token", "tfa_type": "", "secret": "",
 "user": {"name": "...", "display_name": null, "avatar": null, "email": null, "note": null,
          "status": 1, "info": {}, "is_admin": false, "third_auth_type": null}}
```
* **Required by serde:** `access_token` (string), `type` (string), `user.name` (string) and **`user.info` (object, may be `{}`)**.
* `user.info` is parsed as `UserInfo` (`account.rs:53-69`), with fields `email_verification`, `email_alarm_notification`, `login_device_whitelist[]` and `other{}`, all defaulted.
* `user.status` is an integer enum: 0 = disabled, 1 = normal, -1 = unverified (`account.rs:71-77`). If `user.info` is missing, the parse yields `DataTypeFormat` and the client keeps polling until timeout.
* On `type == "access_token"` the client stores `access_token` and `user_info` (`account.rs:304-321`). Flutter then runs the same `getLoginResponseFromAuthBody` (`login.dart:899-914`).

---

## 3. Current user: `POST <API>/api/currentUser`

`user_model.dart:53-114`.

**Headers:** `Authorization: Bearer <token>`, `Content-Type: application/json`.

**Body:** `{"id": "<rustdesk id>", "uuid": "<base64>"}`.

**Response** = UserPayload (`hbbs.dart:26-48`):
```json
{"name": "alice", "display_name": "Alice", "avatar": "/avatar/x.png", "email": "",
 "note": "", "status": 1, "is_admin": false, "verifier": "..."}
```
* All fields are optional with defaults.
* `status`: 0 = disabled, -1 = unverified, any other value = normal.
* `is_admin` must be the boolean `true` to count.
* An `avatar` that starts with `/` is resolved against `<API>` (`src/ui_interface.rs:266-276`).
* `verifier` is only stored on Web. Sciter calls `verify_login(verifier, token)`, but that function now always returns `true` (`src/common.rs:2722-2747`).

**Errors:**
* HTTP **401** clears the token and resets the AB and group models. HTTP **400** clears the token only (`user_model.dart:85-88`).
* A 200 response with `{"error": ...}` is shown as an error (`:90-97`). Sciter treats `error == "Invalid token"` as logout (`index.tis:1660-1664`).

Called on startup and on refresh. Afterwards the client pulls the AB and groups (`:162-168`).

## 4. Logout: `POST <API>/api/logout`

`user_model.dart:170-190`.
* **Headers:** Bearer token and JSON content type.
* **Body:** `{"id": "...", "uuid": "..."}`.
* The timeout is 2 s and the response is ignored. Local state is always cleared.
* Also called automatically against the **old** API URL when the user changes the server config while logged in (`flutter/lib/common.dart:3668-3680`).

---

## 5. Device heartbeat and sysinfo (Rust service, no auth)

Loop: `src/hbbs_http/sync.rs:100-299`. URL: `<API>/api/heartbeat`, computed by `heartbeat_url()` (`:301-310`). It is empty, and the loop is disabled, when `<API>` is empty or public. The loop does nothing while option `stop-service` is `Y` (`:119`).

### 5.1 Timing
* The loop ticks every **3 s** (`TIME_CONN`, `:19,103-106`).
* A heartbeat is sent **every tick (3 s) while there is at least one active incoming connection**.
* Otherwise it is sent when the idle interval has elapsed or the URL changed (`:243-246`, `:31-35`).
* Idle interval = option `api-idle-heartbeat-interval-seconds`, default **15 s**, clamped to 15..300 (`:22-28`).

### 5.2 `POST <API>/api/sysinfo`
Built as `url.replace("heartbeat","sysinfo")` (`sync.rs:222`). Headers are JSON only.

**When it is sent:** if sysinfo was not yet accepted for this (url, id), or the OS username changed. It is retried no sooner than **120 s** after a non-success (`:145-146`, `:18`).

**Body** (`get_sysinfo()` at `src/common.rs:971-1015`, plus `sync.rs:148-190`):
```json
{
  "cpu": "Intel(R) Core(TM) i7, 3.6GHz, 8/4 cores",
  "memory": "15.9GB",
  "os": "windows / Windows 10 Pro - 10.0.19045",   // "<distro_id> / <long_os_version>[ - <os_version> on Windows]"
  "hostname": "PC-1",                                // overridden by option preset-device-name
  "username": "bob",                                 // absent if unknown / "SYSTEM"; overridden by preset-device-username
  "version": "1.5.4",
  "id": "123456789",
  "uuid": "base64...",
  // optional, only when set:
  "preset-address-book-name": "...", "preset-address-book-tag": "...",
  "preset-address-book-alias": "...", "preset-address-book-note": "...",
  "preset-user-name": "...", "preset-strategy-name": "...",
  "preset-device-group-name": "...", "preset-note": "..."
}
```
Key names come from `libs/base/src/config/keys.rs:81-119`.

**Response** is **plain text**, not JSON (`sync.rs:223-236`):
* `SYSINFO_UPDATED`: marks the sysinfo as uploaded and sets the internal `PRO` flag.
* `ID_NOT_FOUND`: re-upload on the next tick (no 120 s backoff).
* Anything else, or a transport error: retry after 120 s.

### 5.3 `POST <API>/api/sysinfo_ver`
* Built as `url.replace("heartbeat","sysinfo_ver")` with an empty body (`sync.rs:204`).
* The response is plain text: an opaque version string. If it equals the stored value, sysinfo upload is skipped.
* **In 1.5.4 this branch is unreachable for self-hosted servers.** It only runs when `is_public(url)` (`:193`), but `heartbeat_url()` already returns empty for public URLs (`:306`). So a self-hosted server **will never receive `/api/sysinfo_ver`**, and sysinfo is re-posted after every service restart. Implementing it is optional (return text).

### 5.4 `POST <API>/api/heartbeat`
`sync.rs:247-256`. Headers are JSON only.

**Body:**
```json
{"id": "123456789", "uuid": "base64...", "ver": 1005040,
 "conns": [3, 7],          // only present when there are active incoming connections (conn ids, i32)
 "modified_at": 0}         // i64, last strategy timestamp (local option strategy_timestamp, default 0)
```
`ver` = `get_version_number("1.5.4")`. The formula is: each dot part = previous*1000 + part, then the last part is multiplied by 10. So 1.5.4 becomes 1005040 (`hbb_common/src/lib.rs:264-289`).

**Response** is a JSON object (anything else is ignored). The keys honored are listed below. All are optional (`sync.rs:260-294`).

| key | type | effect |
|---|---|---|
| `sysinfo` | any (presence only) | Forces a sysinfo re-upload on the next tick. |
| `disconnect` | `[i32]` | Connection ids to kill. Each matching connection closes with "Closed manually by web console" (`src/server/connection.rs:1129-1135`). |
| `strategy` | `{"config_options": {string:string}, "extra": {string:string}}` | `config_options` are merged into the device's server-side options (`Config::set_options`). An empty value removes the key (unless a default setting exists, `sync.rs:360-402`). `extra` is parsed but unused. **Blocked keys are dropped** (`:312-342`): `custom-rendezvous-server`, `rendezvous-servers`, `api-server`, `relay-server`, `key`, `ice-servers`, `allow-insecure-tls-fallback`, `allow-websocket`, `websocket-port`, `2fa`, `bot`, `preset-address-book-*`, `enable-trusted-devices`, `trusted-device-expiration`, `preset-device-name`, `preset-device-username`, `preset-note`, windows service video save dir, `stop-service`, `reg_recovery`. If the authentication-related part fails to apply, the loop `continue`s and **skips the `modified_at` update** (`:280-283`). |
| `modified_at` | i64 | Stored as local `strategy_timestamp` and sent back in the next heartbeat. Use it to send `strategy` only when the timestamp differs. |

The real Pro server's exact condition for including `strategy` is **UNCONFIRMED**. Suggested: include it when the server's strategy timestamp differs from the `modified_at` the client sent.

### 5.5 `POST <API>/api/switch-grant` (Flutter desktop only, no auth)
`sync.rs:410-479`. This is part of the "switch sides" feature. It is skipped when `<API>` is empty or public.

**Body:**
```json
{"id": "...", "switch_code_verifier": "...", "timestamp": "<unix secs as string>",
 "signature": "<base64 ed25519 detached sig>"}
```
* The signature is made with the device key over `"switch-grant\0" + id + "\0" + switch_code_verifier + "\0" + timestamp`.

**Response:** `{"accepted": true}`, or `{"accepted": false, "server_time": <i64>}`.
* With `accepted: false` and `server_time`, the client retries once using `server_time`.
* If `accepted` is missing, the client logs an error.

---

## 6. Audit (controlled side, Rust, no auth)

URL builder: `get_audit_server(api, custom, typ)` = `<API>/api/audit/<typ>`. It is empty when `<API>` is empty or public (`src/common.rs:1382-1388`).

**Delivery.** `post_audit_async`, `src/server/connection.rs:1750-1830`:
* The client posts via `post_request_with_status`.
* **Success = 2xx with an EMPTY (whitespace-only) body.**
* A 2xx with `{"error": ...}`, or with any other non-empty body, is retried.
* 5xx, 408 and 429 are retried. Other 4xx responses are dropped.
* Up to 3 attempts, with backoff 10 s and 30 s, and a 120 s deadline.

**Every record has a `nonce` (UUIDv4).** The server should dedup on it. The client comment says "the api server only remembers a record's nonce for five minutes" (`:1758-1762`). Conn records are sent sequentially per connection (`post_seq_loop`, `:1409-1414`).

### 6.1 `POST <API>/api/audit/conn`
`post_conn_audit` at `connection.rs:1639-1652` adds to every record:
`id` (this device's ID), `uuid` (base64), `conn_id` (i32), `session_id` (u64, the controlling side's session id from the login request), `nonce`.

Three record shapes are sent:

1. **New connection.** Sent after TCP accept and hash send, before auth (`:1603-1610`):
   ```json
   {"ip": "1.2.3.4", "action": "new", "conn_audit_ref": "<opt string>", "id": "...", "uuid": "...", "conn_id": 5, "session_id": 123, "nonce": "..."}
   ```
2. **Authorized.** Sent on successful login (`:2020-2028`). There is **no `action` key**:
   ```json
   {"peer": ["<controller rustdesk id>", "<controller name>"], "type": 0,
    "primary_auth": 2, "two_factor": 1, "id": "...", "uuid": "...", "conn_id": 5, "session_id": 123, "nonce": "..."}
   ```
   * `type`: 0 = remote desktop, 1 = file transfer, 2 = port forward (incl. RDP), 3 = view camera, 4 = terminal (`:1997-2007`).
   * `primary_auth` (omitted when 0): 1 = click/accept, 2 = temporary password, 3 = permanent password, 4 = switch sides (`:323-329`).
   * `two_factor` (omitted when 0): 1 = TOTP, 2 = trusted device (`:339-343`).
   * `peer` is a 2-element JSON array.
3. **Closed** (`:1313-1315`):
   ```json
   {"action": "close", "id": "...", "uuid": "...", "conn_id": 5, "session_id": 123, "nonce": "..."}
   ```

Server-side correlation is presumably by (`id`/`uuid`, `conn_id`, `session_id`). The exact Pro behaviour is **UNCONFIRMED**.

### 6.2 `POST <API>/api/audit/file`
`connection.rs:1670-1705`:
```json
{"id": "<this device id>", "uuid": "...", "peer_id": "<controller id>", "conn_id": 5,
 "type": 0,                // 0 = RemoteSend (controlled -> controller), 1 = RemoteReceive (controller -> controlled)  (:6797-6800)
 "path": "C:\\dir",        // "" for clipboard file copy; "Remote print" path for printer jobs
 "is_file": false,          // true iff exactly one entry whose name is ""
 "info": "{\"ip\":\"1.2.3.4\",\"name\":\"<controller name>\",\"num\":12,\"files\":[[\"a.txt\",123],...]}",
 "nonce": "..."}
```
* `info` is a **JSON-encoded string**, not an object.
* `files` holds at most 10 `[name, size]` pairs, the largest first. `num` is the total file count.

### 6.3 `POST <API>/api/audit/alarm`
`connection.rs:1707-1733`:
```json
{"id": "...", "uuid": "...", "typ": 1, "info": "<JSON string>", "conn_id": 5, "nonce": "...",
 "conn_audit_ref": "<only for typ 0/10>"}
```
The key is `typ`, not `type`. `typ` values (`:6783-6795`):

| `typ` | meaning | `info` JSON contents |
|---|---|---|
| 0 | IP whitelist reject | `{"ip"}` |
| 1 | >30 failed attempts | `{"ip","id","name"}` |
| 2 | >6 attempts within 1 minute | `{"ip","id","name"}` |
| 6 | IPv6 prefix attempts exceeded | `{"ip","id","name"}` |
| 7 | terminal OS-login backoff | `{"ip","id","name"}` |
| 8 | terminal OS-login concurrency | `{"ip","id","name"}` |
| 9 | session scope violation | `{"id","name","ip","conn_type","message"}` (`:1735-1748`) |
| 10 | ID whitelist reject | `{"id","ip","name"}` |

Values 3, 4 and 5 are commented out (reserved).

### 6.4 Connection note (controlling side)
* **`GET <API>/api/audit/conn/active?id=<peer id>&session_id=<conn session id>&conn_type=<0..4>`**
  * Bearer auth (`flutter/lib/models/model.dart:1256-1341`).
  * Only called if logged in and local option "allow ask for note at end of connection" is on.
  * Response 200 with a **JSON string** body, e.g. `"a1b2-guid"`. That is the audit record GUID. Empty or null means retry (up to 6 tries, 1-3 s apart). A non-200 stops.
* **`PUT <API>/api/audit`**
  * Bearer and JSON headers. Body `{"guid": "<guid>", "note": "<text>"}`. Expects 200 (`flutter/lib/common/widgets/dialog.dart:1661-1693`). 6 s timeout.
* **Legacy note: `POST <API>/api/audit/conn`** with `{"id": "<peer id>", "session_id": <u64>, "note": "<text>"}`.
  * No auth header (`src/ui_session_interface.rs:592-600,2111-2115`).
  * Only used if `access_token` is set (`:581-590`). Used by `dialog.dart:1579`.

---

## 7. Device groups / "Accessible devices" tab

`flutter/lib/models/group_model.dart`.
* This tab is skipped if local option `disable-group-panel=Y` (`:40`). All three calls are **GET** with only `Authorization: Bearer` (no content-type).
* Order of calls: device-groups (its failure is ignored), then users (failure aborts), then peers (failure aborts) (`:64-101`).
* A 401 on any of them logs the user out (`:57-58`).

| call | query | `data[]` element |
|---|---|---|
| `GET <API>/api/device-group/accessible` (`:103-158`) | `current`, `pageSize=100` | `{"name": "<group name>"}` |
| `GET <API>/api/users` (`:160-222`) | `current`, `pageSize=100`, `accessible=` (empty), `status=1` | UserPayload (§3): `name`, `display_name`, `email`, `note`, `status`, `is_admin`. The logged-in user is moved first. |
| `GET <API>/api/peers` (`:224-282`) | `current`, `pageSize=100`, `accessible=` (empty), `status=1` | PeerPayload, see below |

**PeerPayload** (`flutter/lib/common/hbbs/hbbs.dart:77-131`):
```json
{"id": "123456789", "status": 1, "user": "<owner guid?>", "user_name": "alice",
 "device_group_name": "Office", "note": "...",
 "info": {"username": "bob", "os": "windows / Windows 10 Pro", "device_name": "PC-1"}}
```
* The UI uses `id`, `user_name` (owner login name), `device_group_name`, `note`, `info.username`, `info.device_name` (hostname) and `info.os`.
* `info.os` is split on `" / "`. The first token is matched case-insensitively against `windows|linux|macos|android`. Otherwise, if the string contains "linux", it maps to Linux.
* `status` and `user` are parsed but not used in the UI.
* Online state is **not** taken from this API. It comes from hbbs online queries.

Response shape for all three: `{"total": N, "data": [...]}`, or `{"error": "..."}`.
Special case: in `/api/users`, an error of exactly `"Admin required!"`, or one containing `"ambiguous column name: status"`, is shown as "upgrade server" (`:185-190`).

---

## 8. Address book

Skipped if the hard option `disable-ab` is set (`ab_model.dart:120`). Requires login.

### 8.1 How the client chooses legacy vs shared mode
`ab_model.dart:142-205`, called on every full pull:

1. `POST <API>/api/ab/personal` (§8.3.1).
   * **HTTP 404** means legacy mode (`_personalAbGuid = null`) (`:270-274`).
   * 200 + `{"guid": "..."}` means shared mode.
   * Any other error (incl. `{"error":...}` or non-200) aborts the pull and shows the error. A 401 also logs out.
2. In shared mode, the client calls `POST /api/ab/settings` once (`:150-152`). A 404 there is tolerated.
3. It then lists `/api/ab/shared/profiles` and pulls peers and tags for the current book and the personal book.

To get the **legacy** AB, return 404 on `/api/ab/personal`. To get the **shared** AB, implement all of §8.3.

### 8.2 Legacy address book
* **`GET <API>/api/ab`**
  * Headers: Bearer, `Content-Type: application/json`, `Accept-Encoding: gzip` (`ab_model.dart:1008-1052`).
  * Response options:
    * body `null` (literal, case-insensitive): empty AB.
    * `{"data": "<JSON string>", "licensed_devices": <int, optional>}`. `data` is a **JSON-encoded string** of `{"tags": ["t1",...], "peers": [Peer,...], "tag_colors": "<JSON string of {tag: int ARGB}>"}` (`_deserialize`, `:1325-1358`).
    * `{"error": "..."}`.
  * If `licensed_devices > 0`, the client truncates its peer list to that many entries.
* **`POST <API>/api/ab`**
  * Headers: Bearer and JSON.
  * Body: `{"data": "<JSON string of {tags, peers, tag_colors}>"}` (`pushAb`, `:1055-1095`; `_serialize`, `:1309-1323`).
  * Success: status 200 with an empty body, `null`, or any JSON without `error`.
  * The legacy client pushes the **entire** AB on every change: add, delete, tag edits, alias, or sync from recent sessions every ~3 s if changed.
* Peer object in legacy `data.peers[]` (`Peer.toCustomJson(includingHash: true)`, `flutter/lib/models/peer_model.dart:70-83`):
  `{"id","username","hostname","platform","alias","tags":[...],"hash"}`.
  Legacy ignores `password` (`ab_model.dart:1104`).
* `tag_colors` values are Flutter `Color.value` ints (32-bit ARGB).
* **Sciter UI (old)** uses `POST <API>/api/ab/get` (body `{}`, Bearer). It expects `{"data": "<json string>", "updated_at": ...}`. It pushes with `POST <API>/api/ab` `{"data": "<json string>"}` (`src/ui/ab.tis:646-672`). Flutter 1.5.4 never calls `/api/ab/get`. Implement it as an alias of GET `/api/ab` if Sciter clients matter.

### 8.3 Shared address book API
All calls use Bearer + `Content-Type: application/json`.
* "Empty-body POSTs" also send `Content-Length: 0` (`ab_model.dart:2029-2031`).
* **Action endpoints** succeed iff **status 200 and EMPTY body**. Otherwise the client shows `body.error`, or `HTTP <code>, <body>` (`_jsonDecodeActionResp`, `:2002-2026`).
* Personal book vs shared books:
  * The personal book is always shown as "My address book", with full rights.
  * Shared books have `rule`: 1 = read, 2 = read/write, 3 = full control (`hbbs.dart:210-256`). Write operations are only offered when rule >= 2.
* `max_peer_one_ab` limits the peer count per book.

#### 8.3.1 `POST <API>/api/ab/personal`
* Empty body. Response `{"guid": "<personal ab guid>"}`. Return 404 for legacy.
* `ab_model.dart:262-293`.

#### 8.3.2 `POST <API>/api/ab/settings`
* Empty body. Response `{"max_peer_one_ab": <int, 0 = unlimited>}`.
* `ab_model.dart:230-258`.

#### 8.3.3 `POST <API>/api/ab/shared/profiles?current=<n>&pageSize=100`
* Empty body. `ab_model.dart:295-356`.
* Response `{"total": N, "data": [AbProfile...]}`.
* AbProfile (`hbbs.dart:258-275`): `{"guid": "...", "name": "<book name>", "owner": "<username>", "note": "...", "rule": 1|2|3, "info": <any>}`.
* Books are keyed by `name`. The personal book is added locally and is not expected in this list.
* A 404 here is tolerated (returns false).

#### 8.3.4 `POST <API>/api/ab/peers?current=<n>&pageSize=100&ab=<guid>`
* Empty body. `ab_model.dart:1432-1496`.
* Response `{"total": N, "data": [Peer...]}`.
* Peer fields read (`peer_model.dart:33-48`):
  `id`, `hash` (personal book: saved password hash), `password` (shared book: shared password), `username`, `hostname`, `platform`, `alias`, `tags` (array of strings), `forceAlwaysRelay` (the **string** `"true"`), `rdpPort`, `rdpUsername`, `loginName`, `device_group_name`, `note` (string), `same_server` (bool; if true the client does not sync username/hostname/platform into it).

#### 8.3.5 `POST <API>/api/ab/tags/<guid>`
* Empty body. `ab_model.dart:1499-1545`.
* Response: a **JSON array** (not paginated) `[{"name": "tag", "color": <int ARGB>}, ...]`.

#### 8.3.6 `POST <API>/api/ab/peer/add/<guid>`
* One request per peer (`ab_model.dart:1548-1579`).
* Body: the peer map, e.g. `{"id", "alias", "tags": [...], "password"?, "note"?}`.
  * From the "add ID" dialog (`:375-393`), plus `username`/`hostname`/`platform`/`hash` when copying from other lists (`dialog.dart:2489`).
  * In the **personal** book `password` is removed. In **shared** books `hash` is removed.
  * Tags not present in the book are stripped.
* Action response.

#### 8.3.7 `PUT <API>/api/ab/peer/update/<guid>`
Body is `{"id": "<peer id>", ...only the changed fields...}`. Callers:
* tags: `{"id", "tags": [...]}`, one request per id (`:1581-1605`)
* alias: `{"id", "alias"}` (`:1607-1626`)
* note: `{"id", "note"}` (`:1628-1646`)
* personal hash: `{"id", "hash"}`. Shared password: `{"id", "password"}` (`:1648-1680`)
* sync from recent sessions: any of `username`, `hostname`, `platform`, `hash` (`:1682-1750`)

Action response.

#### 8.3.8 `DELETE <API>/api/ab/peer/<guid>`
* Body is a JSON array of peer IDs, `["id1","id2"]` (`:1752-1773`). Action response.

#### 8.3.9 `POST <API>/api/ab/tag/add/<guid>`
* Body `{"name": "tag", "color": <int>}`, one request per tag (`:1776-1803`). Action response.

#### 8.3.10 `PUT <API>/api/ab/tag/rename/<guid>`
* Body `{"old": "a", "new": "b"}` (`:1805-1832`). The server should also rename the tag on peers.

#### 8.3.11 `PUT <API>/api/ab/tag/update/<guid>`
* Body `{"name": "tag", "color": <int>}` (`:1834-1856`).

#### 8.3.12 `DELETE <API>/api/ab/tag/<guid>`
* Body is a JSON array of tag names, `["tag"]` (`:1858-1880`). The server should also remove the tag from peers.

The "web console" menu item simply opens `<API>` in a browser (`flutter/lib/common/widgets/address_book.dart:437`).

---

## 9. Device deploy and assign (CLI, Bearer = admin/deploy token)

### 9.1 `POST <API>/api/devices/deploy`
* Triggered by `rustdesk --deploy --token <T> [--id <newid>]` (`src/core_main.rs:651-697`) and in-app.
* Headers: `Authorization: Bearer <T>` plus JSON.
* Body `{"id": "...", "uuid": "<base64>", "pk": "<base64 ed25519 public key>"}` (`src/ui_interface.rs:1139-1207`).
* The response is JSON with `result`, one of:
  * `"OK"`
  * `"NOT_ENABLED"` (exit 3)
  * `"INVALID_INPUT"` (exit 5)
  * `"ID_TAKEN"` (exit 6)
* Anything else is printed raw as an error.

### 9.2 `POST <API>/api/devices/cli`
* Triggered by `rustdesk --assign --token <T> ...` (`src/core_main.rs:545-647`). Header: Bearer `<T>`.
* Body `{"id","uuid"}` plus any of: `user_name`, `strategy_name`, `address_book_name` (and only with it: `address_book_tag`, `address_book_alias`, `address_book_password`, `address_book_note`), `device_group_name`, `note`, `device_username`, `device_name`.
* An empty response prints "Done!". Otherwise the body text is printed.

## 10. Session recording upload: `POST <API>/api/record`

`src/hbbs_http/record_upload.rs:92-210`.
* The query string carries the parameters and the body is raw bytes:
  * `?type=new&file=<name>` with an empty body
  * `?type=part&file=<name>&offset=<n>&length=<n>` with the bytes
  * `?type=tail&file=<name>&offset=0&length=<n>` with the first up to 1024 bytes (file header rewrite)
  * `?type=remove&file=<name>`
* A JSON response with `error` stops the upload.
* **In 1.5.4 the `ENABLE` flag is never set to true** (`record_upload.rs:19-25`; only read at `src/server/video_service.rs:1188`). This endpoint is effectively dead in the official build. Implementing it is optional.

## 11. Endpoints NOT found
* No plugin-related API server calls were found.
* There is no `/api/version` or similar on the API server. The version check goes to rustdesk.com (§14).
* Grep coverage: all `"/api/` literals in `src/`, `flutter/lib/` and `src/ui/*.tis`.

---

## 12. How the API server URL is derived

`get_api_server(api, custom)`, `src/common.rs:1279-1321`. Here `api` = option `api-server` and `custom` = option `custom-rendezvous-server`:

1. If builtin option `register-device=N`, the result is `""` and all API features are off (`:1280`, `hbb_common/src/config.rs:1325-1331`).
2. On Windows, if the exe name contains a license with non-empty `api`, that value is used (`:1297-1302`, §13.3).
3. If `api` is non-empty, it is used as-is.
4. Otherwise the client takes the custom rendezvous server: the exe-name `host`, else `custom`, else the compile-time `PROD_RENDEZVOUS_SERVER` (empty in official builds) (`:1262-1276`).
   * If it has an explicit port, the result is `http://<host>:<port-2>`. For example `example.com:21116` becomes `http://example.com:21114`.
   * If it has no port, the result is `http://<host>:21114`. IPv6 hosts are bracketed (`:1307-1316`).
5. Otherwise `https://admin.rustdesk.com`, which is "public": no heartbeat or audit.

**Post-processing:**
* A trailing `/` is stripped.
* If the result starts with `https` and ends with `:21114`, the `:21114` is **removed** unless builtin option `allow-https-21114=Y` (`:1287-1292`).

So for a FastAPI server on the default setup: **listen on port 21114 (HTTP)**, or have users set API Server explicitly (it must start with `http://` or `https://`, `flutter/lib/common.dart:3660-3666`).

In 1.5.4 there is **no compile-time `RENDEZVOUS_SERVER` / `RS_PUB_KEY` / `API_SERVER` env** in the source (`option_env!` grep found only a debug `TEST_TCP`). `RS_PUB_KEY` and `RENDEZVOUS_SERVERS` are hard-coded constants (`hbb_common/src/config.rs:116-117`). Custom builds now use `custom.txt` (signed custom-client config, `src/common.rs:2517-2537`) instead.

---

## 13. Server config string: Export/Import, `--config`, exe-name

### 13.1 Export (`ServerConfig.encode`)
`flutter/lib/common.dart:2996-3006`, UI at `flutter/lib/common/widgets/setting_widgets.dart:190-202`:
```
json   = jsonEncode({"host": idServer, "relay": relayServer, "api": apiServer, "key": key})   // this key order, all strings, trimmed
b64    = base64UrlEncode(utf8 bytes of json)          // URL-safe alphabet (-_), WITH '=' padding
result = reverse(b64)                                  // character-reversed string
```
Python equivalent:
```python
import base64, json
def encode(host, relay, api, key):
    s = json.dumps({"host": host, "relay": relay, "api": api, "key": key}, separators=(",", ":"))
    return base64.urlsafe_b64encode(s.encode()).decode()[::-1]
def decode(s):
    s = s.strip()
    try: return json.loads(s)                       # plain JSON accepted too
    except ValueError: pass
    b = s[::-1]; b += "=" * (-len(b) % 4)
    return json.loads(base64.urlsafe_b64decode(b))  # Dart base64Decode(base64.normalize()) also accepts standard alphabet
```
Dart's `jsonEncode` emits no spaces. Byte-exact output would use `separators=(",",":")` as above.

### 13.2 Import (`ServerConfig.decode` / `importConfig`)
`flutter/lib/common.dart:2978-2993, 3591-3619, 3621-3681`:
* The client first tries plain `jsonDecode`. Otherwise it reverses, base64-normalizes and decodes.
* Missing keys become `""`.
* The import is rejected if `host` is empty.
* Trailing `/` is stripped from host, relay and api.
* `api` must start with `http://` or `https://`.
* The values are stored to options `custom-rendezvous-server`, `relay-server`, `api-server` and `key`.
* If the effective API URL changes while logged in, the client calls logout on the old server.
* Other entry points:
  * QR code: `config=<string>` (`flutter/lib/mobile/pages/scan_page.dart:149-157`).
  * Deep link: `rustdesk://config/<string>` (mobile, needs builtin `allow-deep-link-server-settings=Y`, `common.dart:2425-2443`).

### 13.3 `rustdesk --config <string>` and exe-name licensing (Rust)
`src/core_main.rs:500-523` and `src/custom_server.rs:24-113`:
* `--config` requires installed + root/admin.
* `.exe` is appended if missing, then the string goes through `get_custom_server_from_string`. If `host` is non-empty, it sets `key`, `custom-rendezvous-server`, `api-server` and `relay-server`.
* **Parsing:**
  * Strip `.exe` or `.exe.exe`.
  * If the string contains `host=` (case-insensitive), it is parsed as a comma-separated list `host=..,key=..,api=..,relay=..` starting at `host=`. A trailing `,` is allowed.
  * Otherwise `-licensed-`, `-licensed--` and `-licensed---` are replaced with `--`, the string is split on `--`, and each piece (and each piece split on `(`) goes through `get_custom_server_from_config_string`:
    * Reverse the string.
    * Base64-decode with URL-safe no-pad, falling back to URL-safe padded.
    * If the bytes are plain JSON `{key,host,api,relay}`, accept them.
    * Else verify them as an ed25519 **signed** message with the hard-coded RustDesk public key, and parse the payload.
  * Because of the URL-safe-only alphabet, a string exported by Flutter (URL-safe + padding) is accepted by `--config`, and also works in an exe name such as `rustdesk-licensed-<string>.exe`.
* On Windows the running exe's own file name is parsed the same way on every call (`src/platform/windows.rs:2213-2220`). A license found there **overrides** options for host, key and api (`src/common.rs:1263-1268,1297-1302,2168-2173`).

---

## 14. Software update / version check (NOT the API server)

### 14.1 Version check request
`hbb_common/src/lib.rs:490-534` and `rustdesk/src/common.rs:1069-1076,1162-1229`:
* Skipped entirely for custom clients (`is_custom_client()`) and when local option `enable-check-update` is off.
* **URL is hard-coded:** `POST https://api.rustdesk.com/version/latest`. It does not use the API server and cannot be configured.
* Body (JSON):
  ```json
  {"os": "<sysinfo distribution_id>", "os_version": "<os_version>", "arch": "x86_64",
   "device_id": [<fingerprint bytes as JSON array of u8>], "typ": "rustdesk-client"}
  ```
* Response: `{"url": "https://github.com/rustdesk/rustdesk/releases/tag/<ver>"}`.
* The client **validates** the URL (`common.rs:1079-1123`): it must be `https://github.com/rustdesk/rustdesk/releases/tag/<release_id>`, with no port, credentials, query or fragment. `<release_id>` (optional leading `v`) must be a 3-part numeric version (`:1137-1155`).
* An update is offered only if that version is greater than the running one.

### 14.2 Windows auto-update
`rustdesk/src/updater.rs:149-253`, `src/updater/artifact.rs:102-140`:
* It is enabled by option `allow-auto-update` (or a manual check). It first checks 30 s after start (`INITIAL_CHECK_DELAY`, `src/updater.rs:85`), then daily. Checks are at least 10 min apart, and the client retries after 30 min on error or while connections are active (`:88-94`).
* It downloads `https://github.com/rustdesk/rustdesk/releases/download/<release_id>/rustdesk-update.json` and `rustdesk-update.json.sig`.
* It verifies an **ed25519 signature against trusted keys compiled into the client** (`src/update_metadata.rs:23-30,148`).
* It selects the artifact matching platform (`windows`), arch and format (`exe` or `msi` for MSI installs).
* It downloads that artifact (it must be under the same GitHub release URL prefix), checks size and sha256, and runs the installer (`update_new_version`).

**A self-hosted API server cannot influence or serve updates.** Custom clients never run the check. Treat any "version" endpoint on your server as purely informational.

---

## 15. Minimal endpoint checklist for a FastAPI implementation

| Method | Path | Auth | Notes |
|---|---|---|---|
| POST | /api/login | none | §1 |
| GET | /api/login-options | none | JSON array of strings, §2.1 |
| POST | /api/oidc/auth | none | §2.2 (optional) |
| GET | /api/oidc/auth-query | none | §2.3 (optional) |
| POST | /api/currentUser | Bearer | §3 |
| POST | /api/logout | Bearer | §4 |
| POST | /api/heartbeat | none | §5.4 |
| POST | /api/sysinfo | none | plain text `SYSINFO_UPDATED` / `ID_NOT_FOUND`, §5.2 |
| POST | /api/sysinfo_ver | none | text; unreachable for self-hosted in 1.5.4, §5.3 |
| POST | /api/switch-grant | none (signed) | §5.5 (optional) |
| POST | /api/audit/conn | none | 2xx + empty body, §6.1/§6.4 |
| POST | /api/audit/file | none | §6.2 |
| POST | /api/audit/alarm | none | §6.3 |
| GET | /api/audit/conn/active | Bearer | JSON string guid, §6.4 |
| PUT | /api/audit | Bearer | §6.4 |
| GET | /api/device-group/accessible | Bearer | paginated, §7 |
| GET | /api/users | Bearer | paginated, `accessible`, `status=1`, §7 |
| GET | /api/peers | Bearer | paginated, `accessible`, `status=1`, §7 |
| GET / POST | /api/ab | Bearer | legacy, §8.2 |
| POST | /api/ab/get | Bearer | Sciter-only legacy, §8.2 |
| POST | /api/ab/personal | Bearer | 404 => legacy, §8.1 |
| POST | /api/ab/settings | Bearer | §8.3.2 |
| POST | /api/ab/shared/profiles | Bearer | paginated, §8.3.3 |
| POST | /api/ab/peers?ab=<guid> | Bearer | paginated, §8.3.4 |
| POST | /api/ab/tags/{guid} | Bearer | plain array, §8.3.5 |
| POST | /api/ab/peer/add/{guid} | Bearer | 200 + empty body |
| PUT | /api/ab/peer/update/{guid} | Bearer | 200 + empty body |
| DELETE | /api/ab/peer/{guid} | Bearer | body = id array |
| POST | /api/ab/tag/add/{guid} | Bearer | |
| PUT | /api/ab/tag/rename/{guid} | Bearer | |
| PUT | /api/ab/tag/update/{guid} | Bearer | |
| DELETE | /api/ab/tag/{guid} | Bearer | body = name array |
| POST | /api/devices/deploy | Bearer (token) | `{"result": ...}`, §9.1 |
| POST | /api/devices/cli | Bearer (token) | §9.2 |
| POST | /api/record | none | dead in 1.5.4, §10 |

FastAPI gotchas:
* `DELETE` requests carry a JSON body.
* Several POSTs carry no body with `Content-Length: 0`. Don't require a body model.
* AB action endpoints must return **200 with an empty body**, not `{}` and not 204.
* Audit endpoints must return 2xx with an **empty body**.
* `/api/sysinfo` must return the **raw text** `SYSINFO_UPDATED`. A JSON-quoted `"SYSINFO_UPDATED"` would not match.
