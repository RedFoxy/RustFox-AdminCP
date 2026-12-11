# Distribuzione dei client e server di aggiornamento: piano di sviluppo

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** dare all'AdminCP tre modalità di distribuzione dei client (ufficiale da GitHub, ufficiale ospitato, ricompilato), il caricamento manuale dei file, un server di aggiornamento compatibile con la patch rdgen e una pagina `/download` che riconosce il sistema operativo.

**Architecture:** tutto dentro l'AdminCP (strada A). I file stanno in `CLIENTS_DIR` (`/data/clients`), i metadati in due tabelle nuove. Il pannello firma `rustdesk-update.json` con ed25519. Un unico modulo di consegna manda i file dal pannello oppure delega a nginx (`X-Accel-Redirect`) o ad Apache (`X-Sendfile`), dopo una prova riuscita.

**Tech Stack:** FastAPI, SQLAlchemy 2, Jinja2, httpx (già presenti); `cryptography` (nuova, per ed25519); pytest con TestClient.

**Spec:** [docs/superpowers/specs/2026-12-10-client-distribution-design.md](../specs/2026-12-10-client-distribution-design.md)

## Global Constraints

- Solo il livello Administrator: router con `dependencies=[Depends(require_admin)]` (vedi `app/admin_pages.py:25`). Ogni POST passa dal controllo CSRF esistente (`check_csrf`).
- Ogni testo nuovo, nei template o nel codice con `_()`/`N_()`, va in `app/locales/{it,es,fr}.json`, scritto in modo naturale. `tests/test_i18n.py::test_catalogs_are_complete_and_keep_placeholders` deve restare verde a ogni task.
- Gli upload non passano mai da `/tmp`, che è in tmpfs dentro un container con `mem_limit: 256m`.
- Il container è `read_only` e si scrive solo sotto `/data`.
- CSP: niente script inline. Il JavaScript va in `app/static/*.js` (`script-src 'self'`); `fetch` verso lo stesso host è permesso (`connect-src 'self'`).
- Chiave privata degli aggiornamenti: `UPDATE_KEY_FILE` (`/data/update-signing.key`), permessi 0600, mai mostrata né scaricata.
- Firma: ed25519 su `b"RustDesk update metadata v1\n" + <byte esatti di rustdesk-update.json>`; `.sig` = `{"schema_version":1,"algorithm":"ed25519","key_id":"custom-update","signature":"<base64>"}`.
- Chiave pubblica ufficiale RustDesk, `key_id` `2026-ed25519-main`: hex `34d62041bf86894b9d4a43dd96a176d7da23ec9c7f78859cc58d25162f6ab5b1`.
- `release_id` dei ricompilati: `"v" + versione`, con versione obbligatoria nella forma `X.Y.Z+NNN` (build a 3 cifre). `version` nei metadati = `release_id` senza la `v`. Il client patchato calcola la versione attesa da `display_version_from_release_id(release_id)`; lo verifica il Task 3.
- URL degli aggiornamenti: `<PUBLIC_URL>/updates/<token>`, token `secrets.token_urlsafe(32)`. File ufficiali: `<PUBLIC_URL>/clients/official/<versione>/<file_name>`, senza token.
- Permesso di download dopo l'OTP: 15 minuti.
- Limite di upload predefinito: 1 GiB (`CLIENT_UPLOAD_MAX_MB`, predefinito 1024).
- Ogni azione dell'admin passa da `audit(db, request, user, action, detail)` (`app/web.py:183`).
- Gli eventi per il futuro pannello notifiche passano da `app/events.py::emit(name, **data)`, che per ora scrive solo nel log.
- Test: `docker build -q --target test -t rustfox-admincp:test . && docker run --rm rustfox-admincp:test python -m pytest -q -c tests/pytest.ini tests`. Per un singolo file: aggiungere il percorso, es. `tests/test_update_signing.py`.
- I commit li fa solo chi esegue il piano, su richiesta dell'utente. Trailer: `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. La versione si aumenta una sola volta, nell'ultimo task.

## Review Focus

1. **Nome file con percorso o caratteri strani** (`../../x.exe`, `a b.exe`, nomi unicode): deve essere ripulito o rifiutato, mai scritto fuori da `CLIENTS_DIR`. Test nel Task 2.
2. **Upload interrotto a metà** (connessione chiusa): nessun file parziale in `.incoming/` o al posto finale, e nessuna riga nel database. Test nel Task 4.
3. **Due upload dello stesso file per la stessa release e piattaforma**: il secondo viene rifiutato con un messaggio chiaro, non sovrascrive in silenzio. Test nel Task 2.
4. **Token o `release_id` inventati nelle URL pubbliche** (`/updates/<sbagliato>/...`, `release_id` con `..`): 404, mai un file arbitrario. Test nel Task 3.
5. **Cambio di modalità con niente caricato** (modalità 3 senza release pubblicata, modalità 2 senza file ufficiali): `/download` mostra un messaggio comprensibile, senza errore 500, e la pagina admin impedisce di attivare una modalità senza file. Test nei Task 4 e 7.

---

### Task 1: Firma degli aggiornamenti

**Files:**
- Modify: `requirements.txt` (aggiungere `cryptography==<ultima stabile>`, con la versione fissata)
- Modify: `app/config.py` (campi `update_key_file`, `clients_dir`, `client_upload_max_mb`, letti da `UPDATE_KEY_FILE`, `CLIENTS_DIR`, `CLIENT_UPLOAD_MAX_MB`)
- Modify: `tests/conftest.py` (impostare `UPDATE_KEY_FILE` e `CLIENTS_DIR` dentro `_tmp`, e svuotare `CLIENTS_DIR` nel fixture `fresh_db`)
- Create: `app/update_signing.py`
- Create: `tests/fixtures/rustdesk-1.5.5-update.json` e `.json.sig` (copiati identici dalla release ufficiale 1.5.5)
- Test: `tests/test_update_signing.py`

**Interfaces:**
- Produces:
  - `OFFICIAL_KEY_ID: str = "2026-ed25519-main"`, `OFFICIAL_PUBLIC_KEY: bytes` (32 byte);
  - `CUSTOM_KEY_ID: str = "custom-update"`;
  - `CONTEXT: bytes = b"RustDesk update metadata v1\n"`;
  - `ensure_key() -> None`: crea la chiave se manca, con permessi 0600;
  - `public_key_b64() -> str`;
  - `rotate_key() -> None`;
  - `sign_metadata(metadata: bytes) -> bytes`: restituisce i byte del `.sig`;
  - `verify_metadata(metadata: bytes, sig: bytes, key_id: str, public_key: bytes) -> bool`: controlla `schema_version`, `algorithm` e `key_id` del `.sig` prima della firma.

- [ ] **Step 1: Write the failing tests**

```python
def test_official_release_signature_verifies():
    m = (FIX / "rustdesk-1.5.5-update.json").read_bytes()
    s = (FIX / "rustdesk-1.5.5-update.json.sig").read_bytes()
    assert verify_metadata(m, s, OFFICIAL_KEY_ID, OFFICIAL_PUBLIC_KEY)
    assert not verify_metadata(m + b" ", s, OFFICIAL_KEY_ID, OFFICIAL_PUBLIC_KEY)
    assert not verify_metadata(m, s, CUSTOM_KEY_ID, OFFICIAL_PUBLIC_KEY)   # key_id diverso

def test_own_key_signs_and_verifies(tmp_path):
    ensure_key()
    assert oct(os.stat(get_settings().update_key_file).st_mode & 0o777) == "0o600"
    pub = base64.b64decode(public_key_b64()); assert len(pub) == 32
    sig = sign_metadata(b'{"a":1}')
    d = json.loads(sig)
    assert d == {"schema_version": 1, "algorithm": "ed25519", "key_id": "custom-update", "signature": d["signature"]}
    assert verify_metadata(b'{"a":1}', sig, CUSTOM_KEY_ID, pub)

def test_rotate_changes_public_key():
    ensure_key(); old = public_key_b64(); rotate_key()
    assert public_key_b64() != old
```

- [ ] **Step 2: Run** `... pytest -q -c tests/pytest.ini tests/test_update_signing.py`. Expected: FAIL (`ModuleNotFoundError: app.update_signing`).
- [ ] **Step 3: Implement** `app/update_signing.py` with `cryptography.hazmat.primitives.asymmetric.ed25519`. The private key is saved as 32 raw bytes, written to a temporary file and moved into place, then `chmod 0o600`. The base64 signature uses the standard alphabet with padding.
- [ ] **Step 4: Run** the same command. Expected: 3 passed. Then the whole suite: still green.
- [ ] **Step 5: Commit** `feat: ed25519 signing for client update metadata`.

### Task 2: Archivio dei client (modelli e regole)

**Files:**
- Modify: `app/models.py` (aggiungere `ClientRelease`, `ClientFile`, `DownloadGrant`)
- Create: `app/client_store.py`
- Create: `app/events.py`
- Test: `tests/test_client_store.py`

**Interfaces:**
- Consumes: `update_signing.sign_metadata`, `ensure_key`.
- Produces:
  - **`ClientRelease`**: `id`, `kind: str` (`"official"`/`"custom"`), `version: str` (es. `"1.5.5+003"` o `"1.5.5"` per gli ufficiali), `release_id: str` (`"v1.5.5+003"` per custom, `"1.5.5"` per official), `published: bool`, `created_at`, `published_at: datetime|None`, `note: str`. Vincolo unico `(kind, version)`.
  - **`ClientFile`**: `id`, `release_id: int FK ondelete=CASCADE`, `platform`, `arch`, `format`, `file_name`, `size: int`, `sha256: str(64)`, `uploaded_at`, `uploaded_by: str`. Vincolo unico `(release_id, platform, arch, format)`.
  - **`DownloadGrant`**: `id`, `token_hash: str(64) unique`, `expires_at`, `ip: str`, `created_at`.
  - `class StoreError(UserError)`.
  - `parse_name(file_name: str) -> dict`, con chiavi `version|None`, `platform|None`, `arch|None`, `format|None`. Riconosce i nomi ufficiali (`rustdesk-1.5.5-x86_64.exe`, `-aarch64.dmg`, `-x86-sciter.exe`, `.msi`, `.deb`, `.rpm`, `.AppImage`, `-universal.apk`/`-aarch64.apk`/`-armv7.apk`, `.flatpak`) e gli `X.Y.Z+NNN` nel nome.
  - `clean_name(file_name: str) -> str`: tiene solo `[A-Za-z0-9._+-]`, toglie i percorsi e alza `StoreError` se il risultato è vuoto o inizia con `.`.
  - `sniff_ok(fmt: str, head: bytes) -> bool`. Firme: exe `MZ`; msi `D0CF11E0A1B11AE1`; apk/zip `PK\x03\x04`; deb `!<arch>\n`; rpm `\xed\xab\xee\xdb`; AppImage ELF `\x7fELF`; dmg, il cui marcatore `koly` sta negli ultimi 512 byte, accetta qualunque inizio e si controlla dopo la scrittura con `dmg_ok(path)`.
  - `validate_version(kind: str, version: str) -> str`: custom `^\d+\.\d+\.\d+\+\d{3}$`; official `^\d+\.\d+\.\d+$`.
  - `next_custom_version(db, base: str) -> str`, es. `"1.5.5+003"`. È `"+001"` se non esiste nessuna release custom con quella base.
  - `release_dir(kind: str, release_id: str) -> Path`.
  - `add_file(db, kind, version, platform, arch, fmt, file_name, tmp_path: Path, size: int, sha256: str, user: str) -> ClientFile`: crea la release se manca e sposta `tmp_path` in `release_dir/clean_name` con `os.replace` e permessi 0644 (cartelle 0755). Un duplicato alza `StoreError`. Se la release è pubblicata, chiama `write_metadata`.
  - `delete_file(db, file_id: int) -> None` e `delete_release(db, release_pk: int) -> None`: alzano `StoreError` se toccano la release pubblicata e ne resterebbe senza file (per `delete_release`: sempre, sulla pubblicata).
  - `publish(db, release_pk: int) -> None`: una sola pubblicata per `kind`; per custom chiama `write_metadata`.
  - `published(db, kind: str) -> ClientRelease|None`.
  - `write_metadata(db, rel: ClientRelease, base_url: str) -> None`: scrive `rustdesk-update.json` (con `json.dumps(..., separators=(",", ":"), sort_keys=True)`) e `.sig` in `release_dir`. Ogni artifact ha `url = f"{base_url}/rustdesk/rustdesk/releases/download/{release_id}/{file_name}"`.
  - `events.emit(name: str, **data) -> None`: usa `logging.getLogger("rustfox.events")`.

- [ ] **Step 1: Write the failing tests** (nomi e asserzioni):
  - `test_parse_official_names`: `parse_name("rustdesk-1.5.5-x86_64.exe") == {"version":"1.5.5","platform":"windows","arch":"x86_64","format":"exe"}`; `"rustdesk-1.5.5-aarch64.dmg"` → macos/aarch64/dmg; `"rustdesk-1.5.5-x86-sciter.exe"` → windows/x86/exe; `"mysupport.exe"` → version None, platform windows, format exe.
  - `test_clean_name_rejects_paths`: `clean_name("../../etc/x.exe") == "x.exe"`; `clean_name("a b.exe") == "ab.exe"`; `clean_name("..") ` alza `StoreError`.
  - `test_custom_version_needs_build`: `validate_version("custom","1.5.5")` alza `StoreError`; `"1.5.5+003"` ok.
  - `test_next_custom_version`: senza release → `"1.5.5+001"`; dopo `add_file` con `1.5.5+001` e `1.5.5+002` → `"1.5.5+003"`.
  - `test_duplicate_file_rejected`: lo stesso `(platform, arch, format)` sulla stessa release alza `StoreError`, e il primo file resta intatto.
  - `test_published_release_protected`: `delete_release` sulla pubblicata alza `StoreError`; `delete_file` dell'unico file della pubblicata alza `StoreError`; dopo `publish` di un'altra, `delete_release` riesce e la cartella sparisce.
  - `test_metadata_written_and_signed`: dopo `publish`, `rustdesk-update.json` ha `release_id == "v1.5.5+001"`, `version == "1.5.5+001"`, `signature_key_id == "custom-update"` e `url` con il prefisso esatto; `verify_metadata` sul `.sig` dà `True` con `public_key_b64()`.
  - `test_sniff`: `sniff_ok("exe", b"MZ..")` True, `sniff_ok("exe", b"PK..")` False, `sniff_ok("msi", bytes.fromhex("D0CF11E0A1B11AE1"))` True.
- [ ] **Step 2: Run** `tests/test_client_store.py`. Expected: FAIL (import).
- [ ] **Step 3: Implement** models and `app/client_store.py`, `app/events.py`. New tables are created by `Base.metadata.create_all` (`app/db.py:45`); no migration needed for new tables.
- [ ] **Step 4: Run** the file and then the whole suite. Expected: all green.
- [ ] **Step 5: Commit** `feat: client release storage and signed metadata`.

### Task 3: Server di aggiornamento

**Files:**
- Create: `app/update_server.py` (router senza prefisso, montato in `app/main.py`)
- Create: `app/client_delivery.py` (solo `send_file` in modalità pannello; le altre modalità arrivano nel Task 5)
- Modify: `app/main.py` (`include_router`)
- Modify: `app/settings_store.py` (`update_token` salvato come valore interno `clients.update_token` con `get_value`/`put_value`, generato alla prima lettura)
- Test: `tests/test_update_server.py`

**Interfaces:**
- Consumes: `client_store.published`, `release_dir`; `ClientFile`.
- Produces:
  - `client_store.update_token(db) -> str`, `client_store.rotate_update_token(db) -> None`, `client_store.update_base_url(db) -> str` (`f"{PUBLIC_URL}/updates/{token}"`);
  - `client_delivery.send_file(request, path: Path, download_name: str, *, as_attachment=True) -> Response`;
  - routes:
    - `POST /updates/{token}/api/version/latest`
    - `GET /updates/{token}/rustdesk/rustdesk/releases/tag/{release_id}`
    - `GET /updates/{token}/rustdesk/rustdesk/releases/download/{release_id}/{file_name}`

- [ ] **Step 1: Write the failing tests:**
  - `test_wrong_token_404`: tutte e tre le rotte con un token diverso → 404.
  - `test_latest_points_to_published_custom`: con `1.5.5+002` pubblicata, `POST .../api/version/latest` con il corpo `{"os":"windows","os_version":"10","arch":"x86_64","device_id":[1,2],"typ":"rustdesk-client"}` → `{"url": f"{base}/rustdesk/rustdesk/releases/tag/v1.5.5+002"}`.
  - `test_latest_without_release`: senza release custom pubblicata → 200 `{"url": ""}`.
  - `test_latest_ignores_mode`: con la modalità di distribuzione su `official` dà comunque la custom pubblicata.
  - `test_metadata_sig_and_file_served`: `rustdesk-update.json` e `.sig` hanno byte identici a quelli su disco; il file ha lo SHA-256 giusto.
  - `test_tag_page_lists_files`: la pagina HTML contiene un link per ogni file della release.
  - `test_unpublished_or_traversal_404`: un `release_id` di una release non pubblicata → 404, così come `..%2f`, `v1.5.5+001/../x` e un file inesistente.
- [ ] **Step 2: Run** `tests/test_update_server.py`. Expected: FAIL.
- [ ] **Step 3: Implement.**
  - Il token si confronta con `hmac.compare_digest`.
  - Si servono solo release `kind="custom"` e pubblicate. I metadati e i file si cercano dalle righe del database, mai componendo il percorso dall'URL.
  - Prima di scrivere `version`, controllare nella patch rdgen (commit `fac6dfd`, `allow_custom_update.py`, funzione che modifica `display_version_from_release_id`) che restituisca la parte dopo la `v` con `+NNN`. Se così non fosse, adeguare `write_metadata` e il test del Task 2, e annotarlo nello spec.
- [ ] **Step 4: Run** the file, then the suite. Expected: green.
- [ ] **Step 5: Commit** `feat: update server for recompiled clients`.

### Task 4: Pagina admin Client (modalità, upload, tabella, server di aggiornamento)

**Files:**
- Create: `app/admin_clients.py` (router con `prefix="/admin/client"`; le rotte esistenti di `/admin/client` in `admin_pages.py:406-430` vengono spostate qui)
- Modify: `app/admin_pages.py` (togliere le rotte spostate)
- Modify: `app/templates/client.html`
- Create: `app/static/client-upload.js`
- Modify: `app/main.py` (`include_router`)
- Modify: `app/locales/*.json`
- Test: `tests/test_admin_clients.py`

**Interfaces:**
- Consumes: tutto `client_store`, `update_signing.public_key_b64`/`rotate_key`, `client_config.server_config`.
- Produces:
  - `client_store.get_mode(db) -> str` e `set_mode(db, mode: str) -> None`, con mode in `{"official", "hosted", "custom"}` (valore interno `clients.mode`, predefinito `official`). `set_mode` alza `StoreError` per `hosted` senza release `official` pubblicata e per `custom` senza release `custom` pubblicata.
  - Rotte:
    - `GET /admin/client`;
    - `POST /admin/client/mode`;
    - `PUT /admin/client/upload` (vedi sotto);
    - `POST /admin/client/release/{pk}/publish`;
    - `POST /admin/client/release/{pk}/delete`;
    - `POST /admin/client/file/{pk}/delete`;
    - `POST /admin/client/update-token/rotate`;
    - `POST /admin/client/update-key/rotate`.
  - **Upload:** `PUT /admin/client/upload?kind=&version=&platform=&arch=&format=&name=`, con il corpo grezzo uguale al file e il CSRF nell'intestazione `X-CSRF-Token`.
    - Il corpo si legge con `request.stream()` e si scrive in `CLIENTS_DIR/.incoming/<random>`, calcolando dimensione e SHA-256.
    - Sopra `client_upload_max_mb` → 413 con messaggio.
    - Se lo stream si interrompe, o il tipo non corrisponde (`sniff_ok`/`dmg_ok`), il file temporaneo si cancella e nel database non si scrive nulla.
    - Risposta JSON: `{"ok": true}` oppure `{"error": "<testo tradotto>"}`.
  - **`client-upload.js`:**
    - legge il file scelto e precompila versione, piattaforma, arch e formato chiamando `GET /admin/client/parse?name=` (JSON da `parse_name`). Per i custom senza versione propone `next_custom_version`;
    - mostra la barra di avanzamento con `XMLHttpRequest.upload.onprogress`;
    - su 413 spiega che va alzato il limite del proxy, con un link alla sezione del README.

- [ ] **Step 1: Write the failing tests:**
  - `test_page_requires_admin`: un utente non admin → redirect o 403, come le altre pagine admin.
  - `test_upload_custom_and_publish`: un PUT con un corpo che inizia con `MZ` → `ok`; la riga compare nella tabella HTML; il publish rende la release pubblicata; `audit` registra `client_upload` e `client_publish`.
  - `test_upload_rejects_wrong_type_and_leaves_nothing`: corpo `PK..` con `format=exe` → errore; `.incoming/` vuota; nessuna `ClientFile`.
  - `test_upload_too_large`: con `CLIENT_UPLOAD_MAX_MB=1` e un corpo di 2 MiB → 413; `.incoming/` vuota.
  - `test_upload_requires_csrf`: senza `X-CSRF-Token` → 403.
  - `test_mode_needs_files`: `POST /admin/client/mode` con `custom` senza release pubblicata → messaggio d'errore, la modalità resta `official`.
  - `test_update_info_shown`: la pagina mostra `update_base_url`, `public_key_b64()` e il `next_custom_version` atteso.
  - `test_rotate_token_and_key`: dopo i rispettivi POST, token e chiave sono cambiati; `audit` contiene `client_update_token_rotate` e `client_update_key_rotate`; la release pubblicata ha `.sig` rigenerato e verificabile con la nuova chiave.
  - `test_delete_file_and_row`: elimina un file di una release non pubblicata; elimina tutta una release non pubblicata; la pubblicata dà un messaggio d'errore.
- [ ] **Step 2: Run** `tests/test_admin_clients.py`. Expected: FAIL.
- [ ] **Step 3: Implement.**
  - Disposizione della pagina come nello spec ("Pagina admin Client", sezioni 1-4), con lo stile delle tabelle esistenti.
  - Tabella: righe = release, colonne = combinazioni `(platform, arch, format)` presenti in almeno una release di quel tipo; cella con ✓, il pulsante 🗑 e dimensione e SHA-256 nel `title`.
  - Le conferme usano il meccanismo già usato dalle altre eliminazioni del pannello.
  - Ruotare la chiave rifirma la release custom pubblicata.
  - Ruotare il token rigenera i metadati, perché gli `url` contengono il token.
  - Testi d'avviso: SmartScreen per la modalità 3; ricompilare dopo la rotazione di token e chiave; niente password permanente nei client compilati.
  - Eventi: `events.emit("client_uploaded", ...)` dopo un upload riuscito e `events.emit("client_published", ...)` dopo una pubblicazione. Il Task 5 aggiunge `delivery_test_failed`.
  - Audit dei download pubblici: il Task 8 registra `public_download` anche per ogni pulsante, con l'`offer_id` nel dettaglio.
- [ ] **Step 4: Run** the file and the suite. Expected: green (catalogs included).
- [ ] **Step 5: Commit** `feat: admin page for client uploads, versions and update server`.

### Task 5: Consegna dei file tramite proxy e pulsante Prova

**Files:**
- Modify: `app/client_delivery.py`
- Modify: `app/admin_clients.py` (sezione e rotte `POST /admin/client/delivery`, `POST /admin/client/delivery/test`)
- Modify: `app/templates/client.html`, `app/locales/*.json`
- Test: `tests/test_client_delivery.py`

**Interfaces:**
- Produces:
  - impostazioni interne `clients.delivery` (`panel` | `nginx` | `apache`), `clients.nginx_prefix` (predefinito `/rustfox-clients-internal/`) e `clients.apache_dir`;
  - `send_file` legge la modalità: `nginx` → risposta vuota con `X-Accel-Redirect: <prefix><percorso relativo a CLIENTS_DIR, url-quoted>`; `apache` → `X-Sendfile: <apache_dir>/<percorso relativo>`. In entrambi i casi aggiunge `Content-Type`, `Content-Disposition` e `Cache-Control: no-store`. Con `panel` usa `FileResponse`;
  - `run_proxy_test(db, mode: str, prefix_or_dir: str) -> tuple[bool, str]`: crea `CLIENTS_DIR/.probe/<random>.bin` (4 KiB casuali), lo richiede con httpx a `f"{PUBLIC_URL}/clients/probe/{name}"` facendo usare a quella rotta la modalità in prova, confronta i byte e cancella il file. La rotta `GET /clients/probe/{name}` serve solo file presenti in `.probe/`;
  - `POST /admin/client/delivery` accetta `nginx`/`apache` solo se l'ultima prova riuscita per la stessa configurazione risale a meno di 10 minuti (valore interno `clients.delivery_test_ok` = `mode|prefix|timestamp`).

- [ ] **Step 1: Write the failing tests:**
  - `test_nginx_header`: con la modalità `nginx`, `send_file` di `custom/v1.5.5+001/a b.exe` → corpo vuoto e intestazione `X-Accel-Redirect: /rustfox-clients-internal/custom/v1.5.5%2B001/a%20b.exe`.
  - `test_apache_header`: `X-Sendfile: /opt/x/clients/custom/v1.5.5+001/a.exe`.
  - `test_cannot_enable_without_test`: `POST /admin/client/delivery` con `nginx` senza prova → messaggio d'errore, la modalità resta `panel`.
  - `test_probe_success_enables`: httpx simulato (monkeypatch del client usato da `run_proxy_test`) che restituisce gli stessi byte → `(True, ...)`; dopo, l'attivazione riesce.
  - `test_probe_mismatch_fails`: byte diversi → `(False, msg)` e niente attivazione; `.probe/` vuota.
- [ ] **Step 2: Run** `tests/test_client_delivery.py`. Expected: FAIL.
- [ ] **Step 3: Implement** as in Interfaces.
- [ ] **Step 4: Run** file and suite. Expected: green.
- [ ] **Step 5: Commit** `feat: optional nginx/apache file delivery with a probe`.

### Task 6: Mirror del client ufficiale da GitHub

**Files:**
- Create: `app/official_mirror.py`
- Modify: `app/admin_clients.py` (`POST /admin/client/official/fetch`; avviso nella pagina)
- Modify: `app/main.py` (nel `_prune_loop`: al massimo una volta ogni 24 ore chiama `official_mirror.check_latest`)
- Modify: `app/templates/client.html`, `app/locales/*.json`
- Test: `tests/test_official_mirror.py`

**Interfaces:**
- Consumes: `update_signing.verify_metadata`, `OFFICIAL_*`; `client_store.add_file`, `publish`.
- Produces:
  - `RELEASES_API = "https://api.github.com/repos/rustdesk/rustdesk/releases/latest"`;
  - `fetch_latest(db, user: str, http: httpx.Client | None = None) -> ClientRelease`, che:
    1. legge `tag_name` dall'API;
    2. scarica `rustdesk-update.json` e `.sig` da `https://github.com/rustdesk/rustdesk/releases/download/<tag>/`;
    3. verifica con la chiave ufficiale;
    4. controlla che `version` e `release_id` coincidano con `tag_name`;
    5. per ogni artifact il cui `url` inizia con quel prefisso, scarica in streaming in `.incoming/`, controllando `size` e `sha256`, e chiama `add_file(kind="official")`.

    Se un passaggio fallisce, cancella i temporanei, non lascia nessuna release a metà, emette `events.emit("official_verify_failed", ...)` e alza `StoreError`. Non pubblica da sola.
  - `check_latest(db, http=None) -> str | None`: salva in `clients.official_latest_seen` il tag più recente e lo restituisce. La pagina mostra l'avviso se è più nuovo della release ufficiale pubblicata, ed emette `official_available` una sola volta per tag.

- [ ] **Step 1: Write the failing tests** (con `httpx.MockTransport` che simula GitHub; i metadati veri si possono usare solo nei test di rifiuto, perché non possiamo firmare a nome di RustDesk):
  - `test_rejects_bad_signature`: metadati ufficiali alterati → `StoreError`, nessuna `ClientRelease`, `.incoming/` vuota.
  - `test_rejects_hash_mismatch`: con il vero `rustdesk-update.json` 1.5.5 firmato, il mock serve per `rustdesk-1.5.5-x86_64.exe` byte che non corrispondono allo `sha256` → `StoreError`, nessuna riga.
  - `test_accepts_matching_artifacts`: in questo test si monkeypatcha `OFFICIAL_PUBLIC_KEY` con una chiave di test, e si firmano con quella metadati costruiti dai file finti serviti dal mock → release `official` `1.5.5` con tutti i file e gli hash giusti, non pubblicata.
  - `test_check_latest_sets_notice`: il mock risponde `tag_name: "1.5.6"` con la `1.5.5` pubblicata → la pagina admin mostra l'avviso; una seconda chiamata non emette di nuovo l'evento.
- [ ] **Step 2: Run** `tests/test_official_mirror.py`. Expected: FAIL.
- [ ] **Step 3: Implement.** httpx con `follow_redirects=True`, timeout ragionevoli e streaming verso il disco. Le eccezioni di rete diventano `StoreError` con un messaggio tradotto.
- [ ] **Step 4: Run** file and suite. Expected: green.
- [ ] **Step 5: Commit** `feat: verified mirror of the official RustDesk release`.

### Task 7: Modalità 2 (script e file ufficiali ospitati)

**Files:**
- Modify: `app/client_config.py` (`windows_ps1`/`windows_script`/`installer_zip` con un parametro di modalità)
- Create: rotta `GET /clients/official/{version}/{file_name}` in `app/update_server.py`
- Test: `tests/test_hosted_installer.py`

**Interfaces:**
- Consumes: `client_store.published(db, "official")`, `client_delivery.send_file`.
- Produces:
  - `installer_zip(db=None, mode: str = "official") -> bytes`. In modalità `hosted` lo script usa un secondo modello `_PS1_HOSTED`, uguale a `_PS1` tranne il blocco di download: niente `api.github.com`; `$url = '__URL__'`, `$sha = '__SHA__'`; dopo il download confronta `(Get-FileHash $tmp -Algorithm SHA256).Hash` con `$sha` (senza distinguere maiuscole) e poi controlla la firma Authenticode come oggi. `__URL__` punta al file `windows/x86_64/exe` della release ufficiale pubblicata.
  - La rotta `/clients/official/...` serve qualunque release `official` salvata, pubblicata o no, cercandola nel database.

- [ ] **Step 1: Write the failing tests:**
  - `test_hosted_script_has_url_and_hash_and_no_github`: decodifica il `-EncodedCommand` del `.cmd` (UTF-16LE base64) e controlla che contenga l'URL `https://testserver/clients/official/1.5.5/rustdesk-1.5.5-x86_64.exe` e lo SHA-256, ma non `github.com`.
  - `test_official_route_serves_unpublished_too`: due release ufficiali, una pubblicata: entrambe servibili; un file inesistente → 404; un `version` con `..` → 404.
  - `test_hosted_without_windows_file`: modalità `hosted` con una release ufficiale senza `windows/x86_64/exe` → `set_mode` alza `StoreError`.
- [ ] **Step 2: Run** `tests/test_hosted_installer.py`. Expected: FAIL.
- [ ] **Step 3: Implement.** Riusa `_ps_quote` e il meccanismo dei segnaposto. Le stringhe nuove passano per `_PS1_TEXTS`. Estendi `set_mode` per richiedere il file Windows x86_64 exe per `hosted`.
- [ ] **Step 4: Run** file and suite. Expected: green (incluso `test_installer_texts_are_powershell_safe`).
- [ ] **Step 5: Commit** `feat: installer that downloads the official client from the panel`.

### Task 8: Pagina pubblica `/download` con sistema operativo e pulsanti

**Files:**
- Modify: `app/public_download.py`
- Create: `app/templates/download_files.html`, `app/static/download.js`
- Modify: `app/security.py::prune` (cancellare `DownloadGrant` scaduti)
- Modify: `app/templates/client.html` (lo zip dell'admin segue la modalità), `app/locales/*.json`
- Test: `tests/test_public_download.py`

**Interfaces:**
- Consumes: `get_mode`, `published`, `send_file`, `installer_zip(mode=...)`, `server_config`/`encode`.
- Produces:
  - `create_grant(db, ip: str) -> str` (token in chiaro; nel database solo lo SHA-256, scadenza 15 minuti) e `grant_ok(db, token: str) -> bool`;
  - `detect_os(user_agent: str) -> str | None`, che restituisce `windows` | `macos` | `linux` | `android` (Android prima di Linux; iPadOS e iOS → None);
  - `offers(db, mode: str) -> list[dict]`: ogni voce ha `id`, `label` (tradotto), `platform`, `default: bool`, e `kind` uguale a `zip_script`, `file`, `github` o `config`. Regole:
    - `official`: Windows → `zip_script`; altri sistemi → link `github` ai file della release ufficiale più recente (`https://github.com/rustdesk/rustdesk/releases/latest`) più la voce `config`, cioè la stringa di configurazione con le istruzioni;
    - `hosted`: Windows → `zip_script` (`installer_zip(mode="hosted")`); altri sistemi → `file` della release ufficiale pubblicata più `config`;
    - `custom`: tutti i file della release custom pubblicata; quelli Windows (exe/msi) consegnati dentro uno zip creato al volo in streaming, gli altri così come sono;
    - predefinito per sistema: Windows `x86_64` `exe`; macOS `aarch64`; Linux deb > rpm > AppImage; Android il primo apk.
  - Rotte:
    - `POST /download`: in caso di successo crea il permesso e risponde con `download_files.html`;
    - `GET /download/file/{token}/{offer_id}`: permesso scaduto o non valido → pagina con "il link è scaduto, chiedi un nuovo codice" e stato 410.
  - **`download.js`:** al caricamento fa partire il download della voce `default` per il sistema riconosciuto (il server mette `data-auto="<url>"` sul contenitore); non fa niente se manca.

- [ ] **Step 1: Write the failing tests:**
  - `test_detect_os`: UA tipici di Windows 11 Chrome, macOS Safari, Ubuntu Firefox, Android Chrome e iPhone → `windows`, `macos`, `linux`, `android`, `None`.
  - `test_code_gives_page_with_buttons_custom`: modalità `custom` con file exe, dmg aarch64 e apk; un POST con il codice giusto e lo UA Windows → 200 HTML con tre pulsanti e `data-auto` che punta al file exe; l'OTP è consumato.
  - `test_buttons_work_within_15_minutes_then_expire`: GET di un pulsante → 200; con l'orologio spostato di 16 minuti (monkeypatch di `utcnow` in quel modulo) → 410.
  - `test_windows_custom_comes_zipped`: il download exe è uno zip che contiene il file con lo SHA-256 giusto.
  - `test_official_mode_unchanged_for_windows`: modalità `official` con UA Windows → il pulsante predefinito scarica lo zip con il `.cmd` di oggi; per macOS c'è il link GitHub e la stringa di configurazione.
  - `test_mode_without_files_shows_message`: modalità `custom` con la release cancellata da sotto (situazione impossibile dal pannello ma da gestire) → messaggio comprensibile, niente 500.
  - `test_wrong_code_still_rejected`: il comportamento attuale (blocco IP, Turnstile, codice sbagliato) non cambia: i test esistenti restano verdi.
- [ ] **Step 2: Run** `tests/test_public_download.py`. Expected: FAIL.
- [ ] **Step 3: Implement.** La pagina segue lo schizzo dello spec. Il testo del permesso dice "I link restano validi per 15 minuti". Il form di `download.html` cambia il testo "Remote support app for Windows" in uno neutro rispetto al sistema operativo.
- [ ] **Step 4: Run** file and suite. Expected: green.
- [ ] **Step 5: Commit** `feat: download page picks the right client for each system`.

### Task 9: Esempi proxy, documentazione, versione

**Files:**
- Modify: `deploy/nginx.conf.example`
- Create: `deploy/apache2.conf.example`
- Modify: `README.md`, `README.it.md`, `CHANGELOG.md`, `.env.example` (se esiste: `CLIENTS_DIR`, `UPDATE_KEY_FILE`, `CLIENT_UPLOAD_MAX_MB`)
- Run: `scripts/bump-version.sh "Client distribution, update server and OS-aware download page"`

- [ ] **Step 1: nginx.**
  - Dentro `location /admin` aggiungere `location = /admin/client/upload { client_max_body_size 1g; proxy_request_buffering off; proxy_read_timeout 600s; proxy_send_timeout 600s; include snippets/rustfox-admincp-proxy.conf; }`.
  - Aggiungere commentata `location /rustfox-clients-internal/ { internal; alias /opt/rustfox-admincp/data/clients/; }`, con due righe di spiegazione.
  - Lasciare `/updates/` e `/download/file/` sotto `location /` (20 r/s, burst 40, adeguati ai client).
- [ ] **Step 2: Apache.** Un vhost `*:443` equivalente:
  - `ProxyPass / http://127.0.0.1:21114/` e `ProxyPreserveHost On`, `RequestHeader set X-Forwarded-Proto https`;
  - `LimitRequestBody 2097152` globale e `<Location /admin/client/upload> LimitRequestBody 1073741824 </Location>`, `ProxyTimeout 600`;
  - il blocco facoltativo commentato `XSendFile On` / `XSendFilePath /opt/rustfox-admincp/data/clients`.

  Va provato su un Apache reale con `mod_xsendfile` dietro `mod_proxy` (vedi Task 10). Se non funziona, togliere il blocco e l'opzione `apache` dal pannello.
- [ ] **Step 3: README e README.it**, sezione "Distribuire i client e gli aggiornamenti":
  - le tre modalità;
  - come caricare;
  - cosa inserire in rdgen: URL di aggiornamento → "Custom URL for downloading updates", chiave pubblica → `update_public_key`, versione suggerita → `app_version`, server e chiave;
  - l'avviso sulla password permanente;
  - il limite di upload del proxy;
  - la consegna tramite nginx o Apache.

  Testi naturali in entrambe le lingue.
- [ ] **Step 4: CHANGELOG e versione.** Run `scripts/bump-version.sh "..."` e una voce CHANGELOG in inglese.
- [ ] **Step 5: Run** the whole suite. Expected: all green.
- [ ] **Step 6: Commit** `RustFox AdminCP <versione>: client distribution and update server`.

### Task 10: Verifiche su sistemi reali (manuali, prima del rilascio)

Non sono test automatici: servono macchine vere. Annotare l'esito nello spec, sezione "Da verificare".

- [ ] **Client rdgen reale:** compilarne uno Windows con `downloadLink = <update_base_url>`, `update_public_key`, `app_version = 1.5.5+001`; installarlo; caricare `1.5.5+002` e pubblicarla. Expected: il client propone l'aggiornamento e lo installa. Se rifiuta per `version`, correggere `write_metadata` (Task 2-3).
- [ ] **Modalità 2 su un PC Windows senza Internet** (solo il server raggiungibile). Expected: installa. Se `Get-AuthenticodeSignature` non dà `Valid` per mancanza di rete, decidere con l'utente se accettare l'hash da solo in quel caso.
- [ ] **nginx `X-Accel-Redirect`** sul server di produzione: configurare la `location`, premere "Prova". Expected: riesce, e un download da `/download` arriva intero.
- [ ] **Apache con `mod_xsendfile`** dietro `mod_proxy` (container di prova). Expected: la prova riesce; altrimenti Task 9 step 2.
- [ ] **Upload di un exe da circa 80 MB in produzione** con il limite proxy aggiornato. Expected: nessun aumento di memoria del container oltre i limiti (`docker stats`), file con l'hash giusto.
