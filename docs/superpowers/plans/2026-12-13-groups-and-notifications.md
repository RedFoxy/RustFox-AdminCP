# Gruppi multipli, notifiche e blocco degli attacchi: piano di sviluppo

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** utenti in più gruppi con gruppi inclusi, "Non assegnati" e nuove regole di visibilità; notifiche Telegram ed email con regole generali e per gruppo, raffiche raggruppate, preferenze personali e comunicazioni manuali; sblocco di utenti e IP; log per fail2ban.

**Architecture:** i gruppi effettivi si calcolano in un modulo nuovo (`app/groups.py`) usato da visibilità, rubrica e API del client. Ogni evento passa da `app/events.py::emit`, che calcola i destinatari con `app/notify_rules.py` e scrive righe in una coda (`notify_outbox`). Un ciclo asyncio nel `lifespan` (`app/notify_send.py`) manda Telegram ogni minuto e i riepiloghi email a ogni intervallo. Il log per fail2ban parte da `record_attempt`.

**Tech Stack:** FastAPI, SQLAlchemy 2, Jinja2, httpx (tutti già presenti); pytest con TestClient. Nessuna dipendenza nuova.

**Spec:** [docs/superpowers/specs/2026-12-13-groups-and-notifications-design.md](../specs/2026-12-13-groups-and-notifications-design.md)

## Global Constraints

- Creare, modificare ed eliminare gruppi, assegnare utenti e dispositivi, gestire inclusioni, opzioni, regole, Telegram, comunicazioni e sblocchi: **solo amministratori** (`dependencies=ADMIN`, `app/admin_pages.py:25`). Ogni POST passa da `check_csrf`.
- Ogni azione dell'admin passa da `audit(db, request, user, action, detail)` (`app/web.py:186`).
- Ogni testo nuovo (template, `_()`, `N_()`, `Text`) va in `app/locales/{it,es,fr}.json`, scritto in modo naturale. `python scripts/i18n-extract.py` deve finire con 0 mancanti e 0 inutilizzati, e `tests/test_i18n.py` deve restare verde a ogni task.
- CSP `script-src 'self'`: niente JavaScript inline. Eventuale JS in `app/static/*.js`.
- Container `read_only`, scrittura solo sotto `/data`, `mem_limit` 256 MB, un solo processo uvicorn.
- Migrazioni solo all'avvio in `app/db.py::init_engine`: `create_all`, `_add_missing_columns`, passi una tantum protetti da una chiave in `settings` (come `CONN_MIGRATED`). Un'installazione esistente deve aggiornarsi senza che cambi cosa vede qualcuno.
- Il token del bot Telegram non compare mai in pagine, log, messaggi di errore o email.
- Le notifiche non contengono mai password, token, codici o valori delle impostazioni.
- Nomi degli eventi esattamente come nel catalogo della spec (`device.new`, `device.assigned`, `device.alarm`, `device.connection`, `user.login_failed`, `user.locked`, `security.login_failed_unknown`, `security.bad_request`, `security.download_code_failed`, `security.ip_blocked`, `security.new_admin`, `settings.changed`, `api.device_rejected`, `api.uuid_mismatch`, `clients.official_available`, `clients.official_fetched`, `clients.official_failed`, `clients.uploaded`, `clients.published`, `clients.deleted`, `clients.update_key_rotated`, `delivery.test_failed`, `notify.email_failed`, `notify.telegram_failed`, `admincp.update_available`).
- Telegram: un messaggio raggruppato per chat ogni 60 secondi; primi 10 IP (o 10 dettagli) per tipo, poi "e altri N"; limite 4096 caratteri per messaggio, divisione solo tra un tipo e l'altro; 5 tentativi.
- Email: intervalli 15, 60, 360, 1440 minuti (predefinito 60); 3 tentativi; pulizia delle righe `sent`/`failed` dopo 14 giorni.
- fail2ban: `/data/logs/security.log`, `RotatingFileHandler` 5 MB × 3; formato `2026-12-13T10:00:00Z rustfox-admincp fail source=<s> reason=<r> ip=<ip> user="<u>"`; jail 10 tentativi in 10 minuti → 1 ora su 80/443; recidiva 3 blocchi in un giorno → 1 settimana su tutte le porte.
- Test: `docker build -q --target test -t rustfox-admincp:test . && docker run --rm rustfox-admincp:test python -m pytest -q -c tests/pytest.ini tests`. Per un file solo, aggiungere il percorso.
- I commit li fa solo chi esegue il piano, su richiesta dell'utente (altrimenti snapshot nel repo ombra del workspace). Trailer: `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. La versione si aumenta una sola volta, nell'ultimo task.

## Review Focus

1. **Un errore nelle notifiche dentro una richiesta** (regola corrotta, eccezione nell'instradamento): login, heartbeat, sysinfo e upload devono rispondere come prima, e la sessione del database non deve restare rotta. Test nel Task 5.
2. **Nome utente costruito per falsare il log di fail2ban** (a capo, virgolette, `ip=6.6.6.6` dentro il nome): una sola riga, con l'IP vero. Test nel Task 10.
3. **Installazione esistente aggiornata due volte** (migrazione rieseguita, gruppi già con membri): nessuna riga doppia, i gruppi esistenti continuano a mostrare i dispositivi dei membri, quelli nuovi no. Test nel Task 1.
4. **Gruppo eliminato con membri, inclusioni, regole, preferenze e righe in coda**: nessun errore di chiave esterna, nessuna notifica orfana che fa fallire l'invio. Test nel Task 7.
5. **Errore di Telegram che contiene l'URL con il token** (eccezione httpx con la richiesta): il testo salvato, loggato o mostrato non contiene mai il token. Test nel Task 6.

---

## Parte 1: gruppi

### Task 1: dati dei gruppi multipli e migrazione

**Files:**
- Modify: `app/models.py` (nuove tabelle e colonne), `app/db.py` (migrazione), `tests/conftest.py` (`make_user`)
- Create: `app/groups.py`
- Test: `tests/test_groups.py`

**Interfaces:**
- Produces:
  - modelli `UserGroup(user_id, group_id)` (`user_groups`, PK composta, FK `ON DELETE CASCADE`), `GroupInclude(group_id, included_group_id)` (`group_includes`, PK composta, FK `ON DELETE CASCADE`);
  - `User.primary_group_id: int | None` (FK `groups.id`, `ON DELETE SET NULL`), relazione `User.groups: list[Group]` (secondary `user_groups`, ordinata per nome);
  - `Group.share_member_devices: bool = False`, `Group.sees_unassigned: bool = False`;
  - in `app/groups.py`:
    - `direct_group_ids(db, user) -> set[int]`
    - `effective_group_ids(db, user) -> set[int]` (diretti ∪ gruppi che includono un diretto)
    - `included_ids(db, group_id) -> set[int]`, `including_ids(db, group_id) -> set[int]`
    - `inclusion_problem(db, group_id: int, included: set[int]) -> str | None`
    - `set_user_groups(db, user, group_ids: set[int], primary_id: int | None) -> None`
    - `set_group_members(db, group, user_ids: set[int]) -> None`
    - `set_included(db, group, included: set[int]) -> None` (solleva `UserError` con il testo di `inclusion_problem`)
    - `is_unassigned(dev) -> bool` (`group_id is None and user_id is None`)
    - `primary_group(db, user) -> Group | None`

- [ ] **Step 1: Scrivi i test che falliscono** in `tests/test_groups.py`:

```python
def test_effective_groups_include_client_groups(db): ...
    # tecnici incluso in clienteA e clienteC; red membro diretto di tecnici
    assert groups.effective_group_ids(db, red) == {tecnici.id, clienteA.id, clienteC.id}
    assert groups.direct_group_ids(db, red) == {tecnici.id}

def test_inclusion_one_level_only(db):
    # clienteA include tecnici → tecnici non può includere altri, clienteA non può essere incluso, nessuno include sé stesso
    assert groups.inclusion_problem(db, tecnici.id, {clienteB.id})
    assert groups.inclusion_problem(db, clienteB.id, {clienteA.id})
    assert groups.inclusion_problem(db, clienteB.id, {clienteB.id})
    assert groups.inclusion_problem(db, clienteB.id, {tecnici.id}) is None

def test_primary_group_follows_membership(db):
    groups.set_user_groups(db, u, {a.id, b.id}, primary_id=b.id);   assert u.primary_group_id == b.id
    groups.set_user_groups(db, u, {a.id, c.id}, primary_id=b.id);   assert u.primary_group_id == a.id   # primo in ordine alfabetico
    groups.set_user_groups(db, u, set(), primary_id=None);          assert u.primary_group_id is None

def test_migration_moves_single_group_once(tmp_path):
    # DB creato con lo schema vecchio (users.group_id, groups senza le colonne nuove) → init_engine due volte
    # → una riga in user_groups per utente, primary_group_id = vecchio group_id,
    #   share_member_devices = 1 sui gruppi esistenti; un gruppo creato dopo ha share_member_devices = 0
```

- [ ] **Step 2: Esegui** `... pytest -q -c tests/pytest.ini tests/test_groups.py`. Atteso: FAIL (`app.groups` non esiste).

- [ ] **Step 3: Implementa** modelli, `app/groups.py` e la migrazione in `init_engine`:
  - chiave `migrated.multi_group`: `INSERT OR IGNORE INTO user_groups SELECT id, group_id FROM users WHERE group_id IS NOT NULL` e `UPDATE users SET primary_group_id = group_id WHERE primary_group_id IS NULL AND group_id IS NOT NULL`;
  - `share_member_devices = 1` su tutti i gruppi solo se `("groups", "share_member_devices") in added` (stesso schema di `verification_exempt`).
  - `make_user(..., group_id=...)` in `tests/conftest.py` crea anche la riga `UserGroup` e imposta `primary_group_id`, così i test esistenti continuano a funzionare. Nei test nuovi i gruppi creati a mano hanno `share_member_devices=True` dove serve il comportamento di oggi.

- [ ] **Step 4: Esegui** il file e poi tutta la suite. Atteso: PASS.

- [ ] **Step 5: Commit** `feat: users in several groups, included groups`.

### Task 2: visibilità, rubrica e API del client sui gruppi effettivi

**Files:**
- Modify: `app/visibility.py`, `app/addressbook.py:95-120`, `app/api.py:448-500` (`_visible_users`, `_device_group`, `device_groups`, `peers`)
- Test: `tests/test_roles.py` (estendere), `tests/test_addressbook.py`, `tests/test_api.py`

**Interfaces:**
- Consumes: Task 1.
- Produces: firme invariate di `visible_devices_stmt`, `visible_ids_stmt`, `can_see_device(me, dev)`, `can_see_rd_id`; `addressbook.user_rule` e `shared_books_for` sui gruppi effettivi. Nuovo `groups.UNASSIGNED_LABEL = N_("Not assigned")`.

Regole (dalla spec, "Visibilità"): l'utente non admin vede (1) i propri dispositivi, (2) quelli con `group_id` in un gruppo effettivo, (3) quelli **senza gruppo** dei membri diretti di un gruppo effettivo con `share_member_devices`, (4) i non assegnati se un gruppo diretto ha `sees_unassigned`. Nessun uso residuo di `User.group_id` o `User.group` fuori dalla migrazione.

- [ ] **Step 1: Scrivi i test che falliscono:**

```python
def test_included_technicians_see_client_devices_but_not_vice_versa(db): ...
    # tecnici incluso in clienteA; dev_a (group=clienteA), pc_red (user=red, nessun gruppo), pc_cli (user=cliente_u, nessun gruppo)
    # clienteA.share_member_devices=True
    assert can_see_device(red, dev_a) and can_see_device(red, pc_cli)
    assert not can_see_device(cliente_u, pc_red)

def test_member_devices_hidden_when_sharing_off(db):
    # clienteA.share_member_devices=False: red entra direttamente in clienteA → cliente_u non vede pc_red, vede dev_a

def test_unassigned_visible_only_with_option(db):
    # dev senza gruppo né proprietario; utente senza gruppi → non lo vede;
    # membro di tecnici con sees_unassigned → lo vede; admin lo vede sempre

def test_shared_book_reaches_included_groups(db):  # AbRule(group=clienteA, rule=READ) → red ha READ

def test_client_api_groups_and_peers(client, db):
    # /api/device-group/accessible per red: Tecnici 1, Cliente A (+ "Not assigned" se sees_unassigned)
    # /api/peers: device_group_name = gruppo del dispositivo; personale → gruppo principale del proprietario
```

- [ ] **Step 2: Esegui** i file di test. Atteso: FAIL sui nuovi.
- [ ] **Step 3: Implementa** con sottoquery SQL (niente liste caricate in Python per la visibilità): `effective_group_ids` come `select` riusabile in `groups.py` se serve (`effective_groups_stmt(user_id)`).
- [ ] **Step 4: Esegui** tutta la suite. Atteso: PASS. Controllo: `grep -rn "\.group_id\b\|\.group\b" app/ | grep -i user` non trova usi di `User.group_id`/`User.group` fuori da `db.py`.
- [ ] **Step 5: Commit** `feat: visibility and address books follow effective groups`.

### Task 3: pagine admin dei gruppi e liste raggruppate

**Files:**
- Modify: `app/admin_pages.py` (utenti, gruppi, dispositivi), `app/admin_ab.py:100-118` (`ab_list`), templates `user_form.html`, `users.html`, `groups.html`, `devices.html`, `ab_list.html`
- Create: `app/templates/group.html`
- Test: `tests/test_groups_pages.py`

**Interfaces:**
- Consumes: Task 1-2.
- Produces: route `GET /admin/groups/{gid}`, `POST /admin/groups/{gid}/members`, `POST /admin/groups/{gid}/includes`, `POST /admin/groups/{gid}/options` (tutte ADMIN). La sezione Notifiche della pagina gruppo arriva nel Task 7 (lasciare un blocco `{% block notifications %}` vuoto o un include condizionale).
  - Modulo utente: campi `groups` (lista di id, caselle) e `primary_group_id`; `group_id` sparisce.
  - Filtri: `GET /admin/devices?g=<id|personal|unassigned>`, `GET /admin/users?g=<id|unassigned>`, `GET /admin/ab?s=<personal|g<id>|direct>`.

Liste (spec, "Liste raggruppate"): dispositivi in sezioni per gruppo (ordine alfabetico, intestazione con conteggio), poi "Personal devices" con colonna Proprietario, poi "Not assigned" per ultimo; utenti per gruppo principale, poi "Not assigned"; rubriche in "Personal", una sezione per gruppo effettivo, "Shared with me". "Not assigned" non è modificabile né eliminabile e ha un aspetto diverso (classe CSS).

- [ ] **Step 1: Scrivi i test che falliscono:**

```python
def test_non_admin_cannot_touch_groups(client, db):
    # utente normale: POST /admin/groups/new, /members, /includes, /options e l'assegnazione gruppo di un dispositivo → 303 ?m=forbidden o 403, niente cambia

def test_user_form_saves_several_groups_and_primary(client, db):
    # POST /admin/users/{id} con groups=[a,b], primary_group_id=b → user_groups {a,b}, primary b; audit "user_edit"

def test_includes_rejected_with_message(client, db):
    # includere un gruppo che già include altri → 400 con il messaggio di inclusion_problem; nessuna riga scritta

def test_devices_page_grouped_with_unassigned_last(client, db):
    # admin: la pagina contiene le intestazioni in ordine: "Cliente A", "Tecnici 1", "Personal devices", "Not assigned"
    # ?g=unassigned mostra solo i non assegnati

def test_ab_list_sections(client, db):  # "Personal", sezione "Cliente A" per red (tramite inclusione), "Shared with me"
```

- [ ] **Step 2: Esegui** `tests/test_groups_pages.py`. Atteso: FAIL.
- [ ] **Step 3: Implementa** route e template. Ogni modifica di membri, inclusioni, opzioni e assegnazioni scrive `audit` (`group_members`, `group_includes`, `group_options`). La modifica in linea di nome e nota in `groups.html` resta.
- [ ] **Step 4: Esegui** tutta la suite e `python scripts/i18n-extract.py`. Atteso: PASS, 0 mancanti, 0 inutilizzati.
- [ ] **Step 5: Commit** `feat: group pages, grouped device, user and address book lists`.

## Parte 2: notifiche

### Task 4: catalogo, regole e instradamento

**Files:**
- Modify: `app/events.py` (catalogo), `app/models.py`
- Create: `app/notify_rules.py`
- Test: `tests/test_notify_rules.py`

**Interfaces:**
- Consumes: Task 1 (`groups.*`).
- Produces:
  - `events.EventDef(name: str, section: Literal["server","device"], label: str, subject: Literal["device","user",None])`, `events.CATALOG: dict[str, EventDef]` con esattamente i nomi dei Global Constraints; etichette con `N_()`.
  - Modelli:
    - `NotifyRule(id, group_id: int | None, event: str, email: bool, telegram: bool, forced: bool)`, `group_id NULL` = regole generali, unica su `(group_id, event)`, FK `ON DELETE CASCADE`;
    - colonne `Group.notify_server: str = "off"`, `Group.notify_device: str = "off"` (`"off" | "general" | "custom"`), `Group.telegram_chat: str = ""`;
    - `User.notify_all: bool = False`;
    - `UserNotifyOptout(user_id, via_group_id: int | None, target_group_id: int | None, event)` con FK `ON DELETE CASCADE` su tutti gli id.
  - In `app/notify_rules.py`:
    - `Rule = NamedTuple(email: bool, telegram: bool, forced: bool)`
    - `rule_for(db, group: Group | None, event: str) -> Rule | None` (None = sezione spenta per quel gruppo; `group=None` = regole generali)
    - `recipient_groups(db, event: str, data: dict) -> list[tuple[Group, int | None]]` → coppie (gruppo che riceve, `target_group_id` = gruppo del dispositivo o `None`)
    - `Routing = dataclass(emails: dict[int, set[tuple[int | None, int | None]]], chats: set[str])` (per utente le fonti `(via_group_id, target_group_id)`)
    - `route(db, event: str, data: dict) -> Routing`
    - `telegram_settings(db) -> tuple[str, str]` (token, chat generica) letti da `settings` (`notify.telegram_token`, `notify.telegram_chat`)

Dati di `data` per le notifiche dispositivi: `rd_id` per gli eventi `device.*`, `username` per `user.*`. Instradamento esattamente come la spec, sezione "Instradamento": dispositivo con gruppo G → G e inclusi in G (target = G); personale → gruppi diretti del proprietario con `share_member_devices` e i loro inclusi (target = None); non assegnato → gruppi con `sees_unassigned` (target = None); utente → gruppi diretti dell'utente e i loro inclusi (target = None); server → tutti i gruppi. Email ai membri diretti attivi con email usabile (`accounts.can_use_account` e `email` non vuota), salvo opt-out `(user, via, target, event)` non forzato; più admin secondo le regole generali (via = None); più `notify_all` sempre. Telegram: chat del gruppo o generica; più la generica se la regola generale ha Telegram. Niente doppioni.

- [ ] **Step 1: Scrivi i test che falliscono** (scenari della spec, con Red e Black):

```python
def test_device_event_goes_only_to_device_group_and_included(db):
    # dev in clienteB (incluso tecnici2); tecnici1 ha notify_device="custom" con device.alarm email
    r = notify_rules.route(db, "device.alarm", {"rd_id": dev.rd_id})
    assert black.id in r.emails and red.id not in r.emails

def test_client_group_off_but_included_technicians_still_get_it(db):
    # clienteA.notify_device="off", tecnici1.notify_device="custom"(alarm email) → red riceve, utente di clienteA no

def test_custom_replaces_general_for_that_section_only(db): ...
def test_group_chat_or_general_chat_without_duplicates(db):
    # due gruppi con la stessa chat "-100" → chats == {"-100"}; gruppo senza chat → chat generica
def test_optout_per_group_and_target_unless_forced(db):
    # red spegne (tecnici1, clienteA, device.alarm): niente per dev in clienteA, sì per dev in clienteC; se forced → sempre
def test_admins_follow_general_rules_and_notify_all_gets_everything(db):
def test_unassigned_device_goes_to_groups_that_see_unassigned(db):
def test_security_events_assignable_to_non_admin_group(db):
    # "Segnalazione violazioni" notify_server="custom" con security.login_failed_unknown email → black riceve
def test_catalog_names_match_spec():
    assert set(events.CATALOG) == {...}  # i 25 nomi dei Global Constraints
```

- [ ] **Step 2: Esegui** `tests/test_notify_rules.py`. Atteso: FAIL.
- [ ] **Step 3: Implementa** `app/notify_rules.py` e i modelli. Nella migrazione: chiave `migrated.notify_all` → `UPDATE users SET notify_all = 1 WHERE id = (SELECT min(id) FROM users WHERE is_admin = 1)`, una volta. In `bootstrap.ensure_first_admin` il nuovo admin nasce con `notify_all=True`.
- [ ] **Step 4: Esegui** tutta la suite. Atteso: PASS.
- [ ] **Step 5: Commit** `feat: notification catalog, rules and routing`.

### Task 5: coda e punti di emissione

**Files:**
- Modify: `app/events.py` (`emit`), `app/models.py` (`NotifyOutbox`), `app/api.py`, `app/admin_auth.py`, `app/security.py`, `app/public_download.py`, `app/admin_pages.py`, `app/admin_settings.py`, `app/official_mirror.py`, `app/admin_clients.py`, `app/client_store.py`, `app/client_delivery.py`
- Test: `tests/test_notify_emit.py`

**Interfaces:**
- Consumes: Task 4 (`route`, `CATALOG`).
- Produces:
  - `NotifyOutbox(id, event, created_at, payload: Text JSON, channel: "telegram"|"email", target: str, via_group_id: int|None, target_group_id: int|None, priority: bool=False, status: "pending"|"sent"|"failed", attempts: int=0, next_try_at: datetime|None, sent_at: datetime|None)`; indice su `(channel, status)`. FK di gruppo `ON DELETE SET NULL`.
  - `events.emit(name: str, db: Session | None = None, **data) -> None`: `KeyError` se `name` non è nel catalogo (solo in test: `assert`); scrive le righe con `db.begin_nested()` nella sessione ricevuta (il commit resta a chi chiama) oppure in una sessione propria con commit; qualsiasi eccezione dell'instradamento viene loggata e ignorata; poi chiama `notify_send.wake()` (Task 6; fino ad allora una funzione vuota in `events.py` che il Task 6 sostituisce).
  - `payload` contiene `data` più `at` (ISO UTC); i campi `ip` restano col nome `ip` (servono al raggruppamento).

Punti di emissione (uno per evento; le vecchie chiamate `events.emit` vanno rinominate e unite):

| Evento | Dove |
|---|---|
| `device.new` | `api.sysinfo`, quando crea `Device` |
| `device.assigned` | `admin_pages.device_save` quando cambia `group_id` (non None); `api._issue_token` quando un dispositivo riceve il primo `user_id` |
| `device.alarm` | `api.audit_alarm` dopo il salvataggio |
| `device.connection` | `api.audit_conn` per l'azione "new" |
| `user.login_failed` / `security.login_failed_unknown` | dove si chiama `record_attempt(..., False, ...)` con utente esistente / inesistente (pannello e client; esclusi `ip_blocked` e `captcha`) |
| `user.locked` | `security.register_failure` quando imposta il blocco (passare `db`) |
| `security.ip_blocked` | `record_attempt` quando un fallimento porta l'IP esattamente al limite |
| `security.bad_request` | `api` nei rami `err("Invalid request")` e token Bearer non valido in `require_user` |
| `security.download_code_failed` | `public_download` sui rami `bad_code` |
| `security.new_admin` | creazione o modifica utente quando `is_admin` passa a vero |
| `settings.changed` | `admin_settings.settings_save` (solo i nomi dei campi cambiati) |
| `api.device_rejected`, `api.uuid_mismatch` | i due `log.warning` di `api.sysinfo` |
| `clients.*`, `delivery.test_failed` | le chiamate esistenti in `official_mirror`, `admin_clients`, `client_store`, `client_delivery`, rinominate |

- [ ] **Step 1: Scrivi i test che falliscono:**

```python
def test_emit_writes_rows_for_routed_recipients(db): ...
def test_emit_rejects_unknown_name(db):
    with pytest.raises(KeyError): events.emit("nope", db)
def test_routing_error_does_not_break_login(client, db, monkeypatch):
    monkeypatch.setattr(notify_rules, "route", lambda *a, **k: 1 / 0)
    # POST /api/login con password sbagliata → stessa risposta di prima ("Wrong username or password"), e un secondo login corretto funziona
def test_failed_client_login_emits_user_event_and_unknown_user_emits_security(client, db): ...
def test_ip_blocked_emitted_once_at_threshold(client, db): ...
def test_new_device_and_assignment_events(client, db): ...
def test_every_catalog_event_has_an_emit_site():
    # grep del sorgente: ogni nome di CATALOG compare in una chiamata emit("<nome>" ...) in app/
```

- [ ] **Step 2: Esegui** `tests/test_notify_emit.py`. Atteso: FAIL.
- [ ] **Step 3: Implementa** `emit` e i punti di emissione.
- [ ] **Step 4: Esegui** tutta la suite. Atteso: PASS.
- [ ] **Step 5: Commit** `feat: notification queue and emit points`.

### Task 6: invio (Telegram al minuto, riepiloghi email, raggruppamento)

**Files:**
- Create: `app/notify_format.py`, `app/notify_send.py`
- Modify: `app/main.py` (`lifespan`, `_prune_once`), `app/events.py` (`wake`)
- Test: `tests/test_notify_send.py`

**Interfaces:**
- Consumes: Task 5 (`NotifyOutbox`), Task 4 (`telegram_settings`), `mailer.send(to, subject, body, lang)`.
- Produces:
  - `notify_format.summarize(rows: list[NotifyOutbox], lang: str) -> list[str]`: un blocco di testo per tipo di evento, in ordine di catalogo. Per gli eventi con `ip`: righe `• <ip> (<n>)` per i primi 10 IP per numero, poi "and N more addresses". Senza IP: fino a 10 righe di dettaglio, poi "and N more". Valori escapati per HTML.
  - `notify_format.split_messages(blocks: list[str], limit: int = 4096) -> list[str]`: unisce i blocchi senza superare `limit`, divide solo tra blocchi (un singolo blocco più lungo si tronca a `limit` con "…").
  - `notify_format.digest(rows, lang) -> tuple[str, str]` (oggetto, corpo), con un'intestazione per gruppo di provenienza (`via_group_id`; `None` = "General rules").
  - `notify_send.TelegramError(Exception)` con `retry_after: int | None` e messaggio già ripulito dal token.
  - `notify_send.telegram_send(token: str, chat: str, text: str) -> None` (httpx, timeout 10 s, `parse_mode=HTML`, verifica certificati).
  - `notify_send.flush_telegram(db, now) -> None`, `notify_send.flush_email(db, now) -> None`, `notify_send.run_once(now) -> None`
  - `notify_send.wake() -> None` (thread-safe, usabile dagli endpoint sincroni) e `async notify_loop()` avviato in `lifespan` accanto a `_prune_loop`.
  - Chiavi in `settings`: `notify.email_interval` (minuti), `notify.last_telegram`, `notify.last_digest`.

Regole di invio dalla spec, sezione "Coda e invio": Telegram raccoglie tutte le righe `pending` per chat e invia ogni 60 s (prima se ci sono righe `priority`); 429 → `next_try_at = now + retry_after`; errore → nuovo tentativo al giro dopo, al quinto `failed` ed `emit("notify.telegram_failed")` (che va solo per email). Email: ogni `notify.email_interval` un riepilogo per utente nella sua lingua (`user.language` o lingua predefinita); errore → righe restano, al terzo `failed`; un solo `emit("notify.email_failed")` per giro (solo Telegram). Righe `priority` email partono subito, una mail ciascuna. Email non configurata → le righe email restano `pending` senza tentativi. I messaggi Telegram usano la lingua predefinita del sito. Pulizia: righe `sent`/`failed` più vecchie di 14 giorni in `_prune_once`.

- [ ] **Step 1: Scrivi i test che falliscono:**

```python
def test_burst_grouped_by_type_and_ip_top10():
    # 50 da 1.1.2.3, 25 da 64.10.128.1, 5 da 128.2.2.10 (+ 9 IP da 1) di user.login_failed; 10 da 1.5.5.1 di security.bad_request
    blocks = notify_format.summarize(rows, "en")
    assert "1.1.2.3 (50)" in blocks[0] and "and 2 more addresses" in blocks[0]
def test_split_never_exceeds_4096_and_splits_between_blocks(): ...
def test_telegram_flush_one_message_per_chat_per_minute(db, monkeypatch):
    # fake telegram_send registra le chiamate; due flush a 30 s di distanza → una sola chiamata; a 60 s → seconda
def test_telegram_429_respects_retry_after(db, monkeypatch): ...
def test_telegram_error_never_contains_token(db, monkeypatch, caplog):
    # httpx solleva un errore con l'URL https://api.telegram.org/bot<TOKEN>/sendMessage → TelegramError senza TOKEN, caplog senza TOKEN
def test_digest_per_user_with_group_headers_and_language(db, monkeypatch): ...
def test_email_failures_retry_then_fail_once_per_cycle(db, monkeypatch): ...
def test_priority_rows_sent_without_waiting(db, monkeypatch): ...
def test_old_rows_pruned_after_14_days(db): ...
```

- [ ] **Step 2: Esegui** `tests/test_notify_send.py`. Atteso: FAIL.
- [ ] **Step 3: Implementa.** Le chiamate di rete girano in `asyncio.to_thread` dentro `notify_loop`, con una sessione propria per giro.
- [ ] **Step 4: Esegui** tutta la suite. Atteso: PASS.
- [ ] **Step 5: Commit** `feat: telegram batches and email digests`.

### Task 7: pannello Notifiche, notifiche del gruppo e comunicazioni

**Files:**
- Create: `app/admin_notify.py`, `app/templates/notifications.html`, `app/templates/_notify_rules.html` (tabella riusabile)
- Modify: `app/main.py` (router), `app/templates/group.html` (sezione Notifiche), `app/templates/base.html` (voce di menu per gli admin), `app/admin_pages.py` (`group_delete`)
- Test: `tests/test_notify_pages.py`

**Interfaces:**
- Consumes: Task 3 (`group.html`), Task 4 (modelli, `rule_for`), Task 6 (`telegram_send`, `wake`).
- Produces (tutte ADMIN):
  - `GET /admin/notifications`; `POST /admin/notifications/telegram` (token: vuoto = invariato, casella `clear_token`; chat generica); `POST /admin/notifications/email` (intervallo in {15, 60, 360, 1440}); `POST /admin/notifications/rules` (regole generali); `POST /admin/notifications/test` (`chat` = generica o id di un gruppo); `POST /admin/notifications/broadcast` (`subject`, `body`, `channel` in {email, telegram, both}, `target` = `all` o lista di id gruppo).
  - `POST /admin/groups/{gid}/notifications` (`telegram_chat`, `notify_server`, `notify_device` in {off, general, custom}, regole personalizzate).
  - `POST /admin/users/{uid}` accetta `notify_all` solo se l'utente è admin.
  - Nomi dei campi delle regole: `r.<event>.email`, `r.<event>.telegram`, `r.<event>.forced`.

Comportamento dalla spec ("Pannello Notifiche"): token mai mostrato né rimesso nella pagina; chat validata come intero (anche negativo) o `@nome`; caselle Email disattivate con avviso e link a Impostazioni se l'email non è configurata; riepilogo per gruppo (stato delle due sezioni, chat, link alla pagina del gruppo); tabelle personalizzate visibili solo quando la sezione è `custom`; comunicazioni scritte in coda con `priority=True` (email ai membri diretti attivi dei gruppi scelti o a tutti gli utenti attivi con email; Telegram alle chat dei gruppi o alla generica), una volta per persona e per chat, `audit("notify_broadcast", subject)` senza testo.

- [ ] **Step 1: Scrivi i test che falliscono:**

```python
def test_only_admins_reach_notification_pages(client, db): ...
def test_token_never_rendered_and_kept_when_blank(client, db): ...
def test_invalid_chat_id_rejected(client, db):  # "abc def" → 400
def test_group_rules_saved_and_custom_tables_hidden_when_general(client, db): ...
def test_broadcast_queues_one_email_per_person_and_one_message_per_chat(client, db): ...
def test_test_button_reports_telegram_error_in_plain_words(client, db, monkeypatch): ...
def test_deleting_group_with_rules_members_includes_and_queue_rows(client, db):
    # gruppo con NotifyRule, UserNotifyOptout, GroupInclude, UserGroup, NotifyOutbox(via_group_id) → POST delete 303, nessun errore, righe di coda con via_group_id NULL
```

- [ ] **Step 2: Esegui** `tests/test_notify_pages.py`. Atteso: FAIL.
- [ ] **Step 3: Implementa.**
- [ ] **Step 4: Esegui** tutta la suite e `python scripts/i18n-extract.py`. Atteso: PASS, 0/0.
- [ ] **Step 5: Commit** `feat: notifications panel, group notifications and announcements`.

### Task 8: notifiche nel profilo

**Files:**
- Modify: `app/notify_rules.py`, `app/admin_pages.py` (`account`, `_account_ctx`, nuova route), `app/templates/account.html`
- Test: `tests/test_notify_profile.py`

**Interfaces:**
- Consumes: Task 4.
- Produces:
  - `notify_rules.Source = NamedTuple(via_group_id: int | None, via_name: str, target_group_id: int | None, target_name: str, event: str, forced: bool, enabled: bool)`
  - `notify_rules.user_email_sources(db, user) -> list[Source]`: per ogni gruppo diretto con regole che mandano email all'utente, gli eventi della sezione server (target None) e quelli della sezione dispositivi per ogni gruppo cliente che lo include (target = cliente), più il gruppo stesso e il caso personale/non assegnato (target None); per gli admin anche le regole generali (via None).
  - `POST /admin/account/notifications`: campi `o.<via>.<target>.<event>` (via/target `0` = None) presenti = attiva; salva solo le voci non forzate.

Nel template: un blocco per gruppo di provenienza, sottotitoli per cliente, caselle forzate spuntate e disattivate con "Required, set by an administrator"; `notify_all` → una scritta al posto delle caselle; email non configurata → avviso.

- [ ] **Step 1: Scrivi i test che falliscono:**

```python
def test_profile_lists_sources_grouped_by_group_and_client(db): ...  # red: Tecnici 1 → Cliente A, Cliente C; Notifiche di sistema 1 → eventi server
def test_optout_saved_per_group_and_client(client, db): ...           # spegne allarmi di Cliente A, restano quelli di Cliente C (verifica con route)
def test_forced_entries_cannot_be_disabled(client, db): ...           # POST senza la voce forzata → nessun UserNotifyOptout per quella voce
def test_user_cannot_edit_someone_elses_preferences(client, db): ...  # nessun parametro user_id accettato
```

- [ ] **Step 2: Esegui.** Atteso: FAIL.
- [ ] **Step 3: Implementa.**
- [ ] **Step 4: Esegui** tutta la suite e l'estrazione i18n. Atteso: PASS, 0/0.
- [ ] **Step 5: Commit** `feat: per-group notification preferences in the profile`.

### Task 9: controllo giornaliero degli aggiornamenti di RustFox AdminCP

**Files:**
- Create: `app/admincp_update.py`
- Modify: `app/main.py` (`_prune_loop`), `app/config.py` (`update_check: bool = True`, env `UPDATE_CHECK`), `app/web.py` (`render`: variabile `admincp_update` per gli admin), `app/templates/base.html` (banner), `app/notify_rules.py` (destinatari fissi), `.env.example`
- Test: `tests/test_admincp_update.py`

**Interfaces:**
- Consumes: Task 5 (`emit`), Task 4 (`route`).
- Produces:
  - `admincp_update.TAGS_API = "https://api.github.com/repos/RedFoxy/RustFox-AdminCP/tags"`
  - `admincp_update.parse_version(tag: str) -> tuple[int, int, int] | None` (`v2026.12.14` → `(2026, 12, 14)`; altro → None)
  - `admincp_update.latest_version(client: httpx.Client) -> str | None` (il tag valido più alto, senza la `v`)
  - `admincp_update.check(db, client: httpx.Client | None = None) -> str | None`: al massimo una volta ogni 24 ore (`settings` `admincp.last_check`); salva `admincp.latest`; se è più recente di `__version__` e diverso da `admincp.notified`, emette `admincp.update_available` con `version`, `current`, `url` (`https://github.com/RedFoxy/RustFox-AdminCP/releases/tag/v<versione>`) e salva `admincp.notified`. Non fa niente con `update_check=False`. Errori di rete: solo log.
  - `admincp_update.available(db) -> str | None` (per il banner: `admincp.latest` se più recente di `__version__`).
  - In `route`: per `admincp.update_available` email a tutti gli admin attivi con email usabile e la chat generica, sempre, oltre alle regole.

- [ ] **Step 1: Scrivi i test che falliscono:**

```python
def test_parse_and_pick_highest_tag(): ...      # ["v2026.12.9", "v2026.12.14", "beta", "v2027.1.1"] → "2027.1.1"
def test_notifies_admins_once_per_version(db, monkeypatch):
    # tag più recente → righe in coda per l'admin (email) e la chat generica anche con regole spente; seconda chiamata dopo 24 h → nessuna riga nuova
def test_banner_only_for_admins(client, db): ...  # admin vede "RustFox AdminCP 2099.1.1"; utente normale no; versione uguale → nessun banner
def test_disabled_and_network_errors(db, monkeypatch): ...  # update_check False → nessuna chiamata; httpx.ConnectError → None, nessuna eccezione
```

- [ ] **Step 2: Esegui** `tests/test_admincp_update.py`. Atteso: FAIL.
- [ ] **Step 3: Implementa.** Il controllo gira in `asyncio.to_thread` nel ciclo orario esistente, accanto a `_official_check_once`.
- [ ] **Step 4: Esegui** tutta la suite e l'estrazione i18n. Atteso: PASS, 0/0.
- [ ] **Step 5: Commit** `feat: daily check for a newer RustFox AdminCP`.

## Parte 3: blocchi e fail2ban

### Task 10: sblocco di utenti e indirizzi

**Files:**
- Modify: `app/models.py` (`IpUnblock`), `app/security.py` (`ip_blocked`), `app/admin_pages.py`, templates `user_form.html`, `users.html`, `log.html`
- Create: `app/templates/blocked_ips.html`
- Test: `tests/test_unblock.py`

**Interfaces:**
- Produces:
  - `IpUnblock(id, ip_key: str, created_at)`; `ip_blocked` conta solo i fallimenti con `created_at` successivo all'ultimo `IpUnblock` di quell'`ip_key`. Lo storico `LoginAttempt` resta intatto.
  - `security.blocked_ips(db) -> list[BlockedIp]` con `BlockedIp = NamedTuple(ip_key: str, count: int, last: datetime, sources: list[str])`.
  - Route ADMIN: `POST /admin/users/{uid}/unlock` (usa `accounts.unlock`, `audit("user_unlock")`), `GET /admin/blocked-ips`, `POST /admin/blocked-ips/unblock` (`ip_key`, `audit("ip_unblock")`). Link dalla pagina del registro accessi.
  - Pagina utente: riquadro "Locked until HH:MM" con il motivo (pannello, client o entrambi); elenco utenti: etichetta per chi è bloccato.

- [ ] **Step 1: Scrivi i test che falliscono:**

```python
def test_admin_unlocks_user_both_scopes(client, db): ...
def test_blocked_ip_listed_and_unblocked_without_losing_history(client, db):
    # 20 fallimenti da 1.2.3.4 → ip_blocked True, in blocked_ips; unblock → ip_blocked False, LoginAttempt ancora 20 righe
def test_non_admin_cannot_unlock(client, db): ...
```

- [ ] **Step 2: Esegui.** Atteso: FAIL.
- [ ] **Step 3: Implementa.**
- [ ] **Step 4: Esegui** tutta la suite e l'estrazione i18n. Atteso: PASS, 0/0.
- [ ] **Step 5: Commit** `feat: unlock users and unblock addresses`.

### Task 11: log di sicurezza per fail2ban

**Files:**
- Create: `app/security_log.py`, `deploy/fail2ban/filter.d/rustfox-admincp.conf`, `deploy/fail2ban/jail.d/rustfox-admincp.conf`
- Modify: `app/config.py` (`security_log: str = "1"`, env `SECURITY_LOG`; `security_log_file: str = "/data/logs/security.log"`, env `SECURITY_LOG_FILE`), `app/settings_store.py` (campo `security_log`, kind `choice`, gruppo `G_PROTECT`, scelte `("1","On")`, `("0","Off")`), `app/security.py` (`record_attempt`), `app/api.py` (rami `security.bad_request`), `tests/conftest.py` (`SECURITY_LOG_FILE` nel tmp), `.env.example`
- Test: `tests/test_security_log.py`

**Interfaces:**
- Produces: `security_log.write(source: str, reason: str, ip: str, username: str = "") -> None`. Logger dedicato `rustfox.security` con `RotatingFileHandler(maxBytes=5*1024*1024, backupCount=3)`, creato al primo uso (cartella creata se manca). Non fa niente se `security_log == "0"`; ogni errore di scrittura viene ignorato e loggato una volta.
  - `record_attempt` chiama `write` per ogni fallimento. I rami `security.bad_request` chiamano `write("api", "bad_request", ip)` direttamente, senza `record_attempt` (non devono contare per `ip_blocked`).
  - Formato esatto: `%Y-%m-%dT%H:%M:%SZ rustfox-admincp fail source=<source> reason=<reason> ip=<ip> user="<u>"`; `<u>` è il nome utente con `"`, `\`, spazi e caratteri di controllo sostituiti da `_` e tagliato a 64.
  - Filtro: `failregex = ^ rustfox-admincp fail source=\S+ reason=\S+ ip=<HOST> user=".*"$`, `datepattern = ^%%Y-%%m-%%dT%%H:%%M:%%SZ`.
  - Jail `rustfox-admincp`: `logpath = /opt/rustfox-admincp/data/logs/security.log`, `maxretry = 10`, `findtime = 10m`, `bantime = 1h`, `port = http,https`. Jail `rustfox-admincp-recidive`: filtro `recidive` sul log di fail2ban con `failregex` limitata alla jail `rustfox-admincp`, `maxretry = 3`, `findtime = 1d`, `bantime = 1w`, `banaction = iptables-allports`. Commenti con la variante `chain = DOCKER-USER` per le porte 21115-21119 di hbbs/hbbr.

- [ ] **Step 1: Scrivi i test che falliscono:**

```python
def test_failed_login_writes_one_line(client, db): ...      # riga che rispetta il formato, IP reale del client
def test_username_cannot_inject_lines(client, db):
    # username 'x"\n2026-01-01T00:00:00Z rustfox-admincp fail source=admin reason=x ip=6.6.6.6 user="y' → una sola riga, nessun "6.6.6.6"
def test_no_secrets_in_log(client, db):                    # la password tentata non compare
def test_disabled_writes_nothing(client, db, monkeypatch): ...
def test_filter_regex_matches_written_line():
    # traduce <HOST> in (?P<host>\S+) e il datepattern, applica la regex del file di filtro alla riga scritta → host == ip
```

- [ ] **Step 2: Esegui.** Atteso: FAIL.
- [ ] **Step 3: Implementa** modulo, file di esempio e voce in `.env.example`.
- [ ] **Step 4: Esegui** tutta la suite e l'estrazione i18n. Atteso: PASS, 0/0.
- [ ] **Step 5: Commit** `feat: security log and fail2ban jails`.

### Task 12: documentazione e versione

**Files:**
- Modify: `README.md`, `README.it.md`, `CHANGELOG.md`, `app/version.py` (tramite `scripts/bump-version.sh`)

- [ ] **Step 1:** README (inglese e italiano, testi naturali): gruppi multipli, gruppi inclusi, "Not assigned" e le due opzioni del gruppo; pannello Notifiche (bot, chat, regole generali e per gruppo, Obbligatoria, intervallo, comunicazioni, profilo); sblocco; controllo degli aggiornamenti (`UPDATE_CHECK`); sezione fail2ban con i comandi per copiare filtro e jail (`cp deploy/fail2ban/filter.d/rustfox-admincp.conf /etc/fail2ban/filter.d/`, idem per `jail.d`, `systemctl reload fail2ban`) e la nota su `DOCKER-USER`.
- [ ] **Step 2:** `scripts/bump-version.sh "Users in several groups, included groups and the Not assigned group; Telegram and email notifications with per-group rules; unlock users and addresses; security log and fail2ban jails; daily check for a newer AdminCP."`
- [ ] **Step 3:** suite completa e `python scripts/i18n-extract.py`. Atteso: tutto verde, 0/0.
- [ ] **Step 4: Commit** `RustFox AdminCP <versione>: groups, notifications and fail2ban` (solo su richiesta dell'utente).

## Parte 4: protezione integrata e controllo dei dati

Aggiunta decisa con l'utente dopo la revisione finale (spec, "Parte 4"). La versione resta 2026.12.15: il rilascio non è ancora uscito, quindi si aggiungono voci al CHANGELOG di quella versione.

### Task 13: ban degli IP, whitelist e blacklist

**Files:**
- Create: `app/ipguard.py`, `app/admin_protect.py`, `app/templates/protection.html`
- Modify: `app/models.py` (`IpBan`, `IpListEntry`; via `IpUnblock`), `app/db.py` (migrazione dei valori), `app/settings_store.py`, `app/security.py` (`record_attempt`, via `ip_blocked`/`_failures_in_window`/`blocked_ips`/`unblock_ip`), `app/api.py` (errori dei token: conteggio al posto del throttle `_bad_request_due`), `app/main.py` (middleware, caricamento all'avvio), `app/account_public.py`, `app/admin_auth.py`, `app/public_download.py`, `app/admin_pages.py` (pagina indirizzi bloccati), `app/templates/blocked_ips.html`, `base.html` (menu)
- Test: `tests/test_ipguard.py`; aggiornare `tests/test_unblock.py` e i test che usano `ip_blocked`

**Interfaces:**
- Produces:
  - `IpBan(id, ip_key: str, network: str, level: "short"|"long"|"manual", reasons: str, attempts: int, created_at, until, closed_at: datetime|None, created_by: int|None)`
  - `IpListEntry(id, kind: "allow"|"deny", network: str (normalizzata, unica per kind), note: str, created_at, created_by: int|None)`
  - `ipguard.fail(db, ip: str, reason: str) -> None`: conta se il motivo è attivo e l'IP non è in whitelist né loopback; alla soglia crea il ban, emette `security.ip_blocked`, scrive la riga di log (Task 14). Motivi: `admin`, `client`, `account`, `download`, `bad_request`, `unknown_token`.
  - `ipguard.first_in_window(ip: str) -> bool` (per far partire `security.bad_request` / `security.login_failed_unknown` una volta per finestra) e `ipguard.notice_allowed() -> bool` (limite di 200 al minuto)
  - `ipguard.check(ip: str) -> Block | None` con `Block(until: datetime | None, reason: str)`, solo memoria
  - `ipguard.reload(db)`, `ipguard.unban(db, ban_id)`, `ipguard.ban(db, network, minutes, user)`, `ipguard.add_entry(db, kind, network, note, user) -> str | None` (messaggio di errore), `ipguard.remove_entry(db, entry_id)`, `ipguard.parse_network(text) -> ipaddress network | None`
  - Route ADMIN: `GET/POST /admin/protection` (valori e caselle), `GET /admin/blocked-ips`, `POST /admin/blocked-ips/unban`, `/ban`, `/allow`, `/deny`, `/entry/delete`
- Consumes: `security.ip_key`, `web.client_ip`, `events.emit`, `audit`

- [ ] **Step 1: Scrivi i test che falliscono:**

```python
def test_ten_failures_ban_and_block_everything(client, db): ...      # 10 password sbagliate dal client → ban; poi /api/login, /admin/login e /download → 403; nessuna riga LoginAttempt per le richieste rifiutate
def test_recidive_gives_long_ban(db): ...                          # 3 ban in 24 h → il terzo è long, durata 7 giorni
def test_whitelist_never_counted_and_beats_blacklist_overlap_refused(db): ...
def test_blacklist_blocks_until_removed(client, db): ...
def test_unban_closes_ban_and_resets_counter(client, db): ...      # storico intatto, audit ip_unblock
def test_admin_cannot_ban_or_deny_own_address(client, db): ...
def test_reasons_toggle(db): ...                                   # unknown_token spento di default: non conta; acceso: conta
def test_loopback_never_banned(db): ...
def test_one_notification_per_ban_and_first_bad_request_only(db): ...
def test_bans_survive_restart(db): ...                             # reload dal database
def test_memory_is_bounded(db): ...                                # 20.001 chiavi → 20.000
def test_settings_migrated_from_old_keys(db): ...
def test_protection_page_admin_only_and_validates_ranges(client, db): ...
```

- [ ] **Step 2: Esegui.** Atteso: FAIL.
- [ ] **Step 3: Implementa.** Middleware puro e leggero: legge la mappa in memoria, nessuna query. Un solo worker, quindi la memoria è condivisa da tutte le richieste; proteggi le strutture con un `threading.Lock` (gli endpoint sincroni girano nel threadpool).
- [ ] **Step 4: Esegui** tutta la suite e l'estrazione i18n. Atteso: PASS, 0/0.

### Task 14: log di sicurezza e jail di fail2ban per i ban

**Files:**
- Modify: `app/security_log.py` (riga per ban), `app/ipguard.py` (chiamata), `app/security.py` e `app/api.py` (niente più righe per tentativo), `deploy/fail2ban/filter.d/*`, `deploy/fail2ban/jail.d/rustfox-admincp.conf`
- Test: `tests/test_security_log.py`

**Interfaces:**
- Produces: `security_log.ban(ip: str, level: str, minutes: int, reasons: list[str]) -> None`, formato `%Y-%m-%dT%H:%M:%SZ rustfox-admincp ban level=<short|long> ip=<ip> minutes=<n> reason=<r1,r2>`. Filtri `rustfox-admincp.conf` (level=short) e `rustfox-admincp-long.conf` (level=long); via `rustfox-admincp-recidive.conf`. Jail `rustfox-admincp` (bantime 1h) e `rustfox-admincp-long` (bantime 1w), `maxretry = 1`, `findtime = 1m`, due azioni `iptables-allports` (catena `INPUT` e catena `DOCKER-USER`, con nomi diversi).

- [ ] **Step 1: Test:** una riga per ban, nessuna per tentativo; i ban manuali non scrivono righe; nessuna riga dalla blacklist; il filtro del file riconosce la riga (con la data tolta come fa fail2ban) e solo il suo livello.
- [ ] **Step 2: Implementa.** Verifica con il fail2ban dell'host in una copia sotto `/tmp`: `fail2ban-client -c <copia> -d` senza ERROR e con le due jail e le due azioni; `fail2ban-regex` sui due filtri.
- [ ] **Step 3: Esegui** tutta la suite. Atteso: PASS.

### Task 15: conteggi per IP e avviso di GitHub

**Files:**
- Modify: `app/notify_format.py`, `app/official_mirror.py`
- Test: `tests/test_notify_send.py`, `tests/test_official_mirror.py`

- [ ] **Step 1: Test:**
  - accessi falliti (`user.login_failed`, `user.locked`, `security.login_failed_unknown`): l'elenco degli indirizzi conta solo per IP ("e altri N indirizzi" conta indirizzi); sotto c'è un elenco degli utenti a parte, per esempio "Utenti: mario (5), luca (4)", primi 10 poi "e altri N";
  - GitHub: l'avviso `clients.official_failed` per rete torna disponibile appena GitHub risponde all'elenco dei tag, anche se poi il download si ferma per altri motivi; "GitHub non raggiungibile" e "GitHub ha risposto con dati non validi" sono due motivi diversi.
- [ ] **Step 2: Implementa.**
- [ ] **Step 3: Esegui** tutta la suite e l'estrazione i18n. Atteso: PASS, 0/0.

### Task 16: controllo di tutti i dati in ingresso

**Files:**
- Create: `app/validate.py`
- Modify: ogni modulo con route (`app/admin_*.py`, `app/account_public.py`, `app/public_download.py`, `app/api.py`, `app/web.py` se serve) e i template con campi
- Test: `tests/test_validate.py` più casi nei test delle pagine

**Interfaces:**
- Produces in `app/validate.py`: `plain_int(text, lo, hi) -> int | None` (solo cifre ASCII, lunghezza massima 10), `one_of(text, allowed) -> str | None`, `line(text, max_len) -> str | None` (una riga, niente caratteri di controllo), `block(text, max_len) -> str | None` (più righe, niente caratteri di controllo tranne a capo e tab), `email(text)`, `rustdesk_id(text)`, `ip_or_network(text)`, `telegram_chat(text)`, `ids(values) -> set[int] | None`.

- [ ] **Step 1: Inventario** in `.superpowers/sdd/2026-12-13-groups-and-notifications/inputs.md`: ogni route, ogni campo, cosa si aspetta, cosa controlla oggi. Copre moduli, parametri dell'indirizzo, JSON delle API dei client e upload.
- [ ] **Step 2: Test che falliscono:** per ogni campo almeno un valore valido, uno troppo lungo, uno con caratteri non ammessi (`²`, `١`, a capo, `\x00`) e uno fuori elenco; atteso 400 con messaggio, mai 500, niente salvato. Le API dei client rispondono con il loro formato di errore abituale.
- [ ] **Step 3: Implementa** usando solo `app/validate.py`. Nei template aggiungi i limiti anche lato browser (`maxlength`, `required`, `pattern`, `inputmode="numeric"`), ma il controllo vero resta sul server.
- [ ] **Step 4: Esegui** tutta la suite e l'estrazione i18n. Atteso: PASS, 0/0.

### Task 17: documentazione

**Files:** `README.md`, `README.it.md`, `CHANGELOG.md` (voci aggiunte a 2026.12.15), `.env.example`

- [ ] **Step 1:** README in inglese e italiano, testi naturali: pagina Protezione (valori, motivi, recidiva), indirizzi bloccati, whitelist e blacklist, limite del ban interno (protegge solo ciò che passa dal pannello; per le porte di hbbs/hbbr serve fail2ban), sezione fail2ban riscritta (una riga per ban, due jail, due azioni INPUT e DOCKER-USER, durata da tenere uguale al pannello, sblocco anche con `fail2ban-client set <jail> unbanip <ip>`), controllo dei dati.
- [ ] **Step 2:** suite completa e `python scripts/i18n-extract.py`. Atteso: tutto verde, 0/0.
