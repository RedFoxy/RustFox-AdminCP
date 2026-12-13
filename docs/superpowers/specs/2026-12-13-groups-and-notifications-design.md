# Gruppi multipli, notifiche e blocco degli attacchi

Data: 2026-12-13. Stato: bozza da approvare (seconda versione).

## Perché

Il pannello non avvisa nessuno quando succede qualcosa. Gli eventi finiscono solo nel log: accessi falliti, nuovi dispositivi, allarmi, problemi con i client e gli aggiornamenti. L'amministratore vuole ricevere avvisi su Telegram e vuole che ogni tecnico riceva per email solo quello che riguarda i suoi clienti o i suoi compiti. Spesso l'account amministratore non si usa tutti i giorni, e i tecnici lavorano con un utente con meno privilegi. Anche questi utenti devono poter ricevere gli avvisi di sicurezza e del server, se l'amministratore li assegna al loro gruppo.

Le notifiche per email dipendono dai gruppi, ma oggi ogni utente può stare in un solo gruppo. Nella pratica i gruppi rappresentano sia clienti ("Cliente A", "Cliente B") sia squadre di tecnici ("Tecnici 1", "Segnalazione violazioni"), e un tecnico segue più clienti. Due esempi dell'utente:

- Red sta in "Tecnici 1" e in "Notifiche di sistema 1". "Tecnici 1" è assegnato ai clienti A, C e D. Red vede i dispositivi di quei clienti e riceve parte degli eventi del server.
- Black sta in "Tecnici 2" e in "Segnalazione violazioni". "Tecnici 2" è assegnato ai clienti A, B ed E. Black riceve gli accessi falliti e gli altri eventi di sicurezza.

Il lavoro ha tre parti, da costruire in quest'ordine:

1. **Gruppi**: utenti in più gruppi, gruppi di tecnici assegnati in blocco ai gruppi cliente, gruppo principale, "Non assegnati" e nuove opzioni di visibilità. Le liste di dispositivi, utenti e rubriche si raggruppano per gruppo.
2. **Notifiche**:
   - regole generali e per gruppo, divise in "Notifiche server" e "Notifiche dispositivi";
   - Telegram ed email;
   - raffiche raggruppate;
   - preferenze personali per gruppo;
   - comunicazioni manuali degli amministratori.
3. **Blocchi e fail2ban**: sblocco manuale di utenti e indirizzi, più un log di sicurezza con jail di esempio per fail2ban.

## Obiettivi

- Utenti in più gruppi, con un gruppo principale che serve a raggrupparli nelle liste.
- Gruppi inclusi. Assegnare "Tecnici 1" a "Cliente A" dà ai membri di "Tecnici 1" i dispositivi di "Cliente A". Chi entra o esce da "Tecnici 1" li ottiene o li perde senza toccare i clienti.
- Il gruppo "Non assegnati":
  - è un gruppo di sistema che contiene i dispositivi senza gruppo e senza proprietario, e gli utenti senza gruppo;
  - chi ci sta dentro non vede i suoi dispositivi;
  - i gruppi con l'opzione "Può vedere i dispositivi non assegnati" sì.
- Un'opzione per gruppo che decide se i membri vedono anche i dispositivi personali degli altri membri o solo quelli assegnati al gruppo.
- Liste di dispositivi, utenti e rubriche raggruppate per gruppo e filtrabili. I dispositivi personali e la rubrica personale stanno in un gruppo a parte.
- Notifiche con regole generali e regole personalizzate per gruppo, in due sezioni ("Notifiche server" e "Notifiche dispositivi"), su email, Telegram o entrambi, con l'opzione Obbligatoria.
- Un bot Telegram unico, con una chat generica e una chat facoltativa per ogni gruppo.
- Telegram raccoglie gli eventi per un minuto e li manda raggruppati per tipo e indirizzo IP. Le email arrivano in riepiloghi a intervallo impostabile.
- Il primo amministratore, creato all'installazione, riceve tutte le notifiche.
- Nel profilo ogni utente vede le notifiche email che riceve, raggruppate per gruppo, e può spegnere quelle non obbligatorie gruppo per gruppo.
- Comunicazioni manuali: un amministratore scrive un testo e lo manda per email, Telegram o entrambi, a gruppi scelti o a tutti gli utenti.
- Sblocco manuale degli utenti bloccati e degli indirizzi bloccati.
- Log di sicurezza per fail2ban, con filtro e jail di esempio.
- Tutto quello che riguarda gruppi, assegnazioni e notifiche (creare gruppi, cambiarne le impostazioni, assegnare utenti e dispositivi, le regole, Telegram, le comunicazioni) è riservato agli amministratori.

## Non obiettivi

- Creare canali o gruppi Telegram, gestirne gli iscritti o generare inviti. Il canale si crea a parte, e chi ci è iscritto legge tutto quello che ci arriva.
- Notifiche push, webhook generici, Slack, Discord o SMS.
- Una pagina con lo storico delle notifiche.
- Dispositivi in più gruppi: un dispositivo resta in un solo gruppo.
- Gruppi inclusi su più livelli.
- Bloccare indirizzi dal pannello a livello di firewall. Lo fa fail2ban sull'host.

## Anti-obiettivi (sarebbe un fallimento anche se funzionasse)

- Una notifica di un dispositivo o di un utente che arriva a un gruppo che non lo segue. Per esempio i tecnici di "Tecnici 2" che ricevono gli eventi dei clienti seguiti solo da "Tecnici 1".
- Gli utenti di un cliente che vedono i PC personali dei tecnici, o ricevono le notifiche dei tecnici.
- Un attacco con centinaia di accessi falliti che riempie le caselle email o il canale Telegram.
- Una notifica non riuscita che blocca o rallenta la richiesta che l'ha generata (login, heartbeat, upload).
- Un riavvio del container che perde notifiche già accodate.
- Un aggiornamento che cambia cosa vedono gli utenti delle installazioni esistenti senza che l'amministratore abbia toccato niente.

## Vincoli

- **Container:** file system in sola lettura, `mem_limit` di 256 MB, scrittura solo in `/data`, un solo processo uvicorn (`--workers 1`).
- **Database:** SQLite. La migrazione si fa all'avvio, con `_add_missing_columns`, le nuove tabelle create da `create_all` e i passi una tantum protetti da un flag in `settings`, come `migrated.conn_english`.
- **Pagine:** CSP `script-src 'self'`, quindi niente JavaScript inline.
- **Testi:** chiavi in inglese, tradotte in it, es e fr, scritte in modo naturale. `scripts/i18n-extract.py` deve chiudere con 0 chiavi mancanti e 0 inutilizzate.
- **Token del bot:** è un segreto. Si salva come gli altri segreti delle impostazioni e non compare mai in chiaro in pagine, log o email.
- **Versione:** ogni aggiornamento la incrementa con `scripts/bump-version.sh`.

## Approcci considerati (per l'invio)

1. **Un compito in background dentro il pannello (scelto).** Gli eventi vanno in una coda nel database. Un ciclo asyncio nel `lifespan`, accanto a `_prune_loop`, manda i messaggi Telegram ogni minuto e i riepiloghi email a ogni intervallo. Non serve installare niente e la coda sopravvive ai riavvii.
2. **Un secondo container per l'invio.** Scartato: è un servizio in più, e due processi scriverebbero sullo stesso SQLite.
3. **Un cron sull'host che chiama il pannello.** Scartato: richiede una configurazione esterna su ogni installazione.

## Parte 1: gruppi

### Dati

- **`user_groups (user_id, group_id)`:** chiave primaria composta, `ON DELETE CASCADE` su entrambe le colonne. Sono i gruppi diretti dell'utente.
- **`users.primary_group_id`:** nuova colonna, nullable. Deve essere uno dei gruppi diretti, e il modulo lo impone. Se l'utente ha un solo gruppo, è quello. Se l'utente esce dal gruppo principale, diventa principale il primo dei gruppi rimasti in ordine alfabetico.
- **`group_includes (group_id, included_group_id)`:** `group_id` è il cliente, `included_group_id` i tecnici. Chiave primaria composta e `ON DELETE CASCADE`.
- **Nuove colonne in `groups`:**
  - `share_member_devices` (bool): i membri vedono anche i dispositivi personali degli altri membri diretti. Spiegazione sotto.
  - `sees_unassigned` (bool): "Può vedere i dispositivi non assegnati".
- **`Device.group_id`:** non cambia. Un dispositivo ha un solo gruppo, che è anche il suo gruppo principale.
- **Migrazione delle installazioni esistenti:**
  - ogni `users.group_id` valorizzato diventa una riga in `user_groups` e anche `primary_group_id`;
  - `share_member_devices` viene **acceso** sui gruppi esistenti, perché oggi i membri vedono i dispositivi degli altri membri;
  - sui gruppi nuovi `share_member_devices` parte spento;
  - `sees_unassigned` parte spento ovunque;
  - un flag in `settings` impedisce che la migrazione si ripeta;
  - la colonna `users.group_id` resta nel database ma il codice non la usa più.

### "Non assegnati"

È un gruppo di sistema **virtuale**: non è una riga in `groups` e si ricava dai dati.

- **Dispositivi non assegnati:** quelli senza gruppo **e** senza proprietario, cioè appena registrati. Appena un amministratore assegna un gruppo o il dispositivo riceve un proprietario, escono da "Non assegnati".
- **Utenti non assegnati:** quelli che non hanno nessun gruppo diretto, per esempio un utente appena creato. Escono appena vengono messi in un gruppo.
- **Chi sta in "Non assegnati" non vede i dispositivi non assegnati.** Li vedono solo gli amministratori e i membri dei gruppi con `sees_unassigned` acceso.
- Nelle liste compare come un gruppo con un nome fisso e tradotto, e un aspetto diverso dagli altri (per esempio corsivo). Non si può modificare né eliminare.

Un dispositivo **senza gruppo ma con proprietario** non è "non assegnato": è un dispositivo personale (vedi sotto).

### Regole di inclusione

- C'è un solo livello di inclusione:
  - un gruppo che ne include altri non può essere incluso;
  - un gruppo incluso non può includerne altri;
  - un gruppo non può includere sé stesso.
- Il modulo rifiuta le combinazioni non valide con un messaggio chiaro, per esempio "Tecnici 1 è già assegnato ad altri gruppi, quindi non può includerne a sua volta".

### Gruppi effettivi

- **Gruppi diretti:** le righe in `user_groups`.
- **Gruppi effettivi:** i gruppi diretti più i gruppi che includono uno di questi. Un membro di "Tecnici 1" incluso in "Cliente A", "Cliente C" e "Cliente D" ha come gruppi effettivi "Tecnici 1", "Cliente A", "Cliente C" e "Cliente D".

### Visibilità (`app/visibility.py`)

Gli **amministratori** vedono tutto, senza limiti. Un utente non amministratore vede:

1. i propri dispositivi (`Device.user_id == me`);
2. i dispositivi assegnati a uno dei suoi gruppi effettivi;
3. i dispositivi personali dei **membri diretti** di un suo gruppo effettivo G, solo se G ha `share_member_devices` acceso;
4. i dispositivi non assegnati, se almeno uno dei suoi gruppi diretti ha `sees_unassigned` acceso.

In pratica:

- **Dispositivi personali:** se Red entra in "Cliente A" come membro diretto e "Cliente A" non condivide i dispositivi dei membri, gli utenti di "Cliente A" non vedono i PC personali di Red.
- **Tecnici inclusi:** i membri di "Tecnici 1", incluso in "Cliente A", non sono membri diretti di "Cliente A". Quindi il Cliente A non vede mai i loro PC personali. Al contrario, i tecnici vedono i dispositivi personali degli utenti del Cliente A solo se "Cliente A" ha `share_member_devices` acceso.
- **Tecnici tra loro:** si vedono a vicenda i dispositivi personali solo se "Tecnici 1" ha `share_member_devices` acceso.

`visible_devices_stmt`, `visible_ids_stmt`, `can_see_device` e `can_see_rd_id` mantengono la stessa firma.

### Liste raggruppate

- **Dispositivi** (pagina admin `/admin/devices`): raggruppati per gruppo, con una sezione per gruppo in ordine alfabetico e un'intestazione con il conteggio. Le sezioni sono:
  - i gruppi;
  - "Dispositivi personali", cioè quelli senza gruppo e con proprietario, con la colonna Proprietario;
  - "Non assegnati", per ultimo.

  In cima c'è un filtro: Tutti, Personali, un gruppo specifico, oppure Non assegnati. Ognuno vede solo le sezioni e i dispositivi che può vedere.
- **Utenti** (solo amministratori): raggruppati per gruppo principale. La colonna Gruppi elenca anche gli altri. In fondo c'è "Non assegnati". Anche qui c'è un filtro per gruppo.
- **Rubriche** (pagina delle rubriche nel pannello): raggruppate in sezioni:
  - "Personale", con la propria rubrica personale;
  - una sezione per ogni gruppo effettivo, con le rubriche condivise con quel gruppo;
  - "Condivise con me", con le rubriche condivise direttamente con l'utente.

  Un filtro mostra una sola sezione. Così i dispositivi di un gruppo si vedono a colpo d'occhio e quelli personali restano a parte.

### Rubrica condivisa

Le regole assegnate a un gruppo (`AbRule.group_id`) valgono per tutti gli utenti che hanno quel gruppo tra i loro gruppi effettivi. Se più regole danno livelli diversi, vale il più alto, come già avviene tra utente e gruppo.

### API del client RustDesk

- `/api/users` (scheda "Gruppo" del client): gli utenti attivi membri diretti dei gruppi effettivi dell'utente, senza doppioni. Gli amministratori vedono tutti.
- `/api/device-group/accessible`: i gruppi effettivi, più "Non assegnati" se l'utente può vederli.
- `/api/peers`, campo `device_group_name`:
  - il gruppo del dispositivo;
  - per un dispositivo personale, il gruppo principale del proprietario;
  - per un dispositivo non assegnato, il nome tradotto di "Non assegnati".

### Pagine admin

Tutte riservate agli amministratori: creare, modificare ed eliminare gruppi, assegnare utenti e dispositivi ai gruppi, gestire inclusioni, opzioni e notifiche.

- **Modulo utente:** una casella per ogni gruppo e un menu per scegliere il gruppo principale tra quelli selezionati. C'è anche la casella "Riceve tutte le notifiche" (Parte 2).
- **Elenco gruppi:** nome, membri diretti, gruppi inclusi, a quali gruppi è assegnato, le opzioni attive e il link alla pagina del gruppo.
- **Pagina del gruppo** (`/admin/groups/{id}`):
  - nome e nota;
  - i membri diretti, con la possibilità di aggiungerne e toglierne;
  - i gruppi inclusi;
  - le opzioni "Mostra ai membri i dispositivi personali degli altri membri" e "Può vedere i dispositivi non assegnati";
  - le notifiche (Parte 2).
- **Dispositivo:** l'assegnazione del gruppo resta come oggi, riservata agli amministratori.
- Ogni modifica a membri, inclusioni, opzioni e assegnazioni finisce nel registro admin (`audit`).

## Parte 2: notifiche

### Catalogo degli eventi

Ogni evento ha:

- un nome stabile `<area>.<cosa>`;
- una sezione, "Notifiche server" o "Notifiche dispositivi";
- un'etichetta tradotta;
- per le notifiche dispositivi, il riferimento al dispositivo o all'utente da cui si ricavano i gruppi.

`app/events.py` contiene il catalogo e `emit(name, **data)`. Chiamare `emit` con un nome che non è nel catalogo è un errore nei test.

**Notifiche dispositivi:**

| Evento | Quando | Da dove si ricavano i gruppi |
|---|---|---|
| `device.new` | un ID mai visto si registra (primo sysinfo); il dispositivo è "non assegnato" | dispositivo |
| `device.assigned` | un amministratore assegna il dispositivo a un gruppo, o il dispositivo riceve per la prima volta un proprietario | dispositivo, dopo l'assegnazione |
| `device.alarm` | un client invia un allarme (`/api/audit/alarm`) | dispositivo |
| `device.connection` | si apre una connessione remota verso il dispositivo (`/api/audit/conn`, azione "new") | dispositivo |
| `user.login_failed` | accesso fallito, nel pannello o dal client, su un utente esistente | utente |
| `user.locked` | un utente viene bloccato per troppi tentativi | utente |

**Notifiche server:**

| Evento | Quando |
|---|---|
| `security.login_failed_unknown` | accesso fallito con un nome utente che non esiste |
| `security.bad_request` | richiesta API malformata o con un token non valido |
| `security.download_code_failed` | codice sbagliato nella pagina pubblica di download |
| `security.ip_blocked` | un indirizzo viene bloccato per troppi tentativi |
| `security.new_admin` | un utente diventa amministratore |
| `settings.changed` | le impostazioni vengono salvate (solo i nomi dei campi, mai i valori) |
| `api.device_rejected` | registrazione di un dispositivo rifiutata per il limite per indirizzo |
| `api.uuid_mismatch` | sysinfo con un uuid diverso da quello registrato |
| `clients.official_available` | su GitHub c'è una nuova versione ufficiale |
| `clients.official_fetched` | versione ufficiale scaricata sul pannello |
| `clients.official_failed` | download o verifica della versione ufficiale non riusciti, compreso GitHub che non risponde |
| `clients.uploaded` | file caricato |
| `clients.published` | versione pubblicata |
| `clients.deleted` | versione o file eliminati |
| `clients.update_key_rotated` | chiave o token di aggiornamento rigenerati |
| `delivery.test_failed` | la prova di consegna con nginx o Apache non è riuscita |
| `admincp.update_available` | è uscita una versione più recente di RustFox AdminCP |
| `notify.email_failed` | un riepilogo email non è partito (va solo su Telegram) |
| `notify.telegram_failed` | un messaggio Telegram non è partito dopo i tentativi (va solo per email) |

Tutti gli eventi, compresi quelli di sicurezza, si possono assegnare a qualsiasi gruppo. Le notifiche contengono tutti i dettagli, IP compresi. I nomi doppi di oggi (`client_published` e `clients.release_published`, eccetera) si uniscono in quelli qui sopra. Durante la costruzione si possono aggiungere eventi nello stesso stile, se un punto del codice lo richiede in modo evidente. Va segnato nel piano.

### Regole

Una **regola** è la terna (Email, Telegram, Obbligatoria) per un evento. Obbligatoria vale solo per l'email.

- **Regole generali:** una per evento, nel pannello Notifiche. All'inizio sono tutte spente.
- **Per ogni gruppo e per ciascuna delle due sezioni**, cioè "Notifiche server" e "Notifiche dispositivi", ci sono tre stati:
  - **Spente:** il gruppo non riceve niente di quella sezione. È lo stato iniziale.
  - **Regole generali:** il gruppo riceve quella sezione secondo le regole generali.
  - **Personalizzate:** per quella sezione valgono **solo** le regole del gruppo, una per evento, spente all'inizio.
- **Chat Telegram del gruppo:** facoltativa. Dice solo dove vanno i messaggi Telegram del gruppo. Se è vuota, si usa la chat generica.
- **Bot Telegram:** uno solo per tutto il pannello.

### Instradamento

Per ogni evento si ricavano i **gruppi destinatari**:

- **Evento su un dispositivo:**
  - se il dispositivo ha un gruppo G, i destinatari sono G e i gruppi inclusi in G;
  - se è personale (senza gruppo, con proprietario), sono i gruppi diretti del proprietario che hanno `share_member_devices` acceso, più i gruppi inclusi in ciascuno di essi. Sono i gruppi che vedono quel dispositivo;
  - se è non assegnato, sono i gruppi con `sees_unassigned` acceso.
- **Evento su un utente:** i gruppi diretti dell'utente e i gruppi inclusi in ciascuno di essi. Se l'utente non ha gruppi, nessuno.
- **Evento del server:** tutti i gruppi.

Per ogni gruppo destinatario si guarda la sua sezione: se è spenta, si salta; altrimenti si prende la regola, generale o personalizzata.

- **Email:** l'evento va nella coda email di ogni membro diretto del gruppo che soddisfa tutte queste condizioni:
  - è attivo;
  - ha un'email verificata, o è esente dalla verifica;
  - non ha spento quell'evento **per quel gruppo** nel profilo, a meno che la regola sia obbligatoria.
- **Telegram:** l'evento va alla chat del gruppo, o a quella generica se il gruppo non ne ha una.

In più:

- **Amministratori:** ricevono per email ogni evento con Email attiva nelle **regole generali**, per qualsiasi dispositivo o utente, anche se non stanno in nessun gruppo. Si aggiunge quello che ricevono dai loro gruppi.
- **Chat generica:** riceve ogni evento con Telegram attivo nelle regole generali.
- **"Riceve tutte le notifiche":** casella sull'utente, che solo un amministratore può cambiare, e solo su un amministratore. Chi la ha riceve per email **ogni** evento del catalogo, qualunque cosa dicano le regole, e non può spegnerlo dal profilo. All'installazione viene accesa sul primo amministratore. Nelle installazioni esistenti la migrazione la accende sull'amministratore con l'id più basso.

**Niente doppioni:**

- ogni utente riceve un evento una sola volta per riepilogo;
- ogni chat riceve un evento una sola volta, anche se più gruppi o le regole generali la usano.

Gli utenti senza gruppi che non sono amministratori non ricevono email automatiche. Le comunicazioni manuali sono un'altra cosa (vedi sotto). L'instradamento degli eventi dei dispositivi segue il gruppo del dispositivo, come deciso con l'utente. Non usa tutti i gruppi che lo vedono.

### Profilo dell'utente

Nella pagina account c'è la sezione "Notifiche email", **raggruppata per gruppo**:

- c'è un blocco per ogni gruppo diretto che manda all'utente almeno un evento per email;
- per gli amministratori c'è anche il blocco "Regole generali (amministratori)";
- ogni blocco elenca gli eventi con una casella:
  - se la regola di quel gruppo è obbligatoria, la casella è spuntata e bloccata, con la scritta "Obbligatoria, impostata dall'amministratore";
  - altrimenti l'utente può spegnerla e riaccenderla, e la scelta vale solo per quel gruppo.

Esempio: Red può spegnere gli allarmi di "Cliente A" e tenere quelli di "Cliente C". Siccome Red è un tecnico, l'evento di "Cliente A" gli arriva tramite "Tecnici 1". Quindi i blocchi sono intestati con il gruppo da cui arrivano le regole ("Tecnici 1"), e dentro gli eventi dei dispositivi si possono spegnere cliente per cliente:

- "Tecnici 1, dispositivi di Cliente A: allarmi ☐";
- "Tecnici 1, dispositivi di Cliente C: allarmi ☑".

Le scelte si salvano in `user_notify_optout (user_id, via_group_id, target_group_id, event)`:

- `via_group_id` è il gruppo che manda la regola: è `NULL` per le regole generali degli amministratori;
- `target_group_id` è il gruppo del dispositivo, ed è `NULL` per gli eventi del server, degli utenti e dei dispositivi personali o non assegnati.

Un evento arriva se almeno una fonte che lo manda non è stata spenta. Chi ha "Riceve tutte le notifiche" vede una scritta al posto delle caselle. Se l'email non è configurata, la sezione mostra un avviso.

### Pannello Notifiche (`/admin/notifications`, solo amministratori)

- **Telegram:**
  - il token del bot, unico per tutto il pannello. È un campo segreto: si vede solo se è impostato, e si può sostituire o cancellare;
  - l'ID della chat generica;
  - il pulsante "Invia messaggio di prova" (alla chat generica, o a quella di un gruppo scelto), che mostra l'esito o l'errore di Telegram in parole semplici.
- **Email:**
  - l'intervallo dei riepiloghi: 15 minuti, 1 ora, 6 ore o 24 ore, con 1 ora come predefinito;
  - se l'email non è configurata, un avviso con il link a Impostazioni, e le caselle Email disattivate.
- **Regole generali:** due tabelle, "Notifiche server" e "Notifiche dispositivi", con una riga per evento e le caselle Email, Telegram e Obbligatoria.
- **Riepilogo per gruppo:** per ogni gruppo, lo stato delle due sezioni (spente, generali o personalizzate) e la chat, con il link alla pagina del gruppo.
- **Comunicazioni:**
  - un modulo con oggetto, testo, canale (Email, Telegram o entrambi) e destinatari ("Tutti gli utenti" oppure uno o più gruppi scelti);
  - l'invio è **immediato**, non passa dal riepilogo e non tiene conto delle preferenze del profilo;
  - **Email:** va a ogni membro diretto attivo dei gruppi scelti con un'email valida, una sola volta per persona;
  - **Telegram:** va alle chat dei gruppi scelti, o alla chat generica per "Tutti gli utenti" e per i gruppi senza chat, una sola volta per chat;
  - l'invio finisce nel registro admin, con l'oggetto ma senza il testo;
  - il testo è semplice, senza HTML, e viene escapato.

La pagina del gruppo ha la sezione Notifiche con la chat Telegram, lo stato delle due sezioni e le tabelle personalizzate, che si vedono solo quando la sezione è personalizzata.

### Coda e invio

- **Tabella `notify_outbox`:**
  - `id`;
  - `event`;
  - `created_at`;
  - `payload` (JSON con i dati da mostrare, compreso l'IP se c'è);
  - `channel` (`telegram` o `email`);
  - `target` (ID della chat oppure `user_id`);
  - `via_group_id` (il gruppo che ha prodotto la riga, per l'intestazione del riepilogo);
  - `status` (`pending`, `sent` o `failed`);
  - `attempts`;
  - `next_try_at`;
  - `sent_at`.
- I destinatari si calcolano **al momento dell'evento** e si scrivono come righe. `events.emit()` non manda niente in rete.
- **Telegram, ogni minuto:**
  - nessun messaggio parte subito;
  - a ogni minuto il ciclo raccoglie per ogni chat le righe `pending` e manda **un solo messaggio**, raggruppato per tipo di evento e, per gli eventi con IP, per indirizzo, con il conteggio;
  - si mostrano i primi 10 indirizzi in ordine di numero di eventi, più "e altri N indirizzi";
  - gli eventi senza IP elencano i dettagli, al massimo 10 per tipo, più "e altri N";
  - esempio:

    ```
    Tentativo di login fallito:
    • 1.1.2.3 (50)
    • 64.10.128.1 (25)
    • 128.2.2.10 (5)

    Comunicazione API malformata:
    • 1.5.5.1 (10)
    ```
  - se il testo supera i 4096 caratteri di Telegram, si divide in più messaggi, sempre tra un tipo e l'altro;
  - se Telegram risponde 429, si rispetta `retry_after`;
  - se c'è un errore di rete, si riprova al minuto successivo, fino a 5 tentativi, poi la riga va in `failed` e parte `notify.telegram_failed`;
  - i valori vengono sempre escapati.
- **Email, a ogni intervallo:**
  - per ogni utente parte un solo riepilogo nella sua lingua, con un blocco per gruppo di provenienza;
  - dentro ogni blocco, lo stesso raggruppamento per tipo e IP di Telegram;
  - se l'invio fallisce, le righe restano per il riepilogo successivo, fino a 3 tentativi, poi `failed` e `notify.email_failed`. Ne parte uno per ciclo, non uno per utente.
- **Comunicazioni manuali:** usano la stessa coda con priorità immediata e partono al giro successivo del ciclo, entro pochi secondi.
- **Pulizia:** le righe `sent` e `failed` più vecchie di 14 giorni si cancellano nel `_prune_loop`.
- **Lingua:** i messaggi Telegram usano la lingua predefinita del sito.

### Aggiornamenti di RustFox AdminCP

- Una volta al giorno il pannello controlla l'ultima versione pubblicata su GitHub (`https://api.github.com/repos/RedFoxy/RustFox-AdminCP/tags`, tag nella forma `vAAAA.M.N`, confrontati come numeri) con lo stesso ciclo che già controlla il client ufficiale. Un errore di rete viene solo scritto nel log.
- Se la versione è più recente di quella in uso:
  - **banner:** in cima a ogni pagina del pannello, solo per gli amministratori, compare "È disponibile RustFox AdminCP X (in uso: Y)" con il link alle novità su GitHub. Sparisce da solo quando il pannello viene aggiornato;
  - **segnalazione:** parte l'evento `admincp.update_available` **una sola volta per versione** (la versione segnalata si salva in `settings`). Arriva sempre agli amministratori per email e alla chat Telegram generica, anche se le regole sono spente, e in più segue le regole come ogni altro evento server.
- Il controllo si può spegnere con `UPDATE_CHECK=0` in `.env`, per le installazioni senza accesso a Internet.

### Sicurezza delle notifiche

- **Token del bot:** non compare mai in pagine, log, errori o email. Gli errori di Telegram vengono ripuliti dall'URL che lo contiene.
- **Contenuto:** gli eventi dei dispositivi e degli utenti arrivano solo ai gruppi descritti in Instradamento. Le notifiche non contengono mai password, token, codici o valori delle impostazioni.
- **Chiamate a Telegram:** usano `httpx` con un timeout e verificano i certificati.
- **ID della chat:** si valida come intero (anche negativo) o come `@nomecanale`.

## Parte 3: blocchi e fail2ban

### Sblocco manuale (solo amministratori)

- **Utente bloccato.** Nella pagina dell'utente compare:
  - un riquadro "Bloccato fino alle HH:MM" con il motivo (tentativi nel pannello, dal client o entrambi);
  - il pulsante "Sblocca", che azzera `failed_count`, `locked_until`, `client_failed_count` e `client_locked_until`.

  Nell'elenco utenti, chi è bloccato ha un'etichetta. Lo sblocco finisce nel registro admin.
- **Indirizzi bloccati.** Una pagina "Indirizzi bloccati", raggiungibile dal registro accessi, elenca gli IP bloccati in questo momento dai limiti per indirizzo (`ip_blocked`). Per ognuno mostra il numero di tentativi, l'ultima volta e la provenienza (pannello, client o download), con il pulsante "Sblocca".

  Lo sblocco non cancella lo storico degli accessi, perché serve al registro. Registra invece un'eccezione temporanea per quell'IP, che vale fino alla fine della finestra corrente. Come farlo è lasciato a chi costruisce, purché lo storico resti intatto.

### Log per fail2ban

- **File:** `/data/logs/security.log`, con una riga per ogni tentativo fallito o richiesta sospetta. Le righe partono da `record_attempt` in `app/security.py`, che registra già gli accessi al pannello, dal client e al download, e dai punti delle richieste API malformate.
- **Formato:**

  `2026-12-13T10:00:00Z rustfox-admincp fail source=admin reason=bad_credentials ip=1.2.3.4 user="mario"`

  - l'ora è in UTC;
  - non contiene mai password, token o codici;
  - il nome utente è tra virgolette e ripulito da spazi e caratteri di controllo, così nessuno può iniettare righe finte.
- **IP:** quello reale, ricavato da `client_ip` tenendo conto del proxy fidato.
- **Rotazione:** la fa il pannello (`RotatingFileHandler`, 5 MB per 3 file). Dall'host il file si legge in `/opt/rustfox-admincp/data/logs/`.
- **Attivazione:** attivo di default, si spegne con `SECURITY_LOG=0` in `.env` o dalle impostazioni.
- **File di esempio:**
  - `deploy/fail2ban/filter.d/rustfox-admincp.conf`: il filtro, con `datepattern` per l'ora ISO;
  - `deploy/fail2ban/jail.d/rustfox-admincp.conf`, con due jail:
    - `rustfox-admincp`: 10 tentativi in 10 minuti bloccano l'indirizzo per 1 ora sulle porte 80 e 443;
    - `rustfox-admincp-recidive`: chi viene bloccato 3 volte in un giorno resta fuori una settimana su tutte le porte, comprese quelle di RustDesk 21115-21119.
- **Container:** il traffico verso le porte pubblicate da Docker non passa dalla catena `INPUT`. Nei commenti c'è la variante con `DOCKER-USER`, per bloccare anche hbbs e hbbr in container.
- **README:** in inglese e in italiano spiega come copiare i file e attivare le jail.

## Parte 4: protezione integrata (ban degli IP)

Aggiunta del 13 dicembre, decisa con l'utente dopo la revisione finale. Sostituisce il blocco per IP basato su `LoginAttempt` e la tabella `ip_unblocks` (mai rilasciata).

### Perché

Il blocco per IP di prima valeva solo sui login, contava gli errori interrogando il database a ogni richiesta e non aveva recidiva. Un indirizzo poteva mandare token falsi alle API senza limite. Il pannello deve difendersi da solo, con regole decise dagli amministratori in una pagina sua, e fail2ban diventa un'aggiunta facoltativa per il firewall.

### Pagina "Protezione" (`/admin/protection`, solo amministratori)

Valori modificabili, con questi predefiniti:

| Impostazione | Chiave | Predefinito | Limiti |
|---|---|---|---|
| Tentativi falliti prima del ban | `ip_max_fail` | 10 | 3–500 |
| Finestra di conteggio (minuti) | `ip_window_minutes` | 10 | 1–1440 |
| Durata del ban (minuti) | `ip_ban_minutes` | 60 | 1–10080 |
| Ban prima del ban lungo (0 = spento) | `ip_recidive_bans` | 3 | 0, 2–20 |
| Periodo per contare i ban (ore) | `ip_recidive_hours` | 24 | 1–720 |
| Durata del ban lungo (giorni) | `ip_long_ban_days` | 7 | 1–365 |

Nelle installazioni che aggiornano, `ip_max_fail` e `ip_window_minutes` partono dai valori attuali di `max_fail_per_ip` e `fail_window_minutes`. Le impostazioni per IP escono dalla pagina Impostazioni; quelle per utente (`max_fail_per_user`, `lockout_minutes`) restano dove sono.

Cosa conta come tentativo fallito, con una casella ciascuno:

| Motivo | Chiave | Predefinito |
|---|---|---|
| Password sbagliata nel pannello (anche con 2FA o utente bloccato) | `ip_count_admin` | sì |
| Password sbagliata dal client RustDesk | `ip_count_client` | sì |
| Registrazione, recupero password, conferma email non riusciti | `ip_count_account` | sì |
| Codice di download sbagliato | `ip_count_download` | sì |
| Token del client malformato (vuoto, troppo lungo o con caratteri non validi), richiesta API malformata | `ip_count_bad_request` | sì |
| Token del client dall’aspetto plausibile ma sconosciuto (utente cancellato, backup vecchio, client arrivati da un altro server) | `ip_count_unknown_token` | no |

La password giusta su un indirizzo email non ancora confermato non conta mai.

### Come funziona

- **Conteggio in memoria.** Gli errori si contano in memoria, per chiave IP (`ip_key`: IPv4 intero, IPv6 /64), con una finestra fissa: alla prima volta parte il conteggio, scaduta la finestra riparte da zero. Le chiavi ricordate sono al massimo 20.000; oltre, esce quella ferma da più tempo. Il conteggio non scrive sul database a ogni tentativo. Le righe `LoginAttempt` restano per ogni accesso fallito, perché sono lo storico che serve al registro accessi: sono limitate dalla soglia del ban, dato che un indirizzo bannato non arriva più al pannello.
- **Ban.** Al raggiungimento della soglia, l'indirizzo viene bannato per `ip_ban_minutes`. Se nelle ultime `ip_recidive_hours` ore ha già preso `ip_recidive_bans - 1` ban, il ban è lungo (`ip_long_ban_days`). Il ban si salva nel database (una riga per ban) e in una copia in memoria, ricaricata all'avvio e a ogni modifica.
- **Rifiuto.** Un middleware, prima di tutto il resto, confronta l'indirizzo di ogni richiesta con la copia in memoria. Un indirizzo bannato o in blacklist riceve 403: una pagina breve per il browser ("Il tuo indirizzo è bloccato fino alle HH:MM"), JSON per `/api/`. Le richieste rifiutate non toccano il database e non contano come nuovi errori; se ne tiene solo il numero in memoria, da mostrare nella pagina.
- **Mai bloccati in automatico:** gli indirizzi in whitelist e quelli di loopback (`127.0.0.0/8`, `::1`).
- **Notifiche.** `security.ip_blocked` parte una volta per ban, con indirizzo, durata, ban lungo o no, numero di tentativi e motivi. `security.bad_request` e `security.login_failed_unknown` partono solo al primo errore di un indirizzo nella finestra, non a ogni tentativo. Oltre 200 notifiche di sicurezza al minuto, le altre si saltano, tranne i ban.

### Whitelist e blacklist

- Ogni voce è un IP o una rete (`203.0.113.7`, `192.168.0.0/16`, `2001:db8::/48`), con una nota facoltativa. Si salva normalizzata.
- **Whitelist:** gli indirizzi non vengono mai contati, bannati o bloccati, nemmeno dalla blacklist.
- **Blacklist:** gli indirizzi sono sempre rifiutati, finché la voce non si toglie.
- Una voce che si sovrappone a una dell'altra lista viene rifiutata con un messaggio che indica quale.
- Non si può mettere in blacklist, né bannare a mano, una rete che contiene l'indirizzo dell'amministratore che sta salvando.

### Pagina "Indirizzi bloccati" (`/admin/blocked-ips`)

- I ban attivi, con indirizzo, motivo, inizio, scadenza, ban lungo o no, tentativi e richieste rifiutate da allora. Per ognuno: "Sblocca", "Aggiungi alla whitelist", "Metti in blacklist".
- Lo sblocco chiude il ban (scadenza = adesso) e azzera il conteggio in memoria di quell'indirizzo. La riga resta nello storico. Se fail2ban è attivo, la pagina mostra il comando per sbloccare l'indirizzo anche lì.
- Un modulo per bannare a mano un IP o una rete per un tempo scelto.
- Le due liste, con aggiunta e rimozione delle voci.
- Gli ultimi ban scaduti o chiusi, per vedere la recidiva.
- Ogni azione finisce nel registro admin (`ip_unblock`, `ip_ban`, `ip_allow_add`, `ip_allow_remove`, `ip_deny_add`, `ip_deny_remove`).

### fail2ban dopo la protezione integrata

- Il log di sicurezza scrive una riga **per ban**, non più per tentativo:

  `2026-12-13T10:00:00Z rustfox-admincp ban level=short ip=203.0.113.7 minutes=60 reason=client`

  `level` è `short` o `long`; `reason` sono i motivi separati da virgole (`admin,client,account,download,bad_request,unknown_token`).
- Le jail di esempio diventano due, una per livello, con `maxretry = 1`: `rustfox-admincp` (ban breve) e `rustfox-admincp-long` (ban lungo). Bloccano tutte le porte con due azioni: una sulla catena `INPUT` (servizi dell'host) e una su `DOCKER-USER` (hbbs e hbbr in container), da togliere se non si usa Docker. La durata nelle jail va tenuta uguale a quella del pannello; il README lo dice.
- La jail dei recidivi di prima non serve più: la recidiva la decide il pannello.
- La blacklist resta nel pannello e non va nel log.

### Controllo dei dati in ingresso

Ogni valore che arriva al server (moduli, parametri dell'indirizzo, JSON delle API dei client) viene controllato per tipo, formato e lunghezza, con regole comuni in un modulo solo. Un valore non valido viene rifiutato con 400 e un messaggio chiaro, senza salvare niente e mai con un errore 500. Gli id sono solo cifre ASCII; le scelte da elenco accettano solo i valori previsti; i testi hanno una lunghezza massima e niente caratteri di controllo.

## Deciso con l'utente

- **Gruppi e assegnazioni:**
  - gruppi multipli per tutti, con gruppi di tecnici inclusi nei gruppi cliente, su un solo livello;
  - i tecnici inclusi vedono i dispositivi del cliente, ma il cliente non vede i loro;
  - gruppo principale per utenti e dispositivi, con le liste raggruppate per gruppo principale;
  - "Non assegnati" come gruppo effimero per i dispositivi e gli utenti nuovi. Chi ci sta non vede i suoi dispositivi; i gruppi con "Può vedere i dispositivi non assegnati" sì;
  - un'opzione per gruppo per mostrare o no ai membri i dispositivi personali degli altri membri. Gli amministratori vedono tutto;
  - rubriche raggruppate e filtrabili per rubrica: personale, per gruppo, condivise;
  - creare gruppi, cambiarne le impostazioni e fare le assegnazioni spetta solo agli amministratori.
- **Regole delle notifiche:**
  - due sezioni, "Notifiche server" e "Notifiche dispositivi", con regole generali e regole personalizzate per gruppo e per sezione. Le personalizzate sostituiscono le generali per quel gruppo e quella sezione, e ogni gruppo può spegnere ciascuna sezione;
  - ogni gruppo segue le **sue** regole: un gruppo incluso riceve gli eventi del cliente secondo le proprie, anche se il cliente ha le notifiche spente;
  - gli eventi dei dispositivi vanno solo al gruppo del dispositivo (e ai gruppi inclusi in esso);
  - tutti gli eventi, compresi quelli di sicurezza, si possono assegnare a gruppi di non amministratori, con gli IP;
  - l'opzione Obbligatoria impedisce di spegnere la notifica dal profilo;
  - nel profilo le notifiche si spengono gruppo per gruppo;
  - il primo amministratore riceve tutte le notifiche;
  - tutto spento all'inizio.
- **Invio:**
  - un bot Telegram unico, con una chat generica e una chat facoltativa per gruppo, che decide solo la destinazione;
  - Telegram raccoglie gli eventi per un minuto e li manda raggruppati per tipo e IP (primi 10), divisi in più messaggi se troppo lunghi;
  - le email arrivano in riepiloghi a intervallo impostabile;
  - comunicazioni manuali degli amministratori per email, Telegram o entrambi, a gruppi scelti o a tutti;
  - controllo giornaliero di una nuova versione di RustFox AdminCP, con banner per gli amministratori e segnalazione per email e Telegram;
  - approccio di invio: un compito in background nel pannello, con la coda nel database.
- **Blocchi:**
  - gli amministratori possono sbloccare gli utenti bloccati;
  - log per fail2ban con jail di esempio;
  - protezione integrata: ban automatico degli IP con valori decisi in una pagina "Protezione", recidiva, sblocco, whitelist e blacklist dall'area admin;
  - ogni dato inviato al server va controllato per coerenza e sicurezza;
  - nelle notifiche gli accessi falliti si contano per IP, con un elenco a parte degli utenti (per esempio "Mario (5), Luca (4)").

## Scelte mie (da controllare)

**Visibilità e "Non assegnati"**

- Sui gruppi esistenti `share_member_devices` parte acceso, così nulla cambia per chi aggiorna. Sui gruppi nuovi parte spento.
- "Non assegnati" vuol dire senza gruppo **e** senza proprietario. Un dispositivo con proprietario ma senza gruppo è personale e ha una sezione sua.
- "Non assegnati" è virtuale (non è una riga in `groups`) e non si può modificare.

**Instradamento**

- Gli eventi dei dispositivi personali vanno ai gruppi del proprietario che condividono i dispositivi dei membri. Quelli dei non assegnati vanno ai gruppi con `sees_unassigned`.
- Gli amministratori ricevono le email secondo le regole generali per tutto, oltre alle regole dei loro gruppi.
- Gli utenti senza gruppo e non amministratori non ricevono email automatiche.
- Gli eventi degli utenti (accessi falliti, blocco) stanno nella sezione dispositivi e seguono i gruppi dell'utente.
- I destinatari si fissano al momento dell'evento.

**Profilo e "Riceve tutte le notifiche"**

- Nel profilo, gli eventi che arrivano a un tecnico tramite un gruppo incluso si spengono cliente per cliente, sotto l'intestazione del gruppo dei tecnici.
- "Riceve tutte le notifiche" vale solo per gli amministratori e solo per email. Nelle installazioni esistenti va sull'amministratore con l'id più basso.

**Invio e comunicazioni**

- Gli intervalli dei riepiloghi sono fissi: 15 minuti, 1 ora, 6 ore o 24 ore.
- Le comunicazioni manuali partono subito e ignorano le preferenze del profilo.
- La lingua dei messaggi Telegram è quella predefinita del sito.

**Rubrica e blocchi**

- Le regole della rubrica valgono per i gruppi effettivi.
- La pagina "Indirizzi bloccati", con il suo sblocco, si aggiunge allo sblocco degli utenti.

**Aggiornamenti di RustFox AdminCP**

- La nuova versione si cerca tra i tag del repository GitHub. La segnalazione arriva agli amministratori anche se le regole sono spente, una volta per versione. Il controllo si spegne con `UPDATE_CHECK=0`.

## Lasciato a chi costruisce

- Il testo esatto di messaggi, riepiloghi e comunicazioni, purché naturale in tutte le lingue.
- Come svegliare il ciclo di invio (`asyncio.Event`, `call_soon_threadsafe` dagli endpoint sincroni).
- Come registrare l'eccezione temporanea per un IP sbloccato.
- L'aspetto di tabelle, sezioni e filtri, purché segua lo stile attuale del pannello.
- La suddivisione in moduli. Si suggeriscono:
  - `app/groups.py` per gruppi effettivi e inclusioni;
  - `app/notify_rules.py` per regole e instradamento;
  - `app/notify_send.py` per coda, Telegram e riepiloghi;
  - `app/admin_notify.py` per le pagine;
  - `app/security_log.py` per il log di fail2ban.
