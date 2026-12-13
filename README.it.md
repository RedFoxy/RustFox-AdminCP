# RustFox AdminCP

*Read in English: [README.md](README.md)*

RustFox AdminCP è un pannello di amministrazione web, con relativo server API, per un server
[RustDesk](https://rustdesk.com) self-hosted. Non sostituisce RustDesk: il server open source (hbbs e hbbr)
continui a gestirlo tu, e RustFox AdminCP gli gira accanto.

Il server RustDesk gratuito si limita a mettere in contatto i computer. Non ha account utente, rubriche né un
registro di chi si è collegato a cosa. I client ufficiali sanno fare tutto questo, ma hanno bisogno di un
"server API" con cui parlare, e quello è compreso solo nell'edizione a pagamento di RustDesk. RustFox AdminCP
è quel server API, più un pannello per gestirlo:

- nel client RustDesk si entra con un account creato da te, anche con la verifica in due passaggi;
- ogni utente ha una rubrica personale sincronizzata fra i suoi dispositivi, e puoi condividere rubriche con
  utenti o gruppi;
- vedi quali dispositivi esistono, chi li usa e se sono online;
- connessioni, trasferimenti di file e allarmi di sicurezza segnalati dai client finiscono in un registro;
- un installer per Windows prepara il client RustDesk ufficiale e firmato, già collegato al tuo server.

Funziona con i client RustDesk ufficiali, così come si scaricano da rustdesk.com o da GitHub. Non c'è niente
da ricompilare, quindi i client continuano ad aggiornarsi da soli.

Il pannello parla inglese, italiano, francese e spagnolo. Ogni utente sceglie la sua lingua e le email gli
arrivano in quella lingua.

È scritto in Python (FastAPI), salva tutto in SQLite e gira in Docker.

> [!WARNING]
> Con hbbs open source così com'è, un client RustDesk collegato a un account **non riesce a connettersi a
> nessuno**: dopo qualche secondo si arrende con "Failed to secure tcp: deadline has elapsed". Si risolve con
> RustDesk Server Pro (a pagamento) oppure con il container hbbs con patch che trovi in questo repository.
> Tutti i dettagli sono in [I client con account e la chiave del server](#i-client-con-account-e-la-chiave-del-server).

<a href="https://paypal.me/redfoxydarrest" target="_blank"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-blue.png" alt="Buy Me A Coffee" style="height: 60px !important;width: 217px !important;" ></a>

## Screenshot

Vengono da un'installazione di prova con utenti, dispositivi e indirizzi inventati.

![Panoramica](docs/screenshots/it/dashboard.png)

<details>
<summary>Altri screenshot</summary>

**Dispositivi, con chi li usa e se sono online**

![Dispositivi, con chi li usa e se sono online](docs/screenshots/it/devices.png)

**Un dispositivo: dettagli, utente e gruppo assegnati, connessioni recenti**

![Un dispositivo: dettagli, utente e gruppo assegnati, connessioni recenti](docs/screenshots/it/device.png)

**Utenti**

![Utenti](docs/screenshots/it/users.png)

**Rubriche condivise e personali**

![Rubriche condivise e personali](docs/screenshots/it/addressbooks.png)

**Una rubrica condivisa con tag e permessi**

![Una rubrica condivisa con tag e permessi](docs/screenshots/it/addressbook.png)

**Registro delle connessioni**

![Registro delle connessioni](docs/screenshots/it/connections.png)

**Installare RustDesk sui computer che assisti**

![Installare RustDesk sui computer che assisti](docs/screenshots/it/client.png)

**Impostazioni**

![Impostazioni](docs/screenshots/it/settings.png)

**Tema scuro**

![Tema scuro](docs/screenshots/it/devices-dark.png)

</details>

## Cosa serve

- Un server Linux con Docker e il plugin `docker compose`.
- Un server RustDesk (hbbs/hbbr) funzionante sulla stessa macchina. RustFox AdminCP legge la chiave
  `id_ed25519.pub` che hbbs crea al primo avvio. I client collegati a un account hanno bisogno di hbbs con
  la patch che trovi in [hbbs/](hbbs/README.it.md) (o di RustDesk Server Pro), vedi
  [più sotto](#i-client-con-account-e-la-chiave-del-server).
- Un nome di dominio con certificato HTTPS e un reverse proxy davanti al pannello che imposti `X-Real-IP`
  (vedi [Requisiti del reverse proxy](#requisiti-del-reverse-proxy)). Esempi per nginx e Apache sono in
  [deploy/nginx.conf.example](deploy/nginx.conf.example) e
  [deploy/apache2.conf.example](deploy/apache2.conf.example).
- Facoltativi ma consigliati: un modo per inviare email (un server SMTP qualsiasi, un server di posta sulla
  stessa macchina o un account Gmail) e le chiavi gratuite di Cloudflare Turnstile per il captcha.

## Installazione

```bash
git clone https://github.com/RedFoxy/RustFox-AdminCP.git rustfox-admincp
cd rustfox-admincp
./install.sh
```

`install.sh` crea il `.env` partendo da [.env.example](.env.example), dove ogni voce è spiegata (i commenti
sono in inglese). Ti chiede i valori che servono: indirizzo pubblico, server RustDesk, posizione della chiave,
lingua predefinita, nome utente ed email del primo amministratore. Poi prepara la cartella `data/`, avvia il
container e mostra la prima password.

Se preferisci fare a mano: copia `.env.example` in `.env` e compilalo, poi
`mkdir data && sudo chown 10001:10001 data` e `docker compose up -d --build`.

Al primo avvio vengono creati il database e il primo amministratore, con il nome che hai scelto
(`FIRST_ADMIN_USERNAME`). Nomi facili da indovinare come `admin` o `root` vengono rifiutati e sostituiti da un
nome casuale. La password è casuale e viene scritta nei log una volta sola:

```bash
docker compose logs api | grep -A4 "FIRST START"
```

Apri `https://<tuo-dominio>/admin/`. Al primo accesso configuri la verifica in due passaggi con un'app di
autenticazione e devi scegliere una nuova password. Se perdi la prima password:
`docker compose exec api python -m app.cli reset-password <nome>`.

Poi, dal pannello:

1. In Impostazioni configura la posta in uscita e le chiavi di Cloudflare Turnstile. Finché mancano, il
   captcha è in modalità di prova e il pannello te lo ricorda. Poi conferma la tua email in Il mio account.
2. In Utenti e Gruppi crea gli account per chi userà il client.
3. In Installa il client trovi l'installer per Windows e la stringa di configurazione per gli altri sistemi.

Nei client RustDesk il campo "Server API" va impostato a `https://<tuo-dominio>`. L'installer per Windows lo
fa da solo.

## Funzioni

### Per i client RustDesk

Gli utenti entrano dal client, con il codice TOTP se hanno attivato la verifica in due passaggi. La rubrica
personale si sincronizza e quelle condivise compaiono nel menu a tendina della rubrica del client. La scheda
"Gruppo" elenca i dispositivi che possono raggiungere. I dispositivi si fanno vivi con un heartbeat e le
informazioni di sistema, e il server registra connessioni, trasferimenti di file, allarmi e note di fine
sessione. Dal pannello puoi chiudere le connessioni attive di un dispositivo.

### Due livelli nel pannello

Il livello si sceglie nella scheda di ogni utente.

L'Amministratore vede e gestisce tutto: dispositivi, utenti e gruppi, rubriche e con chi sono condivise,
accessi dai client, audit, registro completo, installer, download pubblico e Impostazioni.

L'Utente entra con le stesse protezioni (captcha più verifica in due passaggi obbligatoria, che da quel
momento viene chiesta anche nel client) e vede solo ciò che lo riguarda: i suoi dispositivi e quelli dei suoi
gruppi (vedi [Gruppi](#gruppi)), di cui può cambiare alias e nota e chiudere le connessioni. Vede anche
connessioni e trasferimenti da e verso quei dispositivi, i loro allarmi, le proprie azioni e i propri
tentativi di accesso, i propri accessi dai client (che può revocare), la sua rubrica e quelle condivise con
lui, nei limiti del permesso ricevuto.

### Gruppi

Un utente può stare in più gruppi, e uno di questi è il gruppo principale: è quello che le liste usano per
ordinare le persone. I gruppi vanno bene sia per i clienti ("Cliente A") sia per le squadre di tecnici
("Tecnici 1").

Un gruppo può includerne altri. Se includi "Tecnici 1" in "Cliente A", tutti quelli di Tecnici 1 vedono i
dispositivi del Cliente A. Quando qualcuno entra o esce da Tecnici 1 li ottiene o li perde tutti insieme,
senza toccare i clienti. Si va giù di un solo livello: un gruppo che ne include altri non può essere a sua
volta incluso. Il cliente non vede i dispositivi personali dei tecnici.

Ogni gruppo ha due opzioni:

- "Mostra ai membri i dispositivi personali degli altri membri": un dispositivo personale ha un proprietario ma
  nessun gruppo. Nei gruppi nuovi è spenta. Senza, i membri vedono solo i dispositivi assegnati al gruppo e i
  propri.
- "Può vedere i dispositivi non assegnati": i membri vedono anche i dispositivi senza gruppo e senza
  proprietario.

"Non assegnati" è un gruppo incorporato che compare nelle liste. Contiene i dispositivi nuovi che nessuno ha
ancora preso in carico e gli utenti che non sono in nessun gruppo. Non si può modificare né eliminare, e chi ci
sta dentro non vede quei dispositivi, a meno che uno dei suoi gruppi abbia la seconda opzione. Gli
amministratori vedono sempre tutto.

Dispositivi, utenti e rubriche sono elencati per gruppo, con un filtro in alto. I dispositivi personali e le
rubriche personali hanno una sezione a parte. Solo gli amministratori creano i gruppi, ne cambiano le opzioni e
assegnano utenti e dispositivi.

### Rubriche

Ogni utente ha la sua rubrica personale. Gli amministratori creano quelle condivise e le assegnano a utenti o
gruppi in sola lettura, lettura e scrittura o controllo completo. Se qualcuno ha accesso per più strade vale il
livello più alto, e gli amministratori hanno sempre il controllo completo. Dal pannello gestisci i contatti
(puoi anche importare i dispositivi registrati), le etichette colorate, le password condivise e le
assegnazioni.

### Lingue

Il pannello è disponibile in inglese, italiano, francese e spagnolo. L'amministratore sceglie la lingua
predefinita del sito in Impostazioni. Ogni utente può scegliere la propria, dai link della lingua presenti in
ogni pagina oppure in Il mio account, e l'amministratore può impostarla quando crea l'utente. Le email
(conferma dell'indirizzo, recupero password, password cambiata) partono nella lingua di chi le riceve.
L'installer per Windows usa la lingua predefinita del sito.

Per aggiungere una lingua copia `app/locales/it.json`, traduci i valori, aggiungi il codice a `LANGUAGES` in
`app/i18n.py` e controlla con `python3 scripts/i18n-extract.py`.

### Email e recupero password

Ogni utente ha un indirizzo email e deve confermarlo con il link che riceve. Finché non lo fa, l'account non
si può usare né dal client né dal pannello. Sono esenti il primo amministratore, gli amministratori creati da
shell e gli utenti che esistevano prima della versione 2026.12.2. Quando un utente cambia indirizzo, quello
vecchio resta valido finché il nuovo non viene confermato.

"Hai dimenticato la password?" nella pagina di accesso invia un link monouso, valido 30 minuti, per sceglierne
una nuova. La pagina è protetta da Turnstile e dopo il pannello chiede comunque il codice della verifica in
due passaggi.

La posta può partire in tre modi, da scegliere in Impostazioni:

- dal server SMTP del tuo fornitore, con STARTTLS o SSL e il certificato sempre verificato;
- da un server di posta sulla stessa macchina o nella tua rete locale (Postfix, Exim e simili). Come host usa
  `host.docker.internal`. In questo caso, e solo per indirizzi privati, si può fare a meno della cifratura.
  Il server di posta deve accettare messaggi dalla rete di Docker (per Postfix, aggiungila a `mynetworks`);
- da Gmail, con le API di Google e un token che può solo inviare posta. La configurazione richiede una decina
  di minuti ed è spiegata in [docs/gmail.it.md](docs/gmail.it.md) ([in English](docs/gmail.md)).

### Download pubblico

Chi riceve il codice di 6 cifre mostrato in Installa il client può scaricare RustDesk da `/download`. Dopo il
codice parte da solo il download per il suo sistema (su Windows `install-rustdesk.zip`, con lo script che
installa il client e lo collega al tuo server), e i pulsanti per gli altri sistemi restano sulla pagina per 15
minuti. iPhone e iPad vedono solo i pulsanti. Il codice cambia ogni 10 minuti e dopo ogni download riuscito; se
non c'è ancora niente da scaricare, il codice non viene consumato. La pagina è protetta da Turnstile e dal
blocco degli IP, e si attiva o disattiva dal pannello. Da dove arriva il client (GitHub, il tuo server o uno
ricompilato) si sceglie come spiegato in
[Distribuzione dei client e aggiornamenti](#distribuzione-dei-client-e-aggiornamenti).

### Notifiche

Nella pagina Notifiche gli amministratori decidono chi viene avvisato di cosa, su Telegram o per email. Si
parte con tutto spento.

- **Telegram.** Un solo bot per tutto il pannello: incolli il suo token (non viene più mostrato, si può solo
  sostituire o cancellare) e l'ID di una chat generica. "Invia messaggio di prova" ti dice a parole semplici
  cosa ha risposto Telegram. Ogni gruppo può avere la sua chat; se non ce l'ha, i suoi messaggi vanno alla chat
  generica.
- **Regole generali.** Due tabelle, Notifiche server e Notifiche dispositivi, con una riga per evento e le
  caselle Email, Telegram e Obbligatoria. Obbligatoria vuol dire che i destinatari non possono disattivare
  l'email dal proprio profilo.
- **Regole per gruppo.** Nella pagina di ogni gruppo, ciascuna delle due sezioni può essere spenta, seguire le
  regole generali oppure essere personalizzata. Quelle personalizzate sostituiscono le generali, per quel
  gruppo e per quella sezione.
- **Chi riceve cosa.** Un evento di un dispositivo arriva al gruppo del dispositivo e ai gruppi inclusi in
  esso. Per un dispositivo personale arriva ai gruppi del proprietario che condividono i dispositivi dei
  membri, e per uno che nessuno ha preso in carico, ai gruppi che vedono i dispositivi non assegnati. Gli
  eventi su un utente vanno ai gruppi dell'utente. Gli eventi del server vanno ai gruppi che hanno le
  notifiche del server accese, ognuno secondo le sue regole (quelle generali o le sue personalizzate). Gli
  amministratori ricevono per email ogni evento che le regole generali mandano per email, anche se non sono
  in nessun gruppo. Ogni persona e ogni chat riceve un evento una volta sola.
- **I messaggi Telegram** partono una volta al minuto, uno per chat, con gli eventi raggruppati per tipo e per
  indirizzo IP: i primi 10 indirizzi di ogni tipo e poi "e altri N". Gli accessi falliti sono contati per
  indirizzo, con un elenco separato dei nomi utente provati, e i motivi dell'errore appaiono nella lingua di
  chi legge. Un messaggio troppo lungo viene diviso tra un tipo e l'altro. Se l'invio fallisce si riprova fino
  a 5 volte.
- **Le email** arrivano come riepilogo a un intervallo che scegli tu: 15 minuti, 1 ora (predefinito), 6 ore o
  24 ore. Ogni persona riceve una sola email, nella sua lingua, con un blocco per ogni gruppo da cui arrivano
  gli eventi. Un riepilogo non partito viene ritentato fino a 3 volte. Se email o Telegram smettono di
  funzionare, te lo dice l'altro canale.
- **Profilo.** In Il mio account ogni utente vede le notifiche email che riceve, raggruppate per gruppo di
  provenienza, e può spegnere quelle non obbligatorie, gruppo per gruppo.
- **Tutte le notifiche a un amministratore.** Nella scheda di un amministratore c'è la casella "Invia a questo
  amministratore ogni notifica via email, qualunque cosa dicano i gruppi e il profilo". Quando è accesa, quella
  persona riceve per email ogni evento, qualunque cosa dicano le regole. Il primo amministratore ce l'ha
  accesa fin dall'inizio.
- **Comunicazioni.** Un amministratore scrive oggetto e testo e li manda subito per email, Telegram o
  entrambi, a gruppi scelti oppure a tutti. La comunicazione non aspetta i riepiloghi e ignora le preferenze
  del profilo.

Le notifiche non contengono mai password, token, codici o valori delle impostazioni, e il token del bot non
compare mai in una pagina, in un log o in un messaggio d'errore. Una notifica che fallisce non può rallentare
né rompere la richiesta che l'ha generata, e quello che è in coda sopravvive a un riavvio. Le notifiche
inviate o fallite vengono cancellate dopo 14 giorni.

Una volta al giorno il pannello controlla su GitHub se esiste una versione più recente di RustFox AdminCP. Se
c'è, gli amministratori vedono un banner in ogni pagina e una notifica `admincp.update_available` parte una
sola volta per versione, per email agli amministratori e alla chat Telegram generica. Su un server senza
accesso a Internet metti `UPDATE_CHECK=0` nel `.env`.

### Protezione, indirizzi bloccati e sblocco degli utenti

Il pannello banna da solo un indirizzo. Di base 10 tentativi falliti in 10 minuti danno un ban di 60 minuti, e
il terzo ban nelle 24 ore dura 7 giorni. Le installazioni che aggiornano tengono il limite di prima (20
fallimenti in 15 minuti, se non era stato cambiato) finché un amministratore non lo modifica. Gli
amministratori impostano questi valori nella pagina Protezione (menu Sistema), insieme a cosa conta come
tentativo fallito: password sbagliate nel pannello e dal client, recuperi password e conferme email non
riusciti, codici di download sbagliati, token del client malformati e richieste malformate. Un token del
client sconosciuto ma plausibile (da 16 a 200 lettere, cifre e i pochi simboli che si usano nei token, come uno
dei nostri, quello di un altro server API o un JWT) di base non conta, perché lo mandano anche i client che
hanno perso l'accesso (utente eliminato, backup ripristinato, client spostati da un altro server) e un ufficio
dietro un solo indirizzo finirebbe bannato. Contano come malformati solo i token vuoti, troppo corti,
illeggibili o troppo lunghi. Un captcha non superato non conta mai: altrimenti un disservizio di Cloudflare, o
chiavi impostate per il nome di dominio sbagliato, lascerebbero gli amministratori fuori dal loro stesso
pannello. Resta comunque nello storico degli accessi.

Il ban vale per tutto il sito: pannello, API dei client e pagina di download rispondono 403 a quell'indirizzo,
prima che il pannello faccia altro (una breve pagina, o JSON su `/api/`). Tre tipi di indirizzo non vengono
mai bannati in automatico: il loopback (127.0.0.0/8 e ::1), quelli in whitelist e il reverse proxy stesso, cioè
un indirizzo privato che arriva al pannello senza `X-Real-IP`. L'indirizzo del client arriva da `X-Real-IP`,
quindi il reverse proxy deve impostarlo: vedi [Requisiti del reverse proxy](#requisiti-del-reverse-proxy). Ban,
whitelist e blacklist restano dopo un riavvio.

"Indirizzi bloccati" (menu Sistema, o dalla pagina del registro) elenca i ban attivi con Sblocca, Aggiungi
alla whitelist e Metti in blacklist, un modulo per bannare a mano un indirizzo o una rete, le due liste e gli
ultimi ban finiti. Lo sblocco chiude subito il ban, lo lascia nello storico e fa ripartire da zero il
conteggio di quell'indirizzo. La whitelist vince su tutto. Una voce che si sovrappone a una dell'altra lista
viene rifiutata, e lo stesso vale per un ban su un indirizzo in whitelist. Le reti devono essere almeno /8
(IPv4) o /32 (IPv6), e non puoi bannare o mettere in blacklist gli indirizzi di loopback o una rete che
contiene il tuo indirizzo. Con il log di sicurezza attivo, la pagina mostra anche il comando
`fail2ban-client ... unbanip` per ogni ban.

Metti in whitelist gli indirizzi fissi da cui gestisci il server. Gli indirizzi in whitelist non vengono mai
contati né bannati, quindi il pannello non scrive mai una riga di ban per loro e anche fail2ban li lascia
stare. Aggiungili anche a `ignoreip` nelle jail di fail2ban (vedi [fail2ban](#fail2ban)).

Se resti chiuso fuori lo stesso, esegui questo sul server e riavvia il pannello:

```bash
docker compose exec api python -m app.cli unban <ip|rete|all>
docker compose restart api
```

Chiude i ban attivi e toglie le voci della blacklist che corrispondono all'indirizzo o alla rete (o tutti, con
`all`).

Un utente bloccato mostra nella sua scheda un riquadro con l'ora e il motivo, e gli amministratori possono
sbloccarlo con il pulsante Sblocca (resta valido anche `unlock` da riga di comando). Ognuna di queste azioni
finisce nel registro di audit.

### Requisiti del reverse proxy

Il pannello prende l'indirizzo del client dall'header `X-Real-IP` e se ne fida solo quando la connessione arriva
da un indirizzo privato o di loopback, cioè da dove sta il reverse proxy. Il proxy deve impostare quell'header
con l'indirizzo di chi si è collegato, sostituendo qualsiasi `X-Real-IP` mandato dal client:

- nginx: `proxy_set_header X-Real-IP $remote_addr;`, già presente in
  [deploy/rustfox-admincp-proxy.conf](deploy/rustfox-admincp-proxy.conf);
- Apache: `RequestHeader set X-Real-IP "expr=%{REMOTE_ADDR}"`, già presente in
  [deploy/apache2.conf.example](deploy/apache2.conf.example) (serve `mod_headers`: `a2enmod headers`);
- Caddy: `header_up X-Real-IP {remote_host}` dentro il blocco `reverse_proxy`.

Senza questo la protezione interna non può funzionare: o tutte le richieste sembrano arrivare dal proxy, che
non viene mai contato, o un client può mandare il suo `X-Real-IP` e scegliere quale indirizzo viene contato e
bannato. Il pannello non legge mai `X-Forwarded-For`.

Dietro Cloudflare o un'altra CDN, `$remote_addr` è la CDN, non il visitatore. Con nginx usa il modulo real_ip,
così `$remote_addr` diventa l'indirizzo del visitatore:

```nginx
set_real_ip_from 173.245.48.0/20;   # una riga per ogni rete della CDN
real_ip_header CF-Connecting-IP;
```

Cloudflare pubblica le sue reti su https://www.cloudflare.com/ips/. Non esporre la porta del pannello (21114)
a host della LAN di cui non ti fidi: chi la raggiunge direttamente da un indirizzo privato potrebbe mandare un
`X-Real-IP` inventato.

### Controllo dei dati

Ogni valore inviato al server viene controllato dal server stesso, non solo dal browser: lunghezze, numeri,
scelte, indirizzi, indirizzi email e così via. Un valore non valido riceve un messaggio chiaro e non viene
salvato nulla. Fa eccezione l'API dei client RustDesk: ripulisce il testo (per esempio togliendo i caratteri di
controllo) invece di rifiutarlo, così i dispositivi continuano a riferire anche se un campo contiene qualcosa
di strano.

### Impostazioni

Le possono cambiare solo gli amministratori: server RustDesk, durata di sessioni e accessi dai client, soglie
di blocco, conservazione dell'audit, lingua predefinita, posta in uscita, token di Gmail e chiavi Turnstile.
Le nuove chiavi Turnstile vengono provate prima di essere attivate. Nella sezione della posta, "Test invio
email" ti manda un messaggio con i valori che hai scritto, anche prima di salvarli. I valori impostati nel
pannello prevalgono sul `.env`, e `python -m app.cli reset-settings` torna ai valori del `.env`.

## Configurazione

Vedi [.env.example](.env.example). `PUBLIC_URL` (https) e `ID_SERVER` sono obbligatori: se mancano il
container non parte e nei log trovi il motivo. `PUBLIC_URL`, il database e la chiave del server si cambiano
solo nel `.env`; tutto il resto anche dal pannello.

Due opzioni da conoscere:

- `UPDATE_CHECK` (predefinito `1`): una volta al giorno cerca su GitHub una versione più recente di RustFox
  AdminCP. Con `0` il controllo si spegne.
- `SECURITY_LOG` (predefinito `1`) e `SECURITY_LOG_FILE` (predefinito `/data/logs/security.log`): il log dei ban
  per [fail2ban](#fail2ban). Con `SECURITY_LOG=0`, o con l'interruttore in Impostazioni, si spegne.

Per Cloudflare Turnstile: vai su dash.cloudflare.com → Turnstile → Aggiungi widget, inserisci il tuo dominio,
scegli la modalità "Managed", poi metti Site Key e Secret Key in Impostazioni (o nel `.env`).

## Sicurezza

- L'accesso al pannello usa password Argon2id, Cloudflare Turnstile e TOTP obbligatorio, configurato al primo
  accesso.
- Un utente viene bloccato per 15 minuti dopo 5 tentativi falliti (password o codice 2FA). Pannello e client
  hanno contatori separati, così i tentativi dal client, che non ha captcha, non possono chiudere fuori
  qualcuno dal pannello. Un IP viene bannato dopo 10 fallimenti in 10 minuti (pagina Protezione), e per IPv6
  si conta la /64. Il reverse proxy limita la frequenza di accesso, 2FA e recupero password. Ogni utente può
  avere un solo accesso lasciato a metà alla volta.
- I dispositivi vengono legati al loro UUID al primo contatto. Ogni IP può registrare al massimo 10 nuovi
  dispositivi l'ora e ogni dispositivo può inviare al massimo 300 record di audit l'ora. La pulizia gira ogni
  ora e l'audit viene conservato 365 giorni.
- Il cookie di sessione è `__Host-`, HttpOnly, Secure e SameSite=Strict. Scade dopo 30 minuti di inattività o
  al massimo dopo 12 ore, e il token viene rinnovato dopo il passaggio 2FA.
- Ogni POST controlla un token CSRF di sessione e l'header Origin. La CSP è restrittiva e non ci sono script
  inline.
- I token dei client sono casuali e salvati solo come hash. Scadono dopo 30 giorni senza utilizzo e vengono
  revocati quando cambia la password dell'utente o l'utente viene disattivato.
- Le password provvisorie (primo avvio, reset da shell, scelte da un amministratore) vanno cambiate al
  successivo accesso al pannello.
- I link nelle email contengono codici casuali a 256 bit, salvati solo come hash, monouso e a scadenza. Il
  codice sta dopo il `#` nel link, quindi non arriva mai nei log del server né nell'header Referer. Il recupero
  password non rivela mai quali indirizzi esistono, ha limiti per utente e per IP, e alla fine chiude tutti gli
  accessi dai client e le sessioni.
- Le risposte hanno gli header HSTS, CSP, X-Frame-Options e COOP. Le query SQL sono sempre parametrizzate
  (SQLAlchemy), l'HTML è sempre con escape e le email sono solo testo con intestazioni validate.
- L'SMTP in chiaro viene rifiutato se il server di posta non risolve su un indirizzo privato o di loopback. Il
  token di Gmail viene salvato con permessi 600 e non viene più mostrato.
- Il container gira con un utente non root, filesystem in sola lettura, nessuna capability e limiti di memoria
  e processi.
- Ogni ban fatto dalla protezione interna viene scritto, con l'indirizzo reale del client, in un log che
  [fail2ban](#fail2ban) può leggere. Gli amministratori possono sbloccare utenti e indirizzi dal
  pannello.

Un limite viene da RustDesk OSS stesso: i client inviano heartbeat, informazioni di sistema e record di audit
senza autenticazione, perché il protocollo funziona così. I dispositivi vengono legati al loro UUID al primo
contatto e i record di audit di dispositivi sconosciuti vengono scartati. Il server API non può impedire a chi
conosce la chiave del server di usare hbbs/hbbr.

## fail2ban

La protezione interna del pannello copre solo ciò che passa dal pannello. Per tenere un indirizzo bannato
lontano dalle altre porte dell'host, comprese hbbs e hbbr di RustDesk, fail2ban ripete ogni ban sul firewall.
Il pannello decide chi viene bannato e scrive una riga per ogni ban automatico in `/data/logs/security.log`:

```
2026-12-13T10:00:00Z rustfox-admincp ban level=short ip=1.2.3.4 minutes=60 reason=admin,client
```

`level` è `short` per un ban normale e `long` per un recidivo; `minutes` è la durata e `reason` elenca cosa è
stato contato. I singoli tentativi falliti non hanno una riga, e nemmeno i ban fatti a mano o la blacklist:
restano nel pannello. L'indirizzo è quello reale, visto attraverso il proxy fidato (per IPv6 è il singolo
indirizzo che ha fatto scattare il ban, anche se il pannello banna tutta la /64). Il file non contiene nomi
utente, password, token né contenuto delle richieste. Ruota da solo (5 MB, 3 file) ed è attivo di default: se
non lo vuoi, metti `SECURITY_LOG=0` nel `.env` o spegnilo in Impostazioni.

L'ora è in UTC e finisce con `Z`. I filtri la leggono come UTC (`%z` in `datepattern`), quindi funzionano con
qualsiasi fuso orario dell'host.

In [deploy/fail2ban/](deploy/fail2ban) trovi due filtri e un file con due jail:

- `rustfox-admincp` legge le righe `level=short` (ban di 1 ora);
- `rustfox-admincp-long` legge le righe `level=long` (ban di 1 settimana).

Entrambe hanno `maxretry = 1`: una riga, un ban. Ogni jail ha due azioni. Quella su `INPUT` protegge ciò che
serve l'host stesso, come il reverse proxy sulle porte 80 e 443. Quella su `DOCKER-USER` protegge le porte
pubblicate da Docker, come hbbs e hbbr (21115-21119), perché quel traffico passa da `FORWARD` e non arriva mai
a `INPUT`. Le azioni hanno `protocol=all`, così bloccano anche UDP (hbbs usa la porta UDP 21116); senza,
`iptables-allports` bloccherebbe solo TCP. Se hbbs e hbbr non girano in Docker, cancella la riga `DOCKER-USER`
di ogni jail. Tieni `iptables-allports` anche sui server che usano nftables: Docker scrive le sue regole
attraverso iptables (iptables-nft), quindi queste azioni funzionano anche lì. Non passare a `nftables-allports`:
agisce solo sul traffico in entrata verso l'host, e le porte che Docker pubblica per hbbs e hbbr resterebbero
aperte.

Per installarle sull'host:

```bash
cp deploy/fail2ban/filter.d/rustfox-admincp.conf deploy/fail2ban/filter.d/rustfox-admincp-long.conf /etc/fail2ban/filter.d/
cp deploy/fail2ban/jail.d/rustfox-admincp.conf /etc/fail2ban/jail.d/
```

Apri `/etc/fail2ban/jail.d/rustfox-admincp.conf` e controlla che `logpath` punti alla cartella dell'host che
contiene `/data/logs` del container, di norma `/opt/rustfox-admincp/data/logs/security.log`. Nello stesso
file togli il commento alle due righe `ignoreip` e sostituisci `203.0.113.10` con i tuoi indirizzi fissi di
amministrazione.

Il pannello crea `security.log` quando parte. Il file deve esistere prima che fail2ban carichi le jail: se
manca quando fail2ban parte, fail2ban non parte affatto, quindi si fermano anche tutte le altre jail, sshd
compresa. Se il pannello non è mai stato avviato, crea tu il file:

```bash
mkdir -p /opt/rustfox-admincp/data/logs
touch /opt/rustfox-admincp/data/logs/security.log
chown -R 10001:10001 /opt/rustfox-admincp/data/logs
```

Poi verifica la configurazione e ricarica:

```bash
fail2ban-client -d 2>&1 >/dev/null | grep -E "ERROR|WARNING"
systemctl reload fail2ban
```

Il primo comando legge tutta la configurazione senza toccare il fail2ban in esecuzione e mostra solo quello
di cui si lamenta. Se non stampa niente, puoi ricaricare. Non fidarti del suo codice di uscita, che è 0 anche
quando una jail ha errori. Un file di log mancante lì è solo un avviso, ma blocca fail2ban quando parte
davvero. Se il reload non carica le nuove jail, usa `systemctl restart fail2ban`.

Tieni `bantime` uguale alle durate del pannello (`1h` e `1w` di base; sono "Durata del ban (minuti)" e
"Durata del ban lungo (giorni)" nella pagina Protezione). Se sono diverse, host e pannello non sono d'accordo
su quando finisce un ban. Per lo stesso motivo, quando sblocchi un indirizzo nel pannello toglilo anche da
fail2ban, in entrambe le jail:

```bash
fail2ban-client set rustfox-admincp unbanip 1.2.3.4
fail2ban-client set rustfox-admincp-long unbanip 1.2.3.4
```

Quando l'indirizzo del client non è noto il pannello scrive `ip=-`, che i filtri ignorano, quindi non si può
bannare qualcuno per errore.

Se resti comunque chiuso fuori dal server, ricorda che il ban di fail2ban copre anche SSH: ti serve la console
del provider o un altro accesso che non passi dall'indirizzo bannato. Da lì `fail2ban-client unban 1.2.3.4`
toglie l'indirizzo da tutte le jail, e `docker compose exec api python -m app.cli unban 1.2.3.4` seguito da
`docker compose restart api` fa lo stesso nel pannello.

## I client con account e la chiave del server

### Cosa succede

Tutto funziona finché qualcuno non entra con il suo account nel client RustDesk. Da quel momento ogni
connessione da quel client fallisce dopo qualche secondo con:

```
Failed to secure tcp: deadline has elapsed
```

Se esci dall'account nel client le connessioni tornano subito a funzionare, ed è per questo che viene
spontaneo dare la colpa all'account o a RustFox AdminCP. Uscendo non perdi niente: le rubriche restano sul
server e ricompaiono al prossimo accesso. Solo che finché sei fuori non puoi usarle.

### Perché succede

Il client sceglie come parlare con hbbs in base a due cose: se conosce la chiave del server (il campo `Key`
nelle impostazioni di rete, o la parte `key=` della stringa di configurazione) e se è collegato a un account.
Quando sono vere tutte e due, il client apre la connessione TCP verso hbbs sulla porta 21116 e aspetta che sia
hbbs ad avviare una sessione cifrata: hbbs dovrebbe mandargli una chiave pubblica temporanea firmata con la
chiave privata del server (`id_ed25519`), così il client può verificare di parlare con il server giusto prima
di inviare qualsiasi cosa.

RustDesk Server Pro, l'edizione a pagamento, quel messaggio lo manda. hbbs open source non l'ha mai avuto:
aspetta che sia il client a parlare per primo. Ognuno dei due aspetta l'altro finché il client non va in
timeout, e la connessione fallisce. Un client senza account, o senza chiave, non chiede la sessione cifrata e
funziona come sempre.

RustFox AdminCP non può risolverlo dalla sua parte. Il pannello gestisce solo l'API (account, rubriche,
registri), mentre il passaggio che fallisce avviene fra il client e hbbs.

Anche togliere la chiave dai client farebbe sparire l'errore, ma a quel punto i client non controllerebbero
più di parlare con il tuo server. Meglio di no.

### Come si risolve

Hai due strade.

1. **RustDesk Server Pro.** L'hbbs dell'edizione a pagamento fa questo passaggio di serie. Tieni presente che
   Server Pro ha già una sua console web e un suo server API, quindi se scegli questa strada di solito usi
   quelli al posto di RustFox AdminCP.
2. **hbbs con patch di questo repository** (gratis). La cartella [hbbs/](hbbs/README.it.md) costruisce hbbs
   dai sorgenti ufficiali di RustDesk con una piccola patch che aggiunge il passaggio mancante. Appena un
   client si collega in TCP, hbbs gli manda la chiave temporanea firmata. Il client che vuole la cifratura
   risponde e il resto della connessione viaggia cifrato; quello che non la vuole ignora il messaggio e va
   avanti come prima. È lo scambio di chiavi originale di RustDesk, quello che tutti i client conoscono già.

   In breve:

   ```bash
   hbbs/build.sh
   ```

   costruisce l'immagine `rustfox-hbbs` (dentro Docker, sul server non serve Rust). Poi, nel file compose
   del tuo server RustDesk, cambia solo l'immagine di hbbs in `rustfox-hbbs:latest` e riavvialo con
   `docker compose up -d rustdesk-hbbs`. hbbr resta l'immagine ufficiale. Chiavi, ID e database dei peer
   restano dove sono, e sui client non cambia niente. Per controllare che funzioni:

   ```bash
   python3 hbbs/test_kx.py tuo.dominio:21116 "$(cat /percorso/id_ed25519.pub)"
   ```

   La patch va riapplicata a ogni nuova versione di hbbs. `hbbs/build.sh --check` ti dice quando ne esce una
   e se la patch si applica ancora, quindi puoi lanciarlo da cron. Tutti i dettagli sono in
   [hbbs/README.it.md](hbbs/README.it.md).

## Distribuzione dei client e aggiornamenti

In Installa il client, nel pannello, scegli come le persone ricevono RustDesk. La scelta vale per la pagina
pubblica `/download` (che dopo il codice di 6 cifre propone il file giusto per il sistema del visitatore) e per
l'archivio che scarichi dal pannello:

1. **Client ufficiale da GitHub** (predefinito). Lo script scarica da GitHub l'ultima versione firmata.
2. **Client ufficiale ospitato sul pannello.** Lo script prende il file dal tuo server invece che da GitHub, e
   ne controlla hash e firma prima di installarlo. Per averlo usa "Scarica l'ultima versione da GitHub" nella
   tabella delle versioni: i file vengono verificati con la firma e i checksum di RustDesk, e non si pubblica
   nulla finché non lo fai tu.
3. **Client ricompilato.** Le persone scaricano il client che hai compilato con
   [rdgen](https://github.com/bryangerlach/rdgen). I file per Windows arrivano in uno zip, gli altri sistemi
   così come sono. Se l'.exe non è firmato, SmartScreen avvisa chi lo scarica a mano.

Una modalità si può attivare solo quando c'è qualcosa di pubblicato per lei.

### Caricamento e versioni

"Carica un client" vuole il file, se è ufficiale o ricompilato, la versione, e sistema, architettura e formato
(dedotti dal nome del file, quindi controllali). I client ricompilati hanno bisogno di un numero di build
(`1.5.5+001`) che deve essere identico a quello scritto in rdgen come `app_version`. Quelli ufficiali sono del
tipo `1.5.5`. La tabella delle versioni mostra cosa è stato caricato per ogni versione e sistema. Pubblica una
versione per renderla quella corrente, e ripubblica una più vecchia per tornare indietro. La versione
ricompilata pubblicata non si può eliminare finché non ne pubblichi un'altra, perché è quella che i client
ricompilati ricevono quando cercano aggiornamenti. Quella ufficiale pubblicata invece si può eliminare, tranne
quando la usa la modalità "ospitato su questo pannello". Un file già caricato per una versione non si può
caricare due volte.

Il limite di caricamento è 1 GiB. Per cambiarlo imposta `CLIENT_UPLOAD_MAX_MB` e alza anche il limite del reverse
proxy (vedi gli esempi qui sotto). Con le impostazioni predefinite di nginx otterresti "413 Request Entity Too
Large".

### Server di aggiornamento per i client ricompilati

I client costruiti con rdgen possono cercare gli aggiornamenti sul tuo server invece che su GitHub. In
Server di aggiornamento il pannello mostra cosa inserire in rdgen:

| In rdgen | Valore |
| --- | --- |
| Custom URL for downloading updates | il link di aggiornamento (`https://<tuo-dominio>/updates/<token>`) |
| `update_public_key` | la chiave pubblica di aggiornamento mostrata nel pannello |
| `app_version` | la prossima versione suggerita dal pannello (`X.Y.Z+NNN`) |
| Server ID, relay, API, chiave | i valori mostrati nel pannello |

Gli aggiornamenti sono firmati con una chiave che il pannello crea al primo utilizzo (`UPDATE_KEY_FILE`,
`/data/update-signing.key`). La chiave privata non esce mai dal server. Un client installa solo gli
aggiornamenti firmati con la chiave pubblica con cui è stato costruito.

> [!WARNING]
> Chiunque conosca il link di aggiornamento può scaricare i file che ci sono sotto. Non inserire una password
> permanente nei client. "Crea un nuovo link di aggiornamento" e "Crea una nuova chiave di aggiornamento"
> escludono i client già costruiti, che andrebbero ricompilati e distribuiti di nuovo.

### Dietro nginx o Apache

Di norma i file li invia il pannello, e serve solo il limite di caricamento. Queste impostazioni vanno nel proxy
e gli esempi le contengono:

- `/updates/` ha una zona di rate limit tutta sua (`rfadmin_updates`, con un burst più ampio), perché molti computer
  dietro lo stesso indirizzo NAT controllano gli aggiornamenti più o meno insieme;
- limite di 1 GiB e timeout lungo su `/admin/client/upload`, con il buffering della richiesta spento in nginx;
- timeout lungo (600 s) su `/admin/client/official/fetch`, che scarica circa 150 MB mentre aspetti;
- `/updates/`, `/download/file/`, `/clients/official/` e `/clients/probe/` passano come tutto il resto.

Per far inviare i file grandi al web server invece che al pannello, togli il commento alla location interna in
[deploy/nginx.conf.example](deploy/nginx.conf.example) (`/rustfox-clients-internal/`), oppure al blocco
`XSendFile` in [deploy/apache2.conf.example](deploy/apache2.conf.example) (serve `mod_xsendfile`), poi sceglila
in Consegna dei file e premi "Prova". Il pannello la attiva solo se la prova riesce, e non può accorgersi se più
avanti il proxy smette di farlo: ripeti la prova dopo ogni modifica al proxy. L'esempio per Apache non è stato
provato su tutte le configurazioni: X-Sendfile dietro `mod_proxy` dipende dal tuo Apache, quindi fidati del
pulsante di prova, e se fallisce resta su "Il pannello".

Il web server deve anche poter leggere i file. La cartella `data` appartiene all'utente del container ed è chiusa
a tutti gli altri (permessi 700), quindi nginx (`www-data`) riceve un 404 e la prova fallisce. Lascia passare il
gruppo del web server, senza permettergli di elencare la cartella:

```bash
chgrp www-data /opt/rustfox-admincp/data && chmod 710 /opt/rustfox-admincp/data
```

I file in `data/clients` sono già leggibili; la chiave di firma degli aggiornamenti resta con permessi 600 e la
location interna non è raggiungibile da fuori. Con Apache il gruppo di solito è sempre `www-data`.

Impostazioni del `.env`: `CLIENTS_DIR` (dove stanno i file caricati, `/data/clients`), `UPDATE_KEY_FILE` e
`CLIENT_UPLOAD_MAX_MB`.

## Comandi

```bash
docker compose up -d --build                                       # avvio / aggiornamento
docker compose logs -f                                             # log
docker compose exec api python -m app.cli create-admin NOME        # nuovo amministratore
docker compose exec api python -m app.cli reset-password NOME
docker compose exec api python -m app.cli reset-2fa NOME           # se perdi il telefono
docker compose exec api python -m app.cli unlock NOME
docker compose exec api python -m app.cli reset-settings           # torna ai valori del .env
docker compose exec api python -m app.cli unban 203.0.113.7       # o una rete, o all; poi riavvia il pannello
docker build --target test -t rustfox-admincp:test . && docker run --rm rustfox-admincp:test python -m pytest -q -c tests/pytest.ini tests
```

Fai il backup della cartella `data/`: contiene tutto (il database SQLite, il token di Gmail se lo usi,
`update-signing.key` e la cartella `clients/` con gli installer caricati). Se perdi la chiave di aggiornamento,
tutti i client ricompilati vanno ricompilati e distribuiti di nuovo. Come il `.env`, non va mai pubblicata.

## Versioni e aggiornamenti

Le versioni seguono lo schema `AAAA.M.N`: anno, mese e numero della release in quel mese (`2026.12.1`,
`2026.12.2`, poi `2027.1.1`). Sono elencate in [CHANGELOG.md](CHANGELOG.md). La versione in uso compare nei
log all'avvio e, per gli amministratori, in fondo alle pagine del pannello.

Per aggiornare un'installazione: `git pull && docker compose up -d --build`. Il database si aggiorna da
solo: gli utenti esistenti tengono il loro gruppo come gruppo principale, i gruppi esistenti hanno acceso
"Mostra ai membri i dispositivi personali degli altri membri" e il primo amministratore riceve tutte le
notifiche per email. Le altre regole di notifica restano spente finché non le imposti.

Una cosa però cambia in ciò che le persone vedono. Prima i membri di un gruppo vedevano tutti i dispositivi
degli altri membri. Ora quell'opzione mostra i dispositivi personali dei membri, cioè quelli senza gruppo. Un
dispositivo che appartiene a un membro ma è assegnato a un altro gruppo si vede attraverso quel gruppo: se a
qualcuno serve, aggiungilo a quel gruppo.

Per preparare una nuova release: `scripts/bump-version.sh "descrizione"`.

## Aggiornamenti del client

Il client RustDesk cerca gli aggiornamenti solo su `api.rustdesk.com` e li scarica, firmati, da GitHub. Non
si può configurare (vedi §14 delle [note sul protocollo](docs/rustdesk-api-protocol.md)). Per questo
l'installer usa il client ufficiale firmato e applica la configurazione dopo: gli aggiornamenti restano
automatici e firmati.

I client che ricompili con rdgen sono diversi: possono cercare gli aggiornamenti su questo pannello. Vedi
[Distribuzione dei client e aggiornamenti](#distribuzione-dei-client-e-aggiornamenti).

## Licenza

RustFox AdminCP è software libero, distribuito con licenza
[GNU General Public License v3.0](LICENSE).
