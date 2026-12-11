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
- Un nome di dominio con certificato HTTPS e un reverse proxy davanti al pannello. Esempi per nginx e Apache sono in
  [deploy/nginx.conf.example](deploy/nginx.conf.example) e [deploy/apache2.conf.example](deploy/apache2.conf.example).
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
momento viene chiesta anche nel client) e vede solo ciò che lo riguarda: i suoi dispositivi, quelli del suo
gruppo e quelli assegnati al gruppo, di cui può cambiare alias e nota e chiudere le connessioni. Vede anche
connessioni e trasferimenti da e verso quei dispositivi, i loro allarmi, le proprie azioni e i propri
tentativi di accesso, i propri accessi dai client (che può revocare), la sua rubrica e quelle condivise con
lui, nei limiti del permesso ricevuto.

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

### Impostazioni

Le possono cambiare solo gli amministratori: server RustDesk, durata di sessioni e accessi dai client, soglie
di blocco, conservazione dell'audit, lingua predefinita, posta in uscita, token di Gmail e chiavi Turnstile.
Le nuove chiavi Turnstile vengono provate prima di essere attivate. Nella sezione della posta, "Test invio
email" ti manda un messaggio con i valori che hai scritto, anche prima di salvarli. I valori impostati nel pannello prevalgono
sul `.env`, e `python -m app.cli reset-settings` torna ai valori del `.env`.

## Configurazione

Vedi [.env.example](.env.example). `PUBLIC_URL` (https) e `ID_SERVER` sono obbligatori: se mancano il
container non parte e nei log trovi il motivo. `PUBLIC_URL`, il database e la chiave del server si cambiano
solo nel `.env`; tutto il resto anche dal pannello.

Per Cloudflare Turnstile: vai su dash.cloudflare.com → Turnstile → Aggiungi widget, inserisci il tuo dominio,
scegli la modalità "Managed", poi metti Site Key e Secret Key in Impostazioni (o nel `.env`).

## Sicurezza

- L'accesso al pannello usa password Argon2id, Cloudflare Turnstile e TOTP obbligatorio, configurato al primo
  accesso.
- Un utente viene bloccato per 15 minuti dopo 5 tentativi falliti (password o codice 2FA). Pannello e client
  hanno contatori separati, così i tentativi dal client, che non ha captcha, non possono chiudere fuori
  qualcuno dal pannello. Un IP viene bloccato dopo 20 fallimenti in 15 minuti, e per IPv6 si conta la /64. Il
  reverse proxy limita la frequenza di accesso, 2FA e recupero password. Ogni utente può avere un solo accesso
  lasciato a metà alla volta.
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

Un limite viene da RustDesk OSS stesso: i client inviano heartbeat, informazioni di sistema e record di audit
senza autenticazione, perché il protocollo funziona così. I dispositivi vengono legati al loro UUID al primo
contatto e i record di audit di dispositivi sconosciuti vengono scartati. Il server API non può impedire a chi
conosce la chiave del server di usare hbbs/hbbr.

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
docker build --target test -t rustfox-admincp:test . && docker run --rm rustfox-admincp:test python -m pytest -q -c tests/pytest.ini tests
```

Fai il backup della cartella `data/`: contiene tutto (il database SQLite, il token di Gmail se lo usi,
`update-signing.key` e la cartella `clients/` con gli installer caricati). Se perdi la chiave di aggiornamento,
tutti i client ricompilati vanno ricompilati e distribuiti di nuovo. Come il `.env`, non va mai pubblicata.

## Versioni e aggiornamenti

Le versioni seguono lo schema `AAAA.M.N`: anno, mese e numero della release in quel mese (`2026.12.1`,
`2026.12.2`, poi `2027.1.1`). Sono elencate in [CHANGELOG.md](CHANGELOG.md). La versione in uso compare nei
log all'avvio e, per gli amministratori, in fondo alle pagine del pannello.

Per aggiornare un'installazione: `git pull && docker compose up -d --build`. Il database si aggiorna da solo.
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
