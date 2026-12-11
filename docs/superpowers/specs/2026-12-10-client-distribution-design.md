# Distribuzione dei client e server di aggiornamento

Data: 2026-12-10. Stato: bozza da approvare.

## Perché

Oggi l'AdminCP distribuisce un solo tipo di client. Lo zip `install-rustdesk.zip` contiene un `.cmd`, che scarica da GitHub il client ufficiale per Windows, ne controlla la firma Authenticode e inserisce la configurazione del server. Questo non basta in due casi:

- **Reti chiuse.** I PC raggiungono il server dell'AdminCP ma non Internet, quindi non possono scaricare da GitHub.
- **Client ricompilati.** Chi compila un client personalizzato (con rdgen o in altro modo) vuole distribuirlo dal proprio server e farlo aggiornare da lì.

Abbiamo scartato di compilare o firmare i client dentro l'AdminCP, sia tramite GitHub Actions sia in locale. La compilazione richiede risorse e piattaforme che il server non ha, e la firma ha costi e rischi che non vogliamo prenderci. La soluzione scelta è una "rdgen a mano": chi vuole si compila gli eseguibili dove preferisce e li carica nel pannello. Come li ha compilati e firmati è sua responsabilità. L'AdminCP li distribuisce, fa da server di aggiornamento e spiega cosa inserire in rdgen.

## Obiettivi

- Una nuova pagina admin, "Client", con tre modalità di distribuzione:
  1. **Client ufficiale**: come oggi, il `.cmd` scarica da GitHub.
  2. **Client ufficiale ospitato sul pannello**: il `.cmd` scarica il file ufficiale dall'AdminCP, senza contattare GitHub.
  3. **Client ricompilato**: si scarica dall'AdminCP l'eseguibile caricato, senza script, perché la configurazione è già dentro.
- Caricamento manuale dei file per Windows, macOS, Linux e Android, con una tabella di tutte le versioni.
- Un server di aggiornamento compatibile con i client compilati con la patch `allow_custom_update.py` di rdgen.
- Una pagina pubblica `/download` che riconosce il sistema operativo e fa partire il file giusto, con pulsanti per gli altri sistemi.
- Consegna dei file anche tramite nginx (`X-Accel-Redirect`) o Apache (`X-Sendfile`), facoltativa e con un test.
- Esempi di configurazione per nginx e Apache 2.

## Non obiettivi

- Compilare, ricompilare o firmare client.
- Integrare rdgen o lanciare GitHub Actions.
- Aggiornare i client ufficiali: hanno l'indirizzo di aggiornamento di RustDesk scritto nel codice e continuano a usare quello.
- Il pannello notifiche (Telegram e mail): è un progetto separato, con un suo documento. Qui definiamo solo gli eventi che potrà ricevere.

## Cosa non deve succedere

- Che un PC installi un file diverso da quello caricato o verificato dall'admin.
- Che la chiave privata degli aggiornamenti esca dal server o compaia nel pannello.
- Che dall'esterno si raggiungano file fuori da `data/clients/`, a partire dal database.
- Che un upload grande faccia finire la memoria del container.
- Che `/download` o gli aggiornamenti restino senza file perché è stata cancellata la versione pubblicata.

## Vincoli

- **Container:** `read_only`, `mem_limit: 256m`, `/tmp` in tmpfs (quindi in RAM). Gli upload non possono passare da `/tmp`: vanno scritti in streaming su `/data` (vedi sotto). Si scrive solo in `/data`, montato da `./data` sull'host.
- **nginx di esempio:** oggi `client_max_body_size 2m` per tutto il sito.
- **Admin:** solo il livello Administrator (`require_admin`), come le impostazioni.
- **Lingue:** ogni testo nuovo va in inglese (sorgente) e nelle traduzioni `it`, `es`, `fr`, e deve leggersi in modo naturale.
- **Versione:** ogni rilascio aumenta la versione con `scripts/bump-version.sh` e aggiorna CHANGELOG, README e README.it.
- **Nessuna libreria per ed25519** è presente oggi: si aggiunge `cryptography`, fissata a una versione.
- **Contratto RustDesk e patch rdgen:** vedi sotto. Il formato l'ho verificato il 2026-12-10 sulla release ufficiale 1.5.5 (firma controllata in Python) e sulla patch rdgen al commit `fac6dfd93ff475b79592d67e56d93050a5ce4818`. Il contratto non è un'API stabile: cambia se cambiano RustDesk o la patch.

## Strade considerate

- **A. Tutto nell'AdminCP (scelta come base).** I file stanno in `/data/clients/`, i metadati nel database. FastAPI firma i metadati e serve i file a blocchi. Un solo container, funziona per chiunque installi il progetto. Il limite: i trasferimenti grandi passano da Python.
- **B. Il pannello autorizza, il proxy consegna (scelta come opzione).** Il pannello controlla i permessi, poi risponde con `X-Accel-Redirect` (nginx) o `X-Sendfile` (Apache con `mod_xsendfile`) e il file lo manda il proxy. È più efficiente, ma richiede che il proxy legga la cartella dei file e sia configurato bene. Si attiva da un'impostazione, solo dopo che un test è riuscito.
- **C. File nelle release GitHub dell'utente (scartata).** È incompatibile con la modalità 2, che serve proprio dove GitHub non è raggiungibile.

Decisione dell'utente: A di base, B come opzione già nel primo rilascio, con il pulsante "Prova" ed esempi per nginx e Apache 2.

## Il protocollo di aggiornamento

Base URL (il `downloadLink` di rdgen): `<PUBLIC_URL>/updates/<token>`. Il token è casuale (almeno 32 byte, URL-safe), generato dal pannello e rigenerabile. Deve essere HTTPS e senza porta esplicita: il client RustDesk rifiuta gli URL con la porta. Va verificato che la patch rdgen mantenga quel controllo, e in ogni caso il pannello deve rifiutare un `PUBLIC_URL` con porta per questa funzione.

Il server di aggiornamento riguarda **solo i client ricompilati**: offre sempre la release ricompilata pubblicata, **qualunque sia la modalità scelta** per `/download` (mia scelta). Così chi passa dalla modalità 3 alla 1 o alla 2 non lascia senza aggiornamenti i client ricompilati già installati. Se non c'è una release ricompilata pubblicata, il server risponde "nessun aggiornamento".

Endpoint, tutti pubblici, protetti solo dal token nell'URL:

1. `POST <base>/api/version/latest`. Il corpo JSON contiene `os`, `os_version`, `arch`, `device_id` (array di byte) e `typ` (`"rustdesk-client"`). Risposta: `{"url": "<base>/rustdesk/rustdesk/releases/tag/<release_id>"}` per la versione pubblicata. Se non ci sono versioni pubblicate in modalità 3, si risponde in modo che il client non trovi aggiornamenti: da verificare quale risposta il client tratti come "nessun aggiornamento" senza errori.
2. `GET <base>/rustdesk/rustdesk/releases/tag/<release_id>`: una pagina HTML semplice con i link ai file della release. È quella che aprono Linux e Android, dove non c'è l'aggiornamento automatico.
3. `GET <base>/rustdesk/rustdesk/releases/download/<release_id>/rustdesk-update.json`: i metadati.
4. `GET <base>/rustdesk/rustdesk/releases/download/<release_id>/rustdesk-update.json.sig`: la firma.
5. `GET <base>/rustdesk/rustdesk/releases/download/<release_id>/<file_name>`: i file.

**`release_id`:** `"v" + <versione> + "+" + <build a 3 cifre>`, per esempio `v1.5.5+001`. Sono separati per tipo: i file ufficiali non passano da qui (vedi modalità 2). È il formato che la patch rdgen fa accettare al client e che le permette di confrontare le build della stessa versione (`1.5.5+002` > `1.5.5+001`).

**Metadati** (stessa struttura dell'ufficiale):

```json
{
  "schema_version": 1,
  "app": "rustdesk",
  "package_id": "rustdesk",
  "version": "<versione come la vede il client>",
  "release_id": "v1.5.5+001",
  "published_at": "2026-12-10T21:00:00+00:00",
  "signature_key_id": "custom-update",
  "artifacts": [
    {"platform": "windows", "arch": "x86_64", "format": "exe",
     "url": "<base>/rustdesk/rustdesk/releases/download/v1.5.5+001/<file_name>",
     "file_name": "<file_name>", "size": 12345, "sha256": "<hex>"}
  ]
}
```

- `platform`: `windows`, `macos`, `linux`, `android`.
- `arch`: `x86_64`, `aarch64` o `x86`.
- `format`: `exe`, `msi`, `dmg` e così via.
- L'`url` di ogni file deve iniziare esattamente con `<base>/rustdesk/rustdesk/releases/download/<release_id>/`: il client controlla questo prefisso.
- Il client verifica che `version` e `release_id` corrispondano a quelli attesi. **Da verificare nel codice patchato:** quale valore deve avere `version` con una build (`1.5.5` oppure `1.5.5+001`).

**Firma** (`.sig`):

```json
{"schema_version": 1, "algorithm": "ed25519", "key_id": "custom-update", "signature": "<base64>"}
```

La firma ed25519 si calcola su `b"RustDesk update metadata v1\n" + <byte esatti del file rustdesk-update.json>`. Il JSON va quindi generato una volta, salvato e servito sempre identico, senza riserializzarlo a ogni richiesta. `key_id` vale `custom-update`, il valore che la patch rdgen assegna alla chiave che aggiunge.

**Chiave:** è una coppia ed25519 generata dal pannello alla prima necessità. La privata sta in `/data` con permessi 0600 e non si mostra né si scarica mai. La pubblica si mostra in base64 (32 byte grezzi), il formato che accetta `--ed25519-public-key` della patch.

**Aggiornamento automatico:** c'è solo su Windows (exe/msi) e macOS (dmg). Su Linux e Android il client apre la pagina del punto 2.

## Le tre modalità

Si sceglie una modalità nella pagina Client, e vale sia per `/download` sia per lo zip scaricabile da `/admin/client`.

**1. Client ufficiale (predefinita, comportamento attuale)**
- Windows: lo zip con il `.cmd` di oggi.
- Altri sistemi: un link al file ufficiale su GitHub e la stringa di configurazione, con le istruzioni per importarla (Impostazioni → Rete → Importa). La stringa contiene host e chiave pubblica, che non sono segreti.

**2. Client ufficiale ospitato sul pannello**
- Il `.cmd` non contatta GitHub, nemmeno l'API. L'URL e l'hash SHA-256 del file sono scritti nello script al momento della generazione. Lo script verifica l'hash e la firma Authenticode prima di installare. **Da provare:** se, su un PC senza Internet, `Get-AuthenticodeSignature` risponde comunque `Valid` anche senza poter controllare le revoche. Se non lo fa, decidere come trattare quel caso; l'hash resta comunque obbligatorio.
- Il file lo scarica il `.cmd` con l'URL scritto nello script, quindi quell'URL deve restare valido anche ore o giorni dopo il download dello zip. I file ufficiali stanno su un percorso proprio, senza token perché non sono segreti: `<PUBLIC_URL>/clients/official/<versione>/<file_name>` (mia scelta). Così ufficiali e ricompilati non si confondono mai, e rigenerare il token degli aggiornamenti non rompe gli script già distribuiti.
- Quel percorso serve **tutte** le versioni ufficiali salvate, non solo quella pubblicata: pubblicarne una nuova non rompe gli zip già consegnati. Eliminare una versione ufficiale invece li rompe, e la conferma di eliminazione lo dice.
- Altri sistemi: il file ufficiale servito dal pannello, più la stringa di configurazione e le istruzioni.
- **Come arriva il file sul pannello:**
  - Caricamento a mano, sempre possibile.
  - Pulsante "Scarica l'ultima versione da GitHub". Il pannello scarica `rustdesk-update.json` e `.sig` della release ufficiale e verifica la firma con la chiave pubblica di RustDesk: `key_id` `2026-ed25519-main`, presa da `src/update_metadata.rs` del repo ufficiale e scritta nel codice del pannello. Scarica solo i file elencati, controlla dimensione e SHA-256 e solo allora li salva. Se la firma o un hash non corrispondono, non salva niente e lo segnala.
  - Una volta al giorno il pannello controlla se su GitHub c'è una versione più nuova di quella pubblicata e, se c'è, mostra un avviso nella pagina. Non scarica e non pubblica da solo.

**3. Client ricompilato**
- `/download` consegna il file caricato per il sistema richiesto. Per Windows (exe/msi) il file è dentro uno zip, come richiesto. Per gli altri sistemi lo consegno così com'è, perché uno zip per un `.apk` o un `.dmg` complica le cose all'utente (mia scelta).
- Accanto alla scelta della modalità 3 la pagina avvisa: chi scarica a mano un `.exe` non firmato vede l'avviso SmartScreen, e la firma è responsabilità di chi carica i file.

## Pagina pubblica `/download`

- **Il form resta quello di oggi:** codice OTP più Turnstile, con gli stessi limiti e lo stesso blocco degli IP.
- **Codice corretto:** il codice viene consumato, come oggi. Il pannello crea un permesso di download valido 15 minuti (mia scelta), salvato lato server e legato a un token casuale.
- **Download e pulsanti:** la risposta è una pagina che:
  - fa partire subito il download per il sistema riconosciuto dallo User-Agent;
  - mostra i pulsanti per tutti i file disponibili nella modalità attiva (solo quelli esistenti);
  - dice per quanto tempo i link restano validi.
- **Riconoscimento:**
  - Windows, macOS, Linux e Android si riconoscono dallo User-Agent.
  - L'architettura non si riconosce in modo affidabile, quindi si sceglie il file più comune: Windows x86_64, macOS aarch64, Android (un solo apk, o il primo disponibile), Linux con un ordine fisso deb > rpm > AppImage. Gli altri file restano come pulsanti.
  - Se il sistema non viene riconosciuto non parte niente e restano solo i pulsanti.
- **Link dei pulsanti:** `/download/file/<token permesso>/<id file>`. Con un permesso scaduto o non valido si riceve un errore chiaro, che dice di chiedere un nuovo codice.
- **Modalità 1 su Windows:** il pulsante dà lo zip con il `.cmd` di oggi.

Schizzo:

```
  ✓ Il download per Windows è partito.
    Se non parte, o ti serve per un altro sistema:
  [ Windows 64 bit ] [ Windows (MSI) ] [ macOS Apple Silicon ] [ macOS Intel ]
  [ Linux .deb ] [ Linux .rpm ] [ Android ]
  I link restano validi per 15 minuti.
```

## Pagina admin "Client"

Si estende l'attuale `/admin/client`, che oggi ha link pubblico, codice OTP, stringa di configurazione e zip. Sezioni:

1. **Modalità di distribuzione:** le tre opzioni, ciascuna con una riga di spiegazione e gli avvisi detti sopra.
2. **Carica un client:**
   - file, più versione, piattaforma, architettura e formato;
   - la versione si legge dal file se possibile (nome del file, per esempio `rustdesk-1.5.5-x86_64.exe`; per gli eseguibili Windows, se semplice, le informazioni di versione del file). Il campo è sempre modificabile, ed è obbligatorio se non si è riusciti a leggerla;
   - piattaforma, architettura e formato si ricavano da estensione e nome e si possono correggere;
   - si sceglie se il file è "ufficiale" (modalità 2) o "ricompilato" (modalità 3).
3. **Versioni:** una tabella per tipo (ufficiali e ricompilati). Righe = versioni, colonne = piattaforma e architettura e formato.

   ```
    Versione     Windows x64   Windows MSI   macOS ARM   macOS Intel   Linux .deb   Android
    1.5.5+002 ●  ✓ [🗑]        ✓ [🗑]        ✓ [🗑]      —             ✓ [🗑]       ✓ [🗑]     [Elimina versione]
    1.5.5        ✓ [🗑]        ✓ [🗑]        ✓ [🗑]      ✓ [🗑]        —            —         [Pubblica] [Elimina versione]
    1.3.0        ✓ [🗑]        —             —           ✓ [🗑]        —            —         [Pubblica] [Elimina versione]
    ● = pubblicata
   ```

   - 🗑 cancella un solo file; "Elimina versione" cancella tutta la riga. Entrambi chiedono conferma.
   - Ogni file mostra dimensione e SHA-256 (per esempio al passaggio del mouse o in un dettaglio).
   - "Pubblica" rende quella versione la versione attiva per il suo tipo. Si può tornare a una versione precedente ripubblicandola.
   - La versione pubblicata non si può eliminare finché non se ne pubblica un'altra, e non se ne può eliminare l'ultimo file.
   - **Numero di build:** il client conosce la propria versione solo perché gli viene data quando lo si compila. In rdgen c'è il campo `app_version`, che sostituisce la versione scritta nel client e accetta la build (per esempio `1.5.5+003`). Quindi il pannello non può assegnare la build dopo l'upload. Funziona così:
     - nella sezione "Server di aggiornamento" il pannello mostra la **prossima versione da inserire in rdgen** (per esempio `1.5.5+003`, cioè la build successiva all'ultima caricata per quella versione di RustDesk, a 3 cifre);
     - all'upload la versione si legge dal file se possibile, altrimenti la si scrive. Deve essere identica a quella usata in rdgen, e il form lo ricorda;
     - per i client ricompilati la versione è obbligatoria nella forma `X.Y.Z+NNN`. Il `release_id` è `"v" + versione`;
     - un file con una versione già esistente si aggiunge a quella release. Una versione nuova crea una release nuova;
     - i client compilati senza build (`1.5.5`) vedono `1.5.5+001` come più nuova, quindi si aggiornano una volta e poi si allineano.
   - **Una release già pubblicata cambia:** aggiungere o togliere un file cambia i metadati, quindi il pannello rigenera e rifirma `rustdesk-update.json`.
4. **Server di aggiornamento** (utile per la modalità 3). Mostra:
   - l'URL da inserire in rdgen ("Custom URL for downloading updates"), cioè `<base>`;
   - la chiave pubblica in base64 da copiare in rdgen (campo `update_public_key`);
   - i valori del server da mettere in rdgen: host, chiave, API, presi dalla configurazione attuale;
   - "Rigenera token" e "Rigenera chiave", con un avviso esplicito che dopo bisogna ricompilare e ridistribuire i client.
   - una nota: i file sotto quell'URL sono raggiungibili da chiunque conosca il token, quindi è sconsigliato inserire la password permanente nei client compilati.
5. **Consegna dei file** (può stare anche nelle Impostazioni):
   - modalità: `pannello` (predefinita), `nginx` (`X-Accel-Redirect`), `apache` (`X-Sendfile`);
   - per nginx: il prefisso della location interna (predefinito `/rustfox-clients-internal/`);
   - per Apache: il percorso della cartella `data/clients` sull'host (per esempio `/opt/rustfox-admincp/data/clients`);
   - **pulsante "Prova":** il pannello crea un file di test casuale in `data/clients/`, lo richiede a se stesso passando da `PUBLIC_URL` (quindi tramite il proxy) e controlla che il contenuto sia identico. Si può attivare `nginx` o `apache` solo dopo una prova riuscita. Il file di test si cancella alla fine.
   - Se la consegna tramite proxy smette di funzionare dopo l'attivazione, il pannello non può accorgersene da solo. Lo diciamo nella pagina e consigliamo di ripetere la prova dopo ogni modifica al proxy.

## Archiviazione

- **File:**
  - `/data/clients/<tipo>/<release_id>/<file_name>`, con `tipo` uguale a `official` o `custom`;
  - nomi dei file ripuliti: solo `[A-Za-z0-9._+-]`, senza percorsi, e il pannello rifiuta i duplicati nella stessa release;
  - file leggibili dall'utente del proxy (per esempio 0644 per i file e 0755 per le cartelle), così B funziona. La chiave privata invece sta fuori da `clients/` e con 0600.
- **Database (tabelle nuove):**
  - `client_releases`: id, tipo (`official`/`custom`), versione, build, release_id, pubblicata (sì/no), creata il, pubblicata il, nota facoltativa.
  - `client_files`: id, release, piattaforma, architettura, formato, nome file, dimensione, sha256, caricato il, caricato da.
  - Il pannello genera `rustdesk-update.json` e `.sig` alla pubblicazione o a ogni modifica di una release pubblicata, e li salva su disco accanto ai file.
- **Permessi di download:** una tabella (o un'estensione di una esistente) con token, scadenza e IP facoltativo. Le righe scadute vengono pulite come già si fa per le altre tabelle temporanee.
- **Impostazioni** (`settings_store`): modalità di distribuzione, token dell'URL di aggiornamento, modalità di consegna, prefisso nginx, percorso Apache, ultima versione ufficiale vista su GitHub.

## Upload

- **Mai attraverso `/tmp`, che è in RAM.** Due modi possibili, sceglie chi sviluppa:
  - un endpoint che riceve il corpo grezzo della richiesta (`PUT` o `POST` con il file come corpo, e i metadati nell'URL o nelle intestazioni), inviato con `fetch` dalla pagina;
  - oppure il multipart, ma con i file temporanei spostati in una cartella dentro `/data`.
- **Durante la scrittura:** il file va in un file temporaneo in `/data/clients/.incoming/`, calcolando SHA-256 e dimensione mentre si scrive. Poi viene spostato al posto finale.
- **Limite:** dimensione massima configurabile, predefinita 1 GB. Il pannello la applica anche da sé, oltre al limite del proxy.
- **Controllo del tipo:** si guardano i primi byte del file (`MZ` per exe; per msi la firma OLE `D0 CF 11 E0`; apk come zip `PK`; deb, rpm, dmg e AppImage con le loro firme note). Se non corrispondono all'estensione, l'upload viene rifiutato.
- **Errore 413 del proxy:** se l'upload riceve 413, la pagina spiega che bisogna alzare il limite nel proxy e rimanda agli esempi.

## Esempi di configurazione

- `deploy/nginx.conf.example`:
  - una `location` solo per l'upload, dentro `/admin`, con `client_max_body_size 1g`, `proxy_request_buffering off` e timeout lunghi;
  - la `location <prefisso> { internal; alias /opt/rustfox-admincp/data/clients/; }` commentata, con la spiegazione;
  - controllare che i limiti di `limit_req` attuali vadano bene per `/updates/` e `/download/file/`.
- `deploy/apache2.conf.example`, nuovo:
  - il reverse proxy equivalente a quello nginx (HTTPS, limiti per gli stessi percorsi dove Apache lo permette);
  - `LimitRequestBody` e timeout solo per l'upload;
  - la parte facoltativa con `mod_xsendfile` (`XSendFile On`, `XSendFilePath`).
  - **Da verificare:** se `mod_xsendfile` gestisce l'intestazione anche nelle risposte che arrivano da `mod_proxy`. Se non lo fa, l'esempio Apache resta senza consegna diretta e l'opzione `apache` si toglie (o il test fallirà sempre, e la pagina lo spiegherà).
- README e README.it: una sezione su distribuzione dei client e aggiornamenti, con i passi per rdgen.

## Registro e notifiche

- Nel log admin esistente vanno: cambio di modalità, upload, pubblicazione, eliminazione di file e di versioni, rigenerazione di token e chiave, attivazione e prova della consegna tramite proxy, download dalla GitHub ufficiale (riuscito o rifiutato) e download dalla pagina pubblica (anche dei singoli pulsanti).
- **Eventi per il futuro pannello notifiche:** pubblicata nuova versione, upload completato, nuova versione ufficiale disponibile su GitHub, verifica della firma ufficiale fallita, prova della consegna fallita. Ora basta che passino da un unico punto nel codice, facile da collegare dopo.

## Test

- **Metadati e firma:** generati e verificati con la chiave pubblica, usando lo stesso schema del client (contesto più byte). In più un test che verifica la firma ufficiale di una release reale salvata come fixture.
- **Endpoint di aggiornamento:** token sbagliato → 404; versione pubblicata → URL corretto; prefisso degli `url` corretto.
- **Upload:** streaming senza `/tmp`, rifiuto per tipo sbagliato, nomi ripuliti, numero di build assegnato.
- **Tabella:** eliminazione di un file e di una riga, blocco sull'eliminazione della versione pubblicata.
- **`/download`:** permesso di 15 minuti, scadenza, scelta per sistema operativo, comportamento nelle tre modalità.
- **Script:** generazione del `.cmd` in modalità 2 con URL e hash corretti, senza riferimenti a GitHub.
- **Mirror GitHub:** firma ufficiale non valida o hash diverso → niente salvato (con le risposte di rete simulate).
- **Consegna tramite proxy:** le intestazioni `X-Accel-Redirect` e `X-Sendfile` corrette.
- **Traduzioni:** tutte le stringhe nuove presenti nelle 4 lingue.

## Lasciato a chi sviluppa

- La disposizione esatta della pagina admin e della pagina `/download`, seguendo lo stile esistente.
- Come leggere la versione dagli eseguibili Windows, purché non servano librerie pesanti.
- La risposta di `/api/version/latest` quando non c'è niente di pubblicato.
- Il valore esatto di `version` nei metadati con le build (da verificare sul codice patchato).
- La scelta tra corpo grezzo e multipart su `/data` per l'upload.

## Riferimenti

- RustDesk: `src/update_metadata.rs`, `src/updater/artifact.rs`, `src/common.rs` (`do_check_software_update`); `hbb_common/src/lib.rs` (`VersionCheckRequest`).
- Release ufficiale 1.5.5: `rustdesk-update.json` e `.sig`.
- rdgen: `.github/patches/allow_custom_update.py` (commit `fac6dfd`), campi `downloadLink` e `update_public_key`.
