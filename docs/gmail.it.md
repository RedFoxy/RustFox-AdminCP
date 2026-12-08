# Inviare la posta con Gmail

RustFox AdminCP manda email per due motivi: confermare l'indirizzo degli utenti e recuperare le
password. Se non hai un server SMTP puoi usare un account Gmail o Google Workspace. Il pannello usa
le API di Gmail con un token che può solo **inviare** posta: la tua casella non la può leggere.

Si fa una volta sola e servono una decina di minuti, quasi tutti nella Google Cloud Console.

*English version: [gmail.md](gmail.md)*

## 1. Crea un progetto Google Cloud

1. Vai su <https://console.cloud.google.com/> ed entra con l'account che manderà le email.
2. In alto apri il selettore dei progetti e scegli **Nuovo progetto**. Il nome è libero, per esempio "RustFox posta".
3. Con il progetto selezionato apri **API e servizi → Libreria**, cerca **Gmail API** e premi **Abilita**.

## 2. Configura la schermata di consenso

1. Apri **API e servizi → Schermata consenso OAuth** (nella console nuova si chiama **Google Auth Platform**).
2. Tipo di utenti:
   - **Interno** se è un account Google Workspace (possono usarlo solo le persone della tua organizzazione).
     È la strada più semplice.
   - **Esterno** per un account @gmail.com personale.
3. Inserisci il nome dell'app (es. "RustFox AdminCP") e il tuo indirizzo email, poi salva.
4. Con **Esterno** aggiungi il tuo indirizzo tra gli **Utenti di test**. Poi, in **Stato di pubblicazione**,
   premi **Pubblica app** per passarla "In produzione". Se lo salti, Google fa scadere il token dopo
   7 giorni e la posta smette di partire. Per il tuo account non serve la verifica di Google: durante
   l'accesso vedrai solo l'avviso "Google non ha verificato questa app", che superi con
   **Avanzate → Vai a …**.

## 3. Crea il client OAuth

1. Apri **API e servizi → Credenziali → Crea credenziali → ID client OAuth**.
2. Tipo di applicazione: **App desktop**. Nome a piacere.
3. Premi **Crea** e poi **Scarica JSON**. Rinomina il file in `credentials.json`.

## 4. Genera token.json sul tuo computer

Sul tuo PC (non sul server: deve aprirsi un browser), con Python 3 installato:

```bash
pip install google-auth-oauthlib
python3 gmail-token.py credentials.json
```

`gmail-token.py` si trova nella cartella `scripts/` del repository. Si apre una pagina del browser:
entra con l'account che manderà la posta e consenti "Inviare email per tuo conto". Lo script scrive
`token.json` nella cartella corrente.

## 5. Caricalo nel pannello

1. In RustFox AdminCP apri **Impostazioni**. Nel riquadro **Gmail** scegli `token.json` e premi
   **Carica token**. Il file viene salvato sul server in `data/gmail/token.json`, leggibile solo dal
   container, e il pannello non lo mostra più.
2. In **Posta in uscita** imposta **Invia email con** su **Gmail (API Google)**. Come **Mittente**
   metti l'indirizzo dell'account (o un suo alias "Invia messaggi come"), es.
   `RustFox AdminCP <tu@gmail.com>`. Salva.
3. Premi **Mandami un'email di prova**.

Quando funziona, cancella `token.json` e `credentials.json` dal tuo PC: chi li ha può mandare posta a
nome di quell'account.

## Se qualcosa non va

- **"Google refused the token (HTTP 400)"** (il messaggio tecnico resta in inglese): il token è stato revocato o è scaduto. Di solito l'app
  è rimasta in "Test" (passo 2.4). Pubblicala, rilancia lo script e carica il token nuovo.
- **"Gmail refused the message (HTTP 403)"**: le API di Gmail non sono abilitate nel progetto
  (passo 1.3), oppure il mittente non è l'account che ha creato il token (né un suo alias).
- **Manca il refresh_token**: togli l'accesso all'app da <https://myaccount.google.com/permissions> e
  rilancia lo script.
- Per smettere di usare Gmail premi **Rimuovi token** nelle Impostazioni e revoca l'accesso da
  <https://myaccount.google.com/permissions>.

Valgono i limiti di invio di Gmail: circa 500 email al giorno per un account gratuito e 2.000 per
Workspace. Per questo pannello sono più che sufficienti.
