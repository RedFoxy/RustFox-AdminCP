# hbbs con patch

*Read in English: [README.md](README.md)*

Questa cartella costruisce il server ID di RustDesk (hbbs) partendo dai sorgenti ufficiali, con una piccola
patch in più. hbbr, il relay, non ne ha bisogno e resta l'immagine ufficiale.

## Perché serve

Quando un client RustDesk è collegato a un account (ed è proprio a questo che serve RustFox AdminCP), apre la
connessione TCP verso hbbs e aspetta che sia il server ad avviare una sessione cifrata. Il server RustDesk a
pagamento lo fa. hbbs open source non lo fa mai, quindi il client aspetta qualche secondo e poi si arrende con:

```
Failed to secure tcp: deadline has elapsed
```

Se esci dall'account nel client le connessioni tornano a funzionare, ma perdi la rubrica. La patch aggiunge
a hbbs il passaggio che manca:

1. appena un client si collega in TCP, hbbs gli manda una chiave pubblica temporanea firmata con la chiave
   privata del server (la stessa `id_ed25519` di cui i client già si fidano);
2. il client che vuole la cifratura risponde con la sua chiave e una chiave di sessione, e il resto della
   connessione viaggia cifrato;
3. il client che non la vuole salta il messaggio e prosegue in chiaro, esattamente come prima.

È la versione originale dello scambio di chiavi di RustDesk, quella che tutti i client conoscono. Il codice
sta in `patches/0001-secure-tcp-key-exchange.patch`: quasi tutto è un file nuovo (`src/secure_tcp.rs`), più
poche righe in `src/rendezvous_server.rs` e `src/lib.rs`. Così è facile riportarla sulle nuove versioni di
hbbs.

## Build

```bash
hbbs/build.sh
```

Costruisce `rustfox-hbbs:<versione>` e `rustfox-hbbs:latest` dalla versione scritta in `UPSTREAM_VERSION`.
La compilazione avviene dentro Docker, quindi sul server non serve Rust. La prima volta ci vuole qualche
minuto.

Poi, nel file compose del tuo server RustDesk, cambia l'immagine di hbbs e lascia tutto il resto com'è
(comando, porte, cartella dei dati):

```yaml
  rustdesk-hbbs:
    image: rustfox-hbbs:latest
    command: hbbs -r tuo.dominio:21117
```

e riavvialo con `docker compose up -d rustdesk-hbbs`. Chiavi, ID e database dei peer restano dove sono, e
sui client non va cambiato niente.

Per verificare che un hbbs in funzione faccia lo scambio di chiavi, da una macchina con Python e PyNaCl:

```bash
python3 hbbs/test_kx.py tuo.dominio:21116 "$(cat /percorso/id_ed25519.pub)"
```

Tutte e tre le righe (`secure`, `legacy` e `punch`) devono dire `ok`.

## Quando esce un nuovo hbbs

```bash
hbbs/build.sh --check
```

Confronta la versione in uso con l'ultima release su GitHub e, se ce n'è una nuova, prova ad applicarci la
patch senza costruire niente. Il codice di uscita dice com'è andata, così puoi lanciarlo anche da cron:

- `0`: sei già all'ultima versione;
- `10`: c'è una versione nuova e la patch si applica, quindi aggiorna con `hbbs/build.sh <nuova versione>`
  e riavvia hbbs (lo script scrive anche la nuova versione in `UPSTREAM_VERSION`);
- `11`: c'è una versione nuova ma la patch non si applica più, va sistemata a mano;
- `2`: GitHub non era raggiungibile.

Se la patch smette di applicarsi, quasi sempre è perché sono cambiate le righe intorno agli agganci in
`rendezvous_server.rs`. Clona il nuovo tag, aggiungi `src/secure_tcp.rs` dalla vecchia patch, rifai a mano i
tre agganci (l'enum `Sink`, `send_to_sink` e il ramo TCP di `handle_listener_inner`, tutti segnati
"RustFox") e salva il risultato con `git diff > hbbs/patches/0001-secure-tcp-key-exchange.patch`.

Se un giorno hbbs farà lo scambio di chiavi da solo, la patch non servirà più: torna all'immagine ufficiale.
