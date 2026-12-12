# Esercitazione 3 - Login con Passkey in PHP

In questa esercitazione realizzerai un piccolo sito web in **PHP** in cui gli utenti si registrano e accedono **senza password**, usando una **passkey** (FIDO2/WebAuthn). Vedrai in pratica tutti i concetti della [Guida alle Passkey](../11_guida_passkey.md): coppia di chiavi per sito, challenge, firma digitale, controllo dell'origin.

## Indice

1. [Obiettivi](#obiettivi)
2. [Richiami teorici](#richiami-teorici)
3. [Prerequisiti](#prerequisiti)
4. [Architettura del progetto](#architettura-del-progetto)
5. [Step 1 - Creare il progetto](#step-1---creare-il-progetto)
6. [Step 2 - Il server: api.php](#step-2---il-server-apiphp)
7. [Step 3 - Il client: index.html e app.js](#step-3---il-client-indexhtml-e-appjs)
8. [Step 4 - Avvio e primo test](#step-4---avvio-e-primo-test)
9. [Step 5 - Analizzare i dati](#step-5---analizzare-i-dati)
10. [Step 6 - Test di sicurezza](#step-6---test-di-sicurezza)
11. [Verifica e troubleshooting](#verifica-e-troubleshooting)
12. [Esercizi](#esercizi)

---

## Obiettivi

- Comprendere il flusso **registrazione → autenticazione** di WebAuthn lato server e lato client
- Usare una libreria PHP per verificare **attestation** e **firme** (ECDSA P-256, Ed25519, RSA)
- Gestire correttamente **challenge**, **sessioni** e **contatore delle firme**
- Verificare sperimentalmente che il server **non conserva segreti**, ma solo chiavi pubbliche
- Osservare come vengono bloccati **phishing**, **replay** e **manomissioni**

---

## Richiami teorici

```
 Browser + Authenticator                         Server PHP (api.php)
 ───────────────────────                         ────────────────────
 REGISTRAZIONE
   1. username ─────────────────────────────────► genera challenge + opzioni
   2. navigator.credentials.create() ◄────────── (rp, user.id, algoritmi, ...)
      👆 impronta/PIN → nuova coppia di chiavi
   3. chiave pubblica + attestation ────────────► verifica e SALVA la chiave pubblica

 AUTENTICAZIONE
   4. "voglio entrare" ─────────────────────────► genera nuova challenge
   5. navigator.credentials.get()  ◄────────────
      👆 impronta/PIN → FIRMA della challenge
   6. firma + authenticatorData ────────────────► verifica la firma con la chiave pubblica
                                                  ✅ apre la sessione
```

| Concetto | Dove lo vedrai nel codice |
|----------|---------------------------|
| Challenge casuale e usa-e-getta | `$_SESSION['challenge']` e funzione `prendiChallenge()` |
| rpId (dominio del sito) | costante `RP_ID` |
| Controllo dell'origin (anti-phishing) | funzione `controllaOrigin()` |
| Chiave pubblica salvata dal server | campo `publicKey` in `data/utenti.json` |
| Verifica della firma | `$webauthn->processGet(...)` |
| User verification (biometria/PIN) | parametro `true` di `processCreate` / `processGet` |

---

## Prerequisiti

### Software necessario

| Software | Versione | Verifica |
|----------|----------|----------|
| PHP con estensione **openssl** | 8.1 o successiva | `php -v` e `php -m \| grep openssl` |
| Composer | 2.x | `composer --version` |
| Browser | Chrome, Edge, Firefox o Safari recenti | — |
| Authenticator | Impronta/volto/PIN del PC, telefono, chiave di sicurezza **oppure** authenticator virtuale di Chrome | — |

#### Windows

- Installare PHP (es. con **XAMPP** o scaricandolo da windows.php.net) e aggiungerlo al `PATH`
- Abilitare `extension=openssl` nel file `php.ini`
- Installare **Composer** da getcomposer.org

#### Linux (Debian/Ubuntu)

```bash
sudo apt install php-cli composer
```

> ⚠️ **Secure context**: WebAuthn funziona solo su `https://` oppure su `http://localhost`. Per questo il sito userà **localhost** e non `127.0.0.1` né l'IP della macchina.

---

## Architettura del progetto

```
passkey-php/
├── composer.json
├── vendor/              ← libreria lbuchs/webauthn (installata da Composer)
├── data/
│   └── utenti.json      ← "database": utenti e chiavi PUBBLICHE (creato automaticamente)
└── public/              ← unica cartella esposta dal web server
    ├── index.html       ← interfaccia
    ├── app.js           ← logica client (WebAuthn API del browser)
    └── api.php          ← logica server (verifica crittografica)
```

> 💡 La cartella `data/` sta **fuori** da `public/`: il file degli utenti non è scaricabile dal browser. È la stessa regola da seguire con file di configurazione e database.

Useremo la libreria [lbuchs/webauthn](https://github.com/lbuchs/WebAuthn), semplice e senza dipendenze, che implementa la verifica di attestation e firme secondo la specifica W3C.

---

## Step 1 - Creare il progetto

```bash
mkdir passkey-php && cd passkey-php
mkdir public data
composer require lbuchs/webauthn
```

Il file `composer.json` risultante:

```json
{
    "name": "sis3/passkey-php",
    "description": "Esercitazione SIS3: login con passkey (WebAuthn) in PHP",
    "require": {
        "php": ">=8.1",
        "ext-openssl": "*",
        "lbuchs/webauthn": "^2.2"
    }
}
```

---

## Step 2 - Il server: api.php

Crea `public/api.php`. Leggi con attenzione i commenti: ogni blocco corrisponde a un passo della specifica WebAuthn.

```php
<?php
/**
 * API passkey (WebAuthn) in PHP con la libreria lbuchs/webauthn.
 *
 * Endpoint (tutti in POST, corpo JSON):
 *   api.php?azione=registra-opzioni   { username }      → opzioni per navigator.credentials.create()
 *   api.php?azione=registra-verifica  { credenziale }   → verifica e salva la chiave pubblica
 *   api.php?azione=accedi-opzioni     {}                → opzioni per navigator.credentials.get()
 *   api.php?azione=accedi-verifica    { credenziale }   → verifica la firma e apre la sessione
 *   api.php?azione=chi-sono / esci
 */
declare(strict_types=1);

require __DIR__ . '/../vendor/autoload.php';

use lbuchs\WebAuthn\Binary\ByteBuffer;
use lbuchs\WebAuthn\WebAuthn;
use lbuchs\WebAuthn\WebAuthnException;

// ---------------------------------------------------------------- Configurazione
const RP_ID   = 'localhost';               // dominio del sito, senza schema né porta
const RP_NAME = 'Demo Passkey PHP';
const ORIGIN  = 'http://localhost:8000';   // origin ESATTO atteso (in produzione: https://...)
const DB_FILE = __DIR__ . '/../data/utenti.json';

session_start();
header('Content-Type: application/json; charset=utf-8');

// true = i dati binari (challenge, id) vengono serializzati in base64url
$webauthn = new WebAuthn(RP_NAME, RP_ID, null, true);

// ---------------------------------------------------------------- "Database" JSON
// Struttura: { "alice": { "id": "<hex>", "credenziali": [ {...}, ... ] } }
function caricaUtenti(): array
{
    return is_file(DB_FILE) ? json_decode(file_get_contents(DB_FILE), true) : [];
}

function salvaUtenti(array $utenti): void
{
    file_put_contents(DB_FILE, json_encode($utenti, JSON_PRETTY_PRINT), LOCK_EX);
}

// ---------------------------------------------------------------- Utilità
function rispondi(array $dati, int $codice = 200): never
{
    http_response_code($codice);
    echo json_encode($dati);
    exit;
}

function b64u(string $s): string          // base64url → binario
{
    return ByteBuffer::fromBase64Url($s)->getBinaryString();
}

function aB64u(string $bin): string       // binario → base64url
{
    return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
}

/** La challenge vale UNA sola volta: la leggiamo e la cancelliamo subito. */
function prendiChallenge(): string
{
    $c = $_SESSION['challenge'] ?? null;
    unset($_SESSION['challenge']);
    if ($c === null) {
        rispondi(['ok' => false, 'errore' => 'Nessuna challenge attiva'], 400);
    }
    return $c;
}

/** Controllo ESATTO dell'origin (la libreria controlla solo il suffisso del dominio). */
function controllaOrigin(string $clientDataJSON): void
{
    $cd = json_decode($clientDataJSON);
    if (($cd->origin ?? null) !== ORIGIN) {
        rispondi(['ok' => false, 'errore' => 'Origin non valida: ' . ($cd->origin ?? '?')], 400);
    }
}

$input  = json_decode(file_get_contents('php://input') ?: '{}', true) ?? [];
$azione = $_GET['azione'] ?? '';

try {
    switch ($azione) {

        // ========================================================= REGISTRAZIONE
        case 'registra-opzioni':
            $username = trim($input['username'] ?? '');
            if (!preg_match('/^[a-zA-Z0-9._-]{3,32}$/', $username)) {
                rispondi(['ok' => false, 'errore' => 'Username non valido'], 400);
            }
            $utenti = caricaUtenti();
            // user.id: 16 byte casuali, mai l'email o lo username
            $utenti[$username] ??= ['id' => bin2hex(random_bytes(16)), 'credenziali' => []];
            salvaUtenti($utenti);

            $giaRegistrate = array_map(fn($c) => b64u($c['id']), $utenti[$username]['credenziali']);

            $opzioni = $webauthn->getCreateArgs(
                hex2bin($utenti[$username]['id']),  // user.id (binario)
                $username,                          // user.name
                $username,                          // user.displayName
                60,                                 // timeout in secondi
                true,                               // residentKey: required (passkey "discoverable")
                'preferred',                        // userVerification
                null,                               // qualsiasi tipo di authenticator
                $giaRegistrate                      // excludeCredentials
            );
            // Attestation "none": non ci serve sapere il modello di authenticator (più privacy)
            $opzioni->publicKey->attestation = 'none';
            $_SESSION['challenge'] = $webauthn->getChallenge()->getBinaryString();
            $_SESSION['registrazione_di'] = $username;
            rispondi(['ok' => true, 'opzioni' => $opzioni->publicKey]);

        case 'registra-verifica':
            $username = $_SESSION['registrazione_di'] ?? null;
            if ($username === null) {
                rispondi(['ok' => false, 'errore' => 'Sessione scaduta'], 400);
            }
            $cred = $input['credenziale'];
            $clientDataJSON = b64u($cred['response']['clientDataJSON']);
            controllaOrigin($clientDataJSON);

            $dati = $webauthn->processCreate(
                $clientDataJSON,
                b64u($cred['response']['attestationObject']),
                prendiChallenge(),
                true                     // richiede user verification (PIN / biometria)
            );

            $utenti = caricaUtenti();
            $utenti[$username]['credenziali'][] = [
                'id'           => aB64u($dati->credentialId),
                'publicKey'    => $dati->credentialPublicKey,      // chiave pubblica in formato PEM
                'signCount'    => $dati->signatureCounter ?? 0,
                'sincronizzata'=> (bool) $dati->isBackedUp,
                'creata'       => date('c'),
            ];
            salvaUtenti($utenti);
            unset($_SESSION['registrazione_di']);
            rispondi(['ok' => true, 'messaggio' => "Passkey registrata per $username"]);

        // ========================================================= AUTENTICAZIONE
        case 'accedi-opzioni':
            // allowCredentials vuoto: il browser propone le passkey salvate per RP_ID
            $opzioni = $webauthn->getGetArgs([], 60, true, true, true, true, true, 'preferred');
            $_SESSION['challenge'] = $webauthn->getChallenge()->getBinaryString();
            rispondi(['ok' => true, 'opzioni' => $opzioni->publicKey]);

        case 'accedi-verifica':
            $cred = $input['credenziale'];
            $challenge = prendiChallenge();

            // 1. Cerca la credenziale (e il suo proprietario) tramite l'id
            $utenti = caricaUtenti();
            $trovato = null;
            foreach ($utenti as $nome => $u) {
                foreach ($u['credenziali'] as $i => $c) {
                    if (hash_equals($c['id'], $cred['id'])) {
                        $trovato = [$nome, $i];
                    }
                }
            }
            if ($trovato === null) {
                rispondi(['ok' => false, 'errore' => 'Passkey sconosciuta'], 400);
            }
            [$nome, $i] = $trovato;
            $salvata = $utenti[$nome]['credenziali'][$i];

            // 2. userHandle (se presente) deve essere l'id del proprietario
            if (!empty($cred['response']['userHandle'])
                && b64u($cred['response']['userHandle']) !== hex2bin($utenti[$nome]['id'])) {
                rispondi(['ok' => false, 'errore' => 'userHandle non corrispondente'], 400);
            }

            // 3. Origin esatta, poi firma, challenge, rpIdHash, flag, contatore
            $clientDataJSON = b64u($cred['response']['clientDataJSON']);
            controllaOrigin($clientDataJSON);
            $webauthn->processGet(
                $clientDataJSON,
                b64u($cred['response']['authenticatorData']),
                b64u($cred['response']['signature']),
                $salvata['publicKey'],
                $challenge,
                $salvata['signCount'],
                true                     // richiede user verification
            );

            // 4. Aggiorna il contatore e apre la sessione
            $utenti[$nome]['credenziali'][$i]['signCount'] = $webauthn->getSignatureCounter() ?? 0;
            $utenti[$nome]['credenziali'][$i]['ultimoUso'] = date('c');
            salvaUtenti($utenti);

            session_regenerate_id(true);   // contro la session fixation
            $_SESSION['utente'] = $nome;
            rispondi(['ok' => true, 'utente' => $nome]);

        case 'chi-sono':
            rispondi(['ok' => true, 'utente' => $_SESSION['utente'] ?? null]);

        case 'esci':
            session_destroy();
            rispondi(['ok' => true]);

        default:
            rispondi(['ok' => false, 'errore' => 'Azione sconosciuta'], 404);
    }
} catch (WebAuthnException $e) {
    rispondi(['ok' => false, 'errore' => 'Verifica fallita: ' . $e->getMessage()], 400);
} catch (Throwable $e) {
    rispondi(['ok' => false, 'errore' => 'Richiesta non valida'], 400);
}
```

### Punti chiave

1. **`user.id` casuale** (`random_bytes(16)`): non si usa lo username o l'email, perché l'id viene memorizzato nell'authenticator.
2. **Challenge usa-e-getta**: `prendiChallenge()` la cancella dalla sessione appena letta → una risposta intercettata non può essere riusata.
3. **Origin esatta**: `controllaOrigin()` confronta l'origin scritta dal **browser** in `clientDataJSON` con quella attesa.
4. **`processCreate()`** verifica tipo, challenge, rpIdHash, flag UP/UV e attestation; restituisce la **chiave pubblica in formato PEM**.
5. **`processGet()`** verifica la **firma** su `authenticatorData ‖ SHA-256(clientDataJSON)` e il contatore delle firme.
6. **`session_regenerate_id(true)`** dopo il login: protezione contro la *session fixation*.

---

## Step 3 - Il client: index.html e app.js

### `public/index.html`

```html
<!DOCTYPE html>
<html lang="it">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <link rel="icon" href="data:,">
  <title>Demo Passkey</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 560px; margin: 3rem auto; padding: 0 1rem; }
    input, button { font-size: 1rem; padding: .5rem .8rem; margin: .2rem 0; }
    #log { background: #111; color: #9f9; padding: 1rem; min-height: 6rem; white-space: pre-wrap; }
  </style>
</head>
<body>
  <h1>🔐 Demo Passkey</h1>
  <p id="stato">…</p>

  <h2>1. Registrazione</h2>
  <input id="username" placeholder="username" autocomplete="username webauthn">
  <button id="btn-registra">Crea passkey</button>

  <h2>2. Accesso</h2>
  <button id="btn-accedi">Accedi con passkey</button>
  <button id="btn-esci">Esci</button>

  <h2>Log</h2>
  <pre id="log"></pre>

  <script src="app.js"></script>
</body>
</html>
```

### `public/app.js`

L'API WebAuthn del browser lavora con dati **binari** (`ArrayBuffer`), mentre JSON trasporta solo testo: le due funzioni `b64uToBuf` e `bufToB64u` convertono da/verso **base64url**.

```javascript
// ===================================================================
//  Client passkey: chiama le API PHP e l'API WebAuthn del browser
// ===================================================================

// ---- base64url <-> ArrayBuffer (WebAuthn lavora con dati binari) ----
function b64uToBuf(s) {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4);
  return Uint8Array.from(atob(b64), c => c.charCodeAt(0)).buffer;
}
function bufToB64u(buf) {
  return btoa(String.fromCharCode(...new Uint8Array(buf)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function api(azione, dati = {}) {
  const r = await fetch(`api.php?azione=${azione}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(dati),
  });
  const json = await r.json();
  if (!json.ok) throw new Error(json.errore);
  return json;
}

function log(msg) {
  document.querySelector("#log").textContent += msg + "\n";
}

// ---- Registrazione ----
async function registra() {
  const username = document.querySelector("#username").value;
  const { opzioni } = await api("registra-opzioni", { username });

  // Il server invia i campi binari in base64url: li convertiamo in ArrayBuffer
  opzioni.challenge = b64uToBuf(opzioni.challenge);
  opzioni.user.id = b64uToBuf(opzioni.user.id);
  opzioni.excludeCredentials.forEach(c => (c.id = b64uToBuf(c.id)));

  const cred = await navigator.credentials.create({ publicKey: opzioni });   // 👆 qui il browser chiede impronta / PIN

  const risposta = await api("registra-verifica", {
    credenziale: {
      id: cred.id,
      type: cred.type,
      response: {
        clientDataJSON: bufToB64u(cred.response.clientDataJSON),
        attestationObject: bufToB64u(cred.response.attestationObject),
      },
    },
  });
  log("✅ " + risposta.messaggio);
}

// ---- Accesso ----
async function accedi() {
  const { opzioni } = await api("accedi-opzioni");
  opzioni.challenge = b64uToBuf(opzioni.challenge);
  (opzioni.allowCredentials || []).forEach(c => (c.id = b64uToBuf(c.id)));

  const cred = await navigator.credentials.get({ publicKey: opzioni });

  const risposta = await api("accedi-verifica", {
    credenziale: {
      id: cred.id,
      type: cred.type,
      response: {
        clientDataJSON: bufToB64u(cred.response.clientDataJSON),
        authenticatorData: bufToB64u(cred.response.authenticatorData),
        signature: bufToB64u(cred.response.signature),
        userHandle: cred.response.userHandle ? bufToB64u(cred.response.userHandle) : null,
      },
    },
  });
  log("✅ Accesso effettuato come " + risposta.utente);
  aggiornaStato();
}

async function esci() {
  await api("esci");
  log("👋 Disconnesso");
  aggiornaStato();
}

async function aggiornaStato() {
  const { utente } = await api("chi-sono");
  document.querySelector("#stato").textContent = utente ? `Connesso come ${utente}` : "Non connesso";
}

// Gli errori (annullamento, timeout, verifica fallita...) finiscono nel log
for (const [id, fn] of [["#btn-registra", registra], ["#btn-accedi", accedi], ["#btn-esci", esci]]) {
  document.querySelector(id).addEventListener("click", () => fn().catch(e => log("❌ " + e.message)));
}
if (!window.PublicKeyCredential) log("❌ Questo browser non supporta WebAuthn");
aggiornaStato();
```

---

## Step 4 - Avvio e primo test

```bash
php -S localhost:8000 -t public
```

1. Apri **http://localhost:8000** nel browser.
2. Inserisci uno username (es. `mario.rossi`) e premi **Crea passkey**.
3. Il sistema operativo chiede impronta, volto o PIN: conferma.
4. Premi **Accedi con passkey**: scegli la passkey appena creata e conferma.
5. Il log deve mostrare:

```
✅ Passkey registrata per mario.rossi
✅ Accesso effettuato come mario.rossi
```

### Senza impronta o PIN? Usa l'authenticator virtuale di Chrome

1. Apri **DevTools** (F12) → menu ⋮ → **More tools → WebAuthn**
2. Spunta **Enable virtual authenticator environment**
3. **Add authenticator** con: Protocol `ctap2`, Transport `internal`, ✅ Supports resident keys, ✅ Supports user verification
4. Ripeti il test: nel pannello compare la credenziale creata, con il suo **Sign Count**

> 💡 Se la porta 8000 è occupata usa un'altra porta (es. `php -S localhost:8080 -t public`) e aggiorna la costante `ORIGIN` in `api.php`.

---

## Step 5 - Analizzare i dati

### Cosa salva il server

Apri `data/utenti.json`:

```json
{
    "mario.rossi": {
        "id": "fc88a8b0d5c8923272edf527637fe905",
        "credenziali": [
            {
                "id": "O7Asy5tUJ28S8haxy-MzOg",
                "publicKey": "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE...\n-----END PUBLIC KEY-----\n",
                "signCount": 0,
                "sincronizzata": true,
                "creata": "2026-12-12T13:19:52+01:00",
                "ultimoUso": "2026-12-12T13:19:52+01:00"
            }
        ]
    }
}
```

Estrai la chiave pubblica in un file PEM e analizzala con OpenSSL:

```bash
php -r '$u = json_decode(file_get_contents("data/utenti.json"), true);
        echo $u["mario.rossi"]["credenziali"][0]["publicKey"];' > chiave.pem
openssl pkey -pubin -in chiave.pem -text -noout
```

```
ED25519 Public-Key:
pub:
    45:3a:15:14:fa:c3:51:6d:5b:67:33:30:7c:b8:ee:
    03:a8:9b:ba:d2:bb:4c:40:55:fb:89:5b:1d:0e:81:
    d0:f3
```

| Output di OpenSSL | Algoritmo della passkey | COSE |
|-------------------|-------------------------|------|
| `ED25519 Public-Key` | **Ed25519** (EdDSA) | -8 |
| `ASN1 OID: prime256v1`, `NIST CURVE: P-256` | **ECDSA su P-256** (ES256) | -7 |
| `Public-Key: (2048 bit)`, `Modulus` | **RSA** PKCS#1 v1.5 (RS256) | -257 |

L'authenticator sceglie **il primo algoritmo che supporta** nell'elenco `pubKeyCredParams` inviato dal server (qui `-8, -7, -257`): l'authenticator virtuale di Chrome sceglie Ed25519, molti dispositivi reali ES256, Windows Hello con TPM spesso RS256. Sono gli algoritmi studiati nei capitoli [8](../08_rsa_rivest-shamir-adleman.md) e [10](../10_crittografia_a_curva_ellittica_ecc.md).

### Cosa viaggia sulla rete

In DevTools → **Network**, seleziona la richiesta `api.php?azione=accedi-verifica` e guarda il **Payload**. Decodifica `clientDataJSON` (è base64url di un JSON):

```bash
echo "<valore clientDataJSON>" | tr '_-' '/+' | base64 -d 2>/dev/null; echo
```

```json
{"type":"webauthn.get","challenge":"NSu5xg9PrHcfTalVIi1lZSVn0xmiI_3oIhdcJgOBbZ4","origin":"http://localhost:8000","crossOrigin":false}
```

Nota che l'**origin** è scritta dal browser e fa parte dei dati firmati.

---

## Step 6 - Test di sicurezza

### Test A - Phishing (origin diversa)

Apri il sito come **http://127.0.0.1:8000** e prova ad accedere. Il browser rifiuta l'operazione con un `SecurityError`: l'rpId `localhost` non è valido per l'origin `127.0.0.1`. È lo stesso meccanismo che blocca un sito clone `banca-esernpio.it`.

### Test B - Replay

1. Fai un login e, in DevTools → Network, clic destro sulla richiesta `accedi-verifica` → **Copy → Copy as fetch**
2. Incolla il codice nella **Console** ed eseguilo di nuovo
3. Risultato: `Nessuna challenge attiva` → la stessa firma **non può essere riutilizzata**

### Test C - Furto del database

Copia `data/utenti.json` e chiediti: con questo file posso accedere come `mario.rossi`? Posso fare un attacco a dizionario come con gli hash delle password? (Risposta: no, contiene solo chiavi pubbliche.)

### Risultati attesi (verificati con un client di test automatico)

| Test | Risposta del server |
|------|---------------------|
| Registrazione corretta | `200 {"ok":true,"messaggio":"Passkey registrata per alice"}` |
| Login corretto | `200 {"ok":true,"utente":"alice"}` |
| Stessa risposta inviata due volte | `400 Nessuna challenge attiva` |
| Origin `http://evil.localhost:8000` | `400 Origin non valida: http://evil.localhost:8000` |
| Firma modificata di un bit | `400 Verifica fallita: invalid signature` |

---

## Verifica e troubleshooting

| Problema | Causa probabile | Soluzione |
|----------|-----------------|-----------|
| `navigator.credentials is undefined` | Pagina non in secure context | Usa `http://localhost` o HTTPS |
| `SecurityError: invalid domain` | Aperto con `127.0.0.1` o IP | Apri `http://localhost:8000` |
| `Origin non valida` | Porta diversa da `ORIGIN` | Allinea la costante `ORIGIN` all'URL reale |
| `Class "lbuchs\WebAuthn\WebAuthn" not found` | Composer non eseguito | `composer install` nella cartella del progetto |
| `OpenSSL-Module not installed` | Estensione mancante | Abilita `extension=openssl` in `php.ini` |
| `Nessuna challenge attiva` al primo login | Cookie di sessione bloccati | Controlla che il browser accetti i cookie di `localhost` |
| `user not verified` | L'authenticator non ha verificato PIN/biometria | Configura un PIN/Windows Hello o abilita *user verification* nell'authenticator virtuale |
| `NotAllowedError` nel log | Operazione annullata o scaduta | Riprova confermando entro il timeout (60 s) |
| `Passkey sconosciuta` | `utenti.json` cancellato ma passkey ancora nel dispositivo | Elimina la vecchia passkey dal gestore del sistema operativo e registrane una nuova |

---

## Esercizi

### Livello base

1. **Più passkey per utente**: registra una seconda passkey per lo stesso utente (es. telefono via QR code + PC). Controlla `utenti.json`: quante credenziali ci sono? Perché `excludeCredentials` impedisce di registrare due volte lo **stesso** dispositivo?
2. **Analisi della chiave**: estrai la chiave pubblica e identifica l'algoritmo con `openssl pkey`. Quanto è grande in byte? Confrontala con una chiave RSA-2048. Prova poi a registrare passkey con dispositivi diversi (telefono, chiave hardware, authenticator virtuale): scelgono tutti lo stesso algoritmo?
3. **Flag**: modifica `api.php` per salvare anche `isBackupEligible` e `userVerified` restituiti da `processCreate()`. La tua passkey è sincronizzata?

### Livello intermedio

4. **Scadenza della challenge**: salva in sessione anche l'istante di creazione e rifiuta le risposte arrivate dopo 2 minuti.
5. **Pagina "Le mie passkey"**: aggiungi un'azione `elenco` (solo per utenti autenticati) che mostra data di creazione e ultimo uso di ogni passkey, e un'azione `revoca` per eliminarne una.
6. **Database vero**: sostituisci il file JSON con **SQLite** o **MySQL** tramite PDO (tabelle `utenti` e `credenziali`, con `credential_id` come chiave univoca).

### Livello avanzato

7. **Debolezza della libreria**: commenta le due chiamate a `controllaOrigin()` e leggi la funzione `_checkOrigin()` in `vendor/lbuchs/webauthn/src/WebAuthn.php`. Perché un'origin come `http://evillocalhost:8000` verrebbe accettata dalla libreria? Perché in pratica il browser impedisce comunque l'attacco (suggerimento: `rpIdHash`)? Che cosa insegna questo sul principio di **difesa in profondità**?
8. **Attestation**: imposta `attestation` a `direct` e carica i certificati radice dei produttori con `addRootCertificates()`. Che cosa cambia nella privacy dell'utente? In quali contesti aziendali ha senso?
9. **Deploy su HTTPS**: pubblica il progetto su un server con un dominio reale (es. con Caddy o Nginx + Let's Encrypt). Quali costanti devi modificare? Che cosa succede alle passkey registrate su `localhost`?

### Domande di riflessione

1. Perché il server salva la chiave pubblica e non quella privata? Dove si trova quella privata?
2. Che differenza c'è tra il ruolo di `user.id` e quello di `credentialId`?
3. Se un attaccante ruba il cookie di sessione dopo il login, le passkey lo fermano? Quali contromisure servono?
4. Confronta questo flusso con l'[autenticazione SSH a chiave pubblica](es01_ssh_auth.md): quali sono le analogie?

---

## 🔗 Collegamenti

- **Teoria**: [Guida alle Passkey](../11_guida_passkey.md)
- **Stessa esercitazione in Node.js**: [Esercitazione 4 - Passkey con Node.js](es04_passkey_nodejs.md)
- **Precedente**: [Esercitazione 2 - Git e GitHub](es02_git_github.md)
- **Indice**: [Torna all'indice](../../README.md#indice-rapido)

## 📚 Riferimenti

- lbuchs/WebAuthn: https://github.com/lbuchs/WebAuthn
- W3C Web Authentication: https://www.w3.org/TR/webauthn/
- passkeys.dev: https://passkeys.dev
- Chrome DevTools, emulare authenticator WebAuthn: https://developer.chrome.com/docs/devtools/webauthn
