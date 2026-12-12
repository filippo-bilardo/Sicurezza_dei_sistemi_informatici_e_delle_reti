# Esercitazione 4 - Login con Passkey in Node.js

In questa esercitazione realizzerai un sito con login **senza password** basato su **passkey** usando **Node.js**, **Express** e la libreria **SimpleWebAuthn**, una delle più diffuse nell'ecosistema JavaScript. Rispetto all'[esercitazione in PHP](es03_passkey_php.md) userai una libreria anche lato browser e aggiungerai la **Conditional UI** (passkey proposte dall'autocompletamento) e un'**area riservata**.

## Indice

1. [Obiettivi](#obiettivi)
2. [Richiami teorici](#richiami-teorici)
3. [Prerequisiti](#prerequisiti)
4. [Architettura del progetto](#architettura-del-progetto)
5. [Step 1 - Creare il progetto](#step-1---creare-il-progetto)
6. [Step 2 - Il server: server.js](#step-2---il-server-serverjs)
7. [Step 3 - Il client: index.html e app.js](#step-3---il-client-indexhtml-e-appjs)
8. [Step 4 - Avvio e primo test](#step-4---avvio-e-primo-test)
9. [Step 5 - Analizzare i dati](#step-5---analizzare-i-dati)
10. [Step 6 - Test di sicurezza](#step-6---test-di-sicurezza)
11. [Verifica e troubleshooting](#verifica-e-troubleshooting)
12. [Esercizi](#esercizi)

---

## Obiettivi

- Implementare le **cerimonie** WebAuthn di registrazione e autenticazione con Express
- Usare **SimpleWebAuthn** lato server (`@simplewebauthn/server`) e lato browser (`@simplewebauthn/browser`)
- Gestire challenge, sessioni, contatore delle firme e passkey multiple per utente
- Attivare la **Conditional UI** (`autocomplete="username webauthn"`)
- Proteggere un'**area riservata** accessibile solo dopo il login con passkey
- Collegare le passkey alla **crittografia post-quantistica** (ML-DSA)

---

## Richiami teorici

```
 Browser (app.js)                     Server Express (server.js)
 ────────────────                     ──────────────────────────
 POST /api/registrazione/opzioni ───► generateRegistrationOptions()  → challenge in sessione
 startRegistration()  👆               
 POST /api/registrazione/verifica ──► verifyRegistrationResponse()   → salva chiave PUBBLICA

 POST /api/accesso/opzioni ─────────► generateAuthenticationOptions() → challenge in sessione
 startAuthentication() 👆
 POST /api/accesso/verifica ────────► verifyAuthenticationResponse() → verifica FIRMA
                                      req.session.utente = ...        → sessione autenticata
 GET  /api/area-riservata ──────────► solo se req.session.utente
```

| Funzione | Lato | Cosa fa |
|----------|------|---------|
| `generateRegistrationOptions()` | Server | Crea challenge e opzioni per `navigator.credentials.create()` |
| `startRegistration()` | Browser | Converte base64url ↔ ArrayBuffer e chiama `create()` |
| `verifyRegistrationResponse()` | Server | Verifica challenge, origin, rpIdHash, flag, attestation; estrae la chiave pubblica |
| `generateAuthenticationOptions()` | Server | Crea challenge e opzioni per `navigator.credentials.get()` |
| `startAuthentication()` | Browser | Chiama `get()`, anche in modalità autocompletamento |
| `verifyAuthenticationResponse()` | Server | Verifica la **firma** con la chiave pubblica salvata e il contatore |

Per la teoria completa vedi la [Guida alle Passkey](../11_guida_passkey.md).

---

## Prerequisiti

| Software | Versione | Verifica |
|----------|----------|----------|
| Node.js | **22 o successiva** (richiesta da SimpleWebAuthn 14) | `node -v` |
| npm | incluso in Node.js | `npm -v` |
| Browser | Chrome, Edge, Firefox o Safari recenti | — |
| Authenticator | Impronta/volto/PIN, telefono, chiave di sicurezza **oppure** authenticator virtuale di Chrome | — |

Installazione di Node.js: scarica la versione **LTS** da nodejs.org oppure usa un version manager (`nvm`, `fnm`).

> ⚠️ **Secure context**: WebAuthn funziona solo su `https://` oppure su `http://localhost`. Apri sempre il sito come `http://localhost:3000`.

---

## Architettura del progetto

```
passkey-node/
├── package.json
├── server.js            ← server Express + verifica crittografica
├── node_modules/        ← dipendenze (npm install)
├── data/
│   └── utenti.json      ← utenti e chiavi PUBBLICHE (creato automaticamente)
└── public/              ← file statici serviti al browser
    ├── index.html
    └── app.js           ← modulo ES che importa @simplewebauthn/browser
```

---

## Step 1 - Creare il progetto

```bash
mkdir passkey-node && cd passkey-node
mkdir public data
npm init -y
npm pkg set type=module
npm install express express-session @simplewebauthn/server @simplewebauthn/browser
```

Il `package.json` finale (aggiungi a mano la sezione `scripts`):

```json
{
  "name": "passkey-node",
  "version": "1.0.0",
  "description": "Esercitazione SIS3: login con passkey (WebAuthn) in Node.js",
  "type": "module",
  "main": "server.js",
  "scripts": {
    "start": "node server.js",
    "dev": "node --watch server.js"
  },
  "dependencies": {
    "@simplewebauthn/browser": "^14.2.0",
    "@simplewebauthn/server": "^14.2.0",
    "express": "^5.1.0",
    "express-session": "^1.18.0"
  }
}
```

> `"type": "module"` permette di usare la sintassi `import ... from` (moduli ES) invece di `require()`.

---

## Step 2 - Il server: server.js

```javascript
// ===================================================================
//  Server passkey (WebAuthn) con Node.js, Express e SimpleWebAuthn
// ===================================================================
import express from "express";
import session from "express-session";
import { randomBytes } from "node:crypto";
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} from "@simplewebauthn/server";

// ---------------------------------------------------------------- Configurazione
const PORT = Number(process.env.PORT ?? 3000);
const RP_ID = "localhost";                    // dominio del sito, senza schema né porta
const RP_NAME = "Demo Passkey Node.js";
const ORIGIN = `http://localhost:${PORT}`;    // origin ESATTO atteso (in produzione: https://...)
const DB_FILE = "./data/utenti.json";

// ---------------------------------------------------------------- "Database" JSON
// { "alice": { "id": "<base64url>", "credenziali": [ { id, publicKey, counter, ... } ] } }
const caricaUtenti = () => (existsSync(DB_FILE) ? JSON.parse(readFileSync(DB_FILE, "utf8")) : {});
const salvaUtenti = (u) => writeFileSync(DB_FILE, JSON.stringify(u, null, 2));

// Le chiavi pubbliche sono binarie (Uint8Array): nel JSON le salviamo in base64url
const aB64u = (bytes) => Buffer.from(bytes).toString("base64url");
const daB64u = (s) => new Uint8Array(Buffer.from(s, "base64url"));

// ---------------------------------------------------------------- Express
const app = express();
app.use(express.json());
app.use(express.static("public"));
// La libreria per il browser viene servita direttamente da node_modules
app.use("/lib/simplewebauthn", express.static("node_modules/@simplewebauthn/browser/esm"));
app.use(
  session({
    secret: randomBytes(32).toString("hex"),
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, sameSite: "strict" },   // in produzione anche secure: true
  })
);

/** La challenge vale UNA sola volta: la leggiamo e la cancelliamo subito. */
function prendiChallenge(req) {
  const c = req.session.challenge;
  delete req.session.challenge;
  if (!c) throw new Error("Nessuna challenge attiva");
  return c;
}

// ========================================================= REGISTRAZIONE
app.post("/api/registrazione/opzioni", async (req, res) => {
  const username = String(req.body.username ?? "").trim();
  if (!/^[a-zA-Z0-9._-]{3,32}$/.test(username)) {
    return res.status(400).json({ errore: "Username non valido" });
  }
  const utenti = caricaUtenti();
  // user.id: 16 byte casuali, mai l'email o lo username
  utenti[username] ??= { id: aB64u(randomBytes(16)), credenziali: [] };
  salvaUtenti(utenti);
  const utente = utenti[username];

  const opzioni = await generateRegistrationOptions({
    rpName: RP_NAME,
    rpID: RP_ID,
    userName: username,
    userID: daB64u(utente.id),
    attestationType: "none",                 // non ci interessa il modello di authenticator
    excludeCredentials: utente.credenziali.map((c) => ({ id: c.id, transports: c.transports })),
    authenticatorSelection: {
      residentKey: "required",               // passkey "discoverable"
      userVerification: "preferred",
    },
    // Algoritmi accettati, in ordine di preferenza: Ed25519, ES256 (P-256), RS256
    supportedAlgorithmIDs: [-8, -7, -257],
  });

  req.session.challenge = opzioni.challenge;
  req.session.registrazioneDi = username;
  res.json(opzioni);
});

app.post("/api/registrazione/verifica", async (req, res) => {
  const username = req.session.registrazioneDi;
  if (!username) return res.status(400).json({ errore: "Sessione scaduta" });
  try {
    const { verified, registrationInfo } = await verifyRegistrationResponse({
      response: req.body,
      expectedChallenge: prendiChallenge(req),
      expectedOrigin: ORIGIN,
      expectedRPID: RP_ID,
      requireUserVerification: true,         // PIN o biometria obbligatori
    });
    if (!verified) throw new Error("Registrazione non verificata");

    const { credential, credentialDeviceType, credentialBackedUp, passkeyProviderMetadata } = registrationInfo;
    const utenti = caricaUtenti();
    utenti[username].credenziali.push({
      id: credential.id,                     // già in base64url
      publicKey: aB64u(credential.publicKey),// chiave pubblica COSE
      counter: credential.counter,
      transports: credential.transports ?? [],
      tipo: credentialDeviceType,            // "singleDevice" o "multiDevice"
      sincronizzata: credentialBackedUp,
      provider: passkeyProviderMetadata?.friendlyNames?.en ?? "sconosciuto",
      creata: new Date().toISOString(),
    });
    salvaUtenti(utenti);
    delete req.session.registrazioneDi;
    res.json({ ok: true, messaggio: `Passkey registrata per ${username}` });
  } catch (err) {
    res.status(400).json({ errore: err.message });
  }
});

// ========================================================= AUTENTICAZIONE
app.post("/api/accesso/opzioni", async (req, res) => {
  const opzioni = await generateAuthenticationOptions({
    rpID: RP_ID,
    userVerification: "preferred",
    // allowCredentials omesso: il browser propone le passkey salvate per RP_ID
  });
  req.session.challenge = opzioni.challenge;
  res.json(opzioni);
});

app.post("/api/accesso/verifica", async (req, res) => {
  try {
    const challenge = prendiChallenge(req);

    // 1. Cerca la credenziale (e il suo proprietario) tramite l'id
    const utenti = caricaUtenti();
    let nome, salvata;
    for (const [n, u] of Object.entries(utenti)) {
      const c = u.credenziali.find((c) => c.id === req.body.id);
      if (c) [nome, salvata] = [n, c];
    }
    if (!salvata) throw new Error("Passkey sconosciuta");

    // 2. userHandle (se presente) deve essere l'id del proprietario
    const userHandle = req.body.response?.userHandle;
    if (userHandle && userHandle !== utenti[nome].id) throw new Error("userHandle non corrispondente");

    // 3. Firma, challenge, origin, rpIdHash, flag e contatore
    const { verified, authenticationInfo } = await verifyAuthenticationResponse({
      response: req.body,
      expectedChallenge: challenge,
      expectedOrigin: ORIGIN,
      expectedRPID: RP_ID,
      credential: {
        id: salvata.id,
        publicKey: daB64u(salvata.publicKey),
        counter: salvata.counter,
        transports: salvata.transports,
      },
      requireUserVerification: true,
    });
    if (!verified) throw new Error("Firma non valida");

    // 4. Aggiorna il contatore e apre la sessione (con un nuovo id, contro la session fixation)
    salvata.counter = authenticationInfo.newCounter;
    salvata.ultimoUso = new Date().toISOString();
    salvaUtenti(utenti);
    req.session.regenerate((err) => {
      if (err) return res.status(500).json({ errore: "Errore di sessione" });
      req.session.utente = nome;
      res.json({ ok: true, utente: nome });
    });
  } catch (err) {
    res.status(400).json({ errore: err.message });
  }
});

// ========================================================= SESSIONE
app.post("/api/chi-sono", (req, res) => res.json({ utente: req.session.utente ?? null }));

app.post("/api/esci", (req, res) => req.session.destroy(() => res.json({ ok: true })));

// Area riservata: solo per utenti autenticati
app.get("/api/area-riservata", (req, res) => {
  if (!req.session.utente) return res.status(401).json({ errore: "Non autenticato" });
  const { credenziali } = caricaUtenti()[req.session.utente];
  res.json({
    utente: req.session.utente,
    passkey: credenziali.map(({ id, tipo, sincronizzata, provider, creata, ultimoUso }) =>
      ({ id: id.slice(0, 12) + "…", tipo, sincronizzata, provider, creata, ultimoUso })),
  });
});

app.listen(PORT, () => console.log(`🔐 Server passkey su ${ORIGIN}`));
```

### Punti chiave

1. **Sessione** con `express-session`: contiene la challenge in attesa e, dopo il login, il nome dell'utente. Il cookie è `httpOnly` (non leggibile da JavaScript, utile contro XSS) e `sameSite: "strict"` (contro CSRF).
2. **`userID`** è un valore casuale di 16 byte, non lo username.
3. **`attestationType: "none"`**: non chiediamo il certificato del produttore (più privacy, nessuna lista di dispositivi da mantenere).
4. **`supportedAlgorithmIDs: [-8, -7, -257]`**: Ed25519, ECDSA P-256, RSA. Vedi l'esercizio 7 per scoprire cosa succede se lo togli.
5. **`expectedOrigin`** e **`expectedRPID`**: la libreria scarta le risposte generate su un dominio diverso (phishing).
6. **`counter`**: se il contatore non cresce, la libreria segnala un possibile authenticator clonato (0 = non supportato, tipico delle passkey sincronizzate).
7. **`req.session.regenerate()`** dopo il login: nuovo id di sessione, contro la *session fixation*.
8. La libreria per il browser è servita da `node_modules` all'indirizzo `/lib/simplewebauthn/`: nessuna CDN esterna.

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
  <title>Demo Passkey Node.js</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 560px; margin: 3rem auto; padding: 0 1rem; }
    input, button { font-size: 1rem; padding: .5rem .8rem; margin: .2rem 0; }
    pre { background: #111; color: #9f9; padding: 1rem; min-height: 4rem; white-space: pre-wrap; }
  </style>
</head>
<body>
  <h1>🔐 Demo Passkey (Node.js)</h1>
  <p id="stato">…</p>

  <!-- "webauthn" in autocomplete abilita la Conditional UI -->
  <input id="username" placeholder="username" autocomplete="username webauthn">
  <button id="btn-registra">Crea passkey</button>
  <button id="btn-accedi">Accedi con passkey</button>
  <button id="btn-esci">Esci</button>

  <section id="area" hidden>
    <h2>Area riservata: le tue passkey</h2>
    <pre id="passkey"></pre>
  </section>

  <h2>Log</h2>
  <pre id="log"></pre>

  <script type="module" src="app.js"></script>
</body>
</html>
```

### `public/app.js`

```javascript
// ===================================================================
//  Client passkey con @simplewebauthn/browser (modulo ES)
// ===================================================================
import {
  startRegistration,
  startAuthentication,
  browserSupportsWebAuthn,
  browserSupportsWebAuthnAutofill,
} from "/lib/simplewebauthn/index.js";

const $ = (sel) => document.querySelector(sel);
const log = (msg) => ($("#log").textContent += msg + "\n");

async function api(percorso, dati = {}) {
  const r = await fetch(`/api/${percorso}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(dati),
  });
  const json = await r.json();
  if (!r.ok) throw new Error(json.errore);
  return json;
}

// ---- Registrazione ----
async function registra() {
  const optionsJSON = await api("registrazione/opzioni", { username: $("#username").value });
  // startRegistration converte base64url <-> ArrayBuffer e chiama navigator.credentials.create()
  const credenziale = await startRegistration({ optionsJSON });
  const esito = await api("registrazione/verifica", credenziale);
  log("✅ " + esito.messaggio);
}

// ---- Accesso (pulsante o autocompletamento) ----
async function accedi(autofill = false) {
  const optionsJSON = await api("accesso/opzioni");
  const credenziale = await startAuthentication({ optionsJSON, useBrowserAutofill: autofill });
  const esito = await api("accesso/verifica", credenziale);
  log("✅ Accesso effettuato come " + esito.utente);
  await aggiornaStato();
}

async function esci() {
  await api("esci");
  log("👋 Disconnesso");
  await aggiornaStato();
}

async function aggiornaStato() {
  const { utente } = await api("chi-sono");
  $("#stato").textContent = utente ? `Connesso come ${utente}` : "Non connesso";
  $("#area").hidden = !utente;
  if (utente) {
    const dati = await fetch("/api/area-riservata").then((r) => r.json());
    $("#passkey").textContent = JSON.stringify(dati.passkey, null, 2);
  }
}

// ---- Avvio ----
const gestisci = (fn) => () => fn().catch((e) => log("❌ " + e.message));
$("#btn-registra").addEventListener("click", gestisci(registra));
$("#btn-accedi").addEventListener("click", gestisci(() => accedi(false)));
$("#btn-esci").addEventListener("click", gestisci(esci));

if (!browserSupportsWebAuthn()) {
  log("❌ Questo browser non supporta WebAuthn");
} else if (await browserSupportsWebAuthnAutofill()) {
  // Conditional UI: le passkey compaiono tra i suggerimenti del campo username.
  // La richiesta resta "in attesa" e viene annullata se l'utente preme un pulsante:
  // non è un errore, quindi lo scriviamo solo nella console.
  accedi(true).catch((e) => console.debug("Autofill interrotto:", e.name));
}
aggiornaStato();
```

### Conditional UI

Grazie a `autocomplete="username webauthn"` e a `startAuthentication({ useBrowserAutofill: true })`, quando l'utente clicca sul campo username il browser propone le passkey salvate **insieme** alle password memorizzate. È il modo consigliato per introdurre le passkey in un sito che ha già un login tradizionale.

---

## Step 4 - Avvio e primo test

```bash
npm run dev        # avvia il server e lo riavvia a ogni modifica dei file
```

```
🔐 Server passkey su http://localhost:3000
```

1. Apri **http://localhost:3000**
2. Inserisci uno username e premi **Crea passkey** → conferma con impronta/volto/PIN
3. Ricarica la pagina, clicca nel campo username: compare la passkey tra i suggerimenti (Conditional UI)
4. In alternativa premi **Accedi con passkey**
5. Dopo il login compare l'**Area riservata** con l'elenco delle tue passkey

Senza un authenticator reale: Chrome **DevTools → More tools → WebAuthn → Enable virtual authenticator environment → Add** (protocol `ctap2`, transport `internal`, resident keys e user verification abilitati).

> 💡 Porta occupata? Avvia con `PORT=3001 npm run dev` (PowerShell: `$env:PORT=3001; npm run dev`): `ORIGIN` si adegua automaticamente.

---

## Step 5 - Analizzare i dati

### `data/utenti.json`

```json
{
  "alice": {
    "id": "syRut5AKzEVBBwUvLYEXlA",
    "credenziali": [
      {
        "id": "MBzGziAob02m5B7HackVcQ",
        "publicKey": "pQECAyYgASFYIJMLXb8Zl2MiQh3SEKLq1X48ls1GdM4_TklOf7vYANBdIlggxJvqpCUyPF2x5qYT41pE-ODeL5CweKOKoc4TbD8Bu5U",
        "counter": 0,
        "transports": ["internal", "hybrid"],
        "tipo": "multiDevice",
        "sincronizzata": true,
        "provider": "iCloud Keychain",
        "creata": "2026-12-12T12:21:18.193Z",
        "ultimoUso": "2026-12-12T12:21:18.245Z"
      }
    ]
  }
}
```

- `publicKey` è una chiave **COSE** codificata in **CBOR** (poi in base64url). Il campo `provider` viene ricavato dall'**AAGUID** dell'authenticator grazie a un elenco incluso in SimpleWebAuthn; se il dispositivo non è nell'elenco compare `sconosciuto`.
- `tipo: "multiDevice"` e `sincronizzata: true` corrispondono ai flag **BE** e **BS** di `authenticatorData`.

### Decodificare la chiave COSE

Crea il file `decodifica.js` nella cartella del progetto:

```javascript
// Decodifica le chiavi pubbliche COSE salvate in data/utenti.json
import { readFileSync } from "node:fs";
import { decodeCredentialPublicKey } from "@simplewebauthn/server/helpers";

// Il significato delle etichette negative dipende dal tipo di chiave (kty)
const ETICHETTE = {
  1: { 1: "kty", 3: "alg", "-1": "crv", "-2": "x" },              // OKP: Ed25519
  2: { 1: "kty", 3: "alg", "-1": "crv", "-2": "x", "-3": "y" },   // EC2: P-256
  3: { 1: "kty", 3: "alg", "-1": "n", "-2": "e" },                // RSA
};
const utenti = JSON.parse(readFileSync("./data/utenti.json", "utf8"));

for (const [nome, utente] of Object.entries(utenti)) {
  for (const c of utente.credenziali) {
    const cose = decodeCredentialPublicKey(new Uint8Array(Buffer.from(c.publicKey, "base64url")));
    const nomi = ETICHETTE[cose.get(1)] ?? {};
    console.log(`Utente: ${nome} - credenziale ${c.id.slice(0, 10)}…`);
    for (const [chiave, valore] of cose) {
      const testo = valore instanceof Uint8Array ? Buffer.from(valore).toString("hex") : valore;
      console.log(`  ${nomi[chiave] ?? "?"} (${chiave}): ${testo}`);
    }
  }
}
```

```bash
node decodifica.js
```

Output di esempio con due passkey diverse:

```
Utente: alice - credenziale 1Ws4tiYnN1…
  kty (1): 1
  alg (3): -8
  crv (-1): 6
  x (-2): a18f0fc80341c9bfe6b9392ea3d724dbddd81fd3d4ae0b3de70f485514c26b54
Utente: bob - credenziale MBzGziAob0…
  kty (1): 2
  alg (3): -7
  crv (-1): 1
  x (-2): 930b5dbf19976322421dd210a2ead57e3c96cd4674ce3f4e494e7fbbd800d05d
  y (-3): c49beaa425323c5db1e6a613e35a44f8e0de2f90b078a38aa1ce136c3f01bb95
```

| Campo | Ed25519 (alice) | ECDSA P-256 (bob) |
|-------|-----------------|-------------------|
| `kty` | 1 = OKP (*Octet Key Pair*, curve di Edwards) | 2 = EC2 (curva ellittica, coordinate x,y) |
| `alg` | -8 = EdDSA | -7 = ES256 |
| `crv` | 6 = Ed25519 | 1 = P-256 |
| chiave | `x`: 32 byte | `x`, `y`: punto pubblico $Q = d \cdot G$ |

L'authenticator sceglie **il primo algoritmo che supporta** nell'elenco `pubKeyCredParams` inviato dal server: con `[-8, -7, -257]` un authenticator che conosce Ed25519 userà Ed25519 (è il caso dell'authenticator virtuale di Chrome), molti altri useranno ES256. Vedi il [Capitolo 10](../10_crittografia_a_curva_ellittica_ecc.md) e la [Guida alle Passkey](../11_guida_passkey.md#4-la-crittografia-dietro-le-passkey).

---

## Step 6 - Test di sicurezza

### Test A - Phishing (origin diversa)

Apri **http://127.0.0.1:3000** e prova ad accedere: il browser blocca l'operazione con `SecurityError`, perché l'rpId `localhost` non corrisponde all'origin.

### Test B - Replay

DevTools → Network → clic destro su `accesso/verifica` → **Copy as fetch** → incolla nella Console ed esegui. Il server risponde `400 Nessuna challenge attiva`.

### Test C - Accesso all'area riservata senza login

```bash
curl -i http://localhost:3000/api/area-riservata
```

Risposta: `401 {"errore":"Non autenticato"}`.

### Risultati attesi (verificati con un client di test automatico e con Chromium + authenticator virtuale)

| Test | Risposta del server |
|------|---------------------|
| Registrazione corretta | `200 {"ok":true,"messaggio":"Passkey registrata per alice"}` |
| Login corretto | `200 {"ok":true,"utente":"alice"}` |
| Stessa risposta inviata due volte | `400 Nessuna challenge attiva` |
| Origin `http://evil.localhost:8000` | `400 Unexpected response origin "http://evil.localhost:8000", expected one of: http://localhost:3000` |
| Firma modificata di un bit | `400 Firma non valida` |

---

## Verifica e troubleshooting

| Problema | Causa probabile | Soluzione |
|----------|-----------------|-----------|
| `SyntaxError: Cannot use import statement outside a module` | Manca `"type": "module"` | `npm pkg set type=module` |
| `Unsupported engine` / errori all'avvio | Node.js troppo vecchio | Installa Node.js 22 o successivo |
| `Failed to resolve module specifier` nel browser | Percorso della libreria errato | Verifica che `/lib/simplewebauthn/index.js` sia raggiungibile |
| `SecurityError` | Sito aperto con IP o `127.0.0.1` | Usa `http://localhost:3000` |
| `Unexpected response origin` | `ORIGIN` diverso dall'URL nella barra | Avvia con la porta corretta (`PORT=...`) |
| `Nessuna challenge attiva` | Server riavviato (le sessioni sono in memoria) o cookie bloccati | Ricarica la pagina e riprova |
| `Passkey sconosciuta` | `utenti.json` cancellato ma passkey ancora sul dispositivo | Elimina la passkey dal gestore del sistema operativo |
| `ExperimentalWarning: ... ML-DSA-44 Web Crypto API` | SimpleWebAuthn verifica se Node supporta le firme post-quantistiche | Avviso innocuo (vedi esercizio 7) |

---

## Esercizi

### Livello base

1. **Due dispositivi**: registra una seconda passkey usando il telefono (opzione *Usa un telefono o tablet* → QR code). Come cambiano `transports` e `provider` nel file `utenti.json`?
2. **Contatore**: con l'authenticator virtuale di Chrome osserva il *Sign Count* dopo alcuni login e confrontalo con il campo `counter` salvato. Perché le passkey sincronizzate di solito hanno contatore 0?
3. **Logout e sessione**: dopo il logout prova a chiamare `/api/area-riservata`. Che codice HTTP ottieni? Dove è memorizzato lo stato della sessione?

### Livello intermedio

4. **Revoca**: aggiungi una rotta `DELETE /api/passkey/:id` che consente all'utente autenticato di eliminare una propria passkey, impedendo di eliminare l'ultima rimasta.
5. **Scadenza challenge**: salva in sessione anche `Date.now()` e rifiuta le risposte dopo 2 minuti. Che cosa succede se usi il parametro `timeout` delle opzioni?
6. **Database**: sostituisci il file JSON con il modulo integrato `node:sqlite` (Node 22.5+) o con MySQL/PostgreSQL.
7. **Passkey post-quantistiche**: rimuovi `supportedAlgorithmIDs` da `generateRegistrationOptions()` e guarda in DevTools → Network la risposta di `registrazione/opzioni`. Qual è il primo algoritmo in `pubKeyCredParams`? Cerca a cosa corrisponde l'identificatore COSE **-48** e collegalo al [Capitolo 11 (ML-DSA)](../11_altri_algoritmi_asimmetrici.md#8-crittografia-post-quantistica). Il tuo authenticator lo supporta, o ripiega su ES256?

### Livello avanzato

8. **Signal API**: quando l'utente elimina una passkey dal server, il suo dispositivo continua a proporla. Studia `PublicKeyCredential.signalUnknownCredential()` (WebAuthn Level 3) e la funzione `sendSignal` di `@simplewebauthn/browser`, e usale per avvisare il credential manager.
9. **HTTPS e dominio reale**: pubblica l'app dietro un reverse proxy (Caddy/Nginx) con certificato Let's Encrypt. Imposta `cookie.secure: true`, `app.set("trust proxy", 1)` e aggiorna `RP_ID`/`ORIGIN`.
10. **Confronto PHP vs Node.js**: confronta il codice di questa esercitazione con l'[esercitazione PHP](es03_passkey_php.md). Quali controlli fa la libreria e quali devi fare tu? Compila la tabella:

| Controllo | PHP (lbuchs) | Node (SimpleWebAuthn) |
|-----------|--------------|-----------------------|
| challenge | | |
| origin esatta | | |
| rpIdHash | | |
| flag UP/UV | | |
| firma | | |
| contatore | | |
| userHandle ↔ utente | | |

### Domande di riflessione

1. Perché `generateAuthenticationOptions()` viene chiamata **senza** `allowCredentials`? Quale vantaggio di privacy e usabilità offre?
2. Che cosa rischieresti se la challenge fosse generata nel browser invece che sul server?
3. Il server è stato violato e l'attaccante ha letto `utenti.json`. Che cosa può fare? E se avesse letto anche la memoria del processo (sessioni attive)?

---

## 🔗 Collegamenti

- **Teoria**: [Guida alle Passkey](../11_guida_passkey.md)
- **Stessa esercitazione in PHP**: [Esercitazione 3 - Passkey con PHP](es03_passkey_php.md)
- **Indice**: [Torna all'indice](../../README.md#indice-rapido)

## 📚 Riferimenti

- SimpleWebAuthn: https://simplewebauthn.dev
- Express: https://expressjs.com
- W3C Web Authentication: https://www.w3.org/TR/webauthn/
- passkeys.dev: https://passkeys.dev
- Chrome DevTools, emulare authenticator WebAuthn: https://developer.chrome.com/docs/devtools/webauthn
