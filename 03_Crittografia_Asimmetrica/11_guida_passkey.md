# Capitolo 11.1 - Guida alle Passkey (FIDO2 / WebAuthn)

> **Corso**: Sistemi e Reti 3  
> **Parte**: 3 - Crittografia Asimmetrica  
> **Autore**: Prof. Filippo Bilardo  
> **Prerequisiti**: [Cap. 7 - Introduzione](07_introduzione_alla_crittografia_asimmetrica.md), [Cap. 10 - ECC](10_crittografia_a_curva_ellittica_ecc.md), [funzioni hash (Cap. 12)](../04_Hash_Integrita/12_funzioni_hash_crittografiche.md)

---

## Indice

1. [Perché serve qualcosa di meglio delle password](#1-perché-serve-qualcosa-di-meglio-delle-password)
2. [Che cos'è una passkey](#2-che-cosè-una-passkey)
3. [Ecosistema e terminologia](#3-ecosistema-e-terminologia)
4. [La crittografia dietro le passkey](#4-la-crittografia-dietro-le-passkey)
5. [Registrazione: come nasce una passkey](#5-registrazione-come-nasce-una-passkey)
6. [Autenticazione: come si usa una passkey](#6-autenticazione-come-si-usa-una-passkey)
7. [Perché le passkey resistono al phishing](#7-perché-le-passkey-resistono-al-phishing)
8. [Passkey sincronizzate e passkey legate al dispositivo](#8-passkey-sincronizzate-e-passkey-legate-al-dispositivo)
9. [Laboratorio 1: simulare una passkey in Python](#9-laboratorio-1-simulare-una-passkey-in-python)
10. [Laboratorio 2: login con passkey su un sito web](#10-laboratorio-2-login-con-passkey-su-un-sito-web)
11. [Guida pratica per l'utente](#11-guida-pratica-per-lutente)
12. [Limiti, rischi e attacchi residui](#12-limiti-rischi-e-attacchi-residui)
13. [Best practices](#13-best-practices)
14. [Esercizi](#14-esercizi)

---

## 1. Perché serve qualcosa di meglio delle password

Le password sono un **segreto condiviso**: lo conoscono sia l'utente sia il server (o almeno il server ne conserva un hash). Questo modello ha difetti strutturali:

| Problema | Esempio | Conseguenza |
|----------|---------|-------------|
| **Phishing** | Pagina clone `banca-esernpio.it` | L'utente consegna la password all'attaccante |
| **Riuso** | Stessa password su 10 siti | Un solo data breach apre tutti gli account (*credential stuffing*) |
| **Data breach** | Furto del database degli hash | Cracking offline (vedi [Password Security](../07_Applicazioni_Pratiche/23_password_security.md)) |
| **Password deboli** | `Estate2026!` | Attacchi a dizionario |
| **Keylogger / shoulder surfing** | Malware, sguardi indiscreti | La password viene copiata |

Il secondo fattore (MFA) aiuta, ma non tutti i fattori sono uguali:

| Metodo | Resiste al data breach? | Resiste al phishing? | Note |
|--------|:-----------------------:|:--------------------:|------|
| Solo password | ❌ | ❌ | |
| Password + SMS OTP | ⚠️ | ❌ | SIM swapping, il codice si può inoltrare |
| Password + TOTP (app) | ✅ | ❌ | Un proxy di phishing (*AiTM*, es. Evilginx) inoltra il codice in tempo reale |
| Password + notifica push | ✅ | ❌ | *MFA fatigue*: l'utente approva per sfinimento |
| **Passkey (FIDO2)** | ✅ | ✅ | La firma è legata al dominio reale |

> 💡 **Idea chiave**: invece di un segreto condiviso, usiamo la **crittografia asimmetrica**. Il server conosce solo la **chiave pubblica**; la **chiave privata** non lascia mai il dispositivo dell'utente. È lo stesso principio dell'[autenticazione SSH a chiave pubblica](esercitazioni/es01_ssh_auth.md), portato nel browser e reso usabile da chiunque.

---

## 2. Che cos'è una passkey

Una **passkey** è una credenziale FIDO2/WebAuthn composta da:

- una **coppia di chiavi asimmetriche** generata **apposta per un solo sito** (per un *rpId*, es. `github.com`);
- una **chiave privata** custodita nell'*authenticator* (telefono, PC, chiave di sicurezza) e protetta da biometria o PIN;
- una **chiave pubblica** consegnata al sito al momento della registrazione;
- metadati: `credentialId`, `user.id` (handle opaco dell'utente), nome visualizzato.

```
           Dispositivo dell'utente                         Server del sito
 ┌─────────────────────────────────────┐        ┌──────────────────────────────┐
 │  🔐 Authenticator                   │        │  Database utenti             │
 │   ├─ rpId: github.com               │        │   ├─ username: alice         │
 │   ├─ credentialId: 8f3a...          │        │   ├─ credentialId: 8f3a...   │
 │   ├─ K_priv  (NON esce mai)         │        │   ├─ K_pub (P-256)           │
 │   └─ sbloccata con 👆 / PIN / 🙂    │        │   └─ signCount               │
 └─────────────────────────────────────┘        └──────────────────────────────┘
```

Per accedere, il server invia una **challenge** casuale; il dispositivo la **firma** con la chiave privata dopo che l'utente ha confermato con impronta/volto/PIN; il server **verifica la firma** con la chiave pubblica. Nessun segreto viaggia sulla rete e nessun segreto riutilizzabile è salvato sul server.

### Cosa NON è una passkey

- ❌ Non è una password salvata nel password manager.
- ❌ L'impronta digitale **non viene inviata al sito**: la biometria serve solo a sbloccare localmente la chiave privata (*user verification*).
- ❌ Non è un codice OTP: non c'è nulla da digitare o da copiare.

---

## 3. Ecosistema e terminologia

### Standard

| Sigla | Ente | Cosa definisce |
|-------|------|----------------|
| **FIDO2** | FIDO Alliance + W3C | Nome "ombrello" = WebAuthn + CTAP2 |
| **WebAuthn** | W3C (Level 2, Level 3) | API JavaScript del browser: `navigator.credentials.create()` / `.get()` |
| **CTAP2** | FIDO Alliance | Protocollo browser ↔ authenticator esterno (USB, NFC, Bluetooth) |
| **U2F / CTAP1** | FIDO Alliance | Predecessore (solo secondo fattore, niente login senza password) |
| **Passkey** | FIDO Alliance, Apple, Google, Microsoft | Nome commerciale delle credenziali FIDO2 *discoverable*, spesso sincronizzate |

### Gli attori

```
  👤 Utente
    │  impronta / volto / PIN
    ▼
  🔐 Authenticator ◄──── CTAP2 ────► 🌐 Browser / Client ◄──── HTTPS ────► 🏦 Relying Party (RP)
  (genera e custodisce               (conosce l'ORIGIN reale               (il sito: genera challenge,
   le chiavi private)                 della pagina)                         conserva chiavi pubbliche)
```

- **Relying Party (RP)**: il sito/servizio. È identificato da un **rpId**, un dominio (es. `example.com`) che deve coincidere con il dominio della pagina o esserne un suffisso registrabile (`login.example.com` può usare `example.com`, non `evil.com`).
- **Client / User Agent**: il browser o il sistema operativo. Applica le regole di sicurezza (HTTPS obbligatorio, controllo rpId ↔ origin).
- **Authenticator**:
  - **platform** (integrato): Touch ID / Face ID, Windows Hello, sblocco Android, TPM;
  - **roaming** (esterno): chiavi di sicurezza USB/NFC (es. YubiKey, Titan, SoloKey);
  - **hybrid** (ex caBLE): il telefono fa da authenticator per un PC: il PC mostra un **QR code**, il telefono lo scansiona e la vicinanza fisica è verificata via **Bluetooth**.
- **Credential provider**: chi conserva e sincronizza le passkey: Portachiavi iCloud, Gestore password di Google, Windows Hello, 1Password, Bitwarden, KeePassXC…

---

## 4. La crittografia dietro le passkey

### Algoritmi (identificatori COSE)

Il sito dichiara quali algoritmi accetta tramite `pubKeyCredParams`, in ordine di preferenza:

| COSE `alg` | Nome | Algoritmo | Capitolo |
|-----------:|------|-----------|----------|
| **-7** | ES256 | **ECDSA su P-256 con SHA-256** (il più diffuso) | [Cap. 10](10_crittografia_a_curva_ellittica_ecc.md) |
| -8 | EdDSA | Ed25519 | [Cap. 10](10_crittografia_a_curva_ellittica_ecc.md) |
| -257 | RS256 | RSA PKCS#1 v1.5 con SHA-256 (compatibilità Windows Hello/TPM) | [Cap. 8](08_rsa_rivest-shamir-adleman.md) |

> Le chiavi pubbliche viaggiano in formato **COSE_Key** (RFC 9052/9053), codificate in **CBOR** (un "JSON binario", RFC 8949).

### Le tre garanzie crittografiche

1. **Challenge–response con firma digitale** → il server sa che chi risponde possiede la chiave privata, senza che questa venga mai trasmessa.
2. **Hash del dominio (`rpIdHash`) e origin firmati** → la firma vale solo per il sito legittimo (anti-phishing).
3. **Challenge casuale e usa-e-getta** → una risposta intercettata non può essere riutilizzata (anti-replay).

### Cosa viene firmato esattamente

```
clientDataJSON = {"type":"webauthn.get",
                  "challenge":"<challenge del server in base64url>",
                  "origin":"https://example.com"}        ← scritto dal BROWSER, non dal sito

authenticatorData = rpIdHash ‖ flags ‖ signCount ‖ [estensioni]
                    32 byte    1 byte  4 byte

firma = Sign_Kpriv( authenticatorData ‖ SHA-256(clientDataJSON) )
```

### Struttura di `authenticatorData`

| Campo | Byte | Contenuto |
|-------|-----:|-----------|
| `rpIdHash` | 32 | SHA-256 dell'rpId (es. `SHA-256("example.com")`) |
| `flags` | 1 | bit 0 **UP** (utente presente), bit 2 **UV** (utente verificato), bit 3 **BE** (backup eligible), bit 4 **BS** (backup state), bit 6 **AT** (dati credenziale presenti), bit 7 **ED** (estensioni) |
| `signCount` | 4 | Contatore delle firme (big-endian); 0 se non supportato |
| `attestedCredentialData` | var. | Solo in registrazione: `AAGUID` (16, modello di authenticator) ‖ lunghezza id (2) ‖ `credentialId` ‖ chiave pubblica COSE |

---

## 5. Registrazione: come nasce una passkey

In WebAuthn le procedure si chiamano **cerimonie** (*ceremonies*).

```
Browser (example.com)                Server (RP)                     Authenticator
      │                                   │                                │
      │ 1. "Voglio creare una passkey"    │                                │
      ├──────────────────────────────────►│                                │
      │ 2. options: challenge, rp, user,  │                                │
      │    pubKeyCredParams, ...          │                                │
      │◄──────────────────────────────────┤                                │
      │ 3. navigator.credentials.create() │                                │
      │    + controllo rpId ↔ origin      ├───────────────────────────────►│
      │                                   │  4. 👆 verifica utente         │
      │                                   │  5. genera NUOVA coppia chiavi │
      │                                   │     per rpId                   │
      │ 6. credentialId, K_pub,           │◄───────────────────────────────┤
      │    authenticatorData, attestation │                                │
      │ 7. invio risposta                 │                                │
      ├──────────────────────────────────►│ 8. verifica challenge, origin, │
      │                                   │    rpIdHash, flag UP/UV        │
      │                                   │ 9. salva credentialId + K_pub  │
```

### Opzioni inviate dal server (`PublicKeyCredentialCreationOptions`)

```json
{
  "challenge": "yWpiGDPhebGsckH5h2qA0hc4d7-x4hnO28aPGVQkD3I",
  "rp":   { "id": "example.com", "name": "Example S.p.A." },
  "user": { "id": "DOhPNLK8qu3KYx3ZE9mMuQ", "name": "alice@example.com", "displayName": "Alice" },
  "pubKeyCredParams": [ { "type": "public-key", "alg": -7 },
                        { "type": "public-key", "alg": -8 },
                        { "type": "public-key", "alg": -257 } ],
  "authenticatorSelection": { "residentKey": "required", "userVerification": "preferred" },
  "excludeCredentials": [],
  "attestation": "none",
  "timeout": 60000
}
```

| Campo | Significato |
|-------|-------------|
| `challenge` | ≥ 16 byte casuali da CSPRNG, conservati lato server per la verifica |
| `user.id` | Handle **opaco e casuale** (non l'email: finisce sull'authenticator) |
| `residentKey: "required"` | Credenziale *discoverable*: il login funziona senza digitare lo username |
| `userVerification` | `required` / `preferred` / `discouraged`: biometria o PIN |
| `excludeCredentials` | Passkey già registrate: evita duplicati sullo stesso dispositivo |
| `attestation` | `none` per i siti pubblici; `direct`/`enterprise` se serve sapere il **modello** di authenticator |

### Cosa verifica il server

1. `clientDataJSON.type == "webauthn.create"`
2. `challenge` uguale a quella emessa (e poi **cancellata**)
3. `origin` uguale all'origin atteso (es. `https://example.com`)
4. `rpIdHash == SHA-256(rpId)`
5. flag **UP** = 1 (e **UV** = 1 se richiesto)
6. algoritmo della chiave tra quelli ammessi
7. (opzionale) attestation valida e AAGUID in una lista di modelli consentiti
8. `credentialId` non già associato ad altro utente

Poi salva: `credentialId`, **chiave pubblica**, `signCount`, `transports`, flag BE/BS, data di creazione.

---

## 6. Autenticazione: come si usa una passkey

```
Browser (example.com)                Server (RP)                     Authenticator
      │ 1. "Voglio accedere"              │                                │
      ├──────────────────────────────────►│                                │
      │ 2. challenge, rpId,               │                                │
      │    allowCredentials: []           │                                │
      │◄──────────────────────────────────┤                                │
      │ 3. navigator.credentials.get()    ├───────────────────────────────►│
      │                                   │  4. mostra passkey per rpId    │
      │                                   │  5. 👆 verifica utente         │
      │                                   │  6. firma authData ‖ H(client) │
      │ 7. credentialId, authData,        │◄───────────────────────────────┤
      │    clientDataJSON, firma,         │                                │
      │    userHandle                     │                                │
      ├──────────────────────────────────►│ 8. cerca K_pub da credentialId │
      │                                   │ 9. verifica firma + challenge  │
      │                                   │    + origin + rpIdHash + flag  │
      │ 10. ✅ sessione autenticata       │◄─ aggiorna signCount           │
```

- `allowCredentials` **vuoto** → flusso *usernameless*: il dispositivo propone le passkey salvate per quel sito.
- Con la **Conditional UI** (`mediation: "conditional"`) le passkey compaiono nel menu di autocompletamento del campo username, accanto alle password salvate: è il modo più fluido per introdurle in un sito esistente.
- Il `signCount` serve a rilevare **authenticator clonati**: se il contatore non cresce rispetto a quello memorizzato, qualcosa non va. Le passkey sincronizzate di solito restituiscono sempre **0** (contatore non supportato), che va accettato.

---

## 7. Perché le passkey resistono al phishing

Immaginiamo che Alice clicchi un link verso `https://banca-esernpio.it`, clone perfetto di `https://banca-esempio.it`.

| Passo | Con password + OTP | Con passkey |
|-------|--------------------|-------------|
| Il sito falso chiede le credenziali | Alice digita password e OTP | Il sito falso chiede una firma |
| Cosa può fare l'attaccante | Inoltra tutto alla banca vera in tempo reale (**AiTM**) | **(a)** chiede una firma per rpId `banca-esempio.it` → il **browser rifiuta**, perché l'origin è `banca-esernpio.it`; **(b)** usa rpId `banca-esernpio.it` → l'**authenticator** non ha passkey per quel dominio; **(c)** inoltra la challenge della banca vera → la firma contiene `origin: https://banca-esernpio.it` e il **server** la scarta |
| Esito | ❌ Account compromesso | ✅ Attacco fallito |

> 🔑 Il punto decisivo: **non è l'utente** a dover riconoscere il sito falso. Il controllo del dominio è fatto da browser, authenticator e server, con la crittografia. Il "fattore umano" esce dall'equazione.

Altre proprietà:

- **Data breach del server** → l'attaccante ottiene solo **chiavi pubbliche**: non servono per accedere e non c'è nulla da "craccare" offline.
- **Nessun riuso** → ogni sito ha una coppia di chiavi diversa: il furto in un sito non impatta gli altri.
- **Privacy** → siti diversi vedono chiavi diverse: non possono correlare l'utente tramite la credenziale.

---

## 8. Passkey sincronizzate e passkey legate al dispositivo

| | **Sincronizzate** (multi-device) | **Device-bound** (single-device) |
|---|---|---|
| Dove vive la chiave privata | Credential manager, sincronizzata **cifrata end-to-end** tra i dispositivi dell'utente | Solo nel chip sicuro del dispositivo (Secure Element, TPM, chiave hardware) |
| Esempi | Portachiavi iCloud, Google Password Manager, 1Password, Bitwarden | YubiKey, Windows Hello (non sincronizzato), smart card |
| Flag `authenticatorData` | BE = 1, BS = 1 | BE = 0, BS = 0 |
| Perdita del dispositivo | Nessun problema: è su altri dispositivi | Serve una seconda chiave o un metodo di recupero |
| Copia della chiave | Possibile (via account cloud) | Impossibile per costruzione |
| Uso tipico | Utenti consumer | Aziende, admin, account ad altissimo rischio |
| Attestation affidabile | Generalmente no | Sì (AAGUID + certificato del produttore) |

> 📌 Le linee guida **NIST SP 800-63B-4** (2025) riconoscono anche gli authenticator sincronizzabili come autenticazione **resistente al phishing** (livello AAL2); per AAL3 servono invece authenticator con chiave **non esportabile**.

### E se il dispositivo non ha il riconoscimento biometrico?

Le passkey funzionano anche **senza impronta né riconoscimento del volto**. WebAuthn non richiede la biometria. Richiede la **verifica dell'utente** (*user verification*, flag **UV**): il dispositivo deve accertare che chi lo usa sia il suo proprietario. La biometria è solo il modo più comodo per farlo. In sua assenza si usa il **blocco schermo** del dispositivo: PIN, sequenza o password.

| Dispositivo senza biometria | Verifica dell'utente usata |
|-----------------------------|----------------------------|
| PC Windows senza lettore di impronte né webcam IR | **PIN di Windows Hello** |
| Mac senza Touch ID | **Password di accesso** dell'utente macOS |
| Smartphone / tablet Android | **PIN, sequenza o password** del blocco schermo |
| iPhone / iPad | **Codice di sblocco** del dispositivo |
| Password manager (1Password, Bitwarden, …) | Sblocco della cassaforte (**password principale** o PIN dell'app) |
| Chiave di sicurezza FIDO2 senza sensore | **PIN della chiave**, digitato sul PC, più il tocco sulla chiave |

**Cosa cambia per il sito: nulla.** L'authenticator imposta UV = 1 in entrambi i casi e firma la challenge nello stesso modo. Il server non sa se l'utente ha usato l'impronta o il PIN. È una scelta voluta, a tutela della privacy: il sito non riceve mai informazioni biometriche. Un sito che chiede `userVerification: "required"` accetta quindi anche il PIN.

**Il PIN del dispositivo non è una password**, anche se sembra:

- **non viaggia sulla rete**: lo verifica il dispositivo stesso, di solito nel chip sicuro (Secure Enclave, TPM);
- **serve solo con il dispositivo in mano**: un attaccante remoto non può usarlo, perché gli manca la chiave privata;
- **è protetto dai tentativi ripetuti** (*anti-hammering*): dopo alcuni errori il dispositivo si blocca o impone attese crescenti. Ad esempio il TPM blocca i tentativi su Windows Hello. Una chiave FIDO2 blocca la funzione FIDO dopo 8 PIN errati, e per riattivarla va azzerata, perdendo le passkey.

Il rischio residuo è chi **spia il PIN e poi ruba il dispositivo** (*shoulder surfing* seguito da furto): con entrambi può sbloccare le passkey. La biometria riduce questo rischio, perché si digita il PIN più di rado. Contromisure utili sono un PIN lungo e funzioni come la *Protezione dispositivo rubato* di iOS. Quest'ultima richiede la biometria per le operazioni sensibili quando il telefono è lontano dai luoghi abituali.

**Casi particolari**

- **Nessun blocco schermo impostato**: iOS e Android **non permettono di creare passkey**. Senza blocco chiunque abbia in mano il dispositivo potrebbe autenticarsi al posto del proprietario.
- **Chiave di sicurezza solo U2F o senza PIN**: può dimostrare solo la presenza (UP = 1, tocco), non la verifica (UV = 0). Se il sito chiede `userVerification: "required"`, la registrazione fallisce. Con `"preferred"` viene accettata, ma vale come semplice fattore di possesso ("qualcosa che hai").
- **PC senza biometria, ma con uno smartphone**: si può usare il flusso **ibrido** (QR code + Bluetooth, vedi §11). La verifica avviene sul telefono con impronta o PIN.

**Collegamento con la sincronizzazione.** Il blocco schermo protegge anche la sincronizzazione. Le passkey sono cifrate end-to-end. Per recuperarle su un nuovo dispositivo serve, oltre alla password dell'account cloud, il **codice di sblocco di un dispositivo già registrato**: il codice dell'iPhone per il Portachiavi iCloud, il blocco schermo Android o il PIN del Gestore password di Google. Per questo il PIN del dispositivo va scelto con la stessa cura di una password importante.

### Account recovery: il vero anello debole

Se il recupero dell'account avviene con "inserisci l'email e clicca il link", la sicurezza complessiva **scende al livello dell'email**. Strategie consigliate:

- registrare **almeno due** passkey (es. telefono + chiave hardware o PC);
- mantenere un metodo di recupero robusto (codici di recupero stampati, verifica d'identità);
- non lasciare attivi metodi deboli (SMS) come scorciatoia: un attaccante sceglierà sempre la porta più debole (*downgrade attack*).

---

## 9. Laboratorio 1: simulare una passkey in Python

Obiettivo: implementare **da zero** i tre attori (authenticator, browser, server) con la libreria `cryptography` e osservare come vengono bloccati replay, phishing e manomissioni.

```bash
pip install cryptography
python passkey_sim.py
```

> ⚠️ Codice **didattico**: niente CBOR/COSE, attestation o gestione degli errori completa. Nei progetti reali si usa una libreria certificata (vedi Laboratorio 2).

```python
"""
Simulazione didattica di una passkey (WebAuthn/FIDO2) con la libreria cryptography.

Attori:
  - Authenticator : custodisce le chiavi private (es. Touch ID, Windows Hello, YubiKey)
  - Browser       : conosce l'ORIGIN reale della pagina e costruisce clientDataJSON
  - RelyingParty  : il server del sito; conserva SOLO le chiavi pubbliche

NON usare in produzione: serve solo a capire il protocollo.
"""
import base64
import hashlib
import json
import os
import struct
from urllib.parse import urlparse

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


# Bit dei flag di authenticatorData (WebAuthn §6.1)
FLAG_UP = 0x01  # User Present  (l'utente ha toccato/confermato)
FLAG_UV = 0x04  # User Verified (biometria o PIN verificati)
FLAG_BE = 0x08  # Backup Eligible (passkey sincronizzabile)
FLAG_BS = 0x10  # Backup State    (passkey attualmente sincronizzata)
FLAG_AT = 0x40  # Attested credential data presente


# ---------------------------------------------------------------- Authenticator
class Authenticator:
    """Dispositivo che genera e custodisce le chiavi private (mai esportate)."""

    def __init__(self, nome: str, sincronizzato: bool = True):
        self.nome = nome
        self.sincronizzato = sincronizzato
        self._credenziali = {}  # cred_id -> dati (chiave privata inclusa)

    def _flags(self, extra: int = 0) -> int:
        f = FLAG_UP | FLAG_UV | extra  # simuliamo che l'utente usi impronta/PIN
        if self.sincronizzato:
            f |= FLAG_BE | FLAG_BS
        return f

    def make_credential(self, rp_id: str, user_handle: bytes, client_data_hash: bytes):
        """Registrazione: genera una NUOVA coppia di chiavi solo per questo rp_id."""
        private_key = ec.generate_private_key(ec.SECP256R1())  # ES256 = ECDSA P-256
        cred_id = os.urandom(16)
        self._credenziali[cred_id] = {
            "rp_id": rp_id,
            "user_handle": user_handle,
            "private_key": private_key,
            "sign_count": 0,
        }
        public_key = private_key.public_key()
        # authenticatorData = rpIdHash(32) | flags(1) | signCount(4) | dati credenziale
        auth_data = sha256(rp_id.encode()) + bytes([self._flags(FLAG_AT)]) + struct.pack(">I", 0)
        # Attestation "none": nessuna firma del produttore, solo la chiave pubblica
        return cred_id, public_key, auth_data

    def get_assertion(self, rp_id: str, client_data_hash: bytes):
        """Autenticazione: cerca una credenziale PER QUESTO rp_id e firma la challenge."""
        for cred_id, c in self._credenziali.items():
            if c["rp_id"] == rp_id:  # isolamento per dominio
                c["sign_count"] += 1
                auth_data = (
                    sha256(rp_id.encode())
                    + bytes([self._flags()])
                    + struct.pack(">I", c["sign_count"])
                )
                signature = c["private_key"].sign(
                    auth_data + client_data_hash, ec.ECDSA(hashes.SHA256())
                )
                return cred_id, auth_data, signature, c["user_handle"]
        raise LookupError(f"[{self.nome}] nessuna passkey per '{rp_id}'")


# ---------------------------------------------------------------------- Browser
class Browser:
    """Il browser conosce l'origin REALE della scheda: il sito non può mentire."""

    def __init__(self, authenticator: Authenticator):
        self.authenticator = authenticator

    @staticmethod
    def _rp_id_valido(rp_id: str, origin: str) -> bool:
        host = urlparse(origin).hostname or ""
        return urlparse(origin).scheme == "https" and (
            host == rp_id or host.endswith("." + rp_id)
        )

    def _client_data(self, tipo: str, challenge: bytes, origin: str) -> bytes:
        return json.dumps(
            {"type": tipo, "challenge": b64url(challenge), "origin": origin},
            separators=(",", ":"),
        ).encode()

    def create(self, origin: str, options: dict):
        rp_id = options["rp_id"]
        if not self._rp_id_valido(rp_id, origin):
            raise PermissionError(f"Browser: {origin} non può usare rpId '{rp_id}'")
        cdj = self._client_data("webauthn.create", options["challenge"], origin)
        cred_id, pub, auth_data = self.authenticator.make_credential(
            rp_id, options["user_handle"], sha256(cdj)
        )
        return {"id": cred_id, "public_key": pub, "authenticatorData": auth_data, "clientDataJSON": cdj}

    def get(self, origin: str, options: dict):
        rp_id = options["rp_id"]
        if not self._rp_id_valido(rp_id, origin):
            raise PermissionError(f"Browser: {origin} non può usare rpId '{rp_id}'")
        cdj = self._client_data("webauthn.get", options["challenge"], origin)
        cred_id, auth_data, sig, user_handle = self.authenticator.get_assertion(rp_id, sha256(cdj))
        return {
            "id": cred_id,
            "authenticatorData": auth_data,
            "clientDataJSON": cdj,
            "signature": sig,
            "userHandle": user_handle,
        }


# ----------------------------------------------------------------- RelyingParty
class RelyingParty:
    """Server del sito: memorizza solo chiavi pubbliche (niente da rubare!)."""

    def __init__(self, rp_id: str, origin: str):
        self.rp_id = rp_id
        self.origin = origin
        self.db = {}           # cred_id -> {user, public_key, sign_count}
        self._challenge = None  # challenge in attesa (una per volta, per semplicità)

    def nuova_challenge(self) -> bytes:
        self._challenge = os.urandom(32)  # imprevedibile e usa-e-getta
        return self._challenge

    def _verifica_client_data(self, cdj: bytes, tipo: str):
        cd = json.loads(cdj)
        if cd["type"] != tipo:
            raise ValueError("type errato")
        if self._challenge is None or cd["challenge"] != b64url(self._challenge):
            raise ValueError("challenge non valida o già usata (replay?)")
        if cd["origin"] != self.origin:
            raise ValueError(f"origin inattesa: {cd['origin']} (phishing?)")
        self._challenge = None  # la challenge vale UNA sola volta

    def _verifica_auth_data(self, auth_data: bytes):
        if auth_data[:32] != sha256(self.rp_id.encode()):
            raise ValueError("rpIdHash errato")
        flags = auth_data[32]
        if not flags & FLAG_UP or not flags & FLAG_UV:
            raise ValueError("utente non presente/verificato")
        return flags, struct.unpack(">I", auth_data[33:37])[0]

    def registra(self, username: str, risposta: dict):
        self._verifica_client_data(risposta["clientDataJSON"], "webauthn.create")
        flags, count = self._verifica_auth_data(risposta["authenticatorData"])
        self.db[risposta["id"]] = {
            "user": username,
            "public_key": risposta["public_key"],
            "sign_count": count,
            "sincronizzata": bool(flags & FLAG_BS),
        }
        return self.db[risposta["id"]]

    def login(self, risposta: dict) -> str:
        cred = self.db.get(risposta["id"])
        if cred is None:
            raise ValueError("credenziale sconosciuta")
        self._verifica_client_data(risposta["clientDataJSON"], "webauthn.get")
        _, count = self._verifica_auth_data(risposta["authenticatorData"])
        try:
            cred["public_key"].verify(
                risposta["signature"],
                risposta["authenticatorData"] + sha256(risposta["clientDataJSON"]),
                ec.ECDSA(hashes.SHA256()),
            )
        except InvalidSignature:
            raise ValueError("firma NON valida")
        # signCount: se non cresce potrebbe esistere un clone (0 = non supportato)
        if count != 0 and count <= cred["sign_count"]:
            raise ValueError("signCount non crescente: possibile authenticator clonato")
        cred["sign_count"] = count
        return cred["user"]


# ------------------------------------------------------------------------- Demo
if __name__ == "__main__":
    banca = RelyingParty(rp_id="banca-esempio.it", origin="https://banca-esempio.it")
    telefono = Authenticator("Telefono di Alice")
    browser = Browser(telefono)

    print("1) REGISTRAZIONE")
    opts = {"rp_id": banca.rp_id, "challenge": banca.nuova_challenge(), "user_handle": os.urandom(16)}
    reg = browser.create("https://banca-esempio.it", opts)
    info = banca.registra("alice", reg)
    print("   Il server salva solo la chiave pubblica, curva:", info["public_key"].curve.name)
    print("   Passkey sincronizzata:", info["sincronizzata"])

    print("\n2) LOGIN legittimo")
    risposta = browser.get("https://banca-esempio.it", {"rp_id": banca.rp_id, "challenge": banca.nuova_challenge()})
    print("   ✅ Accesso consentito a:", banca.login(risposta))

    print("\n3) REPLAY: l'attaccante ripresenta la stessa risposta")
    try:
        banca.login(risposta)
    except ValueError as e:
        print("   ❌ Bloccato:", e)

    print("\n4) PHISHING: pagina clone su https://banca-esernpio.it")
    falso = "https://banca-esernpio.it"
    # 4a) il sito falso chiede una firma per il dominio della banca vera
    try:
        browser.get(falso, {"rp_id": "banca-esempio.it", "challenge": banca.nuova_challenge()})
    except PermissionError as e:
        print("   ❌ Bloccato dal browser:", e)
    # 4b) il sito falso usa il proprio dominio come rpId
    try:
        browser.get(falso, {"rp_id": "banca-esernpio.it", "challenge": banca.nuova_challenge()})
    except LookupError as e:
        print("   ❌ Bloccato dall'authenticator:", e)

    print("\n5) FUGA DI DATI: l'attaccante ruba il database del server")
    print("   Trova solo una chiave pubblica: non serve per autenticarsi né si può 'craccare'.")

    print("\n6) FIRMA MANOMESSA")
    risposta = browser.get("https://banca-esempio.it", {"rp_id": banca.rp_id, "challenge": banca.nuova_challenge()})
    risposta["signature"] = risposta["signature"][:-1] + bytes([risposta["signature"][-1] ^ 1])
    try:
        banca.login(risposta)
    except ValueError as e:
        print("   ❌ Bloccato:", e)
```

### Output atteso

```
1) REGISTRAZIONE
   Il server salva solo la chiave pubblica, curva: secp256r1
   Passkey sincronizzata: True

2) LOGIN legittimo
   ✅ Accesso consentito a: alice

3) REPLAY: l'attaccante ripresenta la stessa risposta
   ❌ Bloccato: challenge non valida o già usata (replay?)

4) PHISHING: pagina clone su https://banca-esernpio.it
   ❌ Bloccato dal browser: Browser: https://banca-esernpio.it non può usare rpId 'banca-esempio.it'
   ❌ Bloccato dall'authenticator: [Telefono di Alice] nessuna passkey per 'banca-esernpio.it'

5) FUGA DI DATI: l'attaccante ruba il database del server
   Trova solo una chiave pubblica: non serve per autenticarsi né si può 'craccare'.

6) FIRMA MANOMESSA
   ❌ Bloccato: firma NON valida
```

### Domande guida

1. In quale riga il browser impedisce al sito di phishing di usare l'rpId della banca? Perché il sito **non può** falsificare l'origin?
2. Perché `nuova_challenge()` usa `os.urandom` e non `random.random()`?
3. Cosa succederebbe se il server **non** cancellasse la challenge dopo l'uso?
4. Modificate `Authenticator.get_assertion` per firmare anche quando `rp_id` non coincide: quale controllo del server blocca comunque l'attacco 4b?
5. Sostituite ECDSA P-256 con **Ed25519** (`ed25519.Ed25519PrivateKey.generate()`): quali righe cambiano?

---

## 10. Laboratorio 2: login con passkey su un sito web

Implementazione reale con **Flask** e la libreria [py_webauthn](https://github.com/duo-labs/py_webauthn) (Duo Security), che gestisce CBOR, COSE e tutti i controlli della specifica.

```bash
pip install flask webauthn
```

> Il browser consente WebAuthn solo in un **secure context**: `https://...` oppure `http://localhost`. Per questo il laboratorio usa `localhost`.

### Server (`app.py`)

```python
import os
from flask import Flask, request, session, jsonify
from webauthn import (
    generate_registration_options, verify_registration_response,
    generate_authentication_options, verify_authentication_response,
    options_to_json, base64url_to_bytes,
)
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria, ResidentKeyRequirement,
    UserVerificationRequirement, PublicKeyCredentialDescriptor,
)

app = Flask(__name__)
app.secret_key = os.urandom(32)

RP_ID = "localhost"                # dominio del sito (senza schema e porta)
RP_NAME = "Demo Passkey SIS3"
ORIGIN = "http://localhost:5000"   # localhost è "secure context": in produzione serve HTTPS

utenti = {}        # username -> user_id (handle casuale, NON l'email)
credenziali = {}   # credential_id -> {username, public_key, sign_count, sincronizzata}


def json_response(options):
    return options_to_json(options), 200, {"Content-Type": "application/json"}


@app.post("/register/options")
def register_options():
    username = request.json["username"]
    user_id = utenti.setdefault(username, os.urandom(16))
    options = generate_registration_options(
        rp_id=RP_ID,
        rp_name=RP_NAME,
        user_name=username,
        user_id=user_id,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED,          # passkey "discoverable"
            user_verification=UserVerificationRequirement.PREFERRED,
        ),
        exclude_credentials=[                                     # evita doppioni sullo stesso device
            PublicKeyCredentialDescriptor(id=cid)
            for cid, c in credenziali.items() if c["username"] == username
        ],
    )
    session["challenge"] = options.challenge
    session["username"] = username
    return json_response(options)


@app.post("/register/verify")
def register_verify():
    try:
        v = verify_registration_response(
            credential=request.get_data(as_text=True),
            expected_challenge=session.pop("challenge"),   # usa-e-getta
            expected_rp_id=RP_ID,
            expected_origin=ORIGIN,
            require_user_verification=True,
        )
    except Exception as e:
        return jsonify(ok=False, errore=str(e)), 400
    credenziali[v.credential_id] = {
        "username": session["username"],
        "public_key": v.credential_public_key,   # chiave pubblica COSE: l'unico "segreto" salvato non è un segreto!
        "sign_count": v.sign_count,
        "sincronizzata": v.credential_backed_up,
    }
    return jsonify(ok=True)


@app.post("/login/options")
def login_options():
    options = generate_authentication_options(
        rp_id=RP_ID,
        user_verification=UserVerificationRequirement.PREFERRED,
        # allow_credentials vuoto: il browser propone le passkey disponibili per RP_ID
    )
    session["challenge"] = options.challenge
    return json_response(options)


@app.post("/login/verify")
def login_verify():
    body = request.get_json()
    cred = credenziali.get(base64url_to_bytes(body["rawId"]))
    if cred is None:
        return jsonify(ok=False, errore="passkey sconosciuta"), 400
    try:
        v = verify_authentication_response(
            credential=body,
            expected_challenge=session.pop("challenge"),
            expected_rp_id=RP_ID,
            expected_origin=ORIGIN,
            credential_public_key=cred["public_key"],
            credential_current_sign_count=cred["sign_count"],
            require_user_verification=True,
        )
    except Exception as e:
        return jsonify(ok=False, errore=str(e)), 400
    cred["sign_count"] = v.new_sign_count
    session["utente"] = cred["username"]        # da qui in poi: normale sessione
    return jsonify(ok=True, utente=cred["username"])
```

### Client (`static/passkey.js`)

I browser recenti offrono i metodi della specifica WebAuthn Level 3 `parseCreationOptionsFromJSON()`, `parseRequestOptionsFromJSON()` e `toJSON()` che convertono automaticamente da/verso base64url. Per i browser meno recenti si può usare la libreria `@simplewebauthn/browser`.

```javascript
async function postJSON(url, dati) {
  const r = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(dati ?? {}),
  });
  return r.json();
}

// ---- Registrazione di una nuova passkey ----
async function registraPasskey(username) {
  const options = await postJSON("/register/options", { username });
  const credential = await navigator.credentials.create({
    publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options),
  });
  return postJSON("/register/verify", credential.toJSON());
}

// ---- Accesso con passkey ----
async function accedi(conditional = false) {
  const options = await postJSON("/login/options");
  const credential = await navigator.credentials.get({
    publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options),
    mediation: conditional ? "conditional" : "optional",
  });
  return postJSON("/login/verify", credential.toJSON());
}

// ---- Conditional UI: passkey nell'autocompletamento ----
window.addEventListener("load", async () => {
  if (await PublicKeyCredential.isConditionalMediationAvailable?.()) {
    accedi(true).then(r => r.ok && (location.href = "/area-riservata"));
  }
});
```

```html
<!-- Il token "webauthn" in autocomplete attiva la Conditional UI -->
<input type="text" name="username" autocomplete="username webauthn" placeholder="Username">
<button onclick="registraPasskey(document.querySelector('[name=username]').value)">Crea passkey</button>
<button onclick="accedi()">Accedi con passkey</button>
```

### Attività

1. Avviate il server (`flask run`) e aprite `http://localhost:5000` con Chrome, Edge, Firefox o Safari.
2. Registrate una passkey e osservate in **DevTools → Application → WebAuthn** (Chrome/Edge) i dati scambiati. Lo stesso pannello permette di creare un **authenticator virtuale** per i test.
3. Stampate lato server il `credential_backed_up` e il `sign_count`: la vostra passkey è sincronizzata?
4. Provate ad aprire la pagina come `http://127.0.0.1:5000`: perché la verifica fallisce? (Suggerimento: `ORIGIN` e `RP_ID`.)
5. Usate [webauthn.io](https://webauthn.io) per sperimentare con le diverse opzioni (`residentKey`, `attestation`, algoritmi).

### Lo stesso laboratorio in altri linguaggi

Esercitazioni guidate e complete (server, client, test di sicurezza ed esercizi):

- [Esercitazione 3 - Passkey con PHP](esercitazioni/es03_passkey_php.md) (libreria `lbuchs/webauthn`)
- [Esercitazione 4 - Passkey con Node.js](esercitazioni/es04_passkey_nodejs.md) (Express + SimpleWebAuthn, Conditional UI, area riservata)

### Librerie lato server per altri linguaggi

| Linguaggio | Libreria |
|------------|----------|
| Python | `webauthn` (py_webauthn), `fido2` (Yubico) |
| JavaScript/TypeScript | `@simplewebauthn/server` |
| Java | `webauthn4j`, `java-webauthn-server` (Yubico) |
| Go | `go-webauthn/webauthn` |
| PHP | `web-auth/webauthn-lib` |
| .NET | `Fido2NetLib` |

> ❌ **Non implementate da soli** la verifica in produzione: il parsing di CBOR, attestation e casi limite è una fonte classica di vulnerabilità.

---

## 11. Guida pratica per l'utente

### Creare una passkey

1. Accedete al servizio (Google, Microsoft, Apple, GitHub, Amazon, PayPal, …) con il metodo attuale.
2. Cercate in **Impostazioni → Sicurezza** la voce *Passkey* / *Chiavi di accesso* / *Passkeys and security keys*.
3. Scegliete *Crea passkey* e confermate con impronta, volto o PIN del dispositivo.
4. Ripetete da un **secondo dispositivo** o con una chiave hardware (backup).

### Dove sono salvate

| Piattaforma | Gestione passkey |
|-------------|------------------|
| iPhone / Mac | App **Password** (Portachiavi iCloud) |
| Android / Chrome | **Gestore password di Google** |
| Windows | **Impostazioni → Account → Passkey** (Windows Hello) |
| Multipiattaforma | Password manager con supporto passkey (1Password, Bitwarden, KeePassXC, …) |
| Chiave hardware | Software del produttore (es. Yubico Authenticator) |

### Usare una passkey su un PC che non è il proprio

Scegliete *Usa un telefono o un tablet*: il PC mostra un **QR code**, lo inquadrate con il telefono e confermate con l'impronta. La passkey **non viene copiata** sul PC: il telefono firma e il PC riceve solo la risposta. Il Bluetooth verifica che il telefono sia fisicamente vicino (un attaccante remoto non può sfruttare il QR).

### Portabilità

La FIDO Alliance ha definito i formati **CXP/CXF** (*Credential Exchange Protocol/Format*) per spostare in modo sicuro passkey e password tra credential manager diversi, riducendo il rischio di *lock-in*; il supporto si sta diffondendo nei principali sistemi operativi e password manager.

---

## 12. Limiti, rischi e attacchi residui

Le passkey eliminano phishing e riuso delle credenziali, **non tutti i rischi**:

| Minaccia | Le passkey proteggono? | Contromisure |
|----------|:----------------------:|--------------|
| Phishing / AiTM | ✅ | — |
| Data breach del server | ✅ | — |
| Credential stuffing | ✅ | — |
| **Furto del cookie di sessione** (infostealer) | ❌ Il login è sicuro, ma la sessione successiva è un normale token | Sessioni brevi, *Device Bound Session Credentials* (DBSC), rilevamento anomalie |
| **Malware sul dispositivo** | ⚠️ Non estrae la chiave dal chip, ma può agire nel browser già autenticato | Antimalware, aggiornamenti, EDR |
| **Compromissione dell'account cloud** (Apple ID / Google) | ⚠️ Per le passkey sincronizzate | Proteggere l'account cloud con più passkey e recupero robusto |
| **Recupero dell'account debole** | ❌ | Vedi §8: niente "solo email" o SMS come scorciatoia |
| **Downgrade** a password/SMS | ❌ Se restano attivi | Disattivare i metodi deboli quando possibile |
| Estensioni del browser malevole | ⚠️ | Minimo privilegio sulle estensioni |
| Perdita di tutti i dispositivi | ⚠️ | Almeno due authenticator + codici di recupero |
| Computer quantistici | ⚠️ ECDSA/RSA sono vulnerabili all'algoritmo di Shor | Migrazione futura a firme post-quantistiche (ML-DSA), vedi [Cap. 11](11_altri_algoritmi_asimmetrici.md#8-crittografia-post-quantistica) |

---

## 13. Best practices

### ✅ Per chi sviluppa un sito

1. Usate una **libreria testata** (py_webauthn, SimpleWebAuthn, webauthn4j…).
2. **Challenge** da CSPRNG, almeno 16 byte (meglio 32), salvata lato server, valida **una sola volta** e con scadenza.
3. Verificate sempre **origin**, **rpId**, **type**, flag **UP**/**UV** e firma.
4. Scegliete con cura l'**rpId**: dominio registrabile stabile (es. `example.com`), perché non si può cambiare senza invalidare tutte le passkey.
5. `user.id` **casuale e opaco**, mai l'email o dati personali.
6. Supportate **ES256 (-7)**, **EdDSA (-8)** e **RS256 (-257)**.
7. Permettete **più passkey per account** e mostrate all'utente l'elenco (nome dispositivo, data creazione, ultimo uso).
8. Introducete le passkey gradualmente con la **Conditional UI** e proponete di crearne una dopo un login riuscito.
9. Progettate un **account recovery** forte quanto il login.
10. Proteggete anche la **sessione** dopo il login (cookie `Secure`, `HttpOnly`, `SameSite`, scadenze).

### ❌ Da evitare

1. Implementare a mano il parsing CBOR/COSE in produzione.
2. Riutilizzare la stessa challenge o accettare challenge scadute.
3. Usare l'email come `user.id`.
4. Lasciare l'SMS come metodo alternativo sempre disponibile.
5. Richiedere attestation `direct` per siti pubblici senza un motivo (peggiora privacy e compatibilità).

---

## 14. Esercizi

### Domande di teoria

1. Spiegate perché un data breach del database di un sito che usa solo passkey è meno grave rispetto a uno con password salvate con Argon2.
2. Quale componente scrive l'`origin` dentro `clientDataJSON`? Perché questo è essenziale contro il phishing?
3. Qual è la differenza tra **user presence** (UP) e **user verification** (UV)?
4. Che cosa indicano i flag **BE** e **BS**? Come potrebbe usarli una banca?
5. Confrontate l'autenticazione SSH a chiave pubblica con le passkey: quali somiglianze? Quale problema di SSH (fiducia nella chiave dell'host) è risolto nelle passkey dal binding con l'origin e da TLS?
6. Perché un codice TOTP **non** è resistente al phishing, mentre una passkey sì?
7. Un sito registra le passkey con rpId `login.example.com`. Potrà usarle da `www.example.com`? E con rpId `example.com`?

### Esercizi pratici

1. **Analisi**: con DevTools (*WebAuthn → Enable virtual authenticator environment*) registrate una passkey su [webauthn.io](https://webauthn.io). Decodificate `authenticatorData` con un CBOR decoder (es. [cbor.me](https://cbor.me)) e identificate `rpIdHash`, flag e `signCount`.
2. **Verifica a mano**: calcolate in Python `hashlib.sha256(b"webauthn.io").hexdigest()` e confrontatelo con i primi 32 byte di `authenticatorData`.
3. **Estendete il Laboratorio 1** aggiungendo la scadenza della challenge (es. 2 minuti) e il supporto a più passkey per lo stesso utente.
4. **Estendete il Laboratorio 2** con una pagina "Le mie passkey" che elenca e permette di revocare le credenziali.
5. **Ricerca**: attivate una passkey sul vostro account Google o GitHub, poi descrivete quali metodi di accesso alternativi restano attivi e come rendere più robusto il recupero.

---

## 🔗 Collegamenti

- **Precedente**: [Capitolo 11 - Altri Algoritmi Asimmetrici](11_altri_algoritmi_asimmetrici.md)
- **Successivo**: [Capitolo 12 - Funzioni Hash](../04_Hash_Integrita/12_funzioni_hash_crittografiche.md)
- **Esercitazioni**: [Passkey con PHP](esercitazioni/es03_passkey_php.md), [Passkey con Node.js](esercitazioni/es04_passkey_nodejs.md)
- **Correlati**: [Password Security](../07_Applicazioni_Pratiche/23_password_security.md), [SSO](../07_Applicazioni_Pratiche/25_sso.md), [Esercitazione SSH](esercitazioni/es01_ssh_auth.md)
- **Indice**: [Torna all'indice](../README.md#indice-rapido)

---

## 📚 Riferimenti

- W3C: *Web Authentication: An API for accessing Public Key Credentials* (Level 2 e Level 3) — https://www.w3.org/TR/webauthn/
- FIDO Alliance: *Client to Authenticator Protocol (CTAP) 2.x* — https://fidoalliance.org/specifications/
- FIDO Alliance: Passkeys — https://fidoalliance.org/passkeys/
- passkeys.dev — guida per sviluppatori e matrice di compatibilità: https://passkeys.dev
- webauthn.io — demo interattiva: https://webauthn.io
- NIST SP 800-63B-4: *Digital Identity Guidelines — Authentication and Authenticator Management* (2025)
- RFC 8949 (CBOR), RFC 9052/9053 (COSE)
- py_webauthn: https://github.com/duo-labs/py_webauthn

**Nota**: le passkey sono la dimostrazione più concreta di quanto visto in questa parte del corso: firme digitali ECDSA/EdDSA, funzioni hash e challenge casuali, combinate per eliminare il segreto condiviso.
