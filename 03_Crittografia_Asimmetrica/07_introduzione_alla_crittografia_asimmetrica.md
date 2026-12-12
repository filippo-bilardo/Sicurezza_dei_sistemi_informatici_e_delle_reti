# Capitolo 7 - Introduzione alla Crittografia Asimmetrica

> **Corso**: Sistemi e Reti 3  
> **Parte**: 3 - Crittografia Asimmetrica  
> **Autore**: Prof. Filippo Bilardo

---

## Introduzione

La **crittografia asimmetrica** (o a chiave pubblica) è una rivoluzione nella crittografia moderna, introdotta da Whitfield Diffie e Martin Hellman nel 1976.

### Problema della Crittografia Simmetrica

```
Alice                           Bob
  │                              │
  ├─ Come condividere chiave?───►│
  │  (Canale non sicuro!)         │
```

❌ Distribuzione chiave è difficile  
❌ N utenti = N(N-1)/2 chiavi da gestire  
❌ No firma digitale

### Storia in breve

| Anno | Evento |
|------|--------|
| 1970-1974 | Ellis, Cocks e Williamson (GCHQ, UK) scoprono l'idea, ma resta classificata fino al 1997 |
| 1976 | Diffie e Hellman pubblicano *New Directions in Cryptography* |
| 1977 | Rivest, Shamir e Adleman inventano RSA |
| 1985 | Koblitz e Miller propongono la crittografia su curve ellittiche |
| 1994 | Shor dimostra che un computer quantistico romperebbe RSA, DH ed ECC |
| 2018 | TLS 1.3: solo scambio chiavi effimero (ECDHE/DHE), addio a RSA key transport |
| 2024 | NIST pubblica i primi standard post-quantistici (FIPS 203, 204, 205) |
| oggi | Scambio chiavi ibrido classico + post-quantistico nei browser (TLS) e in OpenSSH; passkey al posto delle password |

## Principio Chiave Pubblica

### Due Chiavi Correlate

```
Chiave Pubblica (K_pub)
  ├─ Condivisa liberamente
  ├─ Usata per CIFRARE
  └─ Usata per VERIFICARE firme

Chiave Privata (K_priv)
  ├─ Mantenuta SEGRETA
  ├─ Usata per DECIFRARE
  └─ Usata per FIRMARE
```

### Proprietà Matematiche

$$C = E_{K_{pub}}(M)$$
$$M = D_{K_{priv}}(C)$$

**Cruciale**: Impossibile derivare $K_{priv}$ da $K_{pub}$

- C: Ciphertext  
- M: Messaggio (plaintext)
- E: Funzione di cifratura
- D: Funzione di decifratura
- K_pub: Chiave pubblica
- K_priv: Chiave privata

## Funzioni Trapdoor

Alla base della crittografia asimmetrica ci sono le **funzioni one-way con trapdoor**: (trapdoor = porta segreta)

### Definizione

- **Facile** calcolare $f(x)$ conoscendo $x$
- **Difficile** calcolare $x$ da $f(x)$ (senza trapdoor)
- **Facile** invertire con informazione segreta (trapdoor)

### Esempi

1. **Fattorizzazione** (RSA)
   - Facile: $n = p \times q$
   - Difficile: trovare $p, q$ da $n$
   - Trapdoor: conoscere $p$ e $q$

2. **Logaritmo Discreto** (DH)
   - Facile: $y = g^x \mod p$
   - Difficile: trovare $x$ da $y$
   - Trapdoor: conoscere $x$

3. **Curve Ellittiche** (ECDH, ECDSA)
   - Facile: $Q = k \cdot P$
   - Difficile: trovare $k$ da $Q$

## Cifratura Asimmetrica

### Schema Base

```python
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes

# 1. Bob genera coppia chiavi
bob_private = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048
)
bob_public = bob_private.public_key()

# 2. Alice cifra con chiave pubblica Bob
messaggio = b"Messaggio segreto per Bob"

ciphertext = bob_public.encrypt(
    messaggio,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)

print(f"Ciphertext: {ciphertext.hex()[:64]}...")

# 3. Bob decifra con sua chiave privata
plaintext = bob_private.decrypt(
    ciphertext,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)

print(f"Plaintext: {plaintext.decode()}")
```

### Vantaggi

✅ No problema distribuzione chiavi  
✅ Chiave pubblica può essere pubblicata  
✅ N utenti = N coppie chiavi (non N²)  
✅ Permette firma digitale

### Svantaggi

⚠️ **Molto più lento** di simmetrica (100-1000x)  
⚠️ **Limiti dimensione** messaggio  
⚠️ **Chiavi più lunghe** (2048-4096 bit)

## Firma Digitale

### Concetto

La firma digitale fornisce:
- **Autenticità**: Messaggio da chi dice di essere
- **Integrità**: Non modificato
- **Non ripudio**: Mittente non può negare

### Schema

```
Firma:    Hash(M) ──► Sign(K_priv, Hash(M)) ──► Firma
Verifica: Verify(K_pub, Hash(M), Firma) ──► ✅ valida / ❌ non valida
```

> ⚠️ **Attenzione a un errore comune**: si sente dire che "firmare = cifrare con la chiave privata". È vero solo per RSA *textbook* (senza padding). In generale firma e cifratura sono **operazioni diverse**: ECDSA, EdDSA e ML-DSA non "cifrano" nulla, e anche con RSA si usano padding diversi (PSS per la firma, OAEP per la cifratura).

### Implementazione

```python
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes

# Alice genera chiavi
alice_private = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048
)
alice_public = alice_private.public_key()

# Alice firma messaggio
messaggio = b"Contratto da firmare"

signature = alice_private.sign(
    messaggio,
    padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH
    ),
    hashes.SHA256()
)

print(f"Firma: {signature.hex()[:64]}...")

# Bob verifica firma con chiave pubblica Alice
try:
    alice_public.verify(
        signature,
        messaggio,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    print("✅ Firma valida - messaggio autentico")
except:
    print("❌ Firma non valida - messaggio modificato o falso")
```

## Hybrid Encryption

In pratica si combina simmetrica + asimmetrica:

```
Alice                                    Bob
  │                                       │
  ├─ 1. Genera chiave AES random         │
  ├─ 2. Cifra messaggio con AES          │
  ├─ 3. Cifra chiave AES con RSA_Bob     │
  ├─ 4. Invia: msg_AES + key_RSA ───────►│
  │                                       ├─ 5. Decifra chiave AES con RSA_priv
  │                                       ├─ 6. Decifra messaggio con AES
  │                                       └─ 7. ✅ Plaintext
```

### Implementazione

```python
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
import os

def hybrid_encrypt(plaintext, recipient_public_key):
    """Hybrid encryption: AES per dati, RSA per chiave AES"""
    
    # 1. Genera chiave AES random
    aes_key = AESGCM.generate_key(bit_length=256)
    
    # 2. Cifra plaintext con AES-GCM
    aesgcm = AESGCM(aes_key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext, b"")
    
    # 3. Cifra chiave AES con RSA
    encrypted_key = recipient_public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    
    return {
        'encrypted_key': encrypted_key,
        'nonce': nonce,
        'ciphertext': ciphertext
    }

def hybrid_decrypt(encrypted_data, recipient_private_key):
    """Hybrid decryption"""
    
    # 1. Decifra chiave AES con RSA
    aes_key = recipient_private_key.decrypt(
        encrypted_data['encrypted_key'],
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    
    # 2. Decifra ciphertext con AES-GCM
    aesgcm = AESGCM(aes_key)
    plaintext = aesgcm.decrypt(
        encrypted_data['nonce'],
        encrypted_data['ciphertext'],
        b""
    )
    
    return plaintext

# Test
bob_private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
bob_public = bob_private.public_key()

# Alice cifra
plaintext = b"Messaggio lungo..." * 100
encrypted = hybrid_encrypt(plaintext, bob_public)

print(f"Plaintext size: {len(plaintext)} byte")
print(f"Encrypted key size: {len(encrypted['encrypted_key'])} byte")
print(f"Ciphertext size: {len(encrypted['ciphertext'])} byte")

# Bob decifra
decrypted = hybrid_decrypt(encrypted, bob_private)
print(f"✅ Decryption: {decrypted == plaintext}")
```

## Applicazioni

La crittografia asimmetrica è ovunque, quasi sempre **insieme** a quella simmetrica:

| Applicazione | Uso dell'asimmetrica | Algoritmi tipici |
|--------------|----------------------|------------------|
| **HTTPS / TLS 1.3** | Scambio chiavi + autenticazione del server (certificato) | X25519MLKEM768, ECDHE; firme ECDSA / RSA-PSS |
| **SSH** | Scambio chiavi + autenticazione di host e utenti | mlkem768x25519, sntrup761x25519, Ed25519 |
| **Passkey (FIDO2/WebAuthn)** | Login senza password con challenge firmata | ECDSA P-256, Ed25519 → [Guida alle Passkey](11_guida_passkey.md) |
| **Firma digitale qualificata** (eIDAS: smart card, token, firma remota) | Firma di documenti con valore legale | RSA, ECDSA |
| **Email sicura** (S/MIME, PGP) | Cifratura della chiave di sessione + firma | RSA, ECDH, Ed25519 |
| **Messaggistica** (Signal, WhatsApp, iMessage) | Scambio chiavi end-to-end | X25519; ibrido X25519 + ML-KEM in Signal (PQXDH) e iMessage (PQ3) |
| **VPN** (WireGuard, IPsec) | Scambio chiavi e autenticazione dei peer | X25519, ECDH, RSA |
| **Software e Git** | Firma di pacchetti, aggiornamenti, commit | Ed25519, RSA, ECDSA |
| **Blockchain** | Firma delle transazioni | ECDSA / Schnorr su secp256k1 |

## Confronto con la Crittografia Simmetrica

| Caratteristica | Simmetrica (AES, ChaCha20) | Asimmetrica (RSA, ECC, ML-KEM) |
|----------------|----------------------------|--------------------------------|
| Chiavi | Una, condivisa | Coppia pubblica / privata |
| Distribuzione chiavi | ❌ Serve un canale sicuro | ✅ La chiave pubblica è pubblica |
| Numero chiavi (N utenti) | N(N-1)/2 | 2N (una coppia per utente) |
| Velocità | ⚡ Molto veloce (GB/s con AES-NI) | 🐌 100-1000 volte più lenta |
| Dimensione chiavi (128 bit di sicurezza) | 128 bit | 256 bit (ECC), 3072 bit (RSA) |
| Firma digitale / non ripudio | ❌ | ✅ |
| Uso tipico | Cifrare i **dati** | Scambiare **chiavi**, **firmare**, **autenticare** |
| Minaccia quantistica | Grover: basta raddoppiare la chiave (AES-256) | Shor: **rotta** → servono nuovi algoritmi (PQC) |

👉 Nella pratica si usano **insieme**: vedi la sezione *Hybrid Encryption*.

## Confronto Algoritmi

| Algoritmo | Base Matematica | Sicurezza | Velocità | Uso |
|-----------|-----------------|-----------|----------|-----|
| **RSA** | Fattorizzazione | ✅ Alta | 🐌 Lenta | Firma, Key exchange |
| **DH** | Log discreto | ✅ Alta | 🐌 Lenta | Key exchange |
| **ECDH** | Curve ellittiche | ✅ Alta | ⚡ Media | Key exchange (moderno) |
| **ECDSA** | Curve ellittiche | ✅ Alta | ⚡ Media | Firma (moderno) |
| **EdDSA** | Curve di Edwards | ✅ Alta | ⚡⚡ Veloce | Firma (Ed25519) |
| **ML-KEM** | Reticoli (Module-LWE) | ✅ Alta + post-quantum | ⚡⚡ Veloce | Key exchange (FIPS 203) |
| **ML-DSA** | Reticoli (Module-LWE/SIS) | ✅ Alta + post-quantum | ⚡ Media | Firma (FIPS 204) |

## Key Exchange vs Encryption

### Key Exchange (DH, ECDH)

```python
# Alice e Bob generano segreto condiviso
# SENZA inviarlo sulla rete!

from cryptography.hazmat.primitives.asymmetric import ec

alice_private = ec.generate_private_key(ec.SECP256R1())
bob_private = ec.generate_private_key(ec.SECP256R1())

# Scambio chiavi pubbliche
alice_public = alice_private.public_key()
bob_public = bob_private.public_key()

# Segreto condiviso (uguale per entrambi!)
alice_shared = alice_private.exchange(ec.ECDH(), bob_public)
bob_shared = bob_private.exchange(ec.ECDH(), alice_public)

print(f"Match: {alice_shared == bob_shared}")  # ✅ True
```

### Encryption (RSA)

```python
# Bob cifra messaggio specifico per Alice
# con chiave pubblica Alice

encrypted = alice_public_key.encrypt(messaggio, padding)
decrypted = alice_private_key.decrypt(encrypted, padding)
```

## Sicurezza Computazionale

La sicurezza si basa su problemi matematici **difficili**:

### Complessità

```
Fattorizzare n = p × q (RSA)
├─ n = 2048 bit → Impossibile con tecnologia attuale
├─ Tempo: ~300 trilioni di anni (stima)
└─ Ma: Quantum computer (algoritmo Shor) → Polinomiale!

Logaritmo discreto (DH)
├─ Simile complessità a fattorizzazione
└─ Anche vulnerabile a quantum

Curve ellittiche (ECC)
├─ Chiavi più corte a parità di sicurezza
└─ Vulnerabile a quantum (Shor): servono
   anche MENO qubit che per RSA!
```

### Harvest Now, Decrypt Later

Un attaccante può **registrare oggi** il traffico cifrato e **decifrarlo domani**, quando avrà un computer quantistico. Per questo i dati con riservatezza a lungo termine (sanitari, governativi, segreti industriali) vanno protetti **già ora** con scambi di chiavi post-quantistici.

## Post-Quantum Cryptography

Algoritmi resistenti a computer quantistici (dettagli nel [Capitolo 11](11_altri_algoritmi_asimmetrici.md#8-crittografia-post-quantistica)):

| Standard NIST | Nome | Ex nome | Tipo | Base |
|---------------|------|---------|------|------|
| **FIPS 203** (2024) | ML-KEM | CRYSTALS-Kyber | Scambio chiavi (KEM) | Reticoli |
| **FIPS 204** (2024) | ML-DSA | CRYSTALS-Dilithium | Firma | Reticoli |
| **FIPS 205** (2024) | SLH-DSA | SPHINCS+ | Firma | Funzioni hash |
| FIPS 206 (in preparazione) | FN-DSA | Falcon | Firma | Reticoli NTRU |
| Selezionato nel 2025 | HQC | — | KEM di riserva | Codici |

- 2022: NIST seleziona i vincitori del concorso PQC
- 2024: pubblicati i primi tre standard
- Già in uso: scambio chiavi **ibrido** X25519 + ML-KEM in TLS (browser moderni) e in OpenSSH
- Piano NIST (IR 8547): RSA ed ECC **deprecati dopo il 2030** e **non ammessi dopo il 2035**

## Gestione Chiavi

### Generazione

```python
# RSA
rsa_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048  # Minimo 2048, raccomandato 3072+
)

# ECDSA
ec_key = ec.generate_private_key(ec.SECP256R1())

# Ed25519 (veloce e sicuro)
from cryptography.hazmat.primitives.asymmetric import ed25519
ed_key = ed25519.Ed25519PrivateKey.generate()
```

### Storage

```python
from cryptography.hazmat.primitives import serialization

# Salva chiave privata (PROTETTA!)
private_pem = private_key.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.PKCS8,
    encryption_algorithm=serialization.BestAvailableEncryption(b'password')
)

# Salva chiave pubblica
public_pem = public_key.public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
)
```

## Best Practices

### ✅ Raccomandazioni

1. **RSA**: Minimo 2048 bit, preferibile 3072+ bit
2. **ECC**: Usa curve standard (P-256, P-384, Curve25519)
3. **Padding**: Sempre OAEP per cifratura, PSS per firme
4. **Hybrid**: Combina con AES per dati grandi
5. **Key rotation**: Cambia chiavi periodicamente
6. **Backup**: Chiave privata in luogo sicuro offline
7. **Moderno**: Preferisci X25519/Ed25519 o P-256; per nuovi sistemi a lungo termine valuta l'ibrido con ML-KEM / ML-DSA
8. **Hardware**: Quando possibile tieni le chiavi private in TPM, HSM, smart card o Secure Element (come fanno le passkey)

### ❌ Da Evitare

1. RSA < 2048 bit
2. Padding PKCS#1 v1.5 (vulnerabile)
3. Cifrare dati grandi con RSA diretto
4. Chiavi private non protette
5. Riuso chiavi tra applicazioni diverse
6. Algoritmi "cablati" nel codice: progetta per la **crypto-agility**, cioè la possibilità di cambiare algoritmo (es. migrazione post-quantistica) senza riscrivere l'applicazione

---

## 🔗 Collegamenti

- **Precedente**: [Capitolo 6 - Cifrari a Flusso](../02_Crittografia_Simmetrica/06_cifrari_a_flusso.md)
- **Successivo**: [Capitolo 8 - RSA](08_rsa_rivest-shamir-adleman.md)
- **Indice**: [Torna all'indice](../README.md#indice-rapido)

---

## 📚 Riferimenti

- Diffie-Hellman: "New Directions in Cryptography" (1976)
- RSA: "A Method for Obtaining Digital Signatures" (1978)
- NIST FIPS 186-5: Digital Signature Standard (2023, sostituisce FIPS 186-4)
- NIST FIPS 203, 204, 205: standard post-quantistici (2024)
- NIST IR 8547: *Transition to Post-Quantum Cryptography Standards*

**Nota**: La crittografia asimmetrica è complementare alla simmetrica, non sostitutiva!
