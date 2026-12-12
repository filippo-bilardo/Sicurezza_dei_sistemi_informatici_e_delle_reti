# Capitolo 11 - Altri Algoritmi Asimmetrici

> **Corso**: Sistemi e Reti 3  
> **Parte**: 3 - Crittografia Asimmetrica  
> **Autore**: Prof. Filippo Bilardo

---

## Introduzione

Oltre a RSA, Diffie-Hellman ed ECC, esistono altri algoritmi asimmetrici interessanti e/o storici. Il capitolo si chiude con la **crittografia post-quantistica**, che sta sostituendo gli algoritmi asimmetrici attuali.

| # | Algoritmo | Perché studiarlo |
|---|-----------|------------------|
| 1 | ElGamal | Cifratura randomizzata, base di DSA |
| 2 | DSA | Storico standard di firma NIST (oggi ritirato) |
| 3 | Schnorr | Firme semplici e aggregabili (Bitcoin, EdDSA) |
| 4 | McEliece | Il più antico candidato post-quantistico |
| 5 | Paillier | Cifratura omomorfica |
| 6 | NTRU | Reticoli, antenato di Falcon e NTRU Prime |
| 7 | Rabin | Sicurezza dimostrabile equivalente alla fattorizzazione |
| 8 | **Crittografia post-quantistica** | ML-KEM, ML-DSA, SLH-DSA: i nuovi standard |

---

## 1. ElGamal

### Storia

Inventato da Taher ElGamal nel 1985, basato sul problema del logaritmo discreto.

### Crittografia ElGamal

```python
import random

def elgamal_keygen(p, g):
    """Genera chiavi ElGamal"""
    # Chiave privata: x random
    x = random.randint(2, p-2)
    
    # Chiave pubblica: y = g^x mod p
    y = pow(g, x, p)
    
    return {
        'public': (p, g, y),
        'private': x
    }

def elgamal_encrypt(m, public_key):
    """Cifra messaggio con ElGamal"""
    p, g, y = public_key
    
    # Scegli k random (ephemeral key)
    k = random.randint(2, p-2)
    
    # c1 = g^k mod p
    c1 = pow(g, k, p)
    
    # c2 = m * y^k mod p
    c2 = (m * pow(y, k, p)) % p
    
    return (c1, c2)

def elgamal_decrypt(ciphertext, private_key, public_key):
    """Decifra con ElGamal"""
    c1, c2 = ciphertext
    p, g, y = public_key
    x = private_key
    
    # s = c1^x mod p
    s = pow(c1, x, p)
    
    # s_inv = s^(-1) mod p (inverso modulare)
    s_inv = pow(s, p-2, p)  # Fermat's little theorem
    
    # m = c2 * s_inv mod p
    m = (c2 * s_inv) % p
    
    return m

# Test
p = 467  # Primo (piccolo per demo)
g = 2    # Generatore

keys = elgamal_keygen(p, g)
print(f"Public key: {keys['public']}")
print(f"Private key: {keys['private']}")

# Cifra
messaggio = 123
ciphertext = elgamal_encrypt(messaggio, keys['public'])
print(f"\nMessaggio: {messaggio}")
print(f"Ciphertext: {ciphertext}")

# Decifra
plaintext = elgamal_decrypt(ciphertext, keys['private'], keys['public'])
print(f"Decifrato: {plaintext}")
print(f"✅ Corretto: {plaintext == messaggio}")
```

### Caratteristiche

✅ Sicurezza basata su logaritmo discreto  
✅ **Randomizzato**: Stesso plaintext → ciphertext diversi  
⚠️ Ciphertext 2x dimensione plaintext  
⚠️ Meno diffuso di RSA

### Firma ElGamal

Base per **DSA** (Digital Signature Algorithm).

---

## 2. DSA (Digital Signature Algorithm)

### Storia

Proposto da NIST nel 1991, standard FIPS 186 dal 1994.

> ⚠️ **Stato attuale**: con **FIPS 186-5** (2023) il DSA **non è più approvato per generare nuove firme**; resta ammesso solo per **verificare** firme esistenti. Al suo posto: ECDSA, EdDSA e, in prospettiva, ML-DSA. OpenSSH ha disabilitato le chiavi DSA di default (2015) e le ha rimosse nel 2025. Lo studiamo perché la sua struttura è la stessa di ECDSA.

### Parametri

- $p$: primo grande (2048-3072 bit)
- $q$: primo che divide $p-1$ (256 bit)
- $g$: generatore

### Firma DSA

```python
import hashlib
import random

class DSA:
    """Implementazione semplificata DSA"""
    
    def __init__(self, p, q, g):
        self.p = p  # Primo grande
        self.q = q  # Primo piccolo (divide p-1)
        self.g = g  # Generatore
    
    def keygen(self):
        """Genera coppia chiavi"""
        # Chiave privata: x random
        x = random.randint(1, self.q - 1)
        
        # Chiave pubblica: y = g^x mod p
        y = pow(self.g, x, self.p)
        
        return x, y
    
    def sign(self, message, private_key):
        """Firma messaggio"""
        x = private_key
        
        # Hash messaggio
        h = int(hashlib.sha256(message).hexdigest(), 16) % self.q
        
        # k random per ogni firma
        k = random.randint(1, self.q - 1)
        
        # r = (g^k mod p) mod q
        r = pow(self.g, k, self.p) % self.q
        
        # k_inv = k^(-1) mod q
        k_inv = pow(k, self.q - 2, self.q)  # Fermat
        
        # s = k_inv * (h + x*r) mod q
        s = (k_inv * (h + x * r)) % self.q
        
        return (r, s)
    
    def verify(self, message, signature, public_key):
        """Verifica firma"""
        r, s = signature
        y = public_key
        
        # Controlli base
        if not (0 < r < self.q and 0 < s < self.q):
            return False
        
        # Hash messaggio
        h = int(hashlib.sha256(message).hexdigest(), 16) % self.q
        
        # w = s^(-1) mod q
        w = pow(s, self.q - 2, self.q)
        
        # u1 = (h * w) mod q
        u1 = (h * w) % self.q
        
        # u2 = (r * w) mod q
        u2 = (r * w) % self.q
        
        # v = ((g^u1 * y^u2) mod p) mod q
        v = (pow(self.g, u1, self.p) * pow(y, u2, self.p)) % self.p % self.q
        
        return v == r

# Test (parametri piccoli per demo)
p = 23  # Dovrebbe essere molto più grande!
q = 11  # Divide p-1 = 22
g = 2

dsa = DSA(p, q, g)

# Genera chiavi
private, public = dsa.keygen()
print(f"Public key: {public}")

# Firma
message = b"Documento importante"
signature = dsa.sign(message, private)
print(f"Signature: {signature}")

# Verifica
valid = dsa.verify(message, signature, public)
print(f"✅ Firma valida: {valid}")

# Test con messaggio modificato
fake_message = b"Documento modificato"
valid_fake = dsa.verify(fake_message, signature, public)
print(f"❌ Messaggio fake valido: {valid_fake}")
```

### Sicurezza

⚠️ **Cruciale**: k deve essere random per ogni firma!

```python
# Se k riusato o predicibile → Chiave privata compromessa!

# Attacco con k riusato:
# s1 = k^(-1) * (h1 + x*r) mod q
# s2 = k^(-1) * (h2 + x*r) mod q
# 
# s1 - s2 = k^(-1) * (h1 - h2) mod q
# k = (h1 - h2) / (s1 - s2) mod q
# 
# Con k noto → x = (s*k - h) / r mod q
```

**Esempio storico**: PlayStation 3 hack (2010) - Sony riusò k!

---

## 3. Schnorr Signatures

### Caratteristiche

- **Più semplice** di DSA
- **Provably secure** (riducibile a logaritmo discreto)
- **Firma corta**: 64 byte (256 bit)
- Usato in **Bitcoin (BIP-340**, aggiornamento Taproot del 2021) e alla base di **EdDSA**
- Brevettato fino al 2008: per questo NIST scelse DSA, una variante più complessa

### Schema

```python
import hashlib
import random

class Schnorr:
    """Schnorr signatures"""
    
    def __init__(self, p, q, g):
        self.p = p  # Primo
        self.q = q  # Ordine sottogruppo
        self.g = g  # Generatore
    
    def keygen(self):
        """Genera chiavi"""
        x = random.randint(1, self.q - 1)  # Privata
        y = pow(self.g, x, self.p)         # Pubblica
        return x, y
    
    def sign(self, message, private_key):
        """Firma Schnorr"""
        x = private_key
        
        # k random
        k = random.randint(1, self.q - 1)
        
        # r = g^k mod p
        r = pow(self.g, k, self.p)
        
        # e = H(r || message)
        h = hashlib.sha256(str(r).encode() + message).digest()
        e = int.from_bytes(h, 'big') % self.q
        
        # s = k - x*e mod q
        s = (k - x * e) % self.q
        
        return (e, s)
    
    def verify(self, message, signature, public_key):
        """Verifica firma Schnorr"""
        e, s = signature
        y = public_key
        
        # r_v = g^s * y^e mod p
        r_v = (pow(self.g, s, self.p) * pow(y, e, self.p)) % self.p
        
        # e_v = H(r_v || message)
        h = hashlib.sha256(str(r_v).encode() + message).digest()
        e_v = int.from_bytes(h, 'big') % self.q
        
        return e == e_v

# Test
schnorr = Schnorr(p=23, q=11, g=2)
priv, pub = schnorr.keygen()

msg = b"Schnorr signature test"
sig = schnorr.sign(msg, priv)
print(f"Signature: {sig}")
print(f"✅ Valid: {schnorr.verify(msg, sig, pub)}")
```

### Vantaggi

✅ **Linearità**: Aggregazione firme (multi-sig)  
✅ **Batch verification**: Verifica multipla efficiente  
✅ **Provably secure**: Dimostrazione matematica  
✅ **Firma breve**: 64 byte

---

## 4. McEliece Cryptosystem

### Storia

Proposto nel 1978, basato su **teoria dei codici**.

### Caratteristiche

✅ **Post-quantum**: Resistente a computer quantistici  
✅ **Veloce**: Cifratura/decifratura rapida  
❌ **Chiavi enormi**: Chiave pubblica ~1 MB  
❌ **Poco usato**: Per dimensione chiavi

### Concetto

Usa **codici correttori di errori**:

1. Genera codice Goppa (privato)
2. Maschera struttura (pubblica)
3. Cifra = encoding + errori random
4. Decifra = correggi errori con codice privato

```python
# Pseudocodice (implementazione complessa!)

class McEliece:
    def keygen(self):
        # Genera codice Goppa casuale
        goppa_code = generate_goppa_code(n, k, t)
        
        # Matrici casuali per mascherare
        S = random_invertible_matrix(k)
        P = random_permutation_matrix(n)
        
        # Chiave pubblica: G' = S*G*P
        public_key = S @ goppa_code.generator @ P
        
        # Chiave privata: (S, G, P)
        private_key = (S, goppa_code, P)
        
        return public_key, private_key
    
    def encrypt(self, message, public_key):
        # c = m*G' + e (e = errori casuali, peso t)
        errors = random_error_vector(weight=t)
        ciphertext = message @ public_key + errors
        return ciphertext
    
    def decrypt(self, ciphertext, private_key):
        S, goppa, P = private_key
        
        # Applica P^(-1)
        c_perm = ciphertext @ P.inv()
        
        # Correggi errori con Goppa
        m_decoded = goppa.decode(c_perm)
        
        # Applica S^(-1)
        message = m_decoded @ S.inv()
        
        return message
```

### Uso Moderno

**Classic McEliece** è stato finalista e poi candidato al quarto round del concorso NIST PQC. Nel 2025 il NIST ha preferito **HQC** (anch'esso basato su codici, ma con chiavi molto più piccole) come KEM di riserva; Classic McEliece è comunque in fase di standardizzazione ISO ed è raccomandato da alcune agenzie europee (es. BSI tedesco) per chi accetta chiavi pubbliche molto grandi in cambio di oltre 45 anni di analisi senza attacchi efficaci.

---

## 5. Paillier Cryptosystem

### Caratteristiche

**Homomorphic encryption** (parziale):

$$E(m_1) \times E(m_2) = E(m_1 + m_2)$$

### Applicazioni

- Voto elettronico (somma voti senza decifrarli)
- Computazione su dati cifrati
- Privacy-preserving analytics

### Schema Semplificato

```python
import random

class Paillier:
    """Paillier homomorphic encryption (semplificato)"""
    
    def __init__(self, p, q):
        self.n = p * q
        self.n2 = self.n * self.n
        
        # Lambda = lcm(p-1, q-1)
        self.lam = self.lcm(p-1, q-1)
        
        # g = n + 1 (generatore semplice)
        self.g = self.n + 1
        
        # mu = lambda^(-1) mod n
        self.mu = self.modinv(self.lam, self.n)
    
    @staticmethod
    def lcm(a, b):
        return abs(a * b) // Paillier.gcd(a, b)
    
    @staticmethod
    def gcd(a, b):
        while b:
            a, b = b, a % b
        return a
    
    @staticmethod
    def modinv(a, m):
        return pow(a, -1, m)
    
    def encrypt(self, m):
        """Cifra messaggio"""
        # r random
        r = random.randint(1, self.n - 1)
        
        # c = g^m * r^n mod n^2
        c = (pow(self.g, m, self.n2) * pow(r, self.n, self.n2)) % self.n2
        
        return c
    
    def decrypt(self, c):
        """Decifra"""
        # L(x) = (x - 1) / n
        def L(x):
            return (x - 1) // self.n
        
        # m = L(c^lambda mod n^2) * mu mod n
        m = (L(pow(c, self.lam, self.n2)) * self.mu) % self.n
        
        return m
    
    def add_encrypted(self, c1, c2):
        """Somma su cifrati: E(m1) * E(m2) = E(m1 + m2)"""
        return (c1 * c2) % self.n2

# Test
paillier = Paillier(p=61, q=53)  # Piccoli per demo

# Cifra
m1 = 15
m2 = 7

c1 = paillier.encrypt(m1)
c2 = paillier.encrypt(m2)

print(f"E({m1}) = {c1}")
print(f"E({m2}) = {c2}")

# Somma homomorphic
c_sum = paillier.add_encrypted(c1, c2)

# Decifra
m_sum = paillier.decrypt(c_sum)

print(f"\nE({m1}) * E({m2}) = E({m1 + m2})")
print(f"Decrypt = {m_sum}")
print(f"✅ {m1} + {m2} = {m_sum}")
```

---

## 6. NTRUEncrypt

### Caratteristiche

- Proposto nel 1996 (Hoffstein, Pipher, Silverman)
- Basato su **lattice** (reticoli)
- **Post-quantum** resistente
- **Veloce**: ~10x più veloce di RSA
- **Chiavi compatte**: ~1 KB

### Sicurezza

Basata su **Shortest Vector Problem (SVP)** in reticoli.

### Stato attuale

- NTRU è stato **finalista** del concorso NIST PQC, ma è stato preferito Kyber (ML-KEM).
- La variante **Streamlined NTRU Prime** (`sntrup761`) è usata in OpenSSH dal 2022 nello scambio ibrido `sntrup761x25519-sha512`.
- I reticoli NTRU sono alla base della firma **Falcon / FN-DSA** (futuro FIPS 206).

---

## 7. Rabin Cryptosystem

### Storia

Michael Rabin (1979), provably secure come fattorizzazione.

### Schema

$$C = M^2 \mod n$$

Dove $n = p \times q$ (prodotto primi)

### Problema

Decifratura ha 4 possibili plaintext! Serve disambiguazione.

```python
def rabin_encrypt(m, n):
    """Rabin encryption"""
    return (m * m) % n

def rabin_decrypt(c, p, q):
    """Rabin decryption (4 possibili output!)"""
    n = p * q
    
    # Calcola radici mod p e mod q
    mp = pow(c, (p + 1) // 4, p)
    mq = pow(c, (q + 1) // 4, q)
    
    # Chinese Remainder Theorem (4 combinazioni)
    # ... implementazione complessa
    
    # Serve ridondanza nel plaintext per disambiguare
    pass
```

### Uso

Poco usato in pratica per ambiguità decifratura.

---

## 8. Crittografia Post-Quantistica

### 8.1 La minaccia dei computer quantistici

Un computer quantistico sufficientemente grande (*CRQC*, Cryptographically Relevant Quantum Computer) eseguirebbe due algoritmi devastanti:

| Algoritmo | Anno | Effetto | Algoritmi colpiti | Contromisura |
|-----------|------|---------|-------------------|--------------|
| **Shor** | 1994 | Fattorizzazione e logaritmo discreto in tempo **polinomiale** | RSA, DH, DSA, ECDH, ECDSA, EdDSA → **rotti** | Nuovi algoritmi (PQC) |
| **Grover** | 1996 | Ricerca esaustiva in $\sqrt{N}$ passi | AES, SHA-2/3 → sicurezza **dimezzata** | Chiavi/hash più lunghi (AES-256, SHA-384) |

> 📌 La **crittografia simmetrica** e le funzioni hash sopravvivono raddoppiando le dimensioni. È la **crittografia asimmetrica** attuale a dover essere **sostituita**.

Nessuno sa quando arriverà un CRQC (le stime vanno da 10 a 30 anni o più), ma la migrazione è già urgente per due motivi:

1. **Harvest now, decrypt later**: il traffico cifrato registrato oggi potrà essere decifrato domani.
2. **Tempi di migrazione lunghi**: cambiare algoritmi in protocolli, hardware, PKI e software richiede anni (la migrazione da SHA-1 a SHA-2 ne ha richiesti più di 10).

#### Il teorema di Mosca

$$X + Y > Z \implies \text{problema!}$$

- $X$ = per quanti anni i dati devono restare riservati
- $Y$ = quanti anni servono per migrare i sistemi
- $Z$ = quanti anni mancano a un computer quantistico utile

Esempio: dati sanitari ($X$ = 25 anni) + migrazione ($Y$ = 5 anni) = 30 anni. Se un CRQC arriva tra 15 anni ($Z$), i dati cifrati oggi con RSA/ECDH saranno esposti per 15 anni.

### 8.2 Le famiglie di algoritmi post-quantistici

Gli algoritmi **post-quantistici** (PQC) girano su computer **classici**, ma si basano su problemi che si ritengono difficili anche per i computer quantistici.

> ⚠️ Non confondere PQC con la **crittografia quantistica** (es. QKD), che usa fenomeni fisici e hardware dedicato: vedi [Quantum Cryptography](../10_Attacchi_Difese_Rete/34_quantum_cryptography.md).

| Famiglia | Problema difficile | Esempi | Pro | Contro |
|----------|--------------------|--------|-----|--------|
| **Reticoli** (*lattice*) | LWE, Module-LWE, SIS, NTRU | **ML-KEM**, **ML-DSA**, FN-DSA (Falcon) | Veloci, chiavi di qualche KB | Matematica più recente |
| **Hash** | Sicurezza della funzione hash | **SLH-DSA** (SPHINCS+), XMSS, LMS | Ipotesi minime, molto conservativi | Firme grandi o lente; XMSS/LMS con stato |
| **Codici** | Decodifica di codici lineari casuali | Classic McEliece, **HQC** | Studiati dal 1978 | Chiavi pubbliche enormi (McEliece) |
| **Multivariati** | Sistemi di equazioni quadratiche | ~~Rainbow~~ (rotto nel 2022), UOV | Firme piccolissime | Chiavi grandi, attacchi recenti |
| **Isogenie** | Mappe tra curve ellittiche | ~~SIKE~~ (rotto nel 2022), SQIsign | Chiavi piccole | Lenti, area di ricerca attiva |

> 💡 **Lezione importante**: Rainbow e SIKE erano finalisti/candidati del concorso NIST e sono stati **rotti con un normale PC**. Per questo oggi si raccomanda la **modalità ibrida** (classico + PQC) e la **crypto-agility**.

### 8.3 Il concorso NIST PQC

| Anno | Evento |
|------|--------|
| 2016 | NIST apre il concorso per KEM e firme post-quantistiche |
| 2017 | 69 candidature complete accettate al primo round |
| 2020 | Terzo round: 7 finalisti + 8 alternative |
| 2022 | Selezionati: **CRYSTALS-Kyber** (KEM), **CRYSTALS-Dilithium**, **Falcon**, **SPHINCS+** (firme). SIKE e Rainbow rotti |
| 2023 | Avviato un nuovo concorso per firme aggiuntive (*on-ramp*) |
| **ago 2024** | Pubblicati **FIPS 203 (ML-KEM)**, **FIPS 204 (ML-DSA)**, **FIPS 205 (SLH-DSA)** |
| 2025 | **HQC** selezionato come KEM di riserva (basato su codici, non su reticoli) |
| in corso | FIPS 206 (**FN-DSA**, da Falcon), standard HQC, secondo round delle firme aggiuntive |

### 8.4 Gli standard in sintesi

| Algoritmo | Tipo | Livello NIST | Chiave pubblica | Ciphertext / Firma |
|-----------|------|:------------:|----------------:|-------------------:|
| ML-KEM-512 | KEM | 1 | 800 B | 768 B |
| **ML-KEM-768** | KEM | 3 | 1.184 B | 1.088 B |
| ML-KEM-1024 | KEM | 5 | 1.568 B | 1.568 B |
| ML-DSA-44 | Firma | 2 | 1.312 B | 2.420 B |
| **ML-DSA-65** | Firma | 3 | 1.952 B | 3.309 B |
| ML-DSA-87 | Firma | 5 | 2.592 B | 4.627 B |
| SLH-DSA-SHA2-128s | Firma | 1 | 32 B | 7.856 B |
| SLH-DSA-SHA2-128f | Firma | 1 | 32 B | 17.088 B |
| FN-DSA-512 (Falcon) | Firma | 1 | 897 B | ~666 B |
| Classic McEliece 348864 | KEM | 1 | 261.120 B | ~100 B |
| *Confronto:* X25519 | Scambio chiavi | — | 32 B | 32 B |
| *Confronto:* Ed25519 | Firma | — | 32 B | 64 B |
| *Confronto:* RSA-2048 | Firma/cifratura | — | 256 B | 256 B |

I **livelli NIST** indicano una sicurezza almeno pari a: 1 = AES-128, 3 = AES-192, 5 = AES-256 (contro attacchi sia classici sia quantistici).

👉 Il prezzo da pagare è la **dimensione**: una firma ML-DSA è ~50 volte più grande di una Ed25519. Questo pesa su certificati TLS (una catena ne contiene diverse), dispositivi IoT e smart card.

### 8.5 L'idea dei reticoli: Learning With Errors (LWE)

Risolvere un sistema lineare $A \cdot s = b \pmod q$ è facile (eliminazione di Gauss). Ma se aggiungiamo un **piccolo errore** casuale:

$$b = A \cdot s + e \pmod q$$

ricavare $s$ da $(A, b)$ diventa **difficile**, anche per un computer quantistico: equivale a trovare vettori corti in un reticolo di grande dimensione. Questo è il problema **LWE** (Regev, 2005).

- **Chiave pubblica**: $(A, b = A \cdot s + e)$
- **Chiave privata**: $s$
- **Trapdoor**: chi conosce $s$ può "togliere" la parte $A \cdot s$ e resta solo il piccolo rumore, che si elimina arrotondando.

Cifrario LWE "giocattolo" che cifra un bit alla volta:

```python
import random

# Parametri giocattolo (ML-KEM usa n=256 su polinomi, q=3329)
n, m, q = 16, 64, 3329

def keygen():
    s = [random.randrange(q) for _ in range(n)]               # segreto
    A = [[random.randrange(q) for _ in range(n)] for _ in range(m)]
    e = [random.choice([-2, -1, 0, 1, 2]) for _ in range(m)]  # piccolo errore
    b = [(sum(A[i][j] * s[j] for j in range(n)) + e[i]) % q for i in range(m)]
    return (A, b), s            # pubblica: (A, b = A·s + e)   privata: s

def encrypt(pk, bit):
    A, b = pk
    r = [random.randint(0, 1) for _ in range(m)]              # sottoinsieme casuale di righe
    u = [sum(r[i] * A[i][j] for i in range(m)) % q for j in range(n)]
    v = (sum(r[i] * b[i] for i in range(m)) + bit * (q // 2)) % q
    return u, v

def decrypt(s, ct):
    u, v = ct
    d = (v - sum(u[j] * s[j] for j in range(n))) % q          # = bit·q/2 + piccolo rumore
    return 1 if q // 4 < d < 3 * q // 4 else 0

pk, sk = keygen()
messaggio = [1, 0, 1, 1, 0, 0, 1, 0]
cifrato = [encrypt(pk, b) for b in messaggio]
decifrato = [decrypt(sk, c) for c in cifrato]
print("Messaggio:", messaggio)
print("Decifrato:", decifrato)
print("✅ Corretto:", messaggio == decifrato)
```

> ⚠️ Parametri **giocattolo**, completamente insicuri. ML-KEM usa la variante **Module-LWE**: al posto dei numeri usa polinomi di grado 256 (anelli $\mathbb{Z}_q[X]/(X^{256}+1)$ con $q = 3329$), ottenendo chiavi più compatte e calcoli veloci con la NTT (*Number Theoretic Transform*).

### 8.6 ML-KEM e ML-DSA in pratica

#### Python (librerie didattiche)

```python
# pip install kyber-py dilithium-py
# Implementazioni DIDATTICHE in Python puro (lente, non constant-time):
# in produzione usare OpenSSL >= 3.5, liboqs, BoringSSL, AWS-LC...
from kyber_py.ml_kem import ML_KEM_768
from dilithium_py.ml_dsa import ML_DSA_65

# ===== ML-KEM (FIPS 203): incapsulamento di chiave =====
ek, dk = ML_KEM_768.keygen()           # Bob: encapsulation key (pubblica) e decapsulation key
chiave_alice, ct = ML_KEM_768.encaps(ek)   # Alice: genera segreto + ciphertext
chiave_bob = ML_KEM_768.decaps(dk, ct)     # Bob: recupera il segreto

print("=== ML-KEM-768 ===")
print(f"Chiave pubblica: {len(ek)} byte | Ciphertext: {len(ct)} byte")
print(f"Segreto condiviso: {chiave_alice.hex()[:32]}... ({len(chiave_alice)} byte)")
print(f"✅ Uguali: {chiave_alice == chiave_bob}")

# ===== ML-DSA (FIPS 204): firma digitale =====
pk, sk = ML_DSA_65.keygen()
documento = b"Contratto firmato con ML-DSA"
firma = ML_DSA_65.sign(sk, documento)

print("\n=== ML-DSA-65 ===")
print(f"Chiave pubblica: {len(pk)} byte | Firma: {len(firma)} byte")
print(f"✅ Firma valida: {ML_DSA_65.verify(pk, documento, firma)}")
print(f"❌ Documento alterato valido: {ML_DSA_65.verify(pk, documento + b'!', firma)}")
```

Output:

```
=== ML-KEM-768 ===
Chiave pubblica: 1184 byte | Ciphertext: 1088 byte
Segreto condiviso: 0caecfda50fce6dcab033a8fc0549f85... (32 byte)
✅ Uguali: True

=== ML-DSA-65 ===
Chiave pubblica: 1952 byte | Firma: 3309 byte
✅ Firma valida: True
❌ Documento alterato valido: False
```

#### OpenSSL (versione 3.5 o successiva)

```bash
# Elenco degli algoritmi post-quantistici disponibili
openssl list -kem-algorithms
openssl list -signature-algorithms | grep -i -E "ml-dsa|slh-dsa"

# --- ML-DSA: firma di un file ---
openssl genpkey -algorithm ML-DSA-65 -out mldsa.key
openssl pkey -in mldsa.key -pubout -out mldsa.pub
openssl pkeyutl -sign -rawin -inkey mldsa.key -in documento.txt -out documento.sig
openssl pkeyutl -verify -rawin -pubin -inkey mldsa.pub -in documento.txt -sigfile documento.sig

# --- ML-KEM: incapsulamento ---
openssl genpkey -algorithm ML-KEM-768 -out mlkem.key
openssl pkey -in mlkem.key -pubout -out mlkem.pub
openssl pkeyutl -encap -pubin -inkey mlkem.pub -out ct.bin -secret segreto_alice.bin
openssl pkeyutl -decap -inkey mlkem.key -in ct.bin -secret segreto_bob.bin
cmp segreto_alice.bin segreto_bob.bin && echo "✅ Segreti identici"
```

### 8.7 Adozione e migrazione

**Già in uso oggi**:

- **TLS 1.3**: scambio ibrido `X25519MLKEM768` nei principali browser e CDN (vedi [Cap. 9](09_diffie-hellman.md#scambio-chiavi-post-quantistico-kem-e-modalità-ibrida))
- **OpenSSH**: `mlkem768x25519-sha256` predefinito da OpenSSH 10.0
- **Messaggistica**: Signal (PQXDH), iMessage (PQ3)
- **VPN**: estensioni post-quantistiche per IPsec/IKEv2 (RFC 9370) e WireGuard (es. Rosenpass)

**Ancora in corso**: firme post-quantistiche nei **certificati** e nella **PKI** web (le dimensioni delle firme sono il problema principale), firme nelle **passkey** e nelle smart card.

**Scadenze principali**:

| Ente | Documento | Indicazioni |
|------|-----------|-------------|
| NIST (USA) | IR 8547 | Algoritmi a 112 bit (RSA-2048, P-224…) deprecati dopo il **2030**; RSA ed ECC **non ammessi dopo il 2035** |
| NSA (USA) | CNSA 2.0 | Sistemi di sicurezza nazionale: ML-KEM-1024, ML-DSA-87, LMS/XMSS; transizione completa entro il **2033-2035** |
| UE | Roadmap coordinata PQC (2025) | Avvio della transizione entro il 2026, infrastrutture critiche entro il **2030** |
| BSI (DE), ANSSI (FR) | Raccomandazioni tecniche | Uso **ibrido** obbligatorio o fortemente raccomandato nella fase di transizione |

**Come si prepara un'organizzazione**:

1. **Inventario crittografico** (*CBOM, Cryptographic Bill of Materials*): dove si usano RSA, ECDH, ECDSA? In quali protocolli, librerie, dispositivi, certificati?
2. **Priorità**: prima i dati con lunga vita (*harvest now, decrypt later*), poi le firme.
3. **Crypto-agility**: algoritmi configurabili, non "cablati" nel codice.
4. **Modalità ibrida** nella fase di transizione.
5. **Fornitori**: chiedere roadmap PQC a chi fornisce HSM, VPN, firewall, smart card.

---

## Confronto Finale

| Algoritmo | Base | Post-Quantum | Velocità | Uso |
|-----------|------|--------------|----------|-----|
| **RSA** | Fattorizzazione | ❌ | 🐌 | Standard attuale |
| **ElGamal** | Log discreto | ❌ | 🐌 | Meno comune |
| **DSA** | Log discreto | ❌ | 🐌 | Ritirato (FIPS 186-5): solo verifica |
| **Schnorr** | Log discreto | ❌ | ⚡ | Bitcoin, EdDSA |
| **ECC** | Curve ellittiche | ❌ | ⚡ | Moderno standard |
| **McEliece** | Codici | ✅ | ⚡⚡ | Post-quantum (chiavi enormi) |
| **Paillier** | Fattorizzazione | ❌ | 🐌 | Homomorphic |
| **NTRU** | Lattice | ✅ | ⚡⚡ | Post-quantum (OpenSSH: sntrup761) |
| **ML-KEM** | Lattice (Module-LWE) | ✅ | ⚡⚡ | **Standard KEM** (FIPS 203) |
| **ML-DSA** | Lattice (Module-LWE/SIS) | ✅ | ⚡ | **Standard firma** (FIPS 204) |
| **SLH-DSA** | Funzioni hash | ✅ | 🐌 | Firma conservativa (FIPS 205) |

---

## 🔗 Collegamenti

- **Precedente**: [Capitolo 10 - ECC](10_crittografia_a_curva_ellittica_ecc.md)
- **Successivo**: [Capitolo 11.1 - Guida alle Passkey](11_guida_passkey.md)
- **Poi**: [Capitolo 12 - Hash](../04_Hash_Integrita/12_funzioni_hash_crittografiche.md)
- **Indice**: [Torna all'indice](../README.md#indice-rapido)

---

## 📚 Riferimenti

- NIST Post-Quantum Cryptography: https://csrc.nist.gov/projects/post-quantum-cryptography
- NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), agosto 2024
- NIST FIPS 186-5: Digital Signature Standard (2023)
- NIST IR 8547: *Transition to Post-Quantum Cryptography Standards*
- NSA: *Commercial National Security Algorithm Suite 2.0* (CNSA 2.0)
- O. Regev: "On Lattices, Learning with Errors, Random Linear Codes, and Cryptography" (2005)
- P. Shor: "Algorithms for Quantum Computation: Discrete Logarithms and Factoring" (1994)
- Open Quantum Safe (liboqs): https://openquantumsafe.org
- Paillier: "Public-Key Cryptosystems Based on Composite Degree Residuosity Classes" (1999)

**Nota**: Il futuro è post-quantum, e in parte è già il presente: ogni volta che aprite un sito HTTPS con un browser moderno, la chiave di sessione è probabilmente già protetta da ML-KEM.
