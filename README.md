# Sicurezza dei sistemi informatici e delle reti

**Corso:** Sistemi e Reti 3<br>
**Autore:** Prof. Filippo Bilardo<br>
**Anno accademico:** 2026/2027

Materiale didattico su sicurezza informatica, crittografia, protezione delle reti e applicazioni pratiche. Questa pagina raccoglie la presentazione del corso, l'indice dei capitoli e il programma dettagliato.

Per iniziare, apri il [capitolo 0 — Fondamenti di sicurezza](00_Fondamenti_Sicurezza/00_fondamenti_di_sicurezza_informatica.md) oppure scegli uno dei [percorsi di studio](#percorsi-di-studio).

## Come usare la guida

Ogni capitolo è un file Markdown in una cartella tematica. Usa l'indice rapido per raggiungere una parte e i link nelle tabelle per aprire i capitoli. Le sezioni **Programma dettagliato** si possono espandere per consultare gli argomenti e i sottoargomenti.

- **Studenti:** segui i capitoli in ordine, completa gli esercizi, sperimenta con gli strumenti e realizza i progetti guidati.
- **Docenti:** seleziona i capitoli per le lezioni, assegna gli esercizi e adatta il percorso al livello della classe con esempi e casi reali.
- **Prerequisiti:** basi di programmazione, riga di comando Linux/Bash, networking e algebra.
- **Livelli di difficoltà:** ★☆☆ introduttivo; ★★☆ intermedio, richiede pratica; ★★★ avanzato.

## Indice rapido

| Parte | Argomento | Capitoli |
| --- | --- | --- |
| 0 | [Fondamenti di sicurezza informatica](#parte-0) | 0 |
| 1 | [Fondamenti di crittografia](#parte-1) | 1–2 |
| 2 | [Crittografia simmetrica](#parte-2) | 3–6 |
| 3 | [Crittografia asimmetrica](#parte-3) | 7–11 + guida passkey |
| 4 | [Funzioni hash e integrità](#parte-4) | 12–14 |
| 5 | [Certificati digitali e PKI](#parte-5) | 15–17 |
| 6 | [Protocolli crittografici](#parte-6) | 18–22 |
| 7 | [Applicazioni pratiche](#parte-7) | 23–27 |
| 8 | [Implementazione e strumenti](#parte-8) | 28–30 |
| 9 | [Malware e minacce informatiche](#parte-9) | 31–32 |
| 10 | [Attacchi e difese di rete](#parte-10) | 33–38 |
| 11 | [Compliance e standard](#parte-11) | 39–41 |
| 12 | [Laboratori](#parte-12) | 42–50 |
| 13 | [Progetti e casi di studio](#parte-13) | 51–53 |
| 14 | [Sicurezza dell'infrastruttura di rete](#parte-14) | VLAN, VPN, firewall, DMZ e proxy |
| 15 | [Cloud e sicurezza moderna](#parte-15) | Programma previsto |
| — | [Appendici](#appendici) | Programma previsto |

Il percorso principale comprende **54 capitoli, numerati da 0 a 53**, inclusi **9 laboratori** (42–50), ed è organizzato nelle parti 0–13. La parte 14 raccoglie i moduli sull'infrastruttura di rete. La stima di studio del percorso principale è di **100–120 ore**, da adattare alla pratica svolta.

<a id="parte-0"></a>

## 0. Fondamenti di sicurezza informatica

| Capitolo | Argomenti principali |
| --- | --- |
| [0. Introduzione alla Sicurezza Informatica](00_Fondamenti_Sicurezza/00_fondamenti_di_sicurezza_informatica.md) | CIA Triad (Confidenzialità, Integrità, Disponibilità); Panorama delle minacce; CVE, CWE, CVSS; Risk Management |

<details>
<summary>Programma dettagliato</summary>

### 0. Introduzione alla Sicurezza Informatica

- Concetti Base di Sicurezza
  - Definizione di Sicurezza Informatica
  - CIA Triad (Confidenzialità, Integrità, Disponibilità)
  - Autenticazione e Autorizzazione
  - Accountability e Non-Repudiation
- Panorama delle Minacce
  - Attori delle Minacce (Threat Actors)
  - Motivazioni degli Attaccanti
  - Superfici di Attacco
  - Vettori di Attacco
- Vulnerabilità e Exploit
  - CVE (Common Vulnerabilities and Exposures)
  - CWE (Common Weakness Enumeration)
  - CVSS (Common Vulnerability Scoring System)
  - Zero-Day Vulnerabilities
- Risk Management
  - Identificazione dei Rischi
  - Valutazione dei Rischi
  - Mitigazione e Accettazione
  - Monitoraggio Continuo

</details>

<a id="parte-1"></a>

## 1. Fondamenti di crittografia

| Capitolo | Argomenti principali |
| --- | --- |
| [1. Introduzione alla Crittografia](01_Fondamenti_Crittografia/01_introduzione_alla_crittografia.md) | Storia della crittografia; Cifrari classici (Cesare, Vigenère); Terminologia fondamentale; Obiettivi: Confidenzialità, Integrità, Autenticazione, Non Ripudio |
| [2. Principi di Sicurezza](01_Fondamenti_Crittografia/02_principi_di_sicurezza.md) | Principio di Kerckhoffs; Sicurezza computazionale; Attacchi crittografici (Brute-force, KPA, CPA); Entropia e casualità |

<details>
<summary>Programma dettagliato</summary>

### 1. Introduzione alla Crittografia

- Cos'è la Crittografia
- Storia della Crittografia
  - Cifrari Classici (Cesare, Vigenère)
  - Enigma e la Seconda Guerra Mondiale
  - Era Moderna e Computer
- Terminologia Fondamentale
  - Testo in Chiaro (Plaintext)
  - Testo Cifrato (Ciphertext)
  - Cifratura e Decifratura
  - Chiave Crittografica
- Obiettivi della Crittografia
  - Confidenzialità
  - Integrità
  - Autenticazione
  - Non Ripudio

### 2. Principi di Sicurezza

- Il Principio di Kerckhoffs
- Sicurezza Computazionale
- Attacchi Crittografici
  - Attacco Brute-Force
  - Crittoanalisi
  - Attacchi a Testo in Chiaro Noto
  - Attacchi a Testo in Chiaro Scelto
- Entropia e Casualità
- Best Practices di Sicurezza

</details>

<a id="parte-2"></a>

## 2. Crittografia simmetrica

| Capitolo | Argomenti principali |
| --- | --- |
| [3. Introduzione alla Crittografia Simmetrica](02_Crittografia_Simmetrica/03_introduzione_crittografia_simmetrica.md) | Concetti base; Vantaggi e svantaggi; Applicazioni pratiche; Gestione delle chiavi |
| [4. Cifrari a Blocchi](02_Crittografia_Simmetrica/04_cifrari_a_blocchi.md) | DES e 3DES; **AES** (Advanced Encryption Standard); Blowfish, Twofish, ChaCha20; Operazioni: SubBytes, ShiftRows, MixColumns |
| [5. Modi di Operazione](02_Crittografia_Simmetrica/05_modi_di_operazione.md) | ECB, CBC, CFB, OFB, CTR; GCM (Galois/Counter Mode); Vettori di inizializzazione (IV); Padding |
| [6. Cifrari a Flusso](02_Crittografia_Simmetrica/06_cifrari_a_flusso.md) | Principi di funzionamento; RC4, Salsa20, ChaCha20; Confronto con cifrari a blocchi |

<details>
<summary>Programma dettagliato</summary>

### 3. Introduzione alla Crittografia Simmetrica

- Concetti Base
- Vantaggi e Svantaggi
- Applicazioni Pratiche
- Gestione delle Chiavi

### 4. Cifrari a Blocchi

- Principi di Funzionamento
- DES (Data Encryption Standard)
  - Struttura di DES
  - Funzione di Feistel
  - Vulnerabilità di DES
- 3DES (Triple DES)
- AES (Advanced Encryption Standard)
  - Architettura di AES
  - SubBytes, ShiftRows, MixColumns
  - Key Expansion
  - AES-128, AES-192, AES-256
- Altri Algoritmi
  - Blowfish
  - Twofish
  - ChaCha20

### 5. Modi di Operazione

- ECB (Electronic Codebook)
  - Funzionamento
  - Vulnerabilità
- CBC (Cipher Block Chaining)
  - Vettore di Inizializzazione (IV)
  - Padding
- CFB (Cipher Feedback)
- OFB (Output Feedback)
- CTR (Counter Mode)
- GCM (Galois/Counter Mode)
  - AEAD (Authenticated Encryption)

### 6. Cifrari a Flusso

- Principi di Funzionamento
- RC4
- Salsa20 e ChaCha20
- Confronto con Cifrari a Blocchi

</details>

<a id="parte-3"></a>

## 3. Crittografia asimmetrica

| Capitolo | Argomenti principali |
| --- | --- |
| [7. Introduzione alla Crittografia Asimmetrica](03_Crittografia_Asimmetrica/07_introduzione_alla_crittografia_asimmetrica.md) | Chiave pubblica e privata; Applicazioni; Confronto con crittografia simmetrica; Harvest now, decrypt later |
| [8. RSA (Rivest-Shamir-Adleman)](03_Crittografia_Asimmetrica/08_rsa_rivest-shamir-adleman.md) | Fondamenti matematici; Generazione delle chiavi; Cifratura e decifratura; Firma digitale; Padding (OAEP, PSS); Attacchi (Bleichenbacher, ROCA, Shor) |
| [9. Diffie-Hellman](03_Crittografia_Asimmetrica/09_diffie-hellman.md) | Scambio di chiavi; Problema del logaritmo discreto; ECDH; Attacco Man-in-the-Middle; KEM e scambio ibrido X25519MLKEM768 |
| [10. Crittografia su Curve Ellittiche (ECC)](03_Crittografia_Asimmetrica/10_crittografia_a_curva_ellittica_ecc.md) | Introduzione alle curve ellittiche; ECDSA, ECDH; Curve25519 ed Ed25519; Vantaggi rispetto a RSA; Applicazioni moderne |
| [11. Altri Algoritmi Asimmetrici](03_Crittografia_Asimmetrica/11_altri_algoritmi_asimmetrici.md) | DSA; ElGamal; Schnorr; McEliece; Paillier; NTRU; Crittografia post-quantistica (ML-KEM, ML-DSA, SLH-DSA) |
| [11.1 Guida alle Passkey](03_Crittografia_Asimmetrica/11_guida_passkey.md) | FIDO2/WebAuthn; Registrazione e autenticazione; Resistenza al phishing; Passkey sincronizzate; Laboratori Python e Flask |

<details>
<summary>Programma dettagliato</summary>

### 7. Introduzione alla Crittografia Asimmetrica

- Concetto di Chiave Pubblica e Privata
- Funzioni Trapdoor
- Vantaggi e Svantaggi
- Firma Digitale e Hybrid Encryption
- Applicazioni
- Confronto con Crittografia Simmetrica
- Sicurezza Computazionale e Minaccia Quantistica

### 8. RSA (Rivest-Shamir-Adleman)

- Fondamenti Matematici
  - Numeri Primi
  - Aritmetica Modulare
  - Funzione di Eulero
- Generazione delle Chiavi
- Processo di Cifratura
- Processo di Decifratura
- Firma Digitale con RSA
- Padding (OAEP, PSS)
- Chinese Remainder Theorem (CRT)
- Dimensioni delle Chiavi (1024, 2048, 3072, 4096 bit) e roadmap NIST
- Vulnerabilità e Attacchi (Bleichenbacher, ROCA, primi condivisi, Shor)

### 9. Diffie-Hellman

- Scambio di Chiavi
- Problema del Logaritmo Discreto
- Ephemeral Diffie-Hellman (DHE)
- Elliptic Curve Diffie-Hellman (ECDH) e X25519
- Attacco Man-in-the-Middle, Logjam, Raccoon
- Perfect Forward Secrecy
- Scambio Chiavi Post-Quantistico: KEM e modalità ibrida

### 10. Crittografia su Curve Ellittiche (ECC)

- Introduzione alle Curve Ellittiche
- Vantaggi rispetto a RSA
- ECDSA (Elliptic Curve Digital Signature Algorithm)
- ECDH (Elliptic Curve Diffie-Hellman)
- Curve25519 ed Ed25519
- Curve NIST (FIPS 186-5, SP 800-186)
- Attacchi (riuso di k, invalid curve, side-channel)
- Applicazioni Moderne

### 11. Altri Algoritmi Asimmetrici

- ElGamal
- DSA (Digital Signature Algorithm)
- Schnorr, McEliece, Paillier, NTRU, Rabin
- Crittografia Post-Quantistica
  - Minacce dei Computer Quantistici (Shor, Grover, teorema di Mosca)
  - Famiglie di algoritmi PQC
  - Lattice-Based Cryptography (LWE)
  - NIST PQC Competition e standard FIPS 203, 204, 205
  - Adozione e piani di migrazione

### 11.1 Guida alle Passkey

- Limiti di password e MFA tradizionale
- FIDO2, WebAuthn, CTAP: attori e terminologia
- Crittografia delle passkey (ES256, EdDSA, RS256)
- Cerimonie di registrazione e autenticazione
- Resistenza al phishing e ai data breach
- Passkey sincronizzate e device-bound
- Laboratorio: simulazione in Python e login con Flask + py_webauthn
- Limiti, rischi residui e best practices

</details>

**Esercitazioni:** [autenticazione SSH](03_Crittografia_Asimmetrica/esercitazioni/es01_ssh_auth.md), [Git e GitHub](03_Crittografia_Asimmetrica/esercitazioni/es02_git_github.md), [laboratori passkey](03_Crittografia_Asimmetrica/11_guida_passkey.md#9-laboratorio-1-simulare-una-passkey-in-python), [passkey con PHP](03_Crittografia_Asimmetrica/esercitazioni/es03_passkey_php.md), [passkey con Node.js](03_Crittografia_Asimmetrica/esercitazioni/es04_passkey_nodejs.md).

<a id="parte-4"></a>

## 4. Funzioni hash e integrità

| Capitolo | Argomenti principali |
| --- | --- |
| [12. Funzioni Hash Crittografiche](04_Hash_Integrita/12_funzioni_hash_crittografiche.md) | Proprietà delle funzioni hash; MD5, SHA-1, SHA-2, SHA-3; BLAKE2 e BLAKE3; Applicazioni (verifica integrità, blockchain) |
| [13. HMAC](04_Hash_Integrita/13_hmac.md) | Hash-based Message Authentication Code; Costruzione di HMAC; HMAC-SHA256; Confronto con firma digitale |
| [14. Message Authentication Code (MAC)](04_Hash_Integrita/14_message_authentication_code_mac.md) | Autenticazione dei messaggi; CBC-MAC, CMAC, GMAC; Poly1305 |

<details>
<summary>Programma dettagliato</summary>

### 12. Funzioni Hash Crittografiche

- Proprietà delle Funzioni Hash
  - Determinismo
  - Resistenza alle Collisioni
  - Effetto Valanga
  - One-Way Function
- MD5 (Message Digest 5)
  - Funzionamento
  - Vulnerabilità
- SHA (Secure Hash Algorithm)
  - SHA-1
  - SHA-2 (SHA-256, SHA-512)
  - SHA-3
- BLAKE2 e BLAKE3
- Applicazioni
  - Verifica Integrità File
  - Password Hashing
  - Blockchain

### 13. HMAC

- Principi di Funzionamento
- Costruzione di HMAC
- HMAC-SHA256
- Applicazioni
- Confronto con Firma Digitale

### 14. Message Authentication Code (MAC)

- Autenticazione dei Messaggi
- CBC-MAC
- CMAC
- GMAC
- Poly1305

</details>

**Esercitazioni:** [hash con Node.js](04_Hash_Integrita/esercitazioni/es01_hash_nodejs.md), [HMAC con Node.js](04_Hash_Integrita/esercitazioni/es02_hmac_nodejs.md), [hash e HMAC con PHP](04_Hash_Integrita/esercitazioni/es03_hash_hmac_php.md).

<a id="parte-5"></a>

## 5. Certificati digitali e PKI

| Capitolo | Argomenti principali |
| --- | --- |
| [15. Certificati Digitali](05_Certificati_PKI/15_certificati_digitali.md) | Standard X.509; Contenuto di un certificato; Catena di certificazione; Wildcard certificates |
| [16. PKI (Public Key Infrastructure)](05_Certificati_PKI/16_pki_public_key_infrastructure.md) | Certificate Authority (CA); Registration Authority (RA); CRL e OCSP; Trust models |
| [17. Gestione dei Certificati](05_Certificati_PKI/17_gestione_dei_certificati.md) | Generazione CSR; OpenSSL; Conversione formati (PEM, DER, PKCS#12); Let's Encrypt |

<details>
<summary>Programma dettagliato</summary>

### 15. Certificati Digitali

- Cos'è un Certificato Digitale
- Standard X.509
- Contenuto di un Certificato
  - Subject
  - Issuer
  - Validity Period
  - Public Key
  - Extensions
- Catena di Certificazione
- Certificati Self-Signed
- Wildcard Certificates

### 16. PKI (Public Key Infrastructure)

- Componenti della PKI
- Certificate Authority (CA)
  - Root CA
  - Intermediate CA
- Registration Authority (RA)
- Certificate Revocation
  - CRL (Certificate Revocation List)
  - OCSP (Online Certificate Status Protocol)
- Trust Models
- Let's Encrypt e ACME Protocol

### 17. Gestione dei Certificati

- Generazione CSR (Certificate Signing Request)
- Installazione Certificati
- Conversione Formati (PEM, DER, PKCS#12)
- OpenSSL
  - Comandi Base
  - Generazione Chiavi
  - Creazione Certificati
- KeyStore e TrustStore (Java)

</details>

<a id="parte-6"></a>

## 6. Protocolli crittografici

| Capitolo | Argomenti principali |
| --- | --- |
| [18. SSL/TLS](06_Protocolli_Crittografici/18_ssltls.md) | Storia di SSL/TLS; Handshake TLS; Cipher suites; TLS 1.2 vs TLS 1.3; Perfect Forward Secrecy |
| [19. SSH (Secure Shell)](06_Protocolli_Crittografici/19_ssh_secure_shell.md) | Architettura SSH; Autenticazione (password, public key); SSH Agent; Port forwarding e tunneling; SCP e SFTP |
| [20. IPsec](06_Protocolli_Crittografici/20_ipsec.md) | Architettura IPsec; AH (Authentication Header); ESP (Encapsulating Security Payload); Transport Mode vs Tunnel Mode; VPN con IPsec |
| [21. PGP/GPG](06_Protocolli_Crittografici/21_pgpgpg.md) | Pretty Good Privacy; Web of Trust; Cifratura email; Firma digitale; GPG command line |
| [22. Altri Protocolli](06_Protocolli_Crittografici/22_altri_protocolli.md) | S/MIME; Kerberos; WPA/WPA2/WPA3; Signal Protocol |

<details>
<summary>Programma dettagliato</summary>

### 18. SSL/TLS

- Storia di SSL/TLS
- Architettura del Protocollo
- Handshake TLS
  - ClientHello
  - ServerHello
  - Certificate Exchange
  - Key Exchange
  - Finished Messages
- Cipher Suites
- Perfect Forward Secrecy (PFS)
- TLS 1.2 vs TLS 1.3
- SNI (Server Name Indication)
- ALPN (Application-Layer Protocol Negotiation)

### 19. SSH (Secure Shell)

- Architettura SSH
- Autenticazione
  - Password
  - Public Key
  - Host-Based
- Generazione Chiavi SSH
- SSH Agent
- Port Forwarding
  - Local Port Forwarding
  - Remote Port Forwarding
  - Dynamic Port Forwarding
- SSH Tunneling
- SCP e SFTP
- Configurazione Avanzata

### 20. IPsec

- Architettura IPsec
- AH (Authentication Header)
- ESP (Encapsulating Security Payload)
- IKE (Internet Key Exchange)
- Transport Mode vs Tunnel Mode
- VPN con IPsec

### 21. PGP/GPG

- Storia e Filosofia
- Web of Trust
- Cifratura Email
- Firma Digitale
- Gestione Keyring
- GPG Command Line
- Integrazione con Email Clients

### 22. Altri Protocolli

- S/MIME
- Kerberos
- WPA/WPA2/WPA3 (Wi-Fi)
- Signal Protocol
- HTTPS e HSTS

</details>

**Esercitazioni PGP/GPG:** [fondamenti](06_Protocolli_Crittografici/esercitazioni/21.01_pgpgpg.md), [Node.js](06_Protocolli_Crittografici/esercitazioni/21.02_pgpgpg_nodejs.md), [backup cifrati](06_Protocolli_Crittografici/esercitazioni/21.03_backup_e2e.md), [chat UDP cifrata](06_Protocolli_Crittografici/esercitazioni/21.04_chat_crittografata_udp.md).

<a id="parte-7"></a>

## 7. Applicazioni pratiche

| Capitolo | Argomenti principali |
| --- | --- |
| [23. Password Security](07_Applicazioni_Pratiche/23_password_security.md) | bcrypt, scrypt, Argon2; Salt e Pepper; Key Derivation Functions (PBKDF2, HKDF); MFA (TOTP, U2F, WebAuthn) |
| [24. Crittografia nelle Applicazioni Web](07_Applicazioni_Pratiche/24_crittografia_nelle_applicazioni_web.md) | HTTPS setup; Cookie security; JWT (JSON Web Tokens); OAuth 2.0 e OpenID Connect |
| [25. Crittografia nel Database](07_Applicazioni_Pratiche/25_crittografia_nel_database.md) | Encryption at rest; Transparent Data Encryption (TDE); Field-level encryption; Key management |
| [26. Crittografia nelle Comunicazioni](07_Applicazioni_Pratiche/26_crittografia_nelle_comunicazioni.md) | Email encryption; Messaging apps (Signal, WhatsApp); End-to-end encryption (E2EE); Zero-knowledge encryption |
| [27. Blockchain e Criptovalute](07_Applicazioni_Pratiche/27_blockchain_e_criptovalute.md) | Principi della blockchain; Proof of Work; Bitcoin e crittografia; Smart contracts |

<details>
<summary>Programma dettagliato</summary>

### 23. Password Security

- Password Hashing
  - bcrypt
  - scrypt
  - Argon2
- Salt e Pepper
- Key Derivation Functions (KDF)
  - PBKDF2
  - HKDF
- Password Managers
- Multi-Factor Authentication (MFA)
  - TOTP (Time-based OTP)
  - HOTP (HMAC-based OTP)
  - U2F/WebAuthn

### 24. Crittografia nelle Applicazioni Web

- HTTPS Setup
- Cookie Security
  - Secure Flag
  - HttpOnly Flag
  - SameSite Attribute
- JWT (JSON Web Tokens)
  - Struttura JWT
  - JWS (JSON Web Signature)
  - JWE (JSON Web Encryption)
- OAuth 2.0 e OpenID Connect
- Content Security Policy (CSP)

### 25. Crittografia nel Database

- Encryption at Rest
- Transparent Data Encryption (TDE)
- Field-Level Encryption
- Key Management
- Backup Encryption

### 26. Crittografia nelle Comunicazioni

- Email Encryption
- Messaging Apps (Signal, WhatsApp)
- VoIP Security
- End-to-End Encryption (E2EE)
- Zero-Knowledge Encryption

### 27. Blockchain e Criptovalute

- Principi della Blockchain
- Proof of Work
- Bitcoin e Crittografia
- Smart Contracts
- Wallet e Private Keys

</details>

**Approfondimenti:** [crittografia email](07_Applicazioni_Pratiche/23_crittografia_email.md), [OAuth](07_Applicazioni_Pratiche/25_guida_completa_oauth.md), [Single Sign-On](07_Applicazioni_Pratiche/25_sso.md), [programma su autenticazione e controllo degli accessi](07_Autenticazione/README.md).

<a id="parte-8"></a>

## 8. Implementazione e strumenti

| Capitolo | Argomenti principali |
| --- | --- |
| [28. Librerie Crittografiche](08_Implementazione_Tools/28_librerie_crittografiche.md) | OpenSSL, LibreSSL, BoringSSL; Bouncy Castle; PyCryptodome (Python); Node.js Crypto Module |
| [29. Best Practices di Implementazione](08_Implementazione_Tools/29_best_practices_di_implementazione.md) | Non reinventare la ruota; Gestione sicura delle chiavi; CSPRNG; Constant-time operations |
| [30. Tools e Utilities](08_Implementazione_Tools/30_tools_e_utilities.md) | OpenSSL command line; GPG/GnuPG; ssh-keygen; Wireshark, Hashcat; CyberChef |

<details>
<summary>Programma dettagliato</summary>

### 28. Librerie Crittografiche

- OpenSSL
- LibreSSL
- BoringSSL
- Bouncy Castle
- Crypto++ (C++)
- PyCryptodome (Python)
- Node.js Crypto Module

### 29. Best Practices di Implementazione

- Non Reinventare la Ruota
- Gestione Sicura delle Chiavi
- Generazione Numeri Casuali (CSPRNG)
- Constant-Time Operations
- Side-Channel Attacks
- Code Review e Audit

### 30. Tools e Utilities

- OpenSSL Command Line
- GPG/GnuPG
- ssh-keygen
- certbot (Let's Encrypt)
- Wireshark (Analisi TLS)
- Hashcat (Password Cracking)
- John the Ripper
- CyberChef

</details>

<a id="parte-9"></a>

## 9. Malware e minacce informatiche

| Capitolo | Argomenti principali |
| --- | --- |
| [31. Tipologie di Malware](09_Malware_Minacce/31_tipologie_di_malware.md) | Virus, Worms, Trojan; Ransomware; Rootkit e Botnet; Advanced Persistent Threats (APT) |
| [32. Side-Channel Attacks](09_Malware_Minacce/32_side-channel_attacks.md) | Power analysis; Cache-timing attacks; Spectre e Meltdown; Mitigazioni |

<details>
<summary>Programma dettagliato</summary>

### 31. Tipologie di Malware

- Virus Informatici
  - Ciclo di Vita di un Virus
  - Tecniche di Propagazione
  - Payload e Trigger
- Worms (Vermi)
  - Auto-Replicazione
  - Network Worms
  - Casi Storici (Morris Worm, Conficker)
- Trojan Horse
  - Remote Access Trojans (RAT)
  - Banking Trojans
  - Backdoors
- Ransomware
  - Crypto-Ransomware
  - Locker Ransomware
  - Casi Studio (WannaCry, NotPetya, REvil)
  - Difese e Recovery
- Spyware e Adware
  - Keyloggers
  - Screen Scrapers
  - Cookie Trackers
- Rootkit
  - Kernel-Mode Rootkits
  - User-Mode Rootkits
  - Bootkit e Firmware Rootkits
  - Rilevamento e Rimozione
- Botnet
  - Architettura C&C (Command and Control)
  - DDoS Attacks
  - Spam e Phishing
  - Crypto-Mining

### 32. Side-Channel Attacks

- Power Analysis
- Electromagnetic Analysis
- Cache-Timing Attacks
- Spectre e Meltdown
- Mitigazioni

</details>

**Lettura introduttiva:** [Introduzione al malware](09_Malware_Minacce/31_introduzione_al_malware.md).

<a id="parte-10"></a>

## 10. Attacchi e difese di rete

| Capitolo | Argomenti principali |
| --- | --- |
| [33. Attacchi di Rete Comuni](10_Attacchi_Difese_Rete/33_attacchi_di_rete_comuni.md) | Phishing e Social Engineering; Man-in-the-Middle (MITM); DoS e DDoS; SQL Injection, XSS, CSRF |
| [34. Quantum Cryptography](10_Attacchi_Difese_Rete/34_quantum_cryptography.md) | Minaccia dei computer quantistici; Algoritmo di Shor; Quantum Key Distribution (QKD); Crittografia post-quantistica |
| [35. Sicurezza dei Sistemi Operativi](10_Attacchi_Difese_Rete/35_sicurezza_dei_sistemi_operativi.md) | Hardening dei sistemi; Access Control (ACL, RBAC); Antivirus e Anti-malware; Patch Management |
| [36. Hardware Security](10_Attacchi_Difese_Rete/36_hardware_security.md) | HSM (Hardware Security Module); TPM (Trusted Platform Module); Smart cards; YubiKey |
| [37. Firewall e Protezione Perimetrale](10_Attacchi_Difese_Rete/37_firewall_e_protezione_perimetrale.md) | Firewall tradizionali e NGFW; IDS/IPS (Snort, Suricata); WAF (Web Application Firewall); DMZ e Network Segmentation |
| [38. Gestione delle Chiavi](10_Attacchi_Difese_Rete/38_gestione_delle_chiavi.md) | Key lifecycle; KMS (Key Management Service); AWS KMS, Azure Key Vault; HashiCorp Vault |

<details>
<summary>Programma dettagliato</summary>

### 33. Attacchi di Rete Comuni

- Phishing e Social Engineering
  - Email Phishing
  - Spear Phishing
  - Whaling
  - Vishing e Smishing
  - Tecniche di Prevenzione
- Man-in-the-Middle (MITM)
  - ARP Spoofing
  - DNS Spoofing
  - SSL Stripping
  - Session Hijacking
- Denial of Service (DoS/DDoS)
  - Network Flooding
  - Application Layer Attacks
  - Amplification Attacks
  - Mitigazione DDoS
- SQL Injection
  - Tipi di SQL Injection
  - Blind SQL Injection
  - Prepared Statements
  - ORM e Difese
- Cross-Site Scripting (XSS)
  - Stored XSS
  - Reflected XSS
  - DOM-Based XSS
  - Content Security Policy
- Cross-Site Request Forgery (CSRF)
  - CSRF Tokens
  - SameSite Cookies
  - Difese e Best Practices
- Password Attacks
  - Dictionary Attacks
  - Rainbow Tables
  - Credential Stuffing
  - Pass-the-Hash

### 34. Quantum Cryptography

- Minaccia dei Computer Quantistici
- Algoritmo di Shor
- Quantum Key Distribution (QKD)
- BB84 Protocol
- Crittografia Post-Quantistica

### 35. Sicurezza dei Sistemi Operativi

- Hardening dei sistemi
- Access Control (ACL, RBAC)
- Antivirus e Anti-malware
- Patch Management

### 36. Hardware Security

- HSM (Hardware Security Module)
- TPM (Trusted Platform Module)
- Secure Enclave
- Smart Cards
- YubiKey e Security Keys

### 37. Firewall e Protezione Perimetrale

- Tipologie di Firewall
  - Packet Filtering Firewall
  - Stateful Inspection Firewall
  - Application Layer Firewall
  - Next-Gen Firewall (NGFW)
- Configurazione Firewall
  - Default Deny Policy
  - DMZ (Demilitarized Zone)
  - NAT e Port Forwarding
  - Firewall Rules Best Practices
- IDS/IPS (Intrusion Detection/Prevention Systems)
  - Network-Based IDS/IPS
  - Host-Based IDS/IPS
  - Signature vs Anomaly Detection
  - Snort, Suricata, Zeek
- WAF (Web Application Firewall)
  - OWASP Top 10 Protection
  - ModSecurity
  - Cloud WAF Solutions

### 38. Gestione delle Chiavi

- Key Lifecycle
  - Generation
  - Distribution
  - Storage
  - Rotation
  - Destruction
- KMS (Key Management Service)
- AWS KMS
- Azure Key Vault
- Google Cloud KMS
- HashiCorp Vault

</details>

<details>
<summary>Ulteriori argomenti del programma di rete</summary>

Questi argomenti completano il programma; non hanno una numerazione di capitolo dedicata nell'indice principale.

### Network Reconnaissance e Scanning

- Passive Reconnaissance (OSINT, Shodan, Censys)
- Active Scanning (Nmap, tecniche di fingerprinting)
- Network Topology Mapping
- Service Enumeration
- Difese contro il Reconnaissance

### Attacchi Wireless

- WEP, WPA, WPA2, WPA3 dal punto di vista offensivo
- Evil Twin / Rogue Access Point
- Deauthentication Attacks
- PMKID Attack
- Captive Portal bypass

### Zero Trust Architecture

- Principio "Never trust, always verify"
- Microsegmentazione
- Identity-Aware Proxy
- Software-Defined Perimeter (SDP)
- Confronto con modello perimetrale tradizionale

### DNS Security

- DNS Spoofing e Cache Poisoning
- DNSSEC (DNS Security Extensions)
- DNS over HTTPS (DoH) e DNS over TLS (DoT)
- DNS Tunneling (vettore di exfiltration)
- RPZ (Response Policy Zones)

**Approfondimenti disponibili:** [Nessus Essentials](10_Attacchi_Difese_Rete/approfondimenti/Nessus%20Essentials.md), [Fail2ban](10_Attacchi_Difese_Rete/approfondimenti/fail2ban.md).

</details>

<a id="parte-11"></a>

## 11. Compliance e standard

| Capitolo | Argomenti principali |
| --- | --- |
| [39. Standard e Normative](11_Compliance_Standard/39_standard_e_normative.md) | NIST Guidelines; ISO/IEC 27001; FIPS 140-2/140-3; GDPR e privacy |
| [40. Attacchi Crittografici Avanzati](11_Compliance_Standard/40_attacchi_crittografici_avanzati.md) | Timing attacks; Padding Oracle Attack; BEAST, CRIME, BREACH; Heartbleed, POODLE |
| [41. Audit e Monitoring](11_Compliance_Standard/41_audit_e_monitoring.md) | Crypto audit; Penetration testing; SOC (Security Operations Center); Incident response |

<details>
<summary>Programma dettagliato</summary>

### 39. Standard e Normative

- NIST Guidelines
- ISO/IEC 27001
- FIPS 140-2/140-3
- Common Criteria
- PCI DSS
- GDPR e Privacy
- OWASP (Open Web Application Security Project)
  - OWASP Top 10
  - OWASP ASVS
  - OWASP Testing Guide

### 40. Attacchi Crittografici Avanzati

- Timing Attacks
- Padding Oracle Attack
- BEAST Attack
- CRIME e BREACH
- Heartbleed
- POODLE
- Sweet32
- ROBOT Attack

### 41. Audit e Monitoring

- Crypto Audit
- Penetration Testing
  - Metodologie (PTES, OWASP)
  - Reconnaissance
  - Exploitation
  - Post-Exploitation
  - Reporting
- Vulnerability Assessment
  - Vulnerability Scanners
  - Nessus, OpenVAS, Qualys
  - Patch Management
- Logging Best Practices
- Incident Response
  - Incident Response Plan
  - Detection and Analysis
  - Containment and Eradication
  - Recovery and Lessons Learned
- Security Operations Center (SOC)
  - SOC Roles e Responsabilità
  - Threat Intelligence
  - Security Orchestration (SOAR)

</details>

<a id="parte-12"></a>

## 12. Laboratori

| Capitolo | Argomenti principali |
| --- | --- |
| [42. Laboratorio: Crittografia Simmetrica](12_Laboratori/42_laboratorio_crittografia_simmetrica.md) | Cifratura AES con OpenSSL; Implementazione cifrario di Cesare; Test modi di operazione; Confronto prestazioni |
| [43. Laboratorio: Crittografia Asimmetrica](12_Laboratori/43_laboratorio_crittografia_asimmetrica.md) | Generazione chiavi RSA; Cifratura/decifratura RSA; Firma digitale; Diffie-Hellman key exchange |
| [44. Laboratorio: Funzioni Hash](12_Laboratori/44_laboratorio_funzioni_hash.md) | Calcolo hash di file; Verifica integrità; Implementazione HMAC; Password hashing |
| [45. Laboratorio: Certificati e TLS](12_Laboratori/45_laboratorio_certificati_e_tls.md) | Creazione CA privata; Generazione certificato SSL; Setup HTTPS; Analisi handshake TLS |
| [46. Laboratorio: SSH Avanzato](12_Laboratori/46_laboratorio_ssh_avanzato.md) | Autenticazione con chiavi SSH; Port forwarding; SSH tunneling; Hardening SSH server |
| [47. Laboratorio: PGP/GPG](12_Laboratori/47_laboratorio_pgpgpg.md) | Generazione keypair GPG; Cifratura email; Firma file; Web of Trust |
| [48. Laboratorio: Applicazioni Web](12_Laboratori/48_laboratorio_applicazioni_web.md) | Implementazione JWT; Password hashing; Setup 2FA (TOTP); Cookie security |
| [49. Laboratorio: Attacchi e Difese](12_Laboratori/49_laboratorio_attacchi_e_difese.md) | Attacco brute-force; Man-in-the-Middle; SSL Strip; Padding Oracle |
| [50. Laboratorio: Sicurezza di Rete e Malware](12_Laboratori/50_laboratorio_sicurezza_di_rete_e_malware.md) | Analisi malware; Configurazione IDS/IPS; Firewall rules; Network monitoring |

<details>
<summary>Programma dettagliato</summary>

### 42. Laboratorio: Crittografia Simmetrica

- Esercizio: Cifratura AES con OpenSSL
- Esercizio: Implementazione Cifrario di Cesare
- Esercizio: Test Modi di Operazione
- Esercizio: Confronto Prestazioni AES vs ChaCha20

### 43. Laboratorio: Crittografia Asimmetrica

- Esercizio: Generazione Chiavi RSA
- Esercizio: Cifratura/Decifratura RSA
- Esercizio: Firma Digitale
- Esercizio: Diffie-Hellman Key Exchange
- Esercizio: Curve Ellittiche (Ed25519)

### 44. Laboratorio: Funzioni Hash

- Esercizio: Calcolo Hash di File
- Esercizio: Verifica Integrità
- Esercizio: Implementazione HMAC
- Esercizio: Password Hashing con bcrypt
- Esercizio: Collisioni MD5

### 45. Laboratorio: Certificati e TLS

- Esercizio: Creazione CA Privata
- Esercizio: Generazione Certificato SSL
- Esercizio: Setup HTTPS con Apache/Nginx
- Esercizio: Analisi Handshake TLS con Wireshark
- Esercizio: Let's Encrypt con Certbot

### 46. Laboratorio: SSH Avanzato

- Esercizio: Autenticazione con Chiavi SSH
- Esercizio: SSH Port Forwarding
- Esercizio: SSH Tunneling
- Esercizio: SSH Bastion Host
- Esercizio: Hardening SSH Server

### 47. Laboratorio: PGP/GPG

- Esercizio: Generazione Keypair GPG
- Esercizio: Cifratura Email
- Esercizio: Firma File
- Esercizio: Web of Trust
- Esercizio: Revoca Certificati

### 48. Laboratorio: Applicazioni Web

- Esercizio: Implementazione JWT
- Esercizio: Password Hashing (bcrypt/Argon2)
- Esercizio: Setup TOTP (2FA)
- Esercizio: Cookie Security
- Esercizio: CSRF Protection

### 49. Laboratorio: Attacchi e Difese

- Esercizio: Attacco Brute-Force
- Esercizio: Man-in-the-Middle
- Esercizio: SSL Strip
- Esercizio: Padding Oracle
- Esercizio: Timing Attack

### 50. Laboratorio: Sicurezza di Rete e Malware

- Analisi malware
- Configurazione IDS/IPS
- Firewall rules
- Network monitoring

</details>

<a id="parte-13"></a>

## 13. Progetti e casi di studio

| Capitolo | Argomenti principali |
| --- | --- |
| [51. Progetti Guidati](13_Progetti_Casi_Studio/51_progetti_guidati.md) | Chat cifrata end-to-end; Sistema di gestione password; File encryption tool; Secure REST API |
| [52. Casi di Studio](13_Progetti_Casi_Studio/52_casi_di_studio.md) | WhatsApp Encryption; Bitcoin e blockchain; Signal Protocol; Let's Encrypt revolution |
| [53. Analisi di Vulnerabilità Storiche](13_Progetti_Casi_Studio/53_analisi_di_vulnerabilità_storiche.md) | Heartbleed (2014); POODLE (2014); Spectre/Meltdown (2018); Log4Shell (2021); Analisi e lezioni apprese |

<details>
<summary>Programma dettagliato</summary>

### 51. Progetti Guidati

- Progetto: Chat Cifrata End-to-End
- Progetto: Sistema di Gestione Password
- Progetto: File Encryption Tool
- Progetto: Secure REST API
- Progetto: VPN Personale
- Progetto: Mini-Blockchain
- Progetto: Sistema di Rilevamento Intrusioni
- Progetto: Security Dashboard con SIEM

### 52. Casi di Studio

- WhatsApp Encryption
- Bitcoin e Blockchain
- Signal Protocol
- TLS 1.3 Adoption
- Let's Encrypt Revolution
- WannaCry e Ransomware
- Target Data Breach (2013)
- Equifax Breach (2017)
- SolarWinds Supply Chain Attack (2020)
- Log4Shell Vulnerability (2021)

### 53. Analisi di Vulnerabilità Storiche

- Heartbleed (2014)
- POODLE (2014)
- Logjam (2015)
- Cloudflare Leak (2017)
- Spectre/Meltdown (2018)
- BlueKeep (2019)
- Zerologon (2020)

</details>

<a id="parte-14"></a>

## 14. Sicurezza dell'infrastruttura di rete

### VLAN e segmentazione

| Materiale | Contenuti |
| --- | --- |
| [Guida del modulo VLAN](14_Sicurezza_Infrastruttura_Rete/01-VLAN/README.md) | Sequenza di studio ed esercitazioni |
| [VLAN e IEEE 802.1Q](14_Sicurezza_Infrastruttura_Rete/01-VLAN/01_vlan_e_8021q.md) | Fondamenti e tagging |
| [Configurazione delle VLAN](14_Sicurezza_Infrastruttura_Rete/01-VLAN/02_configurazione_vlan.md) | Configurazione degli switch |
| [VTP e routing inter-VLAN](14_Sicurezza_Infrastruttura_Rete/01-VLAN/03_vtp_e_intervlan_routing.md) | Gestione e comunicazione tra VLAN |
| [VLAN e sicurezza](14_Sicurezza_Infrastruttura_Rete/01-VLAN/04_vlan_e_sicurezza.md) | Protezione della segmentazione |
| [Progetto VLAN](14_Sicurezza_Infrastruttura_Rete/01-VLAN/ES01-Progetto_VLAN/README.md) | Laboratorio guidato |

**Approfondimenti:** [DMZ design avanzato](14_Sicurezza_Infrastruttura_Rete/03-VLAN_Security/05_dmz_design_avanzato.md), [Network Access Control](14_Sicurezza_Infrastruttura_Rete/03-VLAN_Security/06_network_access_control.md), [SDN e sicurezza](14_Sicurezza_Infrastruttura_Rete/03-VLAN_Security/07_sdn_e_sicurezza.md).

### VPN e accesso remoto sicuro

| Materiale | Contenuti |
| --- | --- |
| [Guida del modulo VPN](14_Sicurezza_Infrastruttura_Rete/02-VPN/README.md) | Percorso ed esercitazioni |
| [Le VPN](14_Sicurezza_Infrastruttura_Rete/02-VPN/01_le_vpn.md) | Concetti e architetture |
| [SSL VPN](14_Sicurezza_Infrastruttura_Rete/02-VPN/02_ssl_vpn.md) | Accesso remoto con TLS |
| [IPsec VPN](14_Sicurezza_Infrastruttura_Rete/02-VPN/03_ipsec_vpn.md) | Tunnel e protocolli IPsec |
| [OpenVPN](14_Sicurezza_Infrastruttura_Rete/02-VPN/04_openvpn.md) | Configurazione e utilizzo |
| [WireGuard](14_Sicurezza_Infrastruttura_Rete/02-VPN/05_wireguard.md) | Configurazione e utilizzo |
| [Split tunneling](14_Sicurezza_Infrastruttura_Rete/02-VPN/06_split_tunneling.md) | Instradamento selettivo del traffico |
| [Kill switch e DNS leak](14_Sicurezza_Infrastruttura_Rete/02-VPN/07_vpn_kill_switch_e_dns_leak.md) | Protezione dalle fughe di traffico |
| [Normativa e implicazioni legali](14_Sicurezza_Infrastruttura_Rete/02-VPN/08_normativa_implicazioni_legali.md) | Aspetti normativi |
| [Modelli di accesso remoto sicuro](14_Sicurezza_Infrastruttura_Rete/02-VPN/09_modelli_accesso_remoto_sicuro.md) | Confronto delle architetture |

**Laboratori:** [IPsec](14_Sicurezza_Infrastruttura_Rete/02-VPN/ES01-Ipsec_VPN/README.md), [OpenVPN](14_Sicurezza_Infrastruttura_Rete/02-VPN/ES02-OpenVPN/README.md), [WireGuard](14_Sicurezza_Infrastruttura_Rete/02-VPN/ES03-WireGuard/README.md).

### Firewall, DMZ e proxy

| Materiale | Contenuti |
| --- | --- |
| [DMZ](14_Sicurezza_Infrastruttura_Rete/03-Firewall-DMZ/01_DMZ_Concetti.md) | Architettura e segmentazione |
| [Firewall e ACL](14_Sicurezza_Infrastruttura_Rete/03-Firewall-DMZ/02_Firewall_ACL.md) | Regole di filtraggio |
| [NAT, PAT e DMZ](14_Sicurezza_Infrastruttura_Rete/03-Firewall-DMZ/03_NAT_PAT_DMZ.md) | Traduzione degli indirizzi |
| [IDS/IPS e monitoraggio](14_Sicurezza_Infrastruttura_Rete/03-Firewall-DMZ/04_IDS_IPS_Monitoraggio.md) | Rilevamento e prevenzione |
| [iptables](14_Sicurezza_Infrastruttura_Rete/03-Firewall-DMZ/05_iptables.md), [nftables](14_Sicurezza_Infrastruttura_Rete/03-Firewall-DMZ/06_nftables.md) | Firewall Linux |
| [Firewall comportamentali](14_Sicurezza_Infrastruttura_Rete/03-Firewall-DMZ/07_Firewall_Comportamentali.md), [pfSense](14_Sicurezza_Infrastruttura_Rete/03-Firewall-DMZ/08_pfSense.md) | Strumenti di protezione |
| [Proxy](14_Sicurezza_Infrastruttura_Rete/03-Firewall-DMZ/c01_Proxy_Concetti.md) | Concetti e funzionamento |
| [Reverse proxy](14_Sicurezza_Infrastruttura_Rete/03-Firewall-DMZ/d01_Reverse_Proxy_Concetti.md) | Pubblicazione e protezione dei servizi |

**Laboratori:** [DMZ](14_Sicurezza_Infrastruttura_Rete/03-Firewall-DMZ/ES01-DMZ/README.md), [sicurezza della DMZ](14_Sicurezza_Infrastruttura_Rete/03-Firewall-DMZ/ES02-DMZ-Security/README.md), [proxy server](14_Sicurezza_Infrastruttura_Rete/03-Firewall-DMZ/ES03-ProxyServer/README.md), [reverse proxy](14_Sicurezza_Infrastruttura_Rete/03-Firewall-DMZ/ES04-ReverseProxy/README.md).

<a id="parte-15"></a>

## 15. Cloud e sicurezza moderna

Programma previsto: questi argomenti non hanno ancora capitoli dedicati nel repository.

<details>
<summary>Programma previsto: cloud, SIEM e threat hunting</summary>

### Cloud security

- Modello di responsabilità condivisa (AWS, Azure, GCP)
- Identity and Access Management (IAM)
- Security Groups e Network ACL
- Cloud Security Posture Management (CSPM)
- Container security (Docker, Kubernetes)

### SIEM e threat hunting

Estensione operativa dei temi sul SOC del capitolo 41.

- Aggregazione e correlazione dei log
- Splunk, Elastic SIEM e Wazuh
- Sigma Rules
- MITRE ATT&CK Framework
- Metodologie di threat hunting

</details>

## Appendici

Programma previsto: le appendici non sono ancora disponibili come file dedicati.

<details>
<summary>Programma delle appendici A–F</summary>

### Appendice A: Matematica per la Crittografia

- Teoria dei Numeri
- Aritmetica Modulare
- Numeri Primi
- Algoritmo di Euclide
- Teorema di Fermat
- Curve Ellittiche

### Appendice B: Tabelle di Riferimento

- Lunghezze Chiavi Raccomandate
- Cipher Suites TLS
- Hash Algorithm Comparison
- Formati Certificati
- Port Numbers

### Appendice C: Comandi di Riferimento Rapido

- OpenSSL Quick Reference
- GPG Quick Reference
- SSH Quick Reference
- Git Cryptographic Signatures

### Appendice D: Glossario

- Termini Crittografici A-Z

### Appendice E: Risorse e Bibliografia

- Libri Consigliati
- Corsi Online
- Paper Accademici
- Siti Web e Blog
- Tools e Software
- Community e Forum

### Appendice F: Checklist di Sicurezza

- Web Application Security
- Server Configuration
- Key Management
- Code Review

</details>

## Percorsi di studio

### Base

1. [Fondamenti di sicurezza](#parte-0) e capitoli 1–3: principi e introduzione alla crittografia.
2. [Capitoli 12–13](#parte-4): hash e HMAC.
3. [Capitolo 19 — SSH](06_Protocolli_Crittografici/19_ssh_secure_shell.md).
4. [Laboratorio 42 — Crittografia simmetrica](12_Laboratori/42_laboratorio_crittografia_simmetrica.md).

### Intermedio

1. Completa le [parti 1–6](#parte-1): dalla crittografia ai protocolli.
2. Affronta i [capitoli 23–27](#parte-7): applicazioni pratiche.
3. Svolgi i [laboratori 42–47](#parte-12).

### Avanzato

1. Studia tutti i capitoli da 0 a 53 in sequenza.
2. Completa i nove [laboratori](#parte-12).
3. Realizza almeno tre [progetti guidati](13_Progetti_Casi_Studio/51_progetti_guidati.md).
4. Approfondisci i [casi di studio](13_Progetti_Casi_Studio/52_casi_di_studio.md) e i [moduli sull'infrastruttura di rete](#parte-14).

## Informazioni sul materiale

La guida è in continua evoluzione. Contributi, correzioni e suggerimenti sono benvenuti.

**Licenza:** materiale didattico per uso educativo.<br>
**Contatti:** filippo.bilardo@example.com<br>
**Ultimo aggiornamento dell'indice:** ottobre 2026.
