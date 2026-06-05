# B — Laboratorio DMZ con Docker: Soluzione Pratica con Container

> Questo laboratorio riproduce la topologia DMZ dell'esercizio A usando **esclusivamente container Docker**.  
> Non sono richiesti router fisici né Packet Tracer: tutto gira sul PC o su una VM Linux.

---

## Architettura

```
                        ┌─────────────────────────────────────────────┐
 ┌──────────────┐       │           FIREWALL CONTAINER                │       ┌──────────────┐
 │   client-    │       │  eth0: 203.0.113.2/30  (rete wan)           │       │  pc-lan      │
 │   internet   │◄─────►│  eth1: 192.168.100.1/27 (rete dmz)          │◄─────►│  10.0.0.10   │
 │ 203.0.113.1  │       │  eth2: 10.0.0.1/24      (rete lan)          │       │  (rete lan)  │
 └──────────────┘       │  iptables = regole ACL                      │       └──────────────┘
        │               └─────────────────────────────────────────────┘
    (rete wan)                              │
                                        (rete dmz)
                                            │
                              ┌─────────────┴──────────────┐
                              │                            │
                    ┌──────────────────┐        ┌──────────────────┐
                    │   web-server     │        │   dns-server     │
                    │ 192.168.100.10   │        │ 192.168.100.11   │
                    │ nginx su :80/443 │        │ bind9 su :53     │
                    └──────────────────┘        └──────────────────┘
```

### Piano di indirizzamento (identico all'esercizio A)

| Segmento | Rete | Gateway |
|----------|------|---------|
| WAN (simulata) | `203.0.113.0/30` | — |
| DMZ | `192.168.100.0/27` | `192.168.100.1` |
| LAN | `10.0.0.0/24` | `10.0.0.1` |

---

## Struttura dei file

```
dmz-lab/
├── docker-compose.yml        ← orchestrazione di tutti i container
├── firewall/
│   ├── Dockerfile
│   └── firewall.sh           ← regole iptables (ACL)
├── web-server/
│   ├── Dockerfile
│   └── index.html
├── dns-server/
│   ├── Dockerfile
│   └── named.conf
└── client-internet/
    └── Dockerfile
```

---

## STEP 1 — Creare la struttura delle cartelle

```bash
mkdir -p dmz-lab/{firewall,web-server,dns-server,client-internet}
cd dmz-lab
```

---

## STEP 2 — `docker-compose.yml`

```yaml
# docker-compose.yml
networks:
  wan:
    driver: bridge
    ipam:
      config:
        - subnet: 203.0.113.0/30

  dmz:
    driver: bridge
    ipam:
      config:
        - subnet: 192.168.100.0/27

  lan:
    driver: bridge
    ipam:
      config:
        - subnet: 10.0.0.0/24

services:

  # ─── FIREWALL ──────────────────────────────────────────────────────────────
  firewall:
    build: ./firewall
    container_name: firewall
    hostname: firewall
    # NET_ADMIN è necessario per modificare iptables e abilitare ip_forward
    cap_add:
      - NET_ADMIN
    sysctls:
      - net.ipv4.ip_forward=1
    networks:
      wan:
        ipv4_address: 203.0.113.2
      dmz:
        ipv4_address: 192.168.100.1
      lan:
        ipv4_address: 10.0.0.1
    restart: unless-stopped

  # ─── WEB SERVER (in DMZ) ───────────────────────────────────────────────────
  web-server:
    build: ./web-server
    container_name: web-server
    hostname: web-server
    networks:
      dmz:
        ipv4_address: 192.168.100.10
    depends_on:
      - firewall
    restart: unless-stopped

  # ─── DNS SERVER (in DMZ) ───────────────────────────────────────────────────
  dns-server:
    build: ./dns-server
    container_name: dns-server
    hostname: dns-server
    networks:
      dmz:
        ipv4_address: 192.168.100.11
    depends_on:
      - firewall
    restart: unless-stopped

  # ─── PC INTERNO (in LAN) ───────────────────────────────────────────────────
  pc-lan:
    image: alpine:3.19
    container_name: pc-lan
    hostname: pc-lan
    command: sh -c "ip route add default via 10.0.0.1 && tail -f /dev/null"
    networks:
      lan:
        ipv4_address: 10.0.0.10
    depends_on:
      - firewall
    restart: unless-stopped

  # ─── CLIENT INTERNET (fuori dalla DMZ) ─────────────────────────────────────
  client-internet:
    build: ./client-internet
    container_name: client-internet
    hostname: client-internet
    networks:
      wan:
        ipv4_address: 203.0.113.1
    depends_on:
      - firewall
    restart: unless-stopped
```

---

## STEP 3 — Firewall container

### `firewall/Dockerfile`

```dockerfile
FROM alpine:3.19

RUN apk add --no-cache iptables iproute2 bash

COPY firewall.sh /firewall.sh
RUN chmod +x /firewall.sh

CMD ["/firewall.sh"]
```

### `firewall/firewall.sh`

Questo script implementa **le stesse policy ACL** descritte nell'esercizio A.

```bash
#!/bin/bash
set -e

echo "[*] Abilitazione IP forwarding..."
echo 1 > /proc/sys/net/ipv4/ip_forward

echo "[*] Reset regole esistenti..."
iptables -F
iptables -X
iptables -t nat -F

# ──────────────────────────────────────────────────────────────────────────────
# POLICY DEFAULT: blocca tutto, si aggiunge solo ciò che è necessario
# ──────────────────────────────────────────────────────────────────────────────
iptables -P INPUT   DROP
iptables -P FORWARD DROP
iptables -P OUTPUT  ACCEPT

# ──────────────────────────────────────────────────────────────────────────────
# ALLOW: traffico già stabilito (stateful - conntrack)
# Corrisponde a: permit tcp any any established
# ──────────────────────────────────────────────────────────────────────────────
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT   -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# ──────────────────────────────────────────────────────────────────────────────
# ACL_WAN_IN: regole per il traffico che entra dall'interfaccia WAN
# ──────────────────────────────────────────────────────────────────────────────
WAN_IF="eth0"
DMZ_IF="eth1"
LAN_IF="eth2"

# PERMIT: Internet → Web Server (HTTP e HTTPS)
iptables -A FORWARD -i $WAN_IF -o $DMZ_IF \
  -d 192.168.100.10 -p tcp --dport 80  -j ACCEPT

iptables -A FORWARD -i $WAN_IF -o $DMZ_IF \
  -d 192.168.100.10 -p tcp --dport 443 -j ACCEPT

# PERMIT: Internet → DNS Server (UDP 53 e TCP 53)
iptables -A FORWARD -i $WAN_IF -o $DMZ_IF \
  -d 192.168.100.11 -p udp --dport 53  -j ACCEPT

iptables -A FORWARD -i $WAN_IF -o $DMZ_IF \
  -d 192.168.100.11 -p tcp --dport 53  -j ACCEPT

# DENY: Internet → LAN (BLOCCO ESPLICITO - qualsiasi traffico WAN → LAN)
iptables -A FORWARD -i $WAN_IF -o $LAN_IF -j DROP

# ──────────────────────────────────────────────────────────────────────────────
# ACL_DMZ_IN: regole per il traffico che esce dalla DMZ
# ──────────────────────────────────────────────────────────────────────────────

# DENY: DMZ → LAN (REGOLA CRITICA: la DMZ non può raggiungere la rete interna)
iptables -A FORWARD -i $DMZ_IF -o $LAN_IF -j DROP

# PERMIT: DMZ → Internet (solo HTTP/HTTPS per aggiornamenti)
iptables -A FORWARD -i $DMZ_IF -o $WAN_IF \
  -p tcp -m multiport --dports 80,443 -j ACCEPT

# PERMIT: DMZ → Internet (DNS verso resolver esterni)
iptables -A FORWARD -i $DMZ_IF -o $WAN_IF \
  -p udp --dport 53 -j ACCEPT

# ──────────────────────────────────────────────────────────────────────────────
# ACL_LAN_IN: regole per il traffico che esce dalla LAN
# ──────────────────────────────────────────────────────────────────────────────

# PERMIT: LAN → DMZ (accesso ai server DMZ via HTTP/HTTPS/SSH)
iptables -A FORWARD -i $LAN_IF -o $DMZ_IF \
  -p tcp -m multiport --dports 80,443,22 -j ACCEPT

# PERMIT: LAN → Internet (HTTP, HTTPS, DNS)
iptables -A FORWARD -i $LAN_IF -o $WAN_IF \
  -p tcp -m multiport --dports 80,443 -j ACCEPT

iptables -A FORWARD -i $LAN_IF -o $WAN_IF \
  -p udp --dport 53 -j ACCEPT

# ──────────────────────────────────────────────────────────────────────────────
# NAT: Masquerading per uscita verso WAN
# ──────────────────────────────────────────────────────────────────────────────
iptables -t nat -A POSTROUTING -o $WAN_IF -j MASQUERADE

# ──────────────────────────────────────────────────────────────────────────────
# LOG: blocchi non previsti (utile per debug e analisi)
# ──────────────────────────────────────────────────────────────────────────────
iptables -A FORWARD -j LOG --log-prefix "[FIREWALL DROP] " --log-level 4

echo "[*] Regole iptables applicate:"
iptables -L FORWARD -v --line-numbers

echo "[*] Firewall attivo. Container in attesa..."
tail -f /dev/null
```

> **Nota sulla variabile `eth0/eth1/eth2`**: Docker assegna le interfacce nell'ordine in cui le reti sono definite nel `docker-compose.yml`. Se i nomi differiscono, verificare con `ip link show` dentro il container e aggiornare le variabili `WAN_IF`, `DMZ_IF`, `LAN_IF`.

---

## STEP 4 — Web Server container

### `web-server/Dockerfile`

```dockerfile
FROM nginx:alpine

COPY index.html /usr/share/nginx/html/index.html

# Aggiunge il default gateway verso il firewall DMZ
RUN printf '#!/bin/sh\nip route add default via 192.168.100.1\nnginx -g "daemon off;"\n' \
    > /start.sh && chmod +x /start.sh

CMD ["/start.sh"]
```

### `web-server/index.html`

```html
<!DOCTYPE html>
<html lang="it">
<head>
  <meta charset="UTF-8">
  <title>Web Server – DMZ Lab</title>
</head>
<body>
  <h1>Server Web in DMZ</h1>
  <p>IP: 192.168.100.10 | Rete: DMZ (192.168.100.0/27)</p>
  <p>Questo server è raggiungibile da Internet solo su porta 80 e 443.</p>
</body>
</html>
```

---

## STEP 5 — DNS Server container

### `dns-server/Dockerfile`

```dockerfile
FROM alpine:3.19

RUN apk add --no-cache bind bind-tools

COPY named.conf /etc/bind/named.conf

RUN printf '#!/bin/sh\nip route add default via 192.168.100.1\nnamed -c /etc/bind/named.conf -f\n' \
    > /start.sh && chmod +x /start.sh

CMD ["/start.sh"]
```

### `dns-server/named.conf`

```
options {
    directory "/var/bind";
    listen-on { 192.168.100.11; };
    allow-query { any; };
    recursion yes;
    forwarders { 8.8.8.8; 8.8.4.4; };
};

zone "lab.local" IN {
    type master;
    file "/etc/bind/lab.local.zone";
};
```

---

## STEP 6 — Client Internet container

### `client-internet/Dockerfile`

```dockerfile
FROM alpine:3.19

RUN apk add --no-cache curl wget nmap bind-tools iputils

# Gateway: il firewall lato WAN
CMD ["sh", "-c", "ip route add default via 203.0.113.2 && tail -f /dev/null"]
```

---

## STEP 7 — Avvio del laboratorio

```bash
# Costruzione delle immagini e avvio di tutti i container
docker compose up --build -d

# Verifica che tutti i container siano Running
docker compose ps
```

Output atteso:

```
NAME               STATUS
client-internet    Up
dns-server         Up
firewall           Up
pc-lan             Up
web-server         Up
```

---

## STEP 8 — Test e verifica delle policy

### 8.1 — Verifica della topologia

```bash
# Interfacce del firewall (3 interfacce = WAN, DMZ, LAN)
docker exec firewall ip addr show

# Tabella di routing del firewall
docker exec firewall ip route show

# Regole iptables attive
docker exec firewall iptables -L FORWARD -v --line-numbers
```

### 8.2 — Test policy: Internet → DMZ (deve funzionare)

```bash
# HTTP verso il web server (porta 80): DEVE rispondere
docker exec lient-internet curl -s http://192.168.100.10

# DNS query verso il dns server (porta 53): DEVE rispondere
docker exec client-internet nslookup google.com 192.168.100.11
```

### 8.3 — Test policy: Internet → LAN (deve essere bloccato)

```bash
# Ping verso pc-lan: DEVE fallire (ICMP non permesso)
docker exec client-internet ping -c 3 10.0.0.10

# Tentativo di connessione su porta 22 verso pc-lan: DEVE fallire
docker exec client-internet nc -zv 10.0.0.10 22
```

### 8.4 — Test policy: DMZ → LAN (regola critica — deve essere bloccata)

```bash
# Dal web-server (in DMZ) verso pc-lan (in LAN): DEVE essere bloccato
docker exec web-server ping -c 3 10.0.0.10

# Tentativo di accesso SSH dalla DMZ alla LAN: DEVE fallire
docker exec web-server nc -zv 10.0.0.10 22
```

### 8.5 — Test policy: LAN → DMZ (deve funzionare per porte consentite)

```bash
# Da pc-lan al web server: DEVE funzionare su porta 80
docker exec pc-lan wget -qO- http://192.168.100.10

# Da pc-lan al web server su porta 8080: DEVE fallire (non permessa)
docker exec pc-lan nc -zv 192.168.100.10 8080
```

### 8.6 — Verifica log del firewall

```bash
# Tutti i pacchetti bloccati vengono loggati
docker exec firewall dmesg | grep "FIREWALL DROP"

# Oppure, con journald se disponibile:
docker logs firewall
```

---

## STEP 9 — Osservazioni e domande di riflessione

### D1 — Interfacce Docker vs interfacce fisiche

Ogni rete Docker (`bridge`) corrisponde a un'**interfaccia virtuale** sul kernel Linux dell'host. Il container `firewall` ha tre interfacce perché è connesso a tre reti distinte — esattamente come un router/firewall fisico con tre schede di rete.

Eseguire `ip link show` sull'host per osservare le bridge interfaces create da Docker:
```bash
ip link show | grep br-
```

### D2 — `cap_add: NET_ADMIN` vs container normale

Senza `NET_ADMIN`, un container non può modificare le regole `iptables` né abilitare `ip_forward`. Questo è il meccanismo di sicurezza dei container: per default un processo dentro un container **non può modificare la rete dell'host**. `NET_ADMIN` è la capability Linux minima necessaria per simulare un firewall.

### D3 — Conntrack vs ACL stateless

Lo script usa `-m conntrack --ctstate ESTABLISHED,RELATED` che rende il firewall **stateful**: una volta che una connessione TCP è stata accettata nel verso corretto (es. Internet → DMZ porta 80), i pacchetti di risposta vengono automaticamente accettati senza bisogno di una regola esplicita per il traffico di ritorno.

Un router Cisco con sole ACL standard è invece **stateless**: occorre aggiungere `permit tcp any any established` per accettare i pacchetti ACK/RST di risposta.

| Meccanismo | Tipo | Container Docker | Cisco IOS (base) |
|------------|------|-----------------|-----------------|
| iptables conntrack | Stateful | ✅ | — |
| ACL con `established` | Semi-stateful | — | ✅ |
| ACL semplice | Stateless | ✅ (`-p tcp --dport`) | ✅ |

### D4 — Perché `MASQUERADE` sulla WAN?

Il NAT MASQUERADE sul container firewall serve a far sembrare che il traffico uscente dalla LAN e dalla DMZ provenga dall'IP WAN del firewall (`203.0.113.2`). Senza questa regola, i pacchetti di ritorno da Internet non troverebbero la strada per tornare all'IP privato del mittente.

---

## STEP 10 — Arresto e pulizia

```bash
# Ferma e rimuovi i container
docker compose down

# Rimuovi anche le immagini costruite
docker compose down --rmi local

# Rimuovi anche i volumi (se usati)
docker compose down -v
```

---

## Riepilogo delle policy implementate

| Sorgente | Destinazione | Servizio | Azione | Motivazione |
|----------|-------------|---------|--------|-------------|
| Internet | Web Server DMZ | TCP 80, 443 | **PERMIT** | Servizio pubblico |
| Internet | DNS Server DMZ | UDP/TCP 53 | **PERMIT** | Risoluzione nomi pubblica |
| Internet | LAN | qualsiasi | **DENY** | La LAN non è pubblica |
| DMZ | LAN | qualsiasi | **DENY** | Confinamento compromissione |
| DMZ | Internet | TCP 80, 443 | **PERMIT** | Aggiornamenti software |
| DMZ | Internet | UDP 53 | **PERMIT** | DNS verso resolver |
| LAN | DMZ | TCP 80, 443, 22 | **PERMIT** | Admin e navigazione interna |
| LAN | Internet | TCP 80, 443 | **PERMIT** | Navigazione web |
| LAN | Internet | UDP 53 | **PERMIT** | Risoluzione DNS |
| qualsiasi | qualsiasi | qualsiasi | **DENY** | Policy default |
