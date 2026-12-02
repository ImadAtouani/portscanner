# 🔍 PortScanner

![CI](https://github.com/ImadAtouani/portscanner/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

Scanner de ports **TCP et UDP multithreadé** écrit en Python (aucune dépendance obligatoire) : scan *connect*, scan **SYN half-open** avec Scapy, scan **UDP**, découverte d'hôtes, récupération de bannières et export JSON/CSV.

> ⚠️ **Avertissement légal** : cet outil est destiné à un usage éducatif et à l'audit de systèmes **dont vous êtes propriétaire ou pour lesquels vous disposez d'une autorisation écrite**. Scanner des systèmes sans autorisation peut être illégal.

## ✨ Fonctionnalités

- Scan TCP *connect* parallélisé (`ThreadPoolExecutor`)
- **Scan SYN (half-open)** avec Scapy : plus rapide et plus discret (droits admin requis)
- **Scan UDP** sans privilèges, avec sondes protocolaires (DNS, NTP, NetBIOS, SNMP, SSDP)
- Plages de ports flexibles : `22,80,443`, `1-1024`, `1-100,8080`
- Détection du service probable (`getservbyport`)
- Récupération de bannières (SSH, FTP, SMTP, HTTP…)
- États : `open` / `closed` / `filtered` / `open|filtered` (UDP)
- Export **JSON** ou **CSV**
- Support IPv4, IPv6 et noms d'hôte
- **Scan de réseaux entiers** en notation CIDR (`192.168.1.0/24`) et listes de cibles
- Mémoire maîtrisée : file de tâches bornée, même pour des milliers d'hôtes
- **Découverte d'hôtes (ping sweep)** par ICMP et TCP, sans droits administrateur

## 🚀 Installation

```bash
git clone https://github.com/ImadAtouani/portscanner.git
cd portscanner
pip install -e .            # scans connect et UDP
pip install -e ".[syn]"     # + scan SYN (installe Scapy)
```

> Le scan SYN exige les droits **root** (Linux/macOS : `sudo`) ou **administrateur** (Windows, avec [Npcap](https://npcap.com) installé).

Ou sans installation : `python -m portscanner ...`

## 🛠️ Utilisation

```bash
# Top 20 des ports courants
portscanner 127.0.0.1

# Plage de ports, 200 threads, affichage en temps réel
portscanner 127.0.0.1 -p 1-1024 -t 200 -v

# Export JSON
portscanner scanme.nmap.org -p 22,80 -o rapport.json

# Tout votre réseau local (le vôtre uniquement !), ports web et SSH
portscanner 192.168.1.0/24 -p 22,80,443 --timeout 0.5 -t 300 -o reseau.csv

# Plusieurs cibles mélangées
portscanner 10.0.0.5,10.0.0.0/29,monserveur.local -p 1-1024

# Ping sweep : quelles machines sont allumées sur le réseau ?
portscanner 192.168.1.0/24 --ping-only --timeout 0.5 -o actifs.csv

# Découverte puis scan des seuls hôtes actifs (beaucoup plus rapide sur un /24)
portscanner 192.168.1.0/24 -d -p 1-1024 --timeout 0.5

# Scan SYN half-open (root/admin)
sudo portscanner 192.168.1.10 -s syn -p 1-1024

# Scan UDP des 15 ports UDP les plus courants
portscanner 192.168.1.1 -s udp
```

> `scanme.nmap.org` est un hôte mis à disposition par le projet Nmap pour tester légalement les scanners (avec modération).

### Exemple de sortie

```
Scan de 3 port(s) sur 254 cible(s) (jusqu'à 762 tests) avec 300 threads...

── 192.168.1.1
PORT    ÉTAT    SERVICE       BANNIÈRE
80      open    http          HTTP/1.0 200 OK
443     open    https

── 192.168.1.42
PORT    ÉTAT    SERVICE       BANNIÈRE
22      open    ssh           SSH-2.0-OpenSSH_9.6

254 hôte(s) scanné(s), 2 avec des ports ouverts — 3 ouvert(s), 12 fermé(s), 747 filtré(s) en 1.84s
```

Seuls les hôtes ayant au moins un port ouvert sont affichés.

### Options

| Argument / option | Description | Défaut |
|---|---|---|
| `target` | Hôte, IP, réseau CIDR, ou liste séparée par des virgules (max. 65 534 hôtes) | — |
| `-s, --scan-type` | `connect`, `syn` (Scapy, admin) ou `udp` | `connect` |
| `-p, --ports` | Ports à scanner | top 20 TCP / top 15 UDP |
| `-t, --threads` | Nombre de threads | 100 |
| `--timeout` | Timeout par port (s) | 1.0 |
| `--no-banner` | Désactive la récupération de bannières | — |
| `-o, --output` | Export `.json` ou `.csv` | — |
| `-v, --verbose` | Ports ouverts / hôtes actifs affichés en direct | — |
| `-d, --discover` | Ping sweep avant le scan, seuls les hôtes actifs sont scannés | — |
| `--ping-only` | Ping sweep uniquement (liste des hôtes actifs) | — |
| `--discover-method` | `icmp`, `tcp` ou `icmp,tcp` | `icmp,tcp` |

## 🧠 Comment ça marche

1. **Expansion des cibles** : un réseau CIDR est développé avec le module `ipaddress` (sans l'adresse réseau ni le broadcast), puis chaque cible est **résolue** en adresse IP.
2. Chaque couple *(hôte, port)* est soumis à un **pool de threads partagé** : le scan est limité par le réseau (I/O), donc les threads permettent de tester des centaines de ports simultanément malgré le GIL.
   Les tâches sont soumises via une **file bornée** (au plus `threads × 4` en vol) : un /24 × 65 535 ports représente 16 millions de tests, qu'il serait impossible de créer d'un coup en mémoire. Seuls les ports ouverts sont stockés, les autres sont comptés.
3. Pour chaque port, une connexion TCP complète (*3-way handshake*) est tentée avec `connect_ex` :
   - succès → **open**
   - `RST` reçu (connexion refusée) → **closed**
   - pas de réponse / timeout → **filtered** (probablement un pare-feu)
   > 💡 Sous Windows, une connexion refusée sur `localhost` met environ 2 s à échouer (l'OS réessaie le SYN). Avec un timeout court, les ports fermés apparaissent alors comme *filtered*. Utilisez `--timeout 3` pour distinguer les deux.
4. Si le port est ouvert, on lit les premiers octets envoyés par le service (**banner grabbing**) ; pour HTTP, on envoie d'abord une requête `HEAD`.

### Les trois types de scan (`-s`)

| | `connect` (défaut) | `syn` | `udp` |
|---|---|---|---|
| Principe | Poignée de main TCP complète avec `connect()` | Paquet SYN forgé avec Scapy, RST dès le SYN/ACK reçu | Datagramme UDP (requête du protocole si connu) |
| Droits | aucun | **root / admin** (+ Npcap sous Windows) | aucun |
| Ouvert si… | connexion acceptée | SYN/ACK | réponse UDP |
| Fermé si… | RST (connexion refusée) | RST | ICMP *port unreachable* |
| Filtré si… | timeout | timeout ou ICMP *unreachable* (codes 1, 2, 3, 9, 10, 13) | ICMP hôte injoignable |
| Bannières | ✅ | ❌ (la connexion n'est jamais établie) | ✅ (contenu de la réponse) |

**Pourquoi le SYN scan est « half-open » :** la connexion n'est jamais terminée (pas d'ACK final), donc l'application cible ne voit aucune connexion et ne la journalise pas. Les paquets sont envoyés **en rafale** puis Scapy apparie les réponses, au lieu d'attendre chaque port. Après un SYN/ACK, le scanner envoie lui-même un **RST** pour libérer proprement la demi-connexion côté cible.

**Pourquoi l'UDP est difficile :** UDP n'a pas de poignée de main. Un service ne répond en général qu'à une requête valide de *son* protocole : le scanner envoie donc une vraie requête DNS (`version.bind`), NTP, NetBIOS, SNMP (`sysDescr`) ou SSDP selon le port. Sans réponse, impossible de savoir si le service est muet ou si un pare-feu a jeté le paquet : le port est alors marqué **`open|filtered`**.

> 💡 La socket UDP est « connectée » (`connect()` sur une socket UDP ne fait qu'enregistrer la destination) : c'est ce qui permet à l'OS de remonter l'ICMP *port unreachable* comme une erreur (`ConnectionRefusedError` sous Linux/macOS, `ConnectionResetError` sous Windows), sans droits root.
>
> ⚠️ Linux limite l'envoi de messages ICMP (environ 1 par seconde et par destination par défaut) : sur un scan UDP rapide, des ports fermés peuvent apparaître `open|filtered`.

### Découverte d'hôtes (`-d` / `--ping-only`)

Scanner 1 000 ports sur 254 adresses dont 240 sont éteintes, c'est 240 000 timeouts inutiles. La découverte élimine d'abord les adresses mortes, avec deux techniques essayées dans l'ordre :

| Méthode | Principe | Limite |
|---|---|---|
| **ICMP** | Appel de la commande système `ping` (l'ICMP brut exigerait des droits admin/root) | Souvent bloqué par les pare-feu (dont celui de Windows par défaut) |
| **TCP** | Connexion sur 80, 443, 22, 445, 3389 : un port **ouvert ou fermé** (RST) prouve que la machine existe | Un hôte qui filtre tous ces ports reste invisible |

> 💡 Sous Windows, `ping` renvoie le code 0 même quand un routeur répond « hôte de destination inaccessible ». Le scanner vérifie donc la présence de `TTL=` dans la réponse, seul indice fiable quelle que soit la langue du système.

Un hôte qui ignore l'ICMP **et** filtre tous les ports testés sera considéré comme éteint : sans `-d`, toutes les adresses sont scannées.

## 🧪 Tests

```bash
python -m unittest discover -s tests -v
```

Les tests démarrent de faux services TCP et UDP locaux : aucun accès réseau externe nécessaire. La logique du scan SYN est testée avec des paquets Scapy simulés ; le **vrai** scan SYN est exécuté en root dans un job dédié de la CI Linux.

## 🗺️ Roadmap

- [x] Scan de plages réseau (CIDR : `192.168.1.0/24`) — v0.2.0
- [x] CI GitHub Actions (Linux, Windows, macOS)
- [x] Découverte d'hôtes (ping sweep) avant le scan de ports — v0.3.0
- [x] Scan SYN (half-open) avec Scapy — v0.4.0
- [x] Scan UDP — v0.4.0
- [ ] Version `asyncio` et benchmark threads vs asyncio
- [ ] Sortie colorée (`rich`)
- [ ] Image Docker

Voir le [CHANGELOG](CHANGELOG.md) pour l'historique des versions.

## 📄 Licence

MIT
