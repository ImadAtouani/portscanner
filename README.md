# 🔍 PortScanner

![CI](https://github.com/ImadAtouani/portscanner/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

Scanner de ports **TCP et UDP** écrit en Python (aucune dépendance obligatoire), avec deux moteurs au choix, **threads ou asyncio** : scan *connect*, scan **SYN half-open** avec Scapy, scan **UDP**, découverte d'hôtes, récupération de bannières et export JSON/CSV. Il existe en **application Windows** et en ligne de commande.

![Fenêtre de PortScanner : scan des ports 1 à 10 000 de la machine locale, 7 ports ouverts dont un serveur web](docs/app.png)

## 💻 Télécharger l'application (Windows)

Téléchargez **PortScanner.exe** depuis la [dernière version](https://github.com/ImadAtouani/portscanner/releases/latest), puis lancez-le : rien à installer, pas besoin de Python.

L'exécutable n'est pas signé : Windows SmartScreen peut afficher « Windows a protégé votre ordinateur ». Cliquez sur **Informations complémentaires**, puis **Exécuter quand même**. Il est construit par la CI de ce dépôt ; son empreinte SHA-256 est publiée avec chaque version :

```powershell
Get-FileHash PortScanner.exe
```

Dans la fenêtre : la cible (IP, nom d'hôte, réseau CIDR ou liste), les ports, le délai, puis **Scanner**. Le tableau se remplit en direct, trié par hôte et par port. On peut chercher d'abord les hôtes actifs, désactiver les bannières, passer en UDP, arrêter un scan en gardant les résultats déjà trouvés, et exporter le rapport en JSON ou en CSV. Avant de scanner une adresse qui n'est pas sur le réseau local, l'application demande si vous avez l'autorisation.

Depuis les sources : `python -m portscanner.app` (Tkinter est fourni avec Python sous Windows et macOS ; sous Debian ou Ubuntu : `sudo apt install python3-tk`).

### Ligne de commande

![Sortie colorée du scanner](docs/demo.svg)

> ⚠️ **Avertissement légal** : cet outil est destiné à un usage éducatif et à l'audit de systèmes **dont vous êtes propriétaire ou pour lesquels vous disposez d'une autorisation écrite**. Scanner des systèmes sans autorisation peut être illégal.

## ✨ Fonctionnalités

- **Application de bureau** (Tkinter) et `.exe` Windows construit par la CI
- Scan TCP *connect* parallélisé, au choix avec un pool de threads (`ThreadPoolExecutor`) ou **asyncio**
- **Benchmark threads vs asyncio** reproductible (durée, CPU, mémoire, threads)
- **Scan SYN (half-open)** avec Scapy : plus rapide et plus discret (droits admin requis)
- **Scan UDP** sans privilèges, avec sondes protocolaires (DNS, NTP, NetBIOS, SNMP, SSDP)
- Plages de ports flexibles : `22,80,443`, `1-1024`, `1-100,8080`
- Détection du service probable (`getservbyport`)
- Récupération de bannières (SSH, FTP, SMTP, HTTP…)
- États : `open` / `closed` / `filtered` / `open|filtered` (UDP)
- Export **JSON** ou **CSV**
- **Sortie colorée** avec `rich` : tableaux, états colorés, barre de progression (optionnel)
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
pip install -e ".[color]"   # + sortie colorée (installe rich)
pip install -e ".[all]"     # tout
```

> Le scan SYN exige les droits **root** (Linux/macOS : `sudo`) ou **administrateur** (Windows, avec [Npcap](https://npcap.com) installé).

Ou sans installation : `python -m portscanner ...`

Ou avec Docker, sans rien installer d'autre (voir [Docker](#-docker)) :

```bash
docker run --rm -t ghcr.io/imadatouani/portscanner scanme.nmap.org -p 22,80
```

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

# Moteur asyncio : 2 000 connexions simultanées dans un seul thread
portscanner 192.168.1.10 -p 1-65535 -e asyncio -t 2000 --timeout 0.5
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
| `-e, --engine` | Moteur des scans connect/UDP : `threads` ou `asyncio` | `threads` |
| `-t, --threads` | Concurrence : nombre de threads, ou de connexions simultanées en asyncio | 100 / 500 |
| `--timeout` | Timeout par port (s) | 1.0 |
| `--no-banner` | Désactive la récupération de bannières | — |
| `-o, --output` | Export `.json` ou `.csv` | — |
| `--no-color` | Texte brut, sans couleurs ni barre de progression (ou variable `NO_COLOR`) | — |
| `-v, --verbose` | Ports ouverts / hôtes actifs affichés en direct | — |
| `-d, --discover` | Ping sweep avant le scan, seuls les hôtes actifs sont scannés | — |
| `--ping-only` | Ping sweep uniquement (liste des hôtes actifs) | — |
| `--discover-method` | `icmp`, `tcp` ou `icmp,tcp` | `icmp,tcp` |

## 🐳 Docker

L'image contient toutes les options (scan SYN avec Scapy, sortie colorée avec rich, `ping` pour la découverte d'hôtes) et s'exécute sous un **utilisateur sans privilèges**.

```bash
# Image publiée sur GitHub Container Registry (amd64 et arm64)
docker pull ghcr.io/imadatouani/portscanner

# Ou construite localement
docker build -t portscanner .
```

```bash
# -t : terminal interactif, pour les couleurs et la barre de progression
docker run --rm -t portscanner scanme.nmap.org -p 22,80

# Scanner le réseau local de la machine hôte (Linux) : --network host
docker run --rm -t --network host portscanner 192.168.1.0/24 -d -p 22,80,443

# Scan SYN : seul ce mode a besoin de root (capacité NET_RAW, accordée par défaut par Docker)
docker run --rm -t --network host --user root portscanner 192.168.1.10 -s syn -p 1-1024

# Récupérer le rapport : le répertoire de travail du conteneur est /data
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/data" portscanner 10.0.0.5 -p 1-1024 -o rapport.json
```

| Point | Explication |
|---|---|
| Image en deux étapes | La première étape construit les *wheels* ; l'image finale ne contient ni compilateur ni code source, seulement le paquet installé. |
| Utilisateur `scanner` (uid 1000) | Un outil qui parle à des machines potentiellement hostiles (bannières) ne tourne pas en root sans raison. Le scan SYN, qui forge des paquets bruts, est le seul à demander `--user root`. |
| `--network host` | Sans lui, le conteneur est dans son propre réseau virtuel : `127.0.0.1` désigne le conteneur, pas votre machine. Sous Docker Desktop (Windows/macOS), le mode host doit être activé dans les paramètres ; les cibles externes restent joignables sans lui. |
| `ping` avec la capacité `cap_net_raw` | Sans root, `ping` dépend du réglage noyau `ping_group_range`. Docker l'ouvre dans le réseau du conteneur, mais avec `--network host` c'est celui de l'hôte qui s'applique, souvent fermé : le ping sweep ne trouverait rien. Le binaire `ping` reçoit donc cette seule capacité, comme sur les distributions Linux. |
| `--user "$(id -u):$(id -g)"` avec `-v` | Le rapport écrit dans le volume appartient à votre utilisateur et non à l'uid 1000. |

La CI construit l'image à chaque push et la teste contre un vrai serveur web : scan connect en asyncio, scan SYN en root, ping sweep et export d'un rapport via un volume. Chaque tag de version publie l'image sur `ghcr.io`.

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

### Sortie colorée (`rich`)

Avec `rich` installé et un terminal interactif, chaque hôte s'affiche dans un tableau, les états sont colorés (**open** en vert, **open\|filtered** en jaune, **closed** en rouge, **filtered** en gris) et une barre de progression indique le nombre de tests effectués et le temps restant ; elle disparaît à la fin du scan.

Sans `rich`, avec `--no-color`, avec la variable [`NO_COLOR`](https://no-color.org) ou quand la sortie est redirigée (`> scan.txt`, `| grep`), le scanner affiche le même contenu en texte brut : les scripts qui lisent la sortie ne voient aucun code couleur.

> 🔒 **Bannières hostiles.** Une bannière vient de la machine scannée, donc potentiellement d'un attaquant. Elle pourrait contenir des séquences d'échappement ANSI qui effacent l'écran, réécrivent des lignes déjà affichées pour masquer un port, ou changent le titre du terminal. Le scanner affiche ces caractères de contrôle sous forme visible (`[2J`) au lieu de les envoyer au terminal, et les données réseau ne sont jamais interprétées comme du balisage `rich` (`[link=...]`).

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

### Threads ou asyncio ? (`-e`)

Un scan de ports passe presque tout son temps **à attendre le réseau**. Les deux moteurs attendent en parallèle, mais pas de la même façon :

| | `threads` | `asyncio` |
|---|---|---|
| Une connexion en attente, c'est… | un thread système bloqué dans `connect()` (avec sa pile mémoire) | une coroutine suspendue : un objet Python enregistré auprès de la boucle d'événements |
| Qui surveille les sockets ? | l'ordonnanceur de l'OS, thread par thread | **un seul thread**, via `epoll` / `kqueue` / IOCP |
| Coût d'une connexion de plus | ~40 Ko de mémoire + création d'un thread | quelques Ko |
| Limite pratique | quelques milliers de threads | le nombre de descripteurs de fichiers (`ulimit -n`) |

La concurrence asyncio est bornée par un nombre fixe de *workers* (coroutines) qui consomment un même générateur de tâches : comme la file bornée du moteur à threads, la mémoire reste constante quel que soit le nombre de tests.

> 💡 Sous Linux/macOS, chaque connexion consomme un descripteur de fichier (souvent 1 024 par défaut). Le scanner relève automatiquement la limite *soft* jusqu'à la limite *hard* ; si ce n'est pas suffisant, il réduit la concurrence et le signale, plutôt que de compter des erreurs « too many open files » comme des ports filtrés.

#### Benchmark

```bash
python benchmarks/bench_engines.py                    # 5 000 ports, concurrence 100 / 1 000 / 5 000
python benchmarks/bench_engines.py --ports 1-2000 --levels 100,500 --timeout 0.3 -o bench.md
```

La cible par défaut, `192.0.2.1`, est une adresse réservée à la documentation (RFC 5737) qui n'est routée nulle part : chaque port finit en timeout, comme derrière un pare-feu qui jette tous les paquets. C'est le pire cas d'un scan réel, celui où **seule la concurrence compte** (durée ≈ ports ÷ concurrence × timeout). Chaque mesure tourne dans un processus neuf pour que les pics mémoire ne se mélangent pas.

Résultats sur un PC Windows 10, Python 3.14, 5 000 ports, timeout 0,5 s :

| Moteur | Concurrence | Durée | Ports/s | CPU | Mémoire (pic) | Δ mémoire | Threads |
|---|---:|---:|---:|---:|---:|---:|---:|
| threads | 100 | 25,53 s | 196 | 1,95 s | 29,6 Mo | +5,3 Mo | 101 |
| asyncio | 100 | 25,54 s | 196 | 0,69 s | 25,5 Mo | +1,2 Mo | 1 |
| threads | 1 000 | 2,75 s | 1 820 | 1,30 s | 70,0 Mo | +45,7 Mo | 1 001 |
| asyncio | 1 000 | 2,69 s | 1 855 | 0,70 s | 32,1 Mo | +7,6 Mo | 1 |
| threads | 5 000 | 1,23 s | 4 063 | 1,53 s | 195,8 Mo | +171,4 Mo | 4 529 |
| asyncio | 5 000 | 1,04 s | 4 830 | 0,73 s | 58,9 Mo | +34,5 Mo | 1 |

**Ce qu'on en retient :**

- **À concurrence égale, la durée est la même** : le goulot d'étranglement est le réseau (le timeout), pas Python. asyncio n'est pas « plus rapide » par magie.
- **La mémoire fait la différence** : ~40 Ko par thread contre ~7 Ko par connexion asyncio. À 5 000 connexions simultanées, le moteur à threads consomme **5 fois plus** de mémoire supplémentaire.
- **Le CPU aussi** : créer et ordonnancer des threads coûte 2 à 3 fois plus de temps processeur. À 5 000, ce surcoût devient visible sur la durée (1,23 s contre 1,04 s).
- **En pratique** : `threads` suffit jusqu'à quelques centaines de connexions ; au-delà (gros réseaux, 65 535 ports, cibles filtrées), `asyncio` permet de monter la concurrence sans faire exploser la mémoire.

Sous **Linux** (runner GitHub Actions, Python 3.12), l'écart se creuse à haute concurrence : à 5 000 connexions, asyncio termine en **0,80 s contre 1,70 s** pour les threads (2× plus rapide), avec **6× moins de CPU** (0,42 s contre 2,60 s) et plus de 2× moins de mémoire supplémentaire (+32 Mo contre +74 Mo).

La CI exécute ce benchmark sous Linux à chaque push et publie le tableau dans le résumé du run (onglet *Actions*).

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

Les tests de la fenêtre pilotent la vraie application (scan, arrêt, export, confirmation hors réseau local) ; ils sont ignorés sans écran, donc sous Linux dans la CI. Les autres tests démarrent de faux services TCP et UDP locaux : aucun accès réseau externe nécessaire. Ils vérifient notamment que les moteurs `threads` et `asyncio` produisent exactement le même rapport. La logique du scan SYN est testée avec des paquets Scapy simulés ; le **vrai** scan SYN est exécuté en root dans un job dédié de la CI Linux.

## 🗺️ Roadmap

- [x] Scan de plages réseau (CIDR : `192.168.1.0/24`) — v0.2.0
- [x] CI GitHub Actions (Linux, Windows, macOS)
- [x] Découverte d'hôtes (ping sweep) avant le scan de ports — v0.3.0
- [x] Scan SYN (half-open) avec Scapy — v0.4.0
- [x] Scan UDP — v0.4.0
- [x] Version `asyncio` et benchmark threads vs asyncio — v0.5.0
- [x] Sortie colorée (`rich`) — v0.6.0
- [x] Image Docker — v0.7.0
- [x] Application Windows (`.exe`) — v1.0.0

Voir le [CHANGELOG](CHANGELOG.md) pour l'historique des versions.

## 📄 Licence

MIT
