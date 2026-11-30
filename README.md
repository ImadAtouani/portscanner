# 🔍 PortScanner

![CI](https://github.com/ImadAtouani/portscanner/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

Scanner de ports **TCP multithreadé** écrit en Python pur (aucune dépendance), avec récupération de bannières et export JSON/CSV.

> ⚠️ **Avertissement légal** : cet outil est destiné à un usage éducatif et à l'audit de systèmes **dont vous êtes propriétaire ou pour lesquels vous disposez d'une autorisation écrite**. Scanner des systèmes sans autorisation peut être illégal.

## ✨ Fonctionnalités

- Scan TCP *connect* parallélisé (`ThreadPoolExecutor`)
- Plages de ports flexibles : `22,80,443`, `1-1024`, `1-100,8080`
- Détection du service probable (`getservbyport`)
- Récupération de bannières (SSH, FTP, SMTP, HTTP…)
- États : `open` / `closed` / `filtered`
- Export **JSON** ou **CSV**
- Support IPv4, IPv6 et noms d'hôte
- **Scan de réseaux entiers** en notation CIDR (`192.168.1.0/24`) et listes de cibles
- Mémoire maîtrisée : file de tâches bornée, même pour des milliers d'hôtes

## 🚀 Installation

```bash
git clone https://github.com/ImadAtouani/portscanner.git
cd portscanner
pip install -e .
```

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
| `-p, --ports` | Ports à scanner | top 20 |
| `-t, --threads` | Nombre de threads | 100 |
| `--timeout` | Timeout par port (s) | 1.0 |
| `--no-banner` | Désactive la récupération de bannières | — |
| `-o, --output` | Export `.json` ou `.csv` | — |
| `-v, --verbose` | Ports ouverts affichés en direct | — |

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

## 🧪 Tests

```bash
python -m unittest discover -s tests -v
```

Les tests démarrent un faux service TCP local : aucun accès réseau externe nécessaire.

## 🗺️ Roadmap

- [x] Scan de plages réseau (CIDR : `192.168.1.0/24`) — v0.2.0
- [x] CI GitHub Actions (Linux, Windows, macOS)
- [ ] Découverte d'hôtes (ping sweep) avant le scan de ports
- [ ] Scan SYN (half-open) avec Scapy
- [ ] Scan UDP
- [ ] Version `asyncio` et benchmark threads vs asyncio
- [ ] Sortie colorée (`rich`)
- [ ] Image Docker

Voir le [CHANGELOG](CHANGELOG.md) pour l'historique des versions.

## 📄 Licence

MIT
