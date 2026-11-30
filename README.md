# 🔍 PortScanner

![CI](https://github.com/<votre-pseudo>/portscanner/actions/workflows/ci.yml/badge.svg)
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

## 🚀 Installation

```bash
git clone https://github.com/<votre-pseudo>/portscanner.git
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
```

> `scanme.nmap.org` est un hôte mis à disposition par le projet Nmap pour tester légalement les scanners (avec modération).

### Exemple de sortie

```
Résultats pour 127.0.0.1 (127.0.0.1) — 0.53s

PORT    ÉTAT    SERVICE       BANNIÈRE
------------------------------------------------------------
22      open    ssh           SSH-2.0-OpenSSH_9.6
80      open    http          HTTP/1.0 200 OK

2 ouvert(s), 1022 fermé(s), 0 filtré(s)
```

### Options

| Option | Description | Défaut |
|---|---|---|
| `-p, --ports` | Ports à scanner | top 20 |
| `-t, --threads` | Nombre de threads | 100 |
| `--timeout` | Timeout par port (s) | 1.0 |
| `--no-banner` | Désactive la récupération de bannières | — |
| `-o, --output` | Export `.json` ou `.csv` | — |
| `-v, --verbose` | Ports ouverts affichés en direct | — |

## 🧠 Comment ça marche

1. **Résolution** de la cible en adresse IP.
2. Chaque port est soumis à un **pool de threads** : le scan est limité par le réseau (I/O), donc les threads permettent de tester des centaines de ports simultanément malgré le GIL.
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

- [ ] Scan SYN (half-open) avec Scapy
- [ ] Scan UDP
- [ ] Scan de plages réseau (CIDR : `192.168.1.0/24`)
- [ ] Version `asyncio` et benchmark threads vs asyncio
- [ ] Sortie colorée (`rich`)
- [ ] Image Docker + GitHub Actions (CI)

## 📄 Licence

MIT
