# Changelog

Format inspiré de [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/), versions selon [SemVer](https://semver.org/lang/fr/).

## [1.0.0] - 2026-12-12

### Ajouté
- **Application de bureau** (`python -m portscanner.app`, ou `portscanner-app` une fois installé) :
  cible, ports, délai, scan TCP connect ou UDP, découverte des hôtes actifs en option, bannières.
  Le scan tourne dans un thread : la fenêtre reste utilisable, le tableau se remplit en direct
  (trié par hôte puis par port) et une barre suit la progression.
- Bouton **Arrêter** : les tests en attente sont abandonnés, les résultats déjà trouvés restent
  affichés et exportables.
- Export du rapport en JSON ou CSV depuis la fenêtre (mêmes formats que `-o`).
- Confirmation demandée avant de scanner une cible hors du réseau local (adresse publique ou nom d'hôte).
- **Exécutable Windows** `PortScanner.exe` construit par la CI avec PyInstaller, testé au démarrage,
  et publié avec son empreinte SHA-256 à chaque tag de version.
- 14 nouveaux tests (fenêtre, arrêt d'un scan, abandon des tâches en attente).

### Modifié
- `scan_many` et `discover` abandonnent les tâches en attente quand le scan est interrompu
  (Ctrl+C dans le terminal, ou bouton « Arrêter »), au lieu de les laisser toutes s'exécuter.
- `discover` accepte `on_probe`, appelé après chaque hôte testé (barre de progression).
- `export` n'écrit plus rien dans la console : c'est la ligne de commande qui affiche le message.

## [0.7.0] - 2026-12-05

### Ajouté
- **Image Docker** (`Dockerfile`) : construction en deux étapes sur `python:3.12-slim`, toutes les
  options incluses (Scapy, rich, `ping`), exécution sous un utilisateur sans privilèges.
  Le scan SYN s'obtient avec `--user root`.
- Publication automatique sur GitHub Container Registry (`ghcr.io/imadatouani/portscanner`)
  pour amd64 et arm64 à chaque tag de version.
- CI : l'image est construite puis testée contre un vrai serveur web (scan connect asyncio,
  scan SYN en root, ping sweep ICMP, export d'un rapport via un volume).
- `ping` reçoit la capacité `cap_net_raw` dans l'image : le ping sweep sans root fonctionne aussi avec
  `--network host`, où le réglage `ping_group_range` de l'hôte interdit souvent le ping non root.
- Scan SYN sans droits dans un conteneur : le message indique `--user root` au lieu de `sudo`.
- Actions tierces du workflow de publication épinglées par SHA ; Dependabot les met à jour.

## [0.6.0] - 2026-12-04

### Ajouté
- **Sortie colorée avec `rich`** (dépendance optionnelle : `pip install "portscanner[color]"`) :
  un tableau par hôte, états colorés (open en vert, open|filtered en jaune, closed en rouge,
  filtered en gris), résumé coloré et **barre de progression** pendant le scan (nombre de tests,
  temps écoulé et restant). Indicateur animé pendant la découverte d'hôtes.
- `--no-color` : texte brut. La variable `NO_COLOR` est respectée, et la sortie reste en texte brut
  quand elle est redirigée vers un fichier ou un pipe.
- Extra `all` : `pip install "portscanner[all]"` installe Scapy et rich.
- `docs/demo.svg` : capture de la sortie colorée, régénérable avec `python docs/make_demo.py`.
- 14 nouveaux tests ; un job CI vérifie la suite sans aucune dépendance optionnelle.

### Sécurité
- **Injection de séquences terminal corrigée** (présente depuis la v0.1.0) : une bannière contenant
  des séquences d'échappement ANSI ou OSC (`ESC[2J`, changement du titre du terminal...) était
  affichée telle quelle et exécutée par le terminal de l'auditeur. Les caractères de contrôle sont
  désormais affichés sous forme visible (``). Avec rich, bannières et noms d'hôtes ne sont
  jamais interprétés comme du balisage (`[link=...]`).

## [0.5.0] - 2026-12-03

### Ajouté
- **Moteur asyncio** avec `-e/--engine asyncio` pour les scans connect et UDP : un seul thread
  et une boucle d'événements au lieu d'un pool de threads. Concurrence par défaut : 500.
- Relève automatiquement la limite de fichiers ouverts (`ulimit -n`) sous Linux/macOS, ou réduit
  la concurrence au lieu de transformer des erreurs « too many open files » en faux ports filtrés.
- **Benchmark threads contre asyncio** (`benchmarks/bench_engines.py`) : durée, CPU, pic mémoire
  et nombre de threads, chaque mesure dans un processus neuf. Exécuté sous Linux dans la CI.
- 19 nouveaux tests, dont la vérification que les deux moteurs produisent le même rapport.

### Modifié
- `-t/--threads` règle la concurrence des deux moteurs ; sa valeur par défaut dépend du moteur
  (100 threads / 500 connexions asyncio).

## [0.4.0] - 2026-12-02

### Ajouté
- **Scan SYN (half-open)** avec `-s syn` : paquets forgés avec Scapy, RST envoyé après chaque SYN/ACK
  pour ne jamais établir la connexion. Nécessite les droits root/admin (et Npcap sous Windows).
  Dépendance optionnelle : `pip install "portscanner[syn]"`.
- **Scan UDP** avec `-s udp` : sans privilèges, avec des sondes spécifiques (DNS, NTP, NetBIOS,
  SNMP, SSDP) et un nouvel état `open|filtered` quand rien ne répond.
- Top 15 des ports UDP utilisé par défaut avec `-s udp`.
- CI : job dédié qui exécute un vrai scan SYN en root sur Linux.
- 20 nouveaux tests.

### Modifié
- `PortResult` a un champ `protocol` (`tcp` / `udp`) ; l'affichage montre `port/protocole`.
- JSON : nouveaux champs `scan_type` et `open_filtered_ports` ; CSV : colonne `protocol`.

### Sécurité
- **Injection de formules CSV corrigée** (présente depuis la v0.1.0) : une cible malveillante pouvait
  renvoyer une bannière comme `=HYPERLINK(...)`, exécutée comme formule à l'ouverture du CSV dans
  Excel/LibreOffice. Les cellules commençant par `=`, `+`, `-`, `@`, tabulation ou retour chariot
  sont désormais préfixées d'une apostrophe.

## [0.3.0] - 2026-12-01

### Ajouté
- **Découverte d'hôtes (ping sweep)** avec `-d/--discover` : seuls les hôtes actifs sont scannés.
- `--ping-only` : liste les hôtes actifs sans scanner leurs ports (export JSON/CSV possible).
- `--discover-method` : `icmp`, `tcp` ou `icmp,tcp` (défaut).
- ICMP via la commande système `ping` (aucun droit administrateur requis), avec détection
  fiable des réponses par « TTL= » (le code de retour de `ping` sous Windows est trompeur).
- TCP ping : un port ouvert **ou fermé** (RST) prouve que l'hôte existe, utile quand l'ICMP est filtré.
- Module `portscanner.discovery` et 16 nouveaux tests.

## [0.2.0] - 2026-11-30

### Ajouté
- Scan de réseaux en notation CIDR (`192.168.1.0/24`) et de listes de cibles séparées par des virgules.
- Garde-fou : 65 534 hôtes maximum par scan.
- Fonction `scan_many()` : un seul pool de threads partagé entre tous les hôtes.
- Les hôtes introuvables sont ignorés avec un avertissement au lieu d'arrêter le scan.

### Modifié
- File de tâches bornée : la mémoire reste stable quel que soit le nombre de tests.
- `ScanReport` ne stocke plus que les ports ouverts (compteurs `closed` / `filtered`).
- **Format JSON** : le rapport contient maintenant une liste `hosts` (un objet par hôte).

## [0.1.0] - 2026-11-30

### Ajouté
- Scanner TCP connect multithreadé, récupération de bannières, export JSON/CSV.
- CI GitHub Actions (ruff + tests sur Linux, Windows, macOS).

### Corrigé
- Crash `UnicodeEncodeError` sur les consoles Windows en cp1252.
