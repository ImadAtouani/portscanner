# Changelog

Format inspiré de [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/), versions selon [SemVer](https://semver.org/lang/fr/).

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
