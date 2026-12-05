# syntax=docker/dockerfile:1
#
# Image du scanner, avec toutes les options (Scapy pour le scan SYN, rich pour la couleur).
#
#   docker build -t portscanner .
#   docker run --rm -t portscanner scanme.nmap.org -p 22,80
#
# Voir la section « Docker » du README pour le réseau, le scan SYN et l'export de rapports.

# --- Étape 1 : construction des wheels (le paquet et ses dépendances) ---------------
FROM python:3.12-slim AS build

WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY portscanner ./portscanner
RUN pip wheel --no-cache-dir --wheel-dir /wheels ".[all]"

# --- Étape 2 : image finale, sans outils de construction ni code source --------------
FROM python:3.12-slim

LABEL org.opencontainers.image.title="portscanner" \
      org.opencontainers.image.description="Scanner de ports TCP/UDP : connect, SYN (Scapy), UDP, ping sweep, threads ou asyncio" \
      org.opencontainers.image.source="https://github.com/ImadAtouani/portscanner" \
      org.opencontainers.image.licenses="MIT"

# ping : utilisé par la découverte d'hôtes ICMP (-d / --ping-only).
# Sans root, ping dépend du réglage noyau net.ipv4.ping_group_range : Docker l'ouvre dans le
# réseau du conteneur, mais avec --network host c'est celui de l'hôte qui s'applique, souvent
# fermé. On donne donc à ping la seule capacité CAP_NET_RAW (accordée par défaut par Docker),
# comme le font les distributions, puis on retire l'outil setcap.
RUN apt-get update \
    && apt-get install -y --no-install-recommends iputils-ping libcap2-bin \
    && setcap cap_net_raw+ep /usr/bin/ping \
    && apt-get purge -y libcap2-bin \
    && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /wheels /wheels
RUN pip install --no-cache-dir --no-index --find-links=/wheels "portscanner[all]" \
    && rm -rf /wheels

# Utilisateur sans privilèges par défaut. Seul le scan SYN a besoin de root :
#   docker run --rm --user root portscanner <cible> -s syn
RUN useradd --create-home --uid 1000 scanner
USER scanner

# Répertoire de travail : montez-y un volume pour récupérer les rapports (-o)
WORKDIR /data
ENV PYTHONUNBUFFERED=1

ENTRYPOINT ["portscanner"]
CMD ["--help"]
