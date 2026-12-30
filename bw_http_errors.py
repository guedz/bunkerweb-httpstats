#!/usr/bin/env python3
"""
bw_http_errors.py - Statistiques des erreurs HTTP 4xx / 5xx par adresse IP
à partir des logs d'accès BunkerWeb (nginx).

Formats de log reconnus (la ligne peut être préfixée par docker compose / syslog) :
  - BunkerWeb (avec ou sans $request_id) :
      $host $remote_addr - $request_id $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" ...
      $host $remote_addr - $remote_user [$time_local] "$request" $status ...
  - nginx "combined" (sans $host en tête)
Les autres lignes (error log nginx, audit ModSecurity...) mélangées dans le même
fichier sont ignorées.

Les fichiers dont la période ne recoupe pas la plage demandée ne sont pas lus
(détection par le premier horodatage de chaque fichier), ce qui accélère
fortement l'analyse sur des mois de rotation.

Exemples :
  # Dernières 24 h sur tout un dossier (access.log + rotations .gz)
  ./bw_http_errors.py /var/log/bunkerweb --last 24h

  # Dossier avec un autre nommage, sous-dossiers inclus
  ./bw_http_errors.py /data/logs --pattern "*.log*" -r --last 7d -v

  # La semaine dernière, découpée par jour
  ./bw_http_errors.py /var/log/bunkerweb/access.log* --last 1w --bucket day

  # Rate limit par IP d'un service sur un mois, affichage + export Excel
  ./bw_http_errors.py /var/log/bunkerweb --mode rate --period month --previous \
        -s www.example.com --geoip --csv exports/www_rate.csv

  # Rapport HTML (tableaux triables, graphiques), en plus de l'affichage
  ./bw_http_errors.py /var/log/bunkerweb --mode rate --last 30d -s www.example.com --geoip \
        --html rapports/www_rate.html

  # Le mois de novembre 2026, uniquement les 5xx, export CSV
  ./bw_http_errors.py access.log* --period month --date 2026-11 --status 5xx --format csv

  # Sans les 499 (client parti) ni les 444 (requêtes bloquées par BunkerWeb)
  ./bw_http_errors.py /var/log/bunkerweb --last 7d --status 4xx,5xx,-499,-444

  # Plage explicite
  ./bw_http_errors.py access.log --since "2026-12-01 08:00" --until "2026-12-01 18:00"

  # Depuis docker
  docker logs bunkerweb 2>&1 | ./bw_http_errors.py - --last 7d

  # Regroupement par code HTTP (au lieu de par IP), avec les 5 IP principales par code
  ./bw_http_errors.py /var/log/bunkerweb --last 7d --group-by status --top-ips 5 --geoip

  # GeoIP : télécharger / mettre à jour les bases DB-IP Lite (pays + ASN), une fois par mois
  ./bw_http_errors.py --geoip-update
  ./bw_http_errors.py --geoip-update --geoip-city        # + base ville (~130 Mo)

  # Ajouter pays et opérateur (ASN) à chaque IP
  ./bw_http_errors.py /var/log/bunkerweb --last 24h --geoip

  # Statistiques par pays ou par opérateur
  ./bw_http_errors.py /var/log/bunkerweb --period month --previous --group-by country
  ./bw_http_errors.py /var/log/bunkerweb --last 7d --group-by asn

  # Services présents dans les logs, puis stats d'un seul service
  ./bw_http_errors.py /var/log/bunkerweb --last 7d --list-services
  ./bw_http_errors.py /var/log/bunkerweb --last 7d -s www.example.com
  ./bw_http_errors.py /var/log/bunkerweb --last 7d -s '*.example.com' --group-by service
  ./bw_http_errors.py /var/log/bunkerweb --last 7d --by-service --group-by status

  # Calibrage Bad Behavior / Limit Requests : débit req/s par IP + simulation
  ./bw_http_errors.py /var/log/bunkerweb --mode rate --last 7d --by-service --geoip
  ./bw_http_errors.py /var/log/bunkerweb --mode rate --last 7d -s www.example.com \
        --bb-threshold 30 --bb-count-time 60s --limit-rate 10r/s --rate-sort bb

GeoIP : les recherches se font hors ligne dans des bases .mmdb locales, aucune IP
n'est envoyée à un service externe. Bases recherchées dans l'ordre : --geoip-dir,
$BW_GEOIP_DIR, ./geoip à côté du script, /var/cache/bunkerweb (bases de BunkerWeb),
/usr/share/GeoIP, /var/lib/GeoIP. Formats DB-IP et MaxMind GeoLite2 acceptés.
Si le module python 'maxminddb' est installé il est utilisé, sinon un lecteur
intégré (sans dépendance) prend le relais.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import ipaddress
import json
import os
import re
import shutil
import struct
import sys
import tempfile
import urllib.error
import urllib.request
from http import HTTPStatus
from functools import lru_cache
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

# --------------------------------------------------------------------------- #
# Langue des rapports HTML (--lang) : textes source en français, traduction
# anglaise par catalogue. Toute autre langue retombe sur l'anglais.
# --------------------------------------------------------------------------- #

LANG = "fr"
I18N_EN = {
    # plage temporelle
    "dernières {last} ({start} -> {end})": "last {last} ({start} -> {end})",
    "jour": "day", "semaine": "week", "mois": "month", "année": "year",
    "{label} du {start} au {end} (exclu)": "{label} from {start} to {end} (excluded)",
    "du {start} au {end}": "from {start} to {end}", "début": "beginning", "maintenant": "now",
    "tout l'historique disponible": "all available history",
    # GeoIP, codes HTTP, regroupements
    "réseau privé/local": "private/local network",
    "No Response (requête bloquée par BunkerWeb)": "No Response (request blocked by BunkerWeb)",
    "Client Closed Request (client parti)": "Client Closed Request (client left)",
    "IP": "IP", "code HTTP": "HTTP code", "pays": "country", "opérateur (ASN)": "provider (ASN)",
    "service": "service", "1 s": "1 s", "1 min": "1 min", "1 h": "1 h", "1 j": "1 d",
    # notes de configuration
    "variables spécifiques au service {service} appliquées": "service-specific variables applied for {service}",
    "variables multisite ignorées : précisez le service avec -s":
        "multisite variables ignored: specify the service with -s",
    "USE_TEMPLATE={tpl} : les valeurs implicites du template ne sont pas connues du script, seules les "
    "variables présentes dans le fichier sont prises":
        "USE_TEMPLATE={tpl}: the template's implicit values are unknown to the script, only variables present "
        "in the file are used",
    "services filtrés d'après SERVER_NAME : {names}": "services filtered from SERVER_NAME: {names}",
    "USE_BAD_BEHAVIOR=no dans la configuration : simulation faite à titre indicatif":
        "USE_BAD_BEHAVIOR=no in the configuration: simulation for information only",
    "USE_LIMIT_REQ=no dans la configuration : simulation faite à titre indicatif":
        "USE_LIMIT_REQ=no in the configuration: simulation for information only",
    "{k} sans {rv} : règle ignorée": "{k} without {rv}: rule ignored",
    "entrée WHITELIST_IP ignorée : {item}": "WHITELIST_IP entry ignored: {item}",
    "heure d'arrivée ($time_local - $request_time)": "arrival time ($time_local - $request_time)",
    "heure du log ($time_local)": "log time ($time_local)",
    "$request_time absent des logs : débits calculés sur l'heure du log (fin de requête), moins précis pour "
    "les requêtes longues":
        "$request_time missing from logs: rates computed on log time (end of request), less accurate for long "
        "requests",
    "{n} requête(s) plus longues que --reorder-window ({sec}s) : ordre d'arrivée approximatif pour celles-ci":
        "{n} request(s) longer than --reorder-window ({sec}s): approximate arrival order for them",
    "GeoIP demandé mais aucune base .mmdb trouvée": "GeoIP requested but no .mmdb database found",
    # page et tableaux
    "Filtrer (IP, pays, URL...)": "Filter (IP, country, URL...)", "ligne(s)": "row(s)",
    "Généré le {gen} par bw_http_errors.py. Données de géolocalisation : IP Geolocation by DB-IP "
    "(https://db-ip.com), CC-BY 4.0 (si GeoIP activé).":
        "Generated on {gen} by bw_http_errors.py. Geolocation data: IP Geolocation by DB-IP "
        "(https://db-ip.com), CC-BY 4.0 (when GeoIP is enabled).",
    "oui": "yes", "non": "no",
    # mode errors
    "Service": "Service", "Période": "Period", "Pays": "Country", "Nom pays": "Country name", "Ville": "City",
    "ASN": "ASN", "Opérateur": "Provider", "Code": "Code", "Libellé": "Label", "Erreurs": "Errors",
    "% erreur": "% errors", "% requêtes": "% requests", "IP distinctes": "Distinct IPs", "Codes": "Codes",
    "IP principales": "Top IPs", "Première": "First", "Dernière": "Last", "URL principales": "Top URLs",
    "Requêtes analysées": "Requests analysed", "Erreurs 4xx": "4xx errors", "Erreurs 5xx": "5xx errors",
    "IP distinctes en erreur": "Distinct IPs with errors",
    "{code} {label}\n{n} erreurs ({pct} % des requêtes)": "{code} {label}\n{n} errors ({pct} % of requests)",
    "Répartition par code HTTP": "Breakdown by HTTP code", "4xx (client)": "4xx (client)",
    "5xx (serveur)": "5xx (server)", "Total": "Total",
    "{title} — {tot} erreurs, {nips} IP distinctes": "{title} — {tot} errors, {nips} distinct IPs",
    "Période : {range}": "Period: {range}",
    "Codes comptés : {codes}  ·  regroupement : {group}": "Counted codes: {codes}  ·  grouped by: {group}",
    "  ·  services : {svcs}": "  ·  services: {svcs}", " · services : {svcs}": " · services: {svcs}",
    "{files} fichier(s), {lines} lignes lues": "{files} file(s), {lines} lines read",
    "GeoIP : {src}": "GeoIP: {src}",
    "BunkerWeb — erreurs HTTP": "BunkerWeb — HTTP errors",
    # mode rate
    "IP (couples service / IP)": "IPs (service / IP pairs)", "dont en liste blanche": "of which whitelisted",
    "IP publiques soumises aux règles": "Public IPs subject to rules", "429 simulés / réels": "429 simulated / real",
    " (règle de repli)": " (fallback rule)", "(aucune)": "(none)",
    "Horloge Limit / débits": "Limit / rates clock", "Paramètre": "Setting", "Valeur simulée": "Simulated value",
    "Configuration simulée": "Simulated configuration", " (d'après {cfg})": " (from {cfg})",
    " (défauts BunkerWeb)": " (BunkerWeb defaults)",
    "BAD_BEHAVIOR_THRESHOLD suggéré": "Suggested BAD_BEHAVIOR_THRESHOLD",
    "aucune valeur candidate": "no candidate value",
    "Réseau privé/local": "Private/local network", "Inconnu": "Unknown", "(inconnu)": "(unknown)",
    "configuré : {val} (sur {sec}s)": "configured: {val} (over {sec}s)",
    "{var} suggéré": "Suggested {var}", "configuré : {val}": "configured: {val}",
    "Suggestions": "Suggestions",
    "Critère : au plus {pct} % des IP publiques hors liste blanche impactées. Les IP privées ne pilotent pas "
    "la suggestion : elles sont à mettre en liste blanche.":
        "Criterion: at most {pct} % of non-whitelisted public IPs impacted. Private IPs do not drive the "
        "suggestion: they should be whitelisted.",
    "IP privées impactées, absentes de la liste blanche": "Impacted private IPs, not whitelisted",
    "À ajouter à WHITELIST_IP (ou couvrir par un réseau CIDR) :": "Add to WHITELIST_IP (or cover with a CIDR network):",
    "Pays / opérateur": "Country / provider", "Max en {sec}s": "Max in {sec}s",
    "Codes bad behavior": "Bad behavior codes",
    "IP publiques encore bannies avec THRESHOLD={thr}": "Public IPs still banned with THRESHOLD={thr}",
    "À vérifier : légitimes -> WHITELIST_IP, sinon le ban est justifié.":
        "To check: legitimate -> WHITELIST_IP, otherwise the ban is justified.",
    "Pic même URI": "Same-URI peak", "URI du pic (toutes règles)": "Peak URI (all rules)", "429 réels": "Real 429",
    "IP publiques encore limitées avec {var}={val} (URL {url})": "Public IPs still limited with {var}={val} (URL {url})",
    "Clients légitimes : WHITELIST_IP ou règle dédiée LIMIT_REQ_URL_n / LIMIT_REQ_RATE_n.":
        "Legitimate clients: WHITELIST_IP or a dedicated LIMIT_REQ_URL_n / LIMIT_REQ_RATE_n rule.",
    "configuré": "configured", "suggéré": "suggested",
    "{val}\n{n} IP {verb}\n  publiques : {pub}\n  privées : {priv}":
        "{val}\n{n} IPs {verb}\n  public: {pub}\n  private: {priv}",
    "IP publiques": "Public IPs", "IP privées": "Private IPs",
    "seuil {t}": "threshold {t}", "Seuil suggéré": "Suggested threshold", "soit err/s": "i.e. err/s",
    "Bad Behavior : IP publiques bannies selon THRESHOLD × COUNT_TIME":
        "Bad Behavior: public IPs banned by THRESHOLD × COUNT_TIME",
    "Hors liste blanche. Ligne marquée ⚠ = COUNT_TIME configuré ({sec}s), colonne seuil {thr} = THRESHOLD "
    "configuré. Seuil suggéré : plus petit seuil bannissant au plus {pct} % des IP publiques.":
        "Whitelist excluded. Row marked ⚠ = configured COUNT_TIME ({sec}s), threshold {thr} column = configured "
        "THRESHOLD. Suggested threshold: smallest threshold banning at most {pct} % of public IPs.",
    "THRESHOLD={t} sur COUNT_TIME={ct}s\n{pub} IP publiques bannies\n{priv} IP privées (hors liste blanche)":
        "THRESHOLD={t} over COUNT_TIME={ct}s\n{pub} public IPs banned\n{priv} private IPs (not whitelisted)",
    "Calibrage Bad Behavior": "Bad Behavior tuning",
    "IP hors liste blanche qui auraient été bannies au moins une fois":
        "Non-whitelisted IPs that would have been banned at least once",
    "bannies": "banned", "limitées": "limited",
    "IP hors liste blanche qui auraient reçu au moins un 429 · pic observé : {pic} req / {unit} sur une même URI":
        "Non-whitelisted IPs that would have received at least one 429 · observed peak: {pic} req / {unit} on a "
        "single URI",
    "Impact des réglages": "Impact of settings", "Débit par IP": "Rate per IP",
    "p99/s = 99 % des secondes actives sous cette valeur · Pic règle = max de requêtes sur une même URI dans la "
    "fenêtre BunkerWeb de la règle LIMIT_REQ qui s'applique (pour r/s : seconde courante + précédente, BunkerWeb "
    "comparant avec « <= ») · Charge = pic / limite de la règle · 429 simulés vs 429 réels (logs) · BB max = max "
    "de codes « bad behavior » en {sec}s · ⚠ = dépasse la configuration simulée · IP en liste blanche marquées "
    "(WL) : jamais limitées ni bannies. Cliquer un en-tête pour trier.":
        "p99/s = 99 % of active seconds below this value · Rule peak = max requests on a single URI within the "
        "BunkerWeb window of the applicable LIMIT_REQ rule (for r/s: current + previous second, BunkerWeb "
        "comparing with \"<=\") · Load = peak / rule limit · simulated vs real 429 (logs) · BB max = max \"bad "
        "behavior\" codes in {sec}s · ⚠ = exceeds the simulated configuration · whitelisted IPs marked (WL): "
        "never limited nor banned. Click a header to sort.",
    "Requêtes": "Requests", "moy/s": "avg/s", "pic/s": "peak/s", "pic/min": "peak/min", "Pic règle": "Rule peak",
    "Règle": "Rule", "Charge %": "Load %", "URI du pic": "Peak URI", "429 simulés": "Simulated 429",
    "BB max": "BB max", "Bans simulés": "Simulated bans", "% bad": "% bad",
    "{shown} IP affichées sur {total} (option --html-rows)": "{shown} IPs shown out of {total} (--html-rows option)",
    "{svc} — {tot} requêtes, {n} IP": "{svc} — {tot} requests, {n} IPs",
    " (privée)": " (private)", "pic à {at}": "peak at {at}", "atteint à {at}": "reached at {at}",
    "1er ban simulé : {at}": "1st simulated ban: {at}",
    "Période : {range}  ({first} -> {last})": "Period: {range}  ({first} -> {last})",
    "{files} fichier(s), {lines} lignes lues. Les logs reflètent la configuration actuelle (IP déjà bannies -> "
    "403/444, requêtes déjà limitées -> 429).":
        "{files} file(s), {lines} lines read. Logs reflect the current configuration (IPs already banned -> "
        "403/444, requests already limited -> 429).",
    "BunkerWeb — débit par IP et calibrage Bad Behavior / Limit":
        "BunkerWeb — rate per IP and Bad Behavior / Limit tuning",
    # sortie texte, exports, messages
    '(tous)': '(all)',
    "date invalide '{s}' (ex : 2026-12-01, 2026-12-01 08:00, 2026-12)":
        "invalid date '{s}' (e.g. 2026-12-01, 2026-12-01 08:00, 2026-12)",
    "durée invalide '{s}' (ex : 30m, 24h, 7d, 2w, 1M, 1y)":
        "invalid duration '{s}' (e.g. 30m, 24h, 7d, 2w, 1M, 1y)",
    "durée invalide '{s}' (ex : 60, 30s, 1m, 1h, 1d)":
        "invalid duration '{s}' (e.g. 60, 30s, 1m, 1h, 1d)",
    "taux invalide '{s}' (ex : 2r/s, 60r/m)": "invalid rate '{s}' (e.g. 2r/s, 60r/m)",
    "statut invalide : '{part}'": "invalid status: '{part}'",
    "--limit-rule attend REGEX=TAUX, reçu '{spec}'": "--limit-rule expects REGEX=RATE, got '{spec}'",
    "regex LIMIT_REQ_URL invalide '{pattern}' : {e}": "invalid LIMIT_REQ_URL regex '{pattern}': {e}",
    '[i] {n} fichier(s) ignoré(s) car hors plage':
        '[i] {n} file(s) skipped (outside the time range)',
    "[!] aucun fichier '{pattern}' dans {p}": "[!] no '{pattern}' file in {p}",
    '[!] introuvable : {item}': '[!] not found: {item}',
    "[!] impossible d'ouvrir {path} : {e}": '[!] cannot open {path}: {e}',
    '[!] {path} : archive tronquée ou corrompue ({e}), lecture partielle':
        '[!] {path}: truncated or corrupted archive ({e}), partially read',
    '[!] base ignorée {f} : {e}': '[!] database ignored {f}: {e}',
    '=== Erreurs HTTP [{codes}] par {group} — {range}':
        '=== HTTP errors [{codes}] by {group} — {range}',
    '    fichiers : {files}  |  lignes lues : {read}  |  reconnues : {parsed}  |  requêtes dans la plage : {req}':
        '    files: {files}  |  lines read: {read}  |  recognised: {parsed}  |  requests in range: {req}',
    'Aucune erreur trouvée sur la plage demandée.': 'No error found in the requested range.',
    '--- {name} : {n} erreurs, {ips} IP distinctes': '--- {name}: {n} errors, {ips} distinct IPs',
    'Opérateur (ASN)': 'Provider (ASN)',
    '=== Répartition globale par code': '=== Overall breakdown by code',
    '[i] export CSV : {path} ({n} lignes)': '[i] CSV export: {path} ({n} rows)',
    '[i] export CSV : {path} (impact des seuils + suggestions)':
        '[i] CSV export: {path} (threshold impact + suggestions)',
    '[i] rapport HTML : {path}': '[i] HTML report: {path}',
    '=== Débit par IP et simulation Bad Behavior / Limit — {range}':
        '=== Rate per IP and Bad Behavior / Limit simulation — {range}',
    '    fichiers : {files}  |  lignes lues : {read}  |  requêtes dans la plage : {req}  ({first} -> {last})':
        '    files: {files}  |  lines read: {read}  |  requests in range: {req}  ({first} -> {last})',
    '    Limit Requests : {rules}  |  horloge : {clock}':
        '    Limit Requests: {rules}  |  clock: {clock}',
    '    Liste blanche : {ips}': '    Whitelist: {ips}',
    'Aucune requête sur la plage demandée.': 'No request in the requested range.',
    'Charge%': 'Load%',
    '429réel': '429real',
    '--- Service : {svc} — {n} requêtes, {ips} IP': '--- Service: {svc} — {n} requests, {ips} IPs',
    'pic : {n} req sur {url} ({at})': 'peak: {n} req on {url} ({at})',
    "Légende : [WL] = IP en liste blanche (ignorée par Bad Behavior et Limit) ; p99/s = 99 % des secondes actives sous cette valeur ;\n          Pic règle = max de requêtes sur une même URI dans la fenêtre BunkerWeb de la règle (r/s : seconde courante + précédente) ; Charge% = pic / limite ;\n          429sim = refus simulés ; 429réel = 429 présents dans les logs ; BBmax = max de codes 'bad behavior' en {sec}s ; bans = bans simulés.":
        "Legend: [WL] = whitelisted IP (ignored by Bad Behavior and Limit); p99/s = 99% of active seconds are below this value;\n        Rule peak = max requests on a single URI within the rule's BunkerWeb window (r/s: current + previous second); Load% = peak / limit;\n        429sim = simulated rejections; 429real = 429s found in the logs; BBmax = max 'bad behavior' codes in {sec}s; bans = simulated bans.",
    '=== Impact de BAD_BEHAVIOR_THRESHOLD (COUNT_TIME={sec}s) — {n} couples service/IP hors liste blanche':
        '=== Impact of BAD_BEHAVIOR_THRESHOLD (COUNT_TIME={sec}s) — {n} service/IP pairs outside the whitelist',
    'Seuil': 'Thresh',
    'IP bannies': 'banned IPs',
    'publiques': 'public',
    'privées': 'private',
    'Taux': 'Rate',
    'IP limitées': 'limited IPs',
    '=== Impact de {var} (LIMIT_REQ_URL = {url}, configuré {rate}, pic observé {peak})':
        '=== Impact of {var} (LIMIT_REQ_URL = {url}, configured {rate}, observed peak {peak})',
    '=== Bad Behavior : IP publiques bannies selon THRESHOLD (colonnes) et COUNT_TIME (lignes)':
        '=== Bad Behavior: public IPs banned by THRESHOLD (columns) and COUNT_TIME (rows)',
    'seuil suggéré': 'suggested threshold',
    "    * = COUNT_TIME configuré. Une IP est bannie quand elle cumule THRESHOLD codes 'bad behavior' sur COUNT_TIME secondes glissantes.":
        "    * = configured COUNT_TIME. An IP is banned once it accumulates THRESHOLD 'bad behavior' codes over COUNT_TIME sliding seconds.",
    '=== Suggestions (au plus {pct} % des IP publiques hors liste blanche impactées)':
        '=== Suggestions (at most {pct}% of public, non-whitelisted IPs affected)',
    '    BAD_BEHAVIOR_THRESHOLD = {val}  (configuré : {cur})':
        '    BAD_BEHAVIOR_THRESHOLD = {val}  (configured: {cur})',
    '    {var} = {val}  (URL {url}, configuré : {cur})':
        '    {var} = {val}  (URL {url}, configured: {cur})',
    '    IP privées impactées, absentes de la liste blanche -> à ajouter à WHITELIST_IP :':
        '    Affected private IPs missing from the whitelist -> add them to WHITELIST_IP:',
    '    IP publiques encore bannies avec THRESHOLD={val} (à vérifier / whitelister si légitimes) :':
        '    Public IPs still banned with THRESHOLD={val} (check them / whitelist if legitimate):',
    'en': 'in',
    '    IP publiques encore limitées avec {var}={val} (URL {url}) :':
        '    Public IPs still limited with {var}={val} (URL {url}):',
    'pic': 'peak',
    '    NB : les logs reflètent la configuration actuelle (IP déjà bannies -> 403/444, requêtes déjà limitées -> 429).':
        '    Note: logs reflect the current configuration (IPs already banned -> 403/444, requests already limited -> 429).',
    "--geoip-city s'utilise avec --geoip-update": '--geoip-city must be used with --geoip-update',
    "--until s'utilise avec --since": '--until must be used with --since',
    "--date / --previous s'utilisent avec --period":
        '--date / --previous must be used with --period',
    'aucun fichier de log à analyser': 'no log file to analyse',
    '--by-service et --group-by service ne se combinent pas':
        '--by-service and --group-by service cannot be combined',
    "--bw-config s'utilise avec --mode rate": '--bw-config must be used with --mode rate',
    "--bucket n'est pas disponible en mode rate (utilisez --since/--until)":
        '--bucket is not available in rate mode (use --since/--until)',
    '--group-by country nécessite une base pays/ville':
        '--group-by country requires a country/city database',
    '--group-by asn nécessite une base ASN': '--group-by asn requires an ASN database',
    "aucune base GeoIP trouvée : lancez d'abord '{prog} --geoip-update' (ou indiquez --geoip-dir)":
        "no GeoIP database found: run '{prog} --geoip-update' first (or set --geoip-dir)",
    '[i] {n} fichier(s) analysé(s) :': '[i] {n} file(s) analysed:',
    'aucun fichier de log trouvé ({paths}, motif {pattern})':
        'no log file found ({paths}, pattern {pattern})',
    '[!] aucune ligne reconnue : vérifiez le format de log (LOG_FORMAT BunkerWeb).':
        '[!] no line recognised: check the log format (BunkerWeb LOG_FORMAT).',
}

# Colonnes CSV / JSON en anglais
COLS_EN = {
    "periode": "period",
    "pays": "country",
    "pays_nom": "country_name",
    "ville": "city",
    "operateur": "provider",
    "libelle": "label",
    "erreurs": "errors",
    "ips_distinctes": "distinct_ips",
    "premiere": "first",
    "derniere": "last",
    "privee": "private",
    "liste_blanche": "whitelisted",
    "requetes": "requests",
    "req_s_moyen": "req_s_avg",
    "req_s_pic": "req_s_peak",
    "req_s_pic_a": "req_s_peak_at",
    "req_min_pic": "req_min_peak",
    "lim_pic": "lim_peak",
    "lim_regle": "lim_rule",
    "lim_taux": "lim_rate",
    "lim_a": "lim_at",
    "uris_distinctes": "distinct_uris",
    "bb_max_fenetre": "bb_max_window",
    "bb_max_a": "bb_max_at",
    "bb_bans_simules": "bb_simulated_bans",
    "bb_premier_ban": "bb_first_ban",
    "parametre": "parameter",
    "valeur": "value",
    "ips_impactees": "affected_ips",
    "ips_publiques": "public_ips",
    "ips_privees": "private_ips",
    "configure": "configured",
    "actuel": "current",
    "pic_max": "peak_max",
    "taux_erreur_%": "error_rate_%",
    "%_requetes": "%_requests",
    "lim_charge_%": "lim_load_%",
    "429_simules": "429_simulated",
    "429_reels": "429_real",
}


def set_lang(lang: str) -> None:
    global LANG
    LANG = lang if lang in ("fr", "en") else "en"


def _t(text: str, **values) -> str:
    """Traduit un texte source (français) dans la langue LANG, puis insère les valeurs {nommées}."""
    if LANG != "fr":
        text = I18N_EN.get(text, text)
    return text.format(**values) if values else text


def _tkeys(obj):
    """Traduit les noms de colonnes (français) d'une structure exportée en JSON."""
    if LANG == "fr":
        return obj
    if isinstance(obj, dict):
        return {_col(k): _tkeys(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_tkeys(v) for v in obj]
    return obj


def _col(name):
    """Nom de colonne CSV / JSON dans la langue LANG."""
    if LANG == "fr" or not isinstance(name, str):
        return name
    if name.startswith("pic_regle "):
        return "rule_peak " + name[len("pic_regle "):]
    return COLS_EN.get(name, name)

# --------------------------------------------------------------------------- #
# Parsing
# --------------------------------------------------------------------------- #

# Ligne d'accès, ancrée en début de ligne (évite les faux positifs dans les
# corps de requête de l'audit ModSecurity). Préfixes optionnels tolérés :
#   docker compose : "bunkerweb-1  | "
#   syslog         : "Dec  6 02:00:38 hostname bunkerweb[123]: "
LOG_RE = re.compile(
    r'^(?:\S+\s+\|\s+)?'
    r'(?:\w{3}\s+\d+\s+[\d:]+\s+\S+\s+\S+:\s+)?'
    r'(?:(?P<host>\S+)\s+)?'
    r'(?P<ip>[0-9a-fA-F:.]+)\s+-\s+(?:\S+\s+){1,2}'   # [$request_id] $remote_user
    r'\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<request>[^"]*)"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
    r'(?:\s+(?P<rt>\d+(?:\.\d+)?)\b)?'              # $request_time (format BunkerWeb)
)

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}
TIME_RE = re.compile(r"(\d{2})/(\w{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-]\d{4})")


@lru_cache(maxsize=8192)
def parse_time(s: str) -> datetime | None:
    """Parse $time_local sans dépendre de la locale (plus rapide que strptime)."""
    m = TIME_RE.match(s)
    if not m:
        return None
    d, mon, y, H, M, S, tz = m.groups()
    month = MONTHS.get(mon)
    if month is None:
        return None
    sign = 1 if tz[0] == "+" else -1
    offset = timedelta(hours=int(tz[1:3]), minutes=int(tz[3:5])) * sign
    return datetime(int(y), month, int(d), int(H), int(M), int(S),
                    tzinfo=timezone(offset))


def open_log(path: str):
    if path == "-":
        return sys.stdin
    # Détection gzip par signature (fonctionne même sans extension .gz)
    with open(path, "rb") as f:
        is_gz = f.read(2) == b"\x1f\x8b"
    if is_gz:
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, "r", encoding="utf-8", errors="replace")


def expand_inputs(inputs: list[str], pattern: str, recursive: bool) -> list[str]:
    """Remplace chaque dossier par les fichiers qu'il contient correspondant au(x) motif(s)."""
    files: list[str] = []
    for item in inputs:
        if item == "-":
            files.append(item)
            continue
        p = Path(item)
        if p.is_dir():
            found = {f for pat in pattern.split()
                     for f in (p.rglob(pat) if recursive else p.glob(pat))}
            matched = sorted((f for f in found if f.is_file()),
                             key=lambda f: f.stat().st_mtime)
            if not matched:
                print(_t("[!] aucun fichier '{pattern}' dans {p}", pattern=pattern, p=p), file=sys.stderr)
            files.extend(str(f) for f in matched)
        elif p.is_file():
            files.append(str(p))
        else:
            print(_t("[!] introuvable : {item}", item=item), file=sys.stderr)
    # dédoublonnage en gardant l'ordre
    return list(dict.fromkeys(files))


@lru_cache(maxsize=65536)
def to_ip(s: str):
    try:
        return ipaddress.ip_address(s)
    except ValueError:
        return None


ANY_TIME_RE = re.compile(r"\[(\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\]")


def first_timestamp(path: str, max_lines: int = 5000) -> datetime | None:
    """Premier horodatage d'accès trouvé en début de fichier."""
    try:
        with open_log(path) as fh:
            for i, line in enumerate(fh):
                if i >= max_lines:
                    break
                m = LOG_RE.match(line)
                if m:
                    t = parse_time(m["time"])
                    if t:
                        return t
    except (OSError, EOFError, gzip.BadGzipFile):
        pass
    return None


def select_files(files: list[str], start, end, verbose: bool) -> list[str]:
    """Trie les fichiers chronologiquement et écarte ceux hors plage.

    Un fichier de rotation couvre [son 1er horodatage, 1er horodatage du suivant[.
    """
    if files == ["-"]:
        return files
    dated, undated = [], []
    for f in files:
        if f == "-":
            undated.append(f)
            continue
        t = first_timestamp(f)
        (dated.append((t, f)) if t else undated.append(f))
    dated.sort(key=lambda x: x[0])
    kept = []
    for i, (t0, f) in enumerate(dated):
        t1 = dated[i + 1][0] if i + 1 < len(dated) else None
        if end is not None and t0 >= end:
            continue
        if start is not None and t1 is not None and t1 <= start:
            continue
        kept.append(f)
    if verbose:
        skipped = len(files) - len(kept) - len(undated)
        print(_t("[i] {n} fichier(s) ignoré(s) car hors plage", n=skipped), file=sys.stderr)
    return kept + undated


# --------------------------------------------------------------------------- #
# Plage temporelle
# --------------------------------------------------------------------------- #

DURATION_RE = re.compile(r"^(\d+)\s*([mhdwMy])$")


def parse_duration(s: str) -> timedelta:
    """'30m', '24h', '7d', '2w', '1M' (30 j), '1y' (365 j)."""
    m = DURATION_RE.match(s.strip())
    if not m:
        raise argparse.ArgumentTypeError(
            _t("durée invalide '{s}' (ex : 30m, 24h, 7d, 2w, 1M, 1y)", s=s))
    n, unit = int(m.group(1)), m.group(2)
    return {
        "m": timedelta(minutes=n),
        "h": timedelta(hours=n),
        "d": timedelta(days=n),
        "w": timedelta(weeks=n),
        "M": timedelta(days=30 * n),
        "y": timedelta(days=365 * n),
    }[unit]


def parse_datetime(s: str) -> datetime:
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M:%S",
                "%Y-%m-%dT%H:%M", "%Y-%m-%d", "%Y-%m", "%Y"):
        try:
            return datetime.strptime(s, fmt).astimezone()
        except ValueError:
            continue
    raise argparse.ArgumentTypeError(
        _t("date invalide '{s}' (ex : 2026-12-01, 2026-12-01 08:00, 2026-12)", s=s))


def period_bounds(period: str, ref: datetime) -> tuple[datetime, datetime]:
    """Bornes [début, fin[ de la période calendaire contenant `ref`."""
    day = ref.replace(hour=0, minute=0, second=0, microsecond=0)
    if period == "day":
        start = day
        end = start + timedelta(days=1)
    elif period == "week":  # semaine ISO, lundi -> lundi
        start = day - timedelta(days=day.weekday())
        end = start + timedelta(weeks=1)
    elif period == "month":
        start = day.replace(day=1)
        end = (start.replace(year=start.year + 1, month=1) if start.month == 12
               else start.replace(month=start.month + 1))
    elif period == "year":
        start = day.replace(month=1, day=1)
        end = start.replace(year=start.year + 1)
    else:
        raise ValueError(period)
    return start, end


def compute_range(args) -> tuple[datetime | None, datetime | None, str]:
    now = datetime.now().astimezone()
    if args.last:
        start = now - args.last
        return start, now, _t("dernières {last} ({start} -> {end})", last=args.last_raw,
                              start=fmt_dt(start), end=fmt_dt(now))
    if args.period:
        ref = args.date or now
        start, end = period_bounds(args.period, ref)
        if args.previous:
            # période précédente complète (ex : le mois dernier)
            start, end = period_bounds(args.period, start - timedelta(seconds=1))
        label = _t({"day": "jour", "week": "semaine", "month": "mois", "year": "année"}[args.period])
        return start, end, _t("{label} du {start} au {end} (exclu)", label=label,
                              start=fmt_dt(start), end=fmt_dt(end))
    if args.since or args.until:
        return args.since, args.until, _t(
            "du {start} au {end}", start=fmt_dt(args.since) if args.since else _t("début"),
            end=fmt_dt(args.until) if args.until else _t("maintenant"))
    return None, None, _t("tout l'historique disponible")


def fmt_dt(d: datetime) -> str:
    return d.strftime("%Y-%m-%d %H:%M")


def bucket_key(t: datetime, bucket: str) -> str:
    t = t.astimezone()  # heure locale de la machine d'analyse
    if bucket == "hour":
        return t.strftime("%Y-%m-%d %Hh")
    if bucket == "day":
        return t.strftime("%Y-%m-%d")
    if bucket == "week":
        y, w, _ = t.isocalendar()
        return f"{y}-S{w:02d}"
    if bucket == "month":
        return t.strftime("%Y-%m")
    return "total"


# --------------------------------------------------------------------------- #
# Filtre de statuts
# --------------------------------------------------------------------------- #

def build_status_filter(spec: str):
    """'4xx,5xx' / '404,403' / '5xx,429' / '4xx,5xx,-499,-444' -> fonction(status:int)->bool"""
    classes, codes, excluded = set(), set(), set()
    for part in spec.split(","):
        part = part.strip().lower()
        if not part:
            continue
        if re.fullmatch(r"-\d{3}", part):
            excluded.add(int(part[1:]))
        elif re.fullmatch(r"[1-5]xx", part):
            classes.add(int(part[0]))
        elif re.fullmatch(r"\d{3}", part):
            codes.add(int(part))
        else:
            raise argparse.ArgumentTypeError(_t("statut invalide : '{part}'", part=part))
    return lambda s: s not in excluded and ((s // 100) in classes or s in codes)


# --------------------------------------------------------------------------- #
# GeoIP : lecteur MMDB intégré (format MaxMind DB v2), sans dépendance
# --------------------------------------------------------------------------- #

class MMDBReader:
    """Lecteur minimal du format MaxMind DB (DB-IP Lite, GeoLite2...)."""

    METADATA_MARKER = b"\xab\xcd\xefMaxMind.com"

    def __init__(self, path: str):
        with open(path, "rb") as f:
            self.buf = f.read()
        pos = self.buf.rfind(self.METADATA_MARKER)
        if pos < 0:
            raise ValueError(f"{path} : fichier MMDB invalide")
        self.metadata, _ = self._decode(pos + len(self.METADATA_MARKER),
                                        pos + len(self.METADATA_MARKER))
        md = self.metadata
        self.node_count = md["node_count"]
        self.record_size = md["record_size"]
        self.ip_version = md["ip_version"]
        self.node_bytes = self.record_size * 2 // 8
        self.tree_size = self.node_bytes * self.node_count
        self.data_start = self.tree_size + 16
        self._ipv4_start = 0
        if self.ip_version == 6:
            node = 0
            for _ in range(96):
                if node >= self.node_count:
                    break
                node = self._read_node(node, 0)
            self._ipv4_start = node

    @property
    def database_type(self) -> str:
        return self.metadata.get("database_type", "")

    @property
    def build_date(self) -> str:
        ts = self.metadata.get("build_epoch")
        return datetime.fromtimestamp(ts).strftime("%Y-%m-%d") if ts else "?"

    def _read_node(self, node: int, bit: int) -> int:
        b = self.buf
        off = node * self.node_bytes
        rs = self.record_size
        if rs == 24:
            o = off + bit * 3
            return (b[o] << 16) | (b[o + 1] << 8) | b[o + 2]
        if rs == 28:
            if bit == 0:
                return (((b[off + 3] & 0xF0) << 20) | (b[off] << 16)
                        | (b[off + 1] << 8) | b[off + 2])
            return (((b[off + 3] & 0x0F) << 24) | (b[off + 4] << 16)
                    | (b[off + 5] << 8) | b[off + 6])
        if rs == 32:
            return struct.unpack_from(">I", b, off + bit * 4)[0]
        raise ValueError(f"record_size non supporté : {rs}")

    def get(self, addr):
        packed = addr.packed
        if addr.version == 4 and self.ip_version == 6:
            node = self._ipv4_start
        elif addr.version == 6 and self.ip_version == 4:
            return None
        else:
            node = 0
        nbits = len(packed) * 8
        i = 0
        while i < nbits and node < self.node_count:
            bit = (packed[i >> 3] >> (7 - (i & 7))) & 1
            node = self._read_node(node, bit)
            i += 1
        if node == self.node_count:
            return None
        if node > self.node_count:
            offset = node - self.node_count - 16 + self.data_start
            return self._decode(offset, self.data_start)[0]
        return None

    def _decode(self, off: int, base: int):
        b = self.buf
        ctrl = b[off]
        off += 1
        typ = ctrl >> 5
        if typ == 1:  # pointeur
            ss = (ctrl >> 3) & 3
            v = ctrl & 7
            if ss == 0:
                ptr = (v << 8) | b[off]; off += 1
            elif ss == 1:
                ptr = ((v << 16) | (b[off] << 8) | b[off + 1]) + 2048; off += 2
            elif ss == 2:
                ptr = ((v << 24) | (b[off] << 16) | (b[off + 1] << 8) | b[off + 2]) + 526336; off += 3
            else:
                ptr = struct.unpack_from(">I", b, off)[0]; off += 4
            return self._decode(base + ptr, base)[0], off
        if typ == 0:  # type étendu
            typ = 7 + b[off]
            off += 1
        size = ctrl & 0x1F
        if size == 29:
            size = 29 + b[off]; off += 1
        elif size == 30:
            size = 285 + ((b[off] << 8) | b[off + 1]); off += 2
        elif size == 31:
            size = 65821 + ((b[off] << 16) | (b[off + 1] << 8) | b[off + 2]); off += 3

        if typ == 2:   # utf8
            return b[off:off + size].decode("utf-8", "replace"), off + size
        if typ == 7:   # map
            d = {}
            for _ in range(size):
                k, off = self._decode(off, base)
                v, off = self._decode(off, base)
                d[k] = v
            return d, off
        if typ == 11:  # array
            arr = []
            for _ in range(size):
                v, off = self._decode(off, base)
                arr.append(v)
            return arr, off
        if typ in (5, 6, 9, 10):  # uint16/32/64/128
            return int.from_bytes(b[off:off + size], "big"), off + size
        if typ == 8:   # int32
            return int.from_bytes(b[off:off + size], "big", signed=True), off + size
        if typ == 3:   # double
            return struct.unpack_from(">d", b, off)[0], off + 8
        if typ == 15:  # float
            return struct.unpack_from(">f", b, off)[0], off + 4
        if typ == 14:  # boolean
            return bool(size), off
        if typ == 4:   # bytes
            return bytes(b[off:off + size]), off + size
        raise ValueError(f"type MMDB inconnu : {typ}")


def open_mmdb(path: str):
    """Utilise le module maxminddb s'il est installé (plus rapide), sinon le lecteur intégré."""
    try:
        import maxminddb  # type: ignore
        r = maxminddb.open_database(path)

        class _Wrap:
            def __init__(self, r):
                self.r = r
                self.metadata = {"database_type": r.metadata().database_type,
                                 "build_epoch": r.metadata().build_epoch}
            database_type = property(lambda s: s.metadata["database_type"])
            build_date = property(lambda s: datetime.fromtimestamp(
                s.metadata["build_epoch"]).strftime("%Y-%m-%d"))
            def get(self, addr): return self.r.get(str(addr))
        return _Wrap(r)
    except ImportError:
        return MMDBReader(path)


DBIP_URL = "https://download.db-ip.com/free/dbip-{kind}-lite-{ym}.mmdb.gz"
DBIP_KINDS = {"country": "dbip-country-lite.mmdb",
              "asn": "dbip-asn-lite.mmdb",
              "city": "dbip-city-lite.mmdb"}


def default_geoip_dir() -> Path:
    env = os.environ.get("BW_GEOIP_DIR")
    if env:
        return Path(env)
    return Path(__file__).resolve().parent / "geoip"


def geoip_update(dest: Path, with_city: bool) -> int:
    """Télécharge les bases DB-IP Lite (licence CC-BY 4.0, https://db-ip.com)."""
    dest.mkdir(parents=True, exist_ok=True)
    kinds = ["country", "asn"] + (["city"] if with_city else [])
    now = datetime.now()
    prev = (now.replace(day=1) - timedelta(days=1))
    months = [now.strftime("%Y-%m"), prev.strftime("%Y-%m")]
    rc = 0
    for kind in kinds:
        target = dest / DBIP_KINDS[kind]
        ok = False
        for ym in months:  # la base du mois peut ne pas être publiée les 1ers jours
            url = DBIP_URL.format(kind=kind, ym=ym)
            print(f"[i] téléchargement {url}", file=sys.stderr)
            req = urllib.request.Request(url, headers={"User-Agent": "bw-http-errors/1.0"})
            try:
                with urllib.request.urlopen(req, timeout=60) as resp, \
                        tempfile.NamedTemporaryFile(dir=dest, delete=False, suffix=".tmp") as tmp:
                    with gzip.GzipFile(fileobj=resp) as gz:
                        shutil.copyfileobj(gz, tmp, length=1 << 20)
                    tmp_path = tmp.name
            except urllib.error.HTTPError as e:
                print(f"    -> HTTP {e.code}, essai du mois précédent", file=sys.stderr)
                continue
            except (urllib.error.URLError, OSError, EOFError) as e:
                print(f"[!] échec du téléchargement : {e}", file=sys.stderr)
                break
            try:
                db = MMDBReader(tmp_path)  # validation avant remplacement
                os.chmod(tmp_path, 0o644)
                os.replace(tmp_path, target)
                size = target.stat().st_size / 1e6
                print(f"    -> {target} ({db.database_type}, build {db.build_date}, {size:.1f} Mo)",
                      file=sys.stderr)
                ok = True
            except Exception as e:  # noqa: BLE001
                os.unlink(tmp_path)
                print(f"[!] fichier téléchargé invalide : {e}", file=sys.stderr)
            break
        if not ok:
            rc = 1
    if rc == 0:
        print("[i] bases à jour. Données IP Geolocation by DB-IP (https://db-ip.com), CC-BY 4.0",
              file=sys.stderr)
    return rc


class GeoIP:
    """Enrichissement IP -> pays / ville / ASN à partir des bases locales."""

    def __init__(self, geo_dir: str | None, verbose: bool = False):
        dirs = []
        if geo_dir:
            dirs.append(Path(geo_dir))
        dirs += [default_geoip_dir(), Path("/var/cache/bunkerweb"),
                 Path("/usr/share/GeoIP"), Path("/var/lib/GeoIP")]
        self.loc = self.asn = None
        self.sources = []
        seen = set()
        for d in dirs:
            if not d.is_dir():
                continue
            for f in sorted(d.rglob("*.mmdb")):
                if f in seen:
                    continue
                seen.add(f)
                try:
                    db = open_mmdb(str(f))
                except Exception as e:  # noqa: BLE001
                    if verbose:
                        print(_t("[!] base ignorée {f} : {e}", f=f, e=e), file=sys.stderr)
                    continue
                t = db.database_type.lower()
                if "asn" in t and self.asn is None:
                    self.asn = db
                    self.sources.append(f"{f} [{db.database_type} {db.build_date}]")
                elif ("country" in t or "city" in t) and (
                        self.loc is None or ("city" in t and "city" not in self.loc.database_type.lower())):
                    self.loc = db
                    self.sources.append(f"{f} [{db.database_type} {db.build_date}]")
        self.has_city = bool(self.loc and "city" in self.loc.database_type.lower())

    @property
    def available(self) -> bool:
        return self.loc is not None or self.asn is not None

    @staticmethod
    def _name(rec) -> str:
        if not rec:
            return ""
        names = rec.get("names", {})
        return names.get(LANG) or names.get("en") or names.get("fr") or ""

    @lru_cache(maxsize=131072)
    def lookup(self, ip: str) -> dict:
        addr = to_ip(ip)
        info = {"cc": "", "country": "", "city": "", "asn": "", "org": ""}
        if addr is None:
            return info
        if not addr.is_global:
            info.update(cc="--", country=_t("Réseau privé/local"))
            return info
        if self.loc:
            try:
                r = self.loc.get(addr) or {}
            except Exception:  # noqa: BLE001
                r = {}
            c = r.get("country") or r.get("registered_country") or {}
            info["cc"] = c.get("iso_code", "") or "??"
            info["country"] = self._name(c) or _t("Inconnu")
            if self.has_city:
                info["city"] = self._name(r.get("city"))
        if self.asn:
            try:
                r = self.asn.get(addr) or {}
            except Exception:  # noqa: BLE001
                r = {}
            n = r.get("autonomous_system_number")
            info["asn"] = f"AS{n}" if n else ""
            info["org"] = r.get("autonomous_system_organization", "")
        return info

    def short(self, ip: str) -> str:
        """Ex : 'FR Paris, AS16276 OVH SAS'"""
        g = self.lookup(ip)
        if g["cc"] == "--":
            return _t("réseau privé/local")
        loc = g["cc"] + (f" {g['city']}" if g["city"] else "")
        asn = f"{g['asn']} {g['org']}".strip()
        return ", ".join(x for x in (loc, asn) if x)


# --------------------------------------------------------------------------- #
# Libellés des codes HTTP (dont codes spécifiques nginx / BunkerWeb)
# --------------------------------------------------------------------------- #

NGINX_CODES = {
    444: "No Response (requête bloquée par BunkerWeb)",
    494: "Request Header Too Large",
    495: "SSL Certificate Error",
    496: "SSL Certificate Required",
    497: "HTTP Request Sent to HTTPS Port",
    499: "Client Closed Request (client parti)",
}


def status_label(code: int) -> str:
    if code in NGINX_CODES:
        return _t(NGINX_CODES[code])
    try:
        return HTTPStatus(code).phrase
    except ValueError:
        return ""


# --------------------------------------------------------------------------- #
# Analyse
# --------------------------------------------------------------------------- #

def build_service_filter(args):
    """--service (FQDN exact ou joker, répétable) et/ou --host (regex) -> prédicat ou None."""
    import fnmatch
    pats = [x.strip().lower() for v in args.service for x in v.split(",") if x.strip()]
    host_re = re.compile(args.host) if args.host else None
    if not pats and not host_re:
        return None
    exact = {p for p in pats if not any(c in p for c in "*?[")}
    globs = [p for p in pats if p not in exact]

    @lru_cache(maxsize=4096)
    def ok(host: str) -> bool:
        h = (host or "").lower()
        if pats and not (h in exact or any(fnmatch.fnmatchcase(h, g) for g in globs)):
            return False
        if host_re and not host_re.search(host or ""):
            return False
        return True
    return ok


GROUP_LABELS = {"ip": "IP", "status": "code HTTP", "country": "pays",
                "asn": "opérateur (ASN)", "service": "service"}


def make_key_func(group_by: str, geo: GeoIP | None):
    if group_by == "ip":
        return lambda ip, status, host: ip
    if group_by == "status":
        return lambda ip, status, host: status
    if group_by == "service":
        return lambda ip, status, host: host or _t("(inconnu)")
    if group_by == "country":
        def k(ip, status, host):
            g = geo.lookup(ip)
            return f"{g['cc'] or '??'} {g['country'] or _t('Inconnu')}"
        return k
    if group_by == "asn":
        def k(ip, status, host):
            g = geo.lookup(ip)
            if g["cc"] == "--":
                return _t("Réseau privé/local")
            return f"{g['asn']} {g['org']}".strip() or _t("Inconnu")
        return k
    raise ValueError(group_by)


def analyse(args, geo):
    start, end, range_label = compute_range(args)
    status_ok = build_status_filter(args.status)
    svc_ok = build_service_filter(args)
    excluded = [ipaddress.ip_network(n, strict=False) for n in args.exclude]
    key_of = make_key_func(args.group_by, geo)
    count_requests = args.group_by != "status"

    # stats[bucket][clé] = {"total", "codes", "ips", "paths", "first", "last"}
    stats: dict[str, dict] = defaultdict(dict)
    requests_per_key: Counter = Counter()
    lines_read = lines_parsed = lines_in_range = 0

    for path in args.files:
        try:
            fh = open_log(path)
        except OSError as e:
            print(_t("[!] impossible d'ouvrir {path} : {e}", path=path, e=e), file=sys.stderr)
            continue
        try:
            with fh if fh is not sys.stdin else _nullctx(fh):
                for line in fh:
                    lines_read += 1
                    m = LOG_RE.match(line)
                    if not m:
                        continue
                    ip = m["ip"]
                    addr = to_ip(ip)
                    if addr is None:
                        continue
                    t = parse_time(m["time"])
                    if t is None:
                        continue
                    lines_parsed += 1
                    if (start and t < start) or (end and t >= end):
                        continue
                    if svc_ok and not svc_ok(m["host"] or ""):
                        continue
                    if excluded and any(addr in n for n in excluded):
                        continue
                    lines_in_range += 1
                    status = int(m["status"])
                    host = m["host"] or ""
                    svc = (host or _t("(inconnu)")) if args.by_service else ""
                    requests_per_key[(svc, None)] += 1
                    if count_requests:
                        requests_per_key[(svc, key_of(ip, status, host))] += 1
                    if not status_ok(status):
                        continue

                    key = key_of(ip, status, host)
                    b = bucket_key(t, args.bucket)
                    if args.by_service:
                        b = f"{svc} | {b}" if args.bucket != "none" else svc
                    e = stats[b].get(key)
                    if e is None:
                        e = stats[b][key] = {"total": 0, "codes": Counter(), "ips": Counter(),
                                             "first": t, "last": t, "paths": Counter()}
                    e["total"] += 1
                    e["codes"][status] += 1
                    e["ips"][ip] += 1
                    if t < e["first"]:
                        e["first"] = t
                    if t > e["last"]:
                        e["last"] = t
                    if args.urls:
                        req = (m["request"] or "").split(" ")
                        e["paths"][req[1] if len(req) > 1 else req[0]] += 1
        except (EOFError, gzip.BadGzipFile) as e:
            print(_t("[!] {path} : archive tronquée ou corrompue ({e}), lecture partielle", path=path, e=e),
                  file=sys.stderr)

    meta = {
        "range": range_label,
        "status_filter": args.status,
        "group_by": args.group_by,
        "files": len(args.files),
        "lines_read": lines_read,
        "lines_parsed": lines_parsed,
        "requests_in_range": lines_in_range,
    }
    if geo is not None:
        meta["geoip_sources"] = geo.sources
    if lines_read and not lines_parsed:
        print(_t("[!] aucune ligne reconnue : vérifiez le format de log (LOG_FORMAT BunkerWeb)."),
              file=sys.stderr)
    return stats, requests_per_key, meta


class _nullctx:
    def __init__(self, obj): self.obj = obj
    def __enter__(self): return self.obj
    def __exit__(self, *a): return False


# --------------------------------------------------------------------------- #
# Sortie
# --------------------------------------------------------------------------- #

def fmt_ts(t: datetime) -> str:
    return t.astimezone().strftime("%Y-%m-%d %H:%M:%S")


def build_rows(stats, requests_per_key, meta, args, geo):
    rows = []
    total_req = meta["requests_in_range"]
    sort_key = ((lambda kv: kv[0]) if args.group_by == "status" and args.sort == "key"
                else (lambda kv: -kv[1]["total"]))
    for bucket in sorted(stats):
        entries = sorted(stats[bucket].items(), key=sort_key)
        entries = [kv for kv in entries if kv[1]["total"] >= args.min_errors]
        if args.top:
            entries = entries[: args.top]
        for key, e in entries:
            c4 = sum(v for k, v in e["codes"].items() if 400 <= k < 500)
            c5 = sum(v for k, v in e["codes"].items() if 500 <= k < 600)
            row = {"_bucket": bucket}
            if args.by_service:
                svc, _, per = bucket.partition(" | ")
                row.update(service=svc, periode=per or "total")
            else:
                row["periode"] = bucket
            if args.group_by == "ip":
                row["ip"] = key
                if geo:
                    g = geo.lookup(key)
                    row.update(pays=g["cc"], pays_nom=g["country"])
                    if geo.has_city:
                        row["ville"] = g["city"]
                    row.update(asn=g["asn"], operateur=g["org"])
            elif args.group_by == "status":
                row.update(code=key, libelle=status_label(key))
            elif args.group_by == "service":
                row["service"] = key
            else:
                row[args.group_by if args.group_by == "asn" else "pays"] = key
            row.update({"erreurs": e["total"], "4xx": c4, "5xx": c5})
            if args.group_by == "status":
                svc = bucket.split(" | ")[0] if args.by_service else ""
                n = requests_per_key.get((svc, None), 0)
                row["%_requetes"] = round(100 * e["total"] / n, 2) if n and args.bucket == "none" else None
            else:
                svc = bucket.split(" | ")[0] if args.by_service else ""
                n = requests_per_key.get((svc, key), 0)
                row["taux_erreur_%"] = round(100 * e["total"] / n, 1) if n and args.bucket == "none" else None
            if args.group_by != "ip":
                row["ips_distinctes"] = len(e["ips"])
                row["top_ips"] = [
                    {"ip": ip, "erreurs": n, **({"geo": geo.short(ip)} if geo else {})}
                    for ip, n in e["ips"].most_common(args.top_ips)]
            if args.group_by != "status":
                row["codes"] = dict(sorted(e["codes"].items()))
            row.update(premiere=fmt_ts(e["first"]), derniere=fmt_ts(e["last"]))
            if args.urls:
                row["top_urls"] = [{"url": u, "erreurs": n} for u, n in e["paths"].most_common(args.urls)]
            rows.append(row)
    return rows


def _colon() -> str:
    return " :" if LANG == "fr" else ":"


def _cc() -> str:
    return "Pays" if LANG == "fr" else "CC"      # colonne de 4 caractères


def _codes_str(codes: dict) -> str:
    return " ".join(f"{k}:{v}" for k, v in codes.items())


def print_table(rows, stats, meta, args, geo):
    out = sys.stdout
    gb = args.group_by
    print(_t("=== Erreurs HTTP [{codes}] par {group} — {range}", codes=meta["status_filter"],
             group=_t(GROUP_LABELS[gb]), range=meta["range"]), file=out)
    print(_t("    fichiers : {files}  |  lignes lues : {read}  |  reconnues : {parsed}  |  "
             "requêtes dans la plage : {req}", files=meta["files"], read=meta["lines_read"],
             parsed=meta["lines_parsed"], req=meta["requests_in_range"]),
          file=out)
    if geo:
        for s in geo.sources:
            print(f"    GeoIP{_colon()} {s}", file=out)
    if not rows:
        print("\n" + _t("Aucune erreur trouvée sur la plage demandée."), file=out)
        return

    show_rate = args.bucket == "none"
    indent = " " * 6
    current = None
    for r in rows:
        if r["_bucket"] != current:
            current = r["_bucket"]
            b = stats[current]
            tot = sum(e["total"] for e in b.values())
            nips = len({ip for e in b.values() for ip in e["ips"]})
            print("\n" + _t("--- {name} : {n} erreurs, {ips} IP distinctes",
                            name=current if current != "total" else "Total", n=tot, ips=nips), file=out)
            if gb == "ip":
                hdr = f"{'IP':<39}"
                if geo:
                    hdr += f" {_cc():<4} {_t('Opérateur'):<28}"
                hdr += f" {_t('Erreurs'):>8} {'4xx':>7} {'5xx':>7}"
                if show_rate:
                    hdr += f" {'%err':>6}"
                hdr += "  Codes"
            elif gb == "status":
                hdr = f"{'Code':<5} {_t('Libellé'):<44} {_t('Erreurs'):>8}"
                if show_rate:
                    hdr += f" {'%req':>6}"
                hdr += f" {'IPs':>6}"
            else:
                title = _t({"country": "Pays", "asn": "Opérateur (ASN)", "service": "Service"}[gb])
                hdr = f"{title:<40} {_t('Erreurs'):>8} {'4xx':>7} {'5xx':>7}"
                if show_rate:
                    hdr += f" {'%err':>6}"
                hdr += f" {'IPs':>6}  Codes"
            print(hdr, file=out)
            print("-" * max(len(hdr), 90), file=out)

        if gb == "ip":
            line = f"{r['ip']:<39}"
            if geo:
                org = f"{r['asn']} {r['operateur']}".strip()
                line += f" {r['pays']:<4} {org[:28]:<28}"
            line += f" {r['erreurs']:>8} {r['4xx']:>7} {r['5xx']:>7}"
            if show_rate:
                line += f" {r['taux_erreur_%']:>6}"
            line += f"  {_codes_str(r['codes'])}"
        elif gb == "status":
            line = f"{r['code']:<5} {r['libelle'][:44]:<44} {r['erreurs']:>8}"
            if show_rate:
                line += f" {r['%_requetes']:>6}"
            line += f" {r['ips_distinctes']:>6}"
        else:
            k = {"country": r.get("pays"), "asn": r.get("asn"), "service": r.get("service")}[gb]
            line = f"{k[:40]:<40} {r['erreurs']:>8} {r['4xx']:>7} {r['5xx']:>7}"
            if show_rate:
                line += f" {r['taux_erreur_%']:>6}"
            line += f" {r['ips_distinctes']:>6}  {_codes_str(r['codes'])}"
        print(line, file=out)
        for t in r.get("top_ips", []):
            extra = f"  ({t['geo']})" if t.get("geo") else ""
            print(f"{indent}IP  {t['ip']:<39} {t['erreurs']:>8}{extra}", file=out)
        for u in r.get("top_urls", []):
            print(f"{indent}URL {u['erreurs']:>8}  {u['url'][:110]}", file=out)

    if gb != "status":
        global_codes: Counter = Counter()
        for b in stats.values():
            for e in b.values():
                global_codes.update(e["codes"])
        print("\n" + _t("=== Répartition globale par code"), file=out)
        for code, n in global_codes.most_common():
            print(f"    {code} {status_label(code)[:40]:<40} : {n}", file=out)


def _csv_delimiter() -> str:
    return ";" if LANG == "fr" else ","          # attendu par Excel selon la langue


def _csv_value(v, decimal: str):
    if isinstance(v, bool):
        return _t("oui") if v else _t("non")
    if isinstance(v, float):
        return str(v).replace(".", decimal)
    return v


def print_csv(rows, stream=None, decimal="."):
    stream = stream or sys.stdout
    if not rows:
        return
    cols = [c for c in dict.fromkeys(k for r in rows for k in r) if not c.startswith("_")]
    w = csv.writer(stream, delimiter=_csv_delimiter())
    w.writerow([_col(c) for c in cols])
    for r in rows:
        out = []
        for c in cols:
            v = r.get(c)
            if v is None:
                out.append("")
            elif c == "codes":
                out.append(_codes_str(v))
            elif c == "top_ips":
                out.append(" | ".join(f"{t['ip']}:{t['erreurs']}" + (f" ({t['geo']})" if t.get("geo") else "")
                                      for t in v))
            elif c == "top_urls":
                out.append(" | ".join(f"{t['url']}:{t['erreurs']}" for t in v))
            else:
                out.append(_csv_value(v, decimal))
        w.writerow(out)


# --------------------------------------------------------------------------- #
# Mode "rate" : débit par IP + simulation Bad Behavior / Limit Requests
# --------------------------------------------------------------------------- #
#
# Reproduit la logique des plugins BunkerWeb (src/common/core/badbehavior et limit) :
#  - Bad Behavior : chaque réponse dont le code est dans BAD_BEHAVIOR_STATUS_CODES
#    incrémente un compteur décrémenté COUNT_TIME secondes plus tard (fenêtre
#    glissante). Ban dès que compteur >= THRESHOLD. Compteur par service + IP
#    (BAD_BEHAVIOR_BAN_SCOPE=service, défaut) ou par IP (global).
#  - Limit Requests : règles LIMIT_REQ_URL[_n] / LIMIT_REQ_RATE[_n]. Pour chaque
#    requête, la première règle (hors "/") dont la regex correspond à l'URI
#    s'applique, sinon la règle "/" (repli). Compteur = journal glissant des
#    horodatages (résolution 1 s) par service + IP + URI exacte (sans query
#    string). Requête refusée (429) quand le nombre dans la fenêtre dépasse le taux.
#  - Les IP de WHITELIST_IP ne sont comptées par aucun des deux plugins.

from collections import deque

BW_TIME_RE = re.compile(r"^(\d+)(ms|s|m|h|d|w|M|y)?$")
BW_TIME_UNITS = {"ms": 0.001, "s": 1, None: 1, "m": 60, "h": 3600, "d": 86400,
                 "w": 604800, "M": 2592000, "y": 31536000}
RATE_RE = re.compile(r"^(\d+)r/([smhd])$")
RATE_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
UNIT_LABEL = {"s": "1 s", "m": "1 min", "h": "1 h", "d": "1 j"}

BW_DEFAULTS = {
    "BAD_BEHAVIOR_STATUS_CODES": "400 401 403 404 405 429 444",
    "BAD_BEHAVIOR_THRESHOLD": "10",
    "BAD_BEHAVIOR_COUNT_TIME": "60",
    "BAD_BEHAVIOR_BAN_TIME": "86400",
    "BAD_BEHAVIOR_BAN_SCOPE": "service",
    "LIMIT_REQ_RATE": "2r/s",
}


def parse_bw_time(s: str) -> int:
    """Durée au format BunkerWeb : 60, 60s, 1m, 1h, 1d... (nombre seul = secondes)."""
    m = BW_TIME_RE.match(str(s).strip())
    if not m:
        raise argparse.ArgumentTypeError(_t("durée invalide '{s}' (ex : 60, 30s, 1m, 1h, 1d)", s=s))
    return max(1, int(int(m.group(1)) * BW_TIME_UNITS[m.group(2)]))


def parse_rate(s: str) -> tuple[int, int, str]:
    """'2r/s' -> (2, 1, 's')"""
    m = RATE_RE.match(str(s).strip())
    if not m:
        raise argparse.ArgumentTypeError(_t("taux invalide '{s}' (ex : 2r/s, 60r/m)", s=s))
    return int(m.group(1)), RATE_UNITS[m.group(2)], m.group(2)


class LimitRule:
    def __init__(self, pattern: str, rate: str, var: str):
        self.pattern = pattern
        self.raw = rate
        self.max, self.win, self.unit = parse_rate(rate)
        self.var = var                      # ex : LIMIT_REQ_RATE_2
        self.regex = None
        if pattern != "/":
            try:
                self.regex = re.compile(pattern)
            except re.error as e:
                raise argparse.ArgumentTypeError(_t("regex LIMIT_REQ_URL invalide '{pattern}' : {e}", pattern=pattern, e=e))

    @property
    def label(self) -> str:
        return self.pattern

    def __repr__(self):
        return f"{self.pattern} -> {self.raw}"


def read_bw_config(path: str, service: str | None) -> tuple[dict, list[str]]:
    """Lit un fichier de configuration BunkerWeb (KEY=VALUE, format variables.env /
    export de l'UI). Les variables préfixées par un service (multisite :
    'www.example.com_LIMIT_REQ_RATE') sont appliquées pour ce service."""
    glob, per_svc, notes = {}, defaultdict(dict), []
    with open(path, encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            if line.startswith("export "):
                line = line[7:]
            k, v = line.split("=", 1)
            k, v = k.strip(), v.strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
                v = v[1:-1]
            m = re.match(r"^([A-Za-z0-9.*-]+\.[A-Za-z0-9.-]+)_([A-Z][A-Z0-9_]*)$", k)
            if m:
                per_svc[m.group(1).lower()][m.group(2)] = v
            else:
                glob[k] = v
    cfg = dict(glob)
    if not service:
        names = glob.get("SERVER_NAME", "").split()
        service = names[0].lower() if names else None
    if service and service in per_svc:
        cfg.update(per_svc[service])
        notes.append(_t("variables spécifiques au service {service} appliquées", service=service))
    elif per_svc and not service:
        notes.append(_t("variables multisite ignorées : précisez le service avec -s"))
    if cfg.get("USE_TEMPLATE"):
        notes.append(_t("USE_TEMPLATE={tpl} : les valeurs implicites du template ne sont pas connues du "
                        "script, seules les variables présentes dans le fichier sont prises",
                        tpl=cfg["USE_TEMPLATE"]))
    return cfg, notes


def resolve_rate_settings(args):
    """Ordre de priorité : option en ligne de commande > --bw-config > défaut BunkerWeb."""
    cfg, notes = {}, []
    if args.bw_config:
        svc = args.service[0].split(",")[0].strip().lower() if args.service else None
        cfg, notes = read_bw_config(args.bw_config, svc)
        if not args.service and cfg.get("SERVER_NAME"):
            args.service = [",".join(cfg["SERVER_NAME"].split())]
            notes.append(_t("services filtrés d'après SERVER_NAME : {names}", names=cfg["SERVER_NAME"]))

    def pick(cli, key):
        if cli is not None:
            return cli
        return cfg.get(key, BW_DEFAULTS.get(key))

    args.bb_codes = pick(args.bb_codes, "BAD_BEHAVIOR_STATUS_CODES")
    args.bb_threshold = int(pick(args.bb_threshold, "BAD_BEHAVIOR_THRESHOLD"))
    args.bb_count_time = parse_bw_time(pick(args.bb_count_time, "BAD_BEHAVIOR_COUNT_TIME"))
    args.bb_ban_time = parse_bw_time(pick(args.bb_ban_time, "BAD_BEHAVIOR_BAN_TIME")) \
        if str(pick(args.bb_ban_time, "BAD_BEHAVIOR_BAN_TIME")) != "0" else 0
    args.scope = pick(args.scope, "BAD_BEHAVIOR_BAN_SCOPE")
    wins = {parse_bw_time(x) for x in str(args.bb_windows).replace(";", ",").split(",") if x.strip()}
    args.bb_windows = sorted(wins | {args.bb_count_time})
    args.bb_enabled = cfg.get("USE_BAD_BEHAVIOR", "yes") != "no"
    if not args.bb_enabled:
        notes.append(_t("USE_BAD_BEHAVIOR=no dans la configuration : simulation faite à titre indicatif"))

    # règles de limitation
    rules: list[LimitRule] = []
    use_limit = cfg.get("USE_LIMIT_REQ", "yes") != "no"
    if not use_limit:
        notes.append(_t("USE_LIMIT_REQ=no dans la configuration : simulation faite à titre indicatif"))
    url_vars = sorted((k for k in cfg if re.fullmatch(r"LIMIT_REQ_URL(_\d+)?", k)),
                      key=lambda k: int(k.rsplit("_", 1)[1]) if k[-1].isdigit() else -1)
    seen = {}
    for k in url_vars:
        rv = k.replace("URL", "RATE")
        rate = cfg.get(rv) or (BW_DEFAULTS["LIMIT_REQ_RATE"] if rv == "LIMIT_REQ_RATE" else None)
        if not rate:
            notes.append(_t("{k} sans {rv} : règle ignorée", k=k, rv=rv))
            continue
        seen[cfg[k]] = LimitRule(cfg[k], rate, rv)   # même URL : la dernière l'emporte
    if "/" not in seen:
        rate = cfg.get("LIMIT_REQ_RATE", BW_DEFAULTS["LIMIT_REQ_RATE"])
        seen["/"] = LimitRule("/", rate, "LIMIT_REQ_RATE")
    for spec in args.limit_rule:
        if "=" not in spec:
            raise argparse.ArgumentTypeError(_t("--limit-rule attend REGEX=TAUX, reçu '{spec}'", spec=spec))
        pat, rate = spec.rsplit("=", 1)
        seen[pat] = LimitRule(pat, rate, f"--limit-rule {pat}")
    if args.limit_rate:
        seen["/"] = LimitRule("/", args.limit_rate, "LIMIT_REQ_RATE")
    rules = [r for p, r in seen.items() if p != "/"] + [seen["/"]]
    args.limit_rules = rules

    # liste blanche
    wl = []
    sources = ([cfg.get("WHITELIST_IP", "")] if cfg.get("USE_WHITELIST", "yes") != "no" else [])
    sources += args.whitelist
    for src in sources:
        for item in src.replace(",", " ").split():
            try:
                wl.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                notes.append(_t("entrée WHITELIST_IP ignorée : {item}", item=item))
    args.whitelist_nets = wl
    args.config_notes = notes
    return args


class RateEntry:
    """Statistiques de débit d'une clé (service+IP ou IP)."""
    __slots__ = ("req", "first", "last", "codes", "wl",
                 "cur_sec", "cur_sec_n", "peak_rps", "peak_rps_at", "hist",
                 "cur_min", "cur_min_n", "peak_rpm",
                 "bad", "bb_q", "bb_max", "bb_max_at", "bb_bans", "bb_banned_until",
                 "bb_first_ban", "rule_peak", "lim_blocked", "lim_blocked_by_rule", "uris", "bbw")

    def __init__(self, t, wl, nwin=0):
        self.bbw = [[deque(), 0] for _ in range(nwin)]   # [file, max] par COUNT_TIME testé
        self.req = 0
        self.first = self.last = t
        self.codes = Counter()
        self.wl = wl
        self.cur_sec = None; self.cur_sec_n = 0
        self.peak_rps = 0; self.peak_rps_at = t
        self.hist = Counter()
        self.cur_min = None; self.cur_min_n = 0; self.peak_rpm = 0
        self.bad = 0
        self.bb_q = deque()
        self.bb_max = 0; self.bb_max_at = None
        self.bb_bans = 0; self.bb_banned_until = 0; self.bb_first_ban = None
        self.rule_peak = {}            # idx règle -> [pic, uri, ts]
        self.lim_blocked = 0
        self.lim_blocked_by_rule = Counter()
        self.uris = set()

    def close_second(self):
        if self.cur_sec is not None and self.cur_sec_n:
            self.hist[self.cur_sec_n] += 1
            if self.cur_sec_n > self.peak_rps:
                self.peak_rps = self.cur_sec_n
                self.peak_rps_at = self.cur_sec

    def percentile_rps(self, pct: float) -> int:
        total = sum(self.hist.values())
        if not total:
            return 0
        target = total * pct / 100
        acc = 0
        for v in sorted(self.hist):
            acc += self.hist[v]
            if acc >= target:
                return v
        return max(self.hist)


@lru_cache(maxsize=8192)
def parse_epoch(s: str) -> int | None:
    t = parse_time(s)
    return int(t.timestamp()) if t else None


def analyse_rate(args, geo):
    """Simulation. Deux horloges, comme dans BunkerWeb :
      - Limit Requests agit en phase *access* (arrivée de la requête). Les logs nginx
        sont horodatés à la *fin* de la requête ($time_local) : l'heure d'arrivée est
        reconstituée par $time_local - $request_time, puis les événements sont remis
        dans l'ordre d'arrivée (tampon de réordonnancement --reorder-window).
      - Bad Behavior compte en phase *log* (fin de requête) : heure du log.
    """
    import heapq
    start, end, range_label = compute_range(args)
    svc_ok = build_service_filter(args)
    excluded = [ipaddress.ip_network(n, strict=False) for n in args.exclude]
    bb_codes = {int(c) for c in str(args.bb_codes).replace(",", " ").split()}
    bb_thr, bb_win, bb_ban = args.bb_threshold, args.bb_count_time, args.bb_ban_time
    rules = args.limit_rules
    specific = [(i, r) for i, r in enumerate(rules) if r.pattern != "/"]
    default_idx = len(rules) - 1
    max_win = max(r.win for r in rules)
    scope_service = args.scope == "service"
    wl_nets = args.whitelist_nets
    use_arrival = not args.log_time
    bb_windows = args.bb_windows
    reorder = args.reorder_window

    @lru_cache(maxsize=200_000)
    def rule_for(uri: str) -> int:
        for i, r in specific:
            if r.regex.search(uri):
                return i
        return default_idx

    @lru_cache(maxsize=65536)
    def is_wl(ip: str) -> bool:
        a = to_ip(ip)
        return any(a in n for n in wl_nets) if wl_nets else False

    entries: dict[tuple[str, str], RateEntry] = {}
    uri_state: dict[tuple[str, str, str], list] = {}
    svc_req: Counter = Counter()
    stats = {"lines_read": 0, "lines_parsed": 0, "in_range": 0, "with_rt": 0,
             "tmin": None, "tmax": None, "late": 0}
    heap: list = []
    seq = 0
    purge = {"n": 0}

    def limit_event(arr, e, host, ip, uri):
        """Débit + Limit Requests, traité dans l'ordre d'arrivée."""
        if arr != e.cur_sec and (e.cur_sec is None or arr > e.cur_sec):
            e.close_second()
            e.cur_sec, e.cur_sec_n = arr, 0
        e.cur_sec_n += 1
        mn = arr // 60
        if mn != e.cur_min and (e.cur_min is None or mn > e.cur_min):
            e.peak_rpm = max(e.peak_rpm, e.cur_min_n)
            e.cur_min, e.cur_min_n = mn, 0
        e.cur_min_n += 1

        ridx = rule_for(uri)
        rule = rules[ridx]
        ukey = (host, ip, uri)
        st = uri_state.get(ukey)
        if st is None:
            st = uri_state[ukey] = [deque(), deque(), arr]
            if len(e.uris) < 100_000:
                e.uris.add(uri)
        win_q, sim_q = st[0], st[1]
        st[2] = arr
        # BunkerWeb garde les horodatages tels que now - t <= delay (comparaison '<=') :
        # pour r/s, la fenêtre couvre la seconde courante ET la précédente.
        edge = arr - rule.win
        while win_q and win_q[0] < edge:
            win_q.popleft()
        win_q.append(arr)
        rp = e.rule_peak.get(ridx)
        if rp is None:
            e.rule_peak[ridx] = [len(win_q), uri, arr]
        elif len(win_q) > rp[0]:
            rp[0], rp[1], rp[2] = len(win_q), uri, arr
        if not e.wl:
            # algorithme BunkerWeb : purge, ajout si <= max, refus si > max
            while sim_q and sim_q[0] < edge:
                sim_q.popleft()
            if len(sim_q) <= rule.max:
                sim_q.append(arr)
            if len(sim_q) > rule.max:
                e.lim_blocked += 1
                e.lim_blocked_by_rule[ridx] += 1
        purge["n"] += 1
        if purge["n"] >= 200_000:
            purge["n"] = 0
            horizon = arr - max_win - 5
            for k in [k for k, v in uri_state.items() if v[2] < horizon]:
                del uri_state[k]

    for path in args.files:
        try:
            fh = open_log(path)
        except OSError as ex:
            print(_t("[!] impossible d'ouvrir {path} : {e}", path=path, e=ex), file=sys.stderr)
            continue
        try:
            with fh if fh is not sys.stdin else _nullctx(fh):
                for line in fh:
                    stats["lines_read"] += 1
                    m = LOG_RE.match(line)
                    if not m:
                        continue
                    ip = m["ip"]
                    addr = to_ip(ip)
                    if addr is None:
                        continue
                    ts = parse_epoch(m["time"])
                    if ts is None:
                        continue
                    stats["lines_parsed"] += 1
                    if start or end:
                        t = parse_time(m["time"])
                        if (start and t < start) or (end and t >= end):
                            continue
                    host = m["host"] or _t("(inconnu)")
                    if svc_ok and not svc_ok(host):
                        continue
                    if excluded and any(addr in n for n in excluded):
                        continue
                    stats["in_range"] += 1
                    svc_req[host] += 1
                    if stats["tmin"] is None or ts < stats["tmin"]:
                        stats["tmin"] = ts
                    if stats["tmax"] is None or ts > stats["tmax"]:
                        stats["tmax"] = ts
                    status = int(m["status"])

                    key = (host if scope_service else "*", ip)
                    e = entries.get(key)
                    if e is None:
                        e = entries[key] = RateEntry(ts, is_wl(ip), len(bb_windows))
                    e.req += 1
                    e.codes[status] += 1
                    if ts > e.last:
                        e.last = ts

                    # --- Bad Behavior : phase log -> heure du log ----------------
                    if status in bb_codes and not e.wl:
                        e.bad += 1
                        q = e.bb_q
                        while q and q[0] <= ts - bb_win:
                            q.popleft()
                        q.append(ts)
                        if len(q) > e.bb_max:
                            e.bb_max, e.bb_max_at = len(q), ts
                        # matrice seuil x fenêtre : max d'erreurs sur chaque COUNT_TIME testé
                        for wi, w in enumerate(bb_windows):
                            slot = e.bbw[wi]
                            wq = slot[0]
                            while wq and wq[0] <= ts - w:
                                wq.popleft()
                            wq.append(ts)
                            if len(wq) > slot[1]:
                                slot[1] = len(wq)
                        if ts >= e.bb_banned_until and len(q) >= bb_thr:
                            e.bb_bans += 1
                            e.bb_banned_until = ts + bb_ban if bb_ban else float("inf")
                            if e.bb_first_ban is None:
                                e.bb_first_ban = ts
                            q.clear()

                    # --- Limit : phase access -> heure d'arrivée -----------------
                    req = m["request"] or ""
                    sp = req.split(" ")
                    uri = (sp[1] if len(sp) > 1 else sp[0]).split("?", 1)[0]
                    arr = ts
                    if use_arrival and m["rt"]:
                        stats["with_rt"] += 1
                        # os.time() à l'arrivée ; $time_local est tronqué à la seconde :
                        # ceil(fin - durée) = fin - floor(durée), meilleur ajustement sur les 429 réels
                        arr = ts - int(float(m["rt"]))
                    if not use_arrival:
                        limit_event(arr, e, host, ip, uri)
                        continue
                    if ts - arr > reorder:
                        stats["late"] += 1
                    seq += 1
                    heapq.heappush(heap, (arr, seq, e, host, ip, uri))
                    horizon = ts - reorder
                    while heap and heap[0][0] <= horizon:
                        a_, _, e_, h_, i_, u_ = heapq.heappop(heap)
                        limit_event(a_, e_, h_, i_, u_)
        except (EOFError, gzip.BadGzipFile) as ex:
            print(_t("[!] {path} : archive tronquée ou corrompue ({e}), lecture partielle", path=path, e=ex),
                  file=sys.stderr)
    while heap:
        a_, _, e_, h_, i_, u_ = heapq.heappop(heap)
        limit_event(a_, e_, h_, i_, u_)

    for e in entries.values():
        e.close_second()
        e.peak_rpm = max(e.peak_rpm, e.cur_min_n)

    tmin, tmax = stats["tmin"], stats["tmax"]
    clock = (_t("heure d'arrivée ($time_local - $request_time)") if use_arrival and stats["with_rt"]
             else _t("heure du log ($time_local)"))
    if use_arrival and stats["in_range"] and not stats["with_rt"]:
        args.config_notes.append(_t("$request_time absent des logs : débits calculés sur l'heure du log "
                                    "(fin de requête), moins précis pour les requêtes longues"))
    if stats["late"]:
        args.config_notes.append(_t("{n} requête(s) plus longues que --reorder-window ({sec}s) : ordre "
                                    "d'arrivée approximatif pour celles-ci", n=stats["late"], sec=reorder))
    meta = {
        "range": range_label,
        "files": len(args.files),
        "lines_read": stats["lines_read"],
        "lines_parsed": stats["lines_parsed"],
        "requests_in_range": stats["in_range"],
        "first": datetime.fromtimestamp(tmin).strftime("%Y-%m-%d %H:%M:%S") if tmin else None,
        "last": datetime.fromtimestamp(tmax).strftime("%Y-%m-%d %H:%M:%S") if tmax else None,
        "clock_limit": clock,
        "scope": args.scope,
        "bw_config": args.bw_config,
        "config_notes": args.config_notes,
        "bad_behavior": {"status_codes": sorted(bb_codes), "threshold": bb_thr,
                         "count_time_s": bb_win, "ban_time_s": bb_ban},
        "limit_rules": [{"url": r.pattern, "rate": r.raw, "variable": r.var} for r in rules],
        "whitelist": [str(n) for n in args.whitelist_nets],
        "services": dict(svc_req.most_common()),
    }
    if geo is not None:
        meta["geoip_sources"] = geo.sources
    return entries, meta


BB_CANDIDATES = [3, 5, 10, 15, 20, 30, 40, 50, 75, 100, 200, 500]
RATE_CANDIDATES = [1, 2, 3, 5, 10, 15, 20, 30, 50, 75, 100, 150, 200, 300, 500, 1000]


def _fmt_epoch(ts) -> str:
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else ""


def build_rate_rows(entries, args, geo):
    rules = args.limit_rules
    rows = []
    for (svc, ip), e in entries.items():
        if e.req < args.min_requests:
            continue
        addr = to_ip(ip)
        dur = max(1, e.last - e.first + 1)
        # règle la plus sollicitée relativement à sa limite
        worst = None
        for ridx, (peak, uri, ts) in e.rule_peak.items():
            ratio = peak / rules[ridx].max
            if worst is None or ratio > worst[0]:
                worst = (ratio, ridx, peak, uri, ts)
        row = {
            "service": svc if args.scope == "service" else _t("(tous)"),
            "ip": ip,
            "privee": not addr.is_global,
            "liste_blanche": e.wl,
        }
        if geo:
            g = geo.lookup(ip)
            row.update(pays=g["cc"], operateur=f"{g['asn']} {g['org']}".strip())
        row.update({
            "requetes": e.req,
            "req_s_moyen": round(e.req / dur, 3),
            "req_s_p95": e.percentile_rps(95),
            "req_s_p99": e.percentile_rps(99),
            "req_s_pic": e.peak_rps,
            "req_s_pic_a": _fmt_epoch(e.peak_rps_at),
            "req_min_pic": e.peak_rpm,
            "lim_pic": worst[2] if worst else 0,
            "lim_regle": rules[worst[1]].pattern if worst else "",
            "lim_taux": rules[worst[1]].raw if worst else "",
            "lim_charge_%": round(100 * worst[0], 1) if worst else 0,
            "lim_url": worst[3] if worst else "",
            "lim_a": _fmt_epoch(worst[4]) if worst else "",
            "uris_distinctes": len(e.uris),
            "429_simules": e.lim_blocked,
            "429_reels": e.codes.get(429, 0),
            "bb_codes": e.bad,
            "bb_codes_%": round(100 * e.bad / e.req, 1) if e.req else 0,
            "bb_max_fenetre": e.bb_max,
            "bb_max_a": _fmt_epoch(e.bb_max_at),
            "bb_bans_simules": e.bb_bans,
            "bb_premier_ban": _fmt_epoch(e.bb_first_ban),
            **{f"bb_max_{w}s": e.bbw[i][1] for i, w in enumerate(args.bb_windows)},
            "codes": dict(sorted(e.codes.items())),
        })
        for i, r in enumerate(rules):
            row[f"pic_regle {r.pattern}"] = e.rule_peak.get(i, [0])[0]
        rows.append(row)
    sort_field = {"peak": "req_s_pic", "bb": "bb_max_fenetre", "requests": "requetes",
                  "uri": "lim_charge_%", "limited": "429_simules"}[args.rate_sort]
    rows.sort(key=lambda r: (r[sort_field], r["requetes"]), reverse=True)
    return rows


def threshold_tables(rows, args):
    """Impact de différentes valeurs (IP en liste blanche exclues : BunkerWeb les ignore)."""
    cand = [r for r in rows if not r["liste_blanche"]]
    bb = []
    for thr in sorted(set(BB_CANDIDATES + [args.bb_threshold])):
        hit = [r for r in cand if r["bb_max_fenetre"] >= thr]
        bb.append({"threshold": thr, "ips": len(hit),
                   "ips_publiques": sum(1 for r in hit if not r["privee"]),
                   "ips_privees": sum(1 for r in hit if r["privee"]),
                   "actuel": thr == args.bb_threshold})
    lims = []
    for r in args.limit_rules:
        col = f"pic_regle {r.pattern}"
        peak_max = max((x[col] for x in cand), default=0)
        lines = []
        for rate in sorted(set(RATE_CANDIDATES + [r.max])):
            hit = [x for x in cand if x[col] > rate]
            lines.append({"rate": f"{rate}r/{r.unit}", "max": rate, "ips": len(hit),
                          "ips_publiques": sum(1 for x in hit if not x["privee"]),
                          "ips_privees": sum(1 for x in hit if x["privee"]),
                          "actuel": rate == r.max})
            if rate >= peak_max and rate >= r.max:
                break
        lims.append({"url": r.pattern, "variable": r.var, "rate": r.raw, "lines": lines,
                     "pic_max": peak_max})
    return bb, lims


def bb_matrix(rows, args):
    """IP publiques (hors liste blanche) bannies pour chaque couple THRESHOLD x COUNT_TIME,
    et seuil suggéré par fenêtre (plus petit seuil impactant <= target% des IP publiques)."""
    cand = [r for r in rows if not r["liste_blanche"]]
    n = max(1, sum(1 for r in cand if not r["privee"]))
    thresholds = sorted(set(BB_CANDIDATES + [args.bb_threshold]))
    out = []
    for w in args.bb_windows:
        col = f"bb_max_{w}s"
        cells = {}
        for t in thresholds:
            hit = [r for r in cand if r[col] >= t]
            cells[t] = (sum(1 for r in hit if not r["privee"]), sum(1 for r in hit if r["privee"]))
        sugg = next((t for t in thresholds if 100 * cells[t][0] / n <= args.target_pct), None)
        out.append({"count_time": w, "cells": cells, "suggestion": sugg,
                    "configure": w == args.bb_count_time})
    return thresholds, out


def suggest(rows, bb_table, lim_tables, args):
    """Plus petite valeur impactant au plus target% des IP publiques (hors liste blanche).

    Les IP privées ne pilotent pas la suggestion : à mettre en WHITELIST_IP si impactées.
    """
    n = max(1, sum(1 for r in rows if not r["privee"] and not r["liste_blanche"]))

    def first_ok(lines):
        for l in lines:
            if 100 * l["ips_publiques"] / n <= args.target_pct:
                return l
        return None

    out = {}
    l = first_ok(bb_table)
    out["BAD_BEHAVIOR_THRESHOLD"] = l["threshold"] if l else None
    out["limit"] = []
    for t in lim_tables:
        l = first_ok(t["lines"])
        out["limit"].append({"url": t["url"], "variable": t["variable"], "actuel": t["rate"],
                             "suggestion": l["rate"] if l else None,
                             "max": l["max"] if l else None})
    return out


def _impacted(rows, args, sug):
    """IP (hors liste blanche) impactées avec les valeurs suggérées."""
    cand = [r for r in rows if not r["liste_blanche"]]
    out = {"bb": [], "limit": []}
    thr = sug["BAD_BEHAVIOR_THRESHOLD"]
    if thr is not None:
        out["bb"] = sorted([r for r in cand if r["bb_max_fenetre"] >= thr],
                           key=lambda r: -r["bb_max_fenetre"])
    for s in sug["limit"]:
        if s["max"] is None:
            continue
        col = f"pic_regle {s['url']}"
        hit = sorted([r for r in cand if r[col] > s["max"]], key=lambda r: -r[col])
        out["limit"].append((s, col, hit))
    priv = set()
    for r in out["bb"]:
        if r["privee"]:
            priv.add(r["ip"])
    for _, _, hit in out["limit"]:
        priv.update(r["ip"] for r in hit if r["privee"])
    out["private"] = sorted(priv, key=lambda x: to_ip(x))
    return out


def rules_str(args) -> str:
    return " ; ".join(f"{r.pattern} -> {r.raw}" for r in args.limit_rules)


RATE_LEGEND = (
    'Légende : [WL] = IP en liste blanche (ignorée par Bad Behavior et Limit) ; p99/s = 99 % des secondes actives sous cette valeur ;\n'
    '          Pic règle = max de requêtes sur une même URI dans la fenêtre BunkerWeb de la règle (r/s : seconde courante + précédente) ; Charge% = pic / limite ;\n'
    "          429sim = refus simulés ; 429réel = 429 présents dans les logs ; BBmax = max de codes 'bad behavior' en {sec}s ; bans = bans simulés."
)


def print_rate_report(rows, meta, args, geo):
    out = sys.stdout
    bbm = meta["bad_behavior"]
    print(_t("=== Débit par IP et simulation Bad Behavior / Limit — {range}", range=meta["range"]), file=out)
    print(_t("    fichiers : {files}  |  lignes lues : {read}  |  requêtes dans la plage : {req}  "
             "({first} -> {last})", files=meta["files"], read=meta["lines_read"],
             req=meta["requests_in_range"], first=meta["first"], last=meta["last"]), file=out)
    if args.bw_config:
        print(f"    Configuration{_colon()} {args.bw_config}", file=out)
    for n in args.config_notes:
        print(f"    [config] {n}", file=out)
    print(f"    Bad Behavior{_colon()} CODES=\"{' '.join(map(str, bbm['status_codes']))}\" "
          f"THRESHOLD={bbm['threshold']} COUNT_TIME={bbm['count_time_s']}s "
          f"BAN_TIME={bbm['ban_time_s']}s SCOPE={meta['scope']}", file=out)
    print(_t("    Limit Requests : {rules}  |  horloge : {clock}", rules=rules_str(args),
             clock=meta["clock_limit"]), file=out)
    if meta["whitelist"]:
        print(_t("    Liste blanche : {ips}", ips=" ".join(meta["whitelist"])), file=out)
    if geo:
        for s in geo.sources:
            print(f"    GeoIP{_colon()} {s}", file=out)
    if not rows:
        print("\n" + _t("Aucune requête sur la plage demandée."), file=out)
        return

    by_svc: dict[str, list] = defaultdict(list)
    for r in rows:
        by_svc[r["service"]].append(r)
    svc_order = sorted(by_svc, key=lambda s: -sum(r["requetes"] for r in by_svc[s]))

    hdr = f"{'IP':<34}"
    if geo:
        hdr += f" {_cc():<4} {_t('Opérateur'):<20}"
    hdr += (f" {_t('Requêtes'):>9} {'p99/s':>6} {_t('pic/s'):>6} {'pic/min' if LANG == 'fr' else 'pk/min':>7}"
            f" {_t('Pic règle'):>9} {_t('Règle'):<12} {_t('Charge%'):>7} {'429sim':>7} {_t('429réel'):>7}"
            f" {'BBmax':>6} {'bans':>5}")
    for svc in svc_order:
        lst = by_svc[svc]
        tot = sum(r["requetes"] for r in lst)
        print("\n" + _t("--- Service : {svc} — {n} requêtes, {ips} IP", svc=svc, n=tot, ips=len(lst)), file=out)
        print(hdr, file=out)
        print("-" * len(hdr), file=out)
        for r in lst[: args.top or None]:
            ipl = r["ip"] + (" [WL]" if r["liste_blanche"] else "")
            line = f"{ipl[:34]:<34}"
            if geo:
                line += f" {r['pays']:<4} {r['operateur'][:20]:<20}"
            line += (f" {r['requetes']:>9} {r['req_s_p99']:>6} {r['req_s_pic']:>6} {r['req_min_pic']:>7}"
                     f" {r['lim_pic']:>9} {(r['lim_regle'] + ' ' + r['lim_taux'])[:12]:<12}"
                     f" {r['lim_charge_%']:>7} {r['429_simules']:>7} {r['429_reels']:>7}"
                     f" {r['bb_max_fenetre']:>6} {r['bb_bans_simules']:>5}")
            print(line, file=out)
            if args.urls and r["lim_url"]:
                print(" " * 6 + _t("pic : {n} req sur {url} ({at})", n=r["lim_pic"],
                                     url=r["lim_url"][:90], at=r["lim_a"]), file=out)

    print("\n" + _t(RATE_LEGEND, sec=bbm["count_time_s"]), file=out)

    bb_table, lim_tables = threshold_tables(rows, args)
    sug = suggest(rows, bb_table, lim_tables, args)
    n_cand = sum(1 for r in rows if not r["liste_blanche"])
    print("\n" + _t("=== Impact de BAD_BEHAVIOR_THRESHOLD (COUNT_TIME={sec}s) — {n} couples service/IP "
                    "hors liste blanche", sec=bbm["count_time_s"], n=n_cand), file=out)
    print(f"    {_t('Seuil'):>6} {_t('IP bannies'):>11} {_t('publiques'):>10} {_t('privées'):>8}", file=out)
    for l in bb_table:
        mark = "  <- " + _t("configuré") if l["actuel"] else ""
        if l["threshold"] == sug["BAD_BEHAVIOR_THRESHOLD"]:
            mark += "  <- " + _t("suggéré")
        print(f"    {l['threshold']:>6} {l['ips']:>11} {l['ips_publiques']:>10} {l['ips_privees']:>8}{mark}",
              file=out)
    for t, s in zip(lim_tables, sug["limit"]):
        print("\n" + _t("=== Impact de {var} (LIMIT_REQ_URL = {url}, configuré {rate}, pic observé {peak})",
                        var=t["variable"], url=t["url"], rate=t["rate"], peak=t["pic_max"]), file=out)
        print(f"    {_t('Taux'):>8} {_t('IP limitées'):>12} {_t('publiques'):>10} {_t('privées'):>8}", file=out)
        for l in t["lines"]:
            mark = "  <- " + _t("configuré") if l["actuel"] else ""
            if l["rate"] == s["suggestion"]:
                mark += "  <- " + _t("suggéré")
            print(f"    {l['rate']:>8} {l['ips']:>12} {l['ips_publiques']:>10} {l['ips_privees']:>8}{mark}",
                  file=out)

    thresholds, mat = bb_matrix(rows, args)
    print("\n" + _t("=== Bad Behavior : IP publiques bannies selon THRESHOLD (colonnes) et COUNT_TIME (lignes)"),
          file=out)
    print("    " + f"{'COUNT_TIME':>11}" + "".join(f"{t:>6}" for t in thresholds) + "   " + _t("seuil suggéré"), file=out)
    for l in mat:
        mark = " *" if l["configure"] else "  "
        sug_s = (f"{l['suggestion']} ({l['suggestion'] / l['count_time']:.2f} err/s)"
                 if l["suggestion"] else "-")
        print(f"  {mark}{l['count_time']:>10}s" + "".join(f"{l['cells'][t][0]:>6}" for t in thresholds)
              + f"   {sug_s}", file=out)
    print(_t("    * = COUNT_TIME configuré. Une IP est bannie quand elle cumule THRESHOLD codes "
             "'bad behavior' sur COUNT_TIME secondes glissantes."), file=out)

    imp = _impacted(rows, args, sug)
    print("\n" + _t("=== Suggestions (au plus {pct} % des IP publiques hors liste blanche impactées)", pct=args.target_pct),
          file=out)
    print(_t("    BAD_BEHAVIOR_THRESHOLD = {val}  (configuré : {cur})", val=sug["BAD_BEHAVIOR_THRESHOLD"],
             cur=args.bb_threshold),
          file=out)
    for s in sug["limit"]:
        print(_t("    {var} = {val}  (URL {url}, configuré : {cur})", var=s["variable"],
                 val=s["suggestion"], url=s["url"], cur=s["actuel"]), file=out)
    if imp["private"]:
        print(_t("    IP privées impactées, absentes de la liste blanche -> à ajouter à WHITELIST_IP :"), file=out)
        print(f"      {' '.join(imp['private'])}", file=out)
    pub = [r for r in imp["bb"] if not r["privee"]]
    if pub:
        print(_t("    IP publiques encore bannies avec THRESHOLD={val} (à vérifier / whitelister si légitimes) :",
                 val=sug["BAD_BEHAVIOR_THRESHOLD"]), file=out)
        for r in pub[:15]:
            g = f" ({geo.short(r['ip'])})" if geo else ""
            print(f"      {r['service']:<26} {r['ip']:<39} max {r['bb_max_fenetre']} "
                  f"{_t('en')} {bbm['count_time_s']}s{g}", file=out)
    for s, col, hit in imp["limit"]:
        pub = [r for r in hit if not r["privee"]]
        if pub:
            print(_t("    IP publiques encore limitées avec {var}={val} (URL {url}) :", var=s["variable"],
                     val=s["suggestion"], url=s["url"]),
                  file=out)
            for r in pub[:15]:
                g = f" ({geo.short(r['ip'])})" if geo else ""
                print(f"      {r['service']:<26} {r['ip']:<39} {_t('pic')} {r[col]}{g}", file=out)
    print(_t("    NB : les logs reflètent la configuration actuelle (IP déjà bannies -> 403/444, "
             "requêtes déjà limitées -> 429)."), file=out)


def print_rate_csv(rows, stream=None, decimal="."):
    print_csv(rows, stream, decimal)


def write_thresholds_csv(path: Path, rows, args, decimal):
    """Tableaux d'impact + suggestions du mode rate."""
    bb_t, lim_t = threshold_tables(rows, args)
    sug = suggest(rows, bb_t, lim_t, args)
    with open(path, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f, delimiter=_csv_delimiter())
        w.writerow([_col(c) for c in ("parametre", "url", "valeur", "ips_impactees", "ips_publiques",
                                      "ips_privees", "configure", "suggestion")])
        yes = _t("oui")
        for l in bb_t:
            w.writerow(["BAD_BEHAVIOR_THRESHOLD", "", l["threshold"], l["ips"], l["ips_publiques"],
                        l["ips_privees"], yes if l["actuel"] else "",
                        yes if l["threshold"] == sug["BAD_BEHAVIOR_THRESHOLD"] else ""])
        thresholds, mat = bb_matrix(rows, args)
        for l in mat:
            for t in thresholds:
                pub, priv = l["cells"][t]
                w.writerow([f"BAD_BEHAVIOR (COUNT_TIME={l['count_time']}s)", "", t, pub + priv, pub, priv,
                            yes if l["configure"] and t == args.bb_threshold else "",
                            yes if t == l["suggestion"] else ""])
        for t, s in zip(lim_t, sug["limit"]):
            for l in t["lines"]:
                w.writerow([t["variable"], t["url"], l["rate"], l["ips"], l["ips_publiques"],
                            l["ips_privees"], yes if l["actuel"] else "",
                            yes if l["rate"] == s["suggestion"] else ""])


def export_csv(args, rows, writer, extra=None):
    """--csv FICHIER : export complet (sans limite --top), compatible Excel FR."""
    path = Path(args.csv)
    if path.parent and not path.parent.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
    decimal = "." if args.csv_dot or LANG != "fr" else ","
    with open(path, "w", encoding="utf-8-sig", newline="") as f:
        writer(rows, f, decimal)
    print(_t("[i] export CSV : {path} ({n} lignes)", path=path, n=len(rows)), file=sys.stderr)
    if extra:
        xpath = path.with_name(path.stem + "_seuils" + (path.suffix or ".csv"))
        extra(xpath, decimal)
        print(_t("[i] export CSV : {path} (impact des seuils + suggestions)", path=xpath), file=sys.stderr)


def list_services(args, start, end):
    svc_ok = build_service_filter(args)
    c: Counter = Counter()
    errs: Counter = Counter()
    for path in args.files:
        try:
            fh = open_log(path)
            with fh if fh is not sys.stdin else _nullctx(fh):
                for line in fh:
                    m = LOG_RE.match(line)
                    if not m:
                        continue
                    if start or end:
                        t = parse_time(m["time"])
                        if t is None or (start and t < start) or (end and t >= end):
                            continue
                    h = m["host"] or _t("(inconnu)")
                    if svc_ok and not svc_ok(h):
                        continue
                    c[h] += 1
                    if m["status"][0] in "45":
                        errs[h] += 1
        except (OSError, EOFError, gzip.BadGzipFile) as e:
            print(f"[!] {path} : {e}", file=sys.stderr)
    print(f"{'Service':<45} {_t('Requêtes'):>12} {'4xx/5xx':>10} {'%':>6}")
    for h, n in c.most_common():
        print(f"{h:<45} {n:>12} {errs[h]:>10} {100 * errs[h] / n:>6.1f}")


# --------------------------------------------------------------------------- #
# Rapport HTML autonome (--html FICHIER)
# --------------------------------------------------------------------------- #
# Fichier unique, sans dépendance externe (fonctionne hors ligne). Toutes les
# valeurs issues des logs (URL, vhost, user-agent...) sont échappées : les logs
# contiennent des données contrôlées par des clients potentiellement hostiles.

import html as _html

HTML_CSS = """
:root{color-scheme:light;--surface-0:#f6f6f4;--surface-1:#ffffff;--border:#e3e3e0;
--text-primary:#191919;--text-secondary:#666666;--grid:#ececea;
--series-1:#257de0;--series-2:#f47230;--critical:#dc3c3d;--serious:#b4531d;--track:#f0f0ee}
@media (prefers-color-scheme:dark){:root{color-scheme:dark;--surface-0:#111111;--surface-1:#191919;
--border:#2e2e2e;--text-primary:#efefef;--text-secondary:#9c9c9c;--grid:#262626;
--series-1:#338ced;--series-2:#e76624;--critical:#eb6263;--serious:#f18a59;--track:#222222}}
*{box-sizing:border-box}
body{margin:0;background:var(--surface-0);color:var(--text-primary);
font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:1500px;margin:0 auto;padding:24px}
h1{font-size:22px;margin:0 0 4px}
h2{font-size:17px;margin:32px 0 10px}
h3{font-size:15px;margin:0 0 10px}
.sub{color:var(--text-secondary);margin:0 0 2px;font-size:13px}
.card{background:var(--surface-1);border:1px solid var(--border);border-radius:10px;padding:16px;margin:12px 0}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:18px 0}
.kpi{background:var(--surface-1);border:1px solid var(--border);border-radius:10px;padding:14px 16px}
.kpi .v{font-size:26px;font-weight:600;font-variant-numeric:tabular-nums}
.kpi .l{color:var(--text-secondary);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(460px,1fr));gap:12px}
.toolbar{display:flex;gap:10px;align-items:center;margin:0 0 8px;flex-wrap:wrap}
.toolbar input{padding:6px 10px;border:1px solid var(--border);border-radius:6px;
background:var(--surface-1);color:var(--text-primary);min-width:260px}
.toolbar .count{color:var(--text-secondary);font-size:12px}
.tw{overflow:auto;max-height:70vh;border:1px solid var(--border);border-radius:8px}
table{border-collapse:collapse;width:100%;font-size:13px}
th,td{padding:5px 9px;border-bottom:1px solid var(--grid);text-align:left;white-space:nowrap}
th{position:sticky;top:0;background:var(--surface-1);font-weight:600;cursor:pointer;user-select:none;
color:var(--text-secondary);font-size:12px;border-bottom:1px solid var(--border)}
th:hover{color:var(--text-primary)}
th[aria-sort=ascending]::after{content:" ▲"}th[aria-sort=descending]::after{content:" ▼"}
td.n{text-align:right;font-variant-numeric:tabular-nums}
td.wrap{max-width:340px;overflow:hidden;text-overflow:ellipsis;color:var(--text-secondary)}
tr:hover td{background:var(--track)}
.alert{color:var(--critical);font-weight:600}
.badge{display:inline-block;font-size:11px;padding:0 6px;border-radius:9px;border:1px solid var(--border);
color:var(--text-secondary);margin-left:6px}
.legend{display:flex;gap:16px;font-size:12px;color:var(--text-secondary);margin:0 0 10px}
.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:6px;vertical-align:-1px}
.bars{display:grid;grid-template-columns:max-content 1fr max-content;gap:6px 10px;align-items:center}
.bars .lab{font-size:12px;color:var(--text-primary);white-space:nowrap}
.bars .lab small{color:var(--text-secondary)}
.bars .val{font-size:12px;color:var(--text-secondary);font-variant-numeric:tabular-nums;text-align:right}
.track{display:flex;gap:2px;height:14px;align-items:stretch}
.seg{height:100%;min-width:2px}
.seg:last-child{border-radius:0 4px 4px 0}
.s1{background:var(--series-1)}.s2{background:var(--series-2)}
.hit{cursor:default}
.sugg{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px}
.sugg .v{font-size:22px;font-weight:600}
code{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px;background:var(--track);
padding:1px 5px;border-radius:4px;word-break:break-all}
#tip{position:fixed;pointer-events:none;background:var(--surface-1);color:var(--text-primary);
border:1px solid var(--border);border-radius:6px;padding:6px 9px;font-size:12px;box-shadow:0 2px 8px rgba(0,0,0,.15);
display:none;z-index:10;white-space:pre}
footer{color:var(--text-secondary);font-size:12px;margin:30px 0 10px}
@media print{.toolbar{display:none}.tw{max-height:none;overflow:visible}}
"""

HTML_JS = r"""
(function(){
  // Tri des tableaux
  document.querySelectorAll('table.sortable').forEach(function(t){
    t.querySelectorAll('th').forEach(function(th,i){
      th.addEventListener('click',function(){
        var tb=t.tBodies[0], rows=Array.prototype.slice.call(tb.rows);
        var dir=th.getAttribute('aria-sort')==='descending'?1:-1;
        t.querySelectorAll('th').forEach(function(h){h.removeAttribute('aria-sort')});
        th.setAttribute('aria-sort',dir===1?'ascending':'descending');
        rows.sort(function(a,b){
          var x=a.cells[i].getAttribute('data-v'), y=b.cells[i].getAttribute('data-v');
          if(x!==null&&y!==null){return (parseFloat(x)-parseFloat(y))*dir;}
          return a.cells[i].textContent.localeCompare(b.cells[i].textContent,'__LANG__',{numeric:true})*dir;
        });
        rows.forEach(function(r){tb.appendChild(r)});
      });
    });
  });
  // Filtre texte
  document.querySelectorAll('input[data-filter]').forEach(function(inp){
    var t=document.getElementById(inp.getAttribute('data-filter'));
    var cnt=inp.parentNode.querySelector('.count');
    inp.addEventListener('input',function(){
      var q=inp.value.toLowerCase(), n=0;
      Array.prototype.forEach.call(t.tBodies[0].rows,function(r){
        var ok=!q||r.textContent.toLowerCase().indexOf(q)>=0; r.style.display=ok?'':'none'; if(ok)n++;
      });
      if(cnt)cnt.textContent=n+' __ROWS__';
    });
  });
  // Infobulles
  var tip=document.getElementById('tip');
  document.addEventListener('mousemove',function(e){
    var el=e.target.closest?e.target.closest('[data-tip]'):null;
    if(!el){tip.style.display='none';return;}
    tip.textContent=el.getAttribute('data-tip'); tip.style.display='block';
    var x=e.clientX+14, y=e.clientY+14, w=tip.offsetWidth, h=tip.offsetHeight;
    if(x+w>innerWidth-8)x=e.clientX-w-14; if(y+h>innerHeight-8)y=e.clientY-h-14;
    tip.style.left=x+'px'; tip.style.top=y+'px';
  });
})();
"""


def _e(v) -> str:
    return _html.escape("" if v is None else str(v), quote=True)


def _fmt_num(v) -> str:
    if isinstance(v, bool):
        return _t("oui") if v else _t("non")
    if isinstance(v, int):
        return f"{v:,}".replace(",", " ") if LANG == "fr" else f"{v:,}"
    if isinstance(v, float):
        s = f"{v:,.3f}".rstrip("0").rstrip(".") if abs(v) < 100 else f"{v:,.1f}"
        return s.replace(",", " ").replace(".", ",") if LANG == "fr" else s
    return str(v)


class HtmlTable:
    """Colonnes : (clé, libellé, type) avec type 'n' (nombre), 't' (texte), 'w' (texte long)."""
    _seq = 0

    def __init__(self, cols, title=None, note=None):
        self.cols = cols
        self.rows = []
        self.title = title
        self.note = note
        HtmlTable._seq += 1
        self.id = f"t{HtmlTable._seq}"

    def add(self, cells: dict, alerts: dict | None = None, tips: dict | None = None):
        self.rows.append((cells, alerts or {}, tips or {}))

    def render(self) -> str:
        out = []
        if self.title:
            out.append(f"<h3>{_e(self.title)}</h3>")
        if self.note:
            out.append(f'<p class="sub">{_e(self.note)}</p>')
        out.append(f'<div class="toolbar"><input type="search" placeholder="{_e(_t("Filtrer (IP, pays, URL...)"))}" '
                   f'data-filter="{self.id}"><span class="count">{len(self.rows)} {_e(_t("ligne(s)"))}</span></div>')
        out.append(f'<div class="tw"><table class="sortable" id="{self.id}"><thead><tr>')
        for _, label, _typ in self.cols:
            out.append(f"<th>{_e(label)}</th>")
        out.append("</tr></thead><tbody>")
        for cells, alerts, tips in self.rows:
            out.append("<tr>")
            for key, _label, typ in self.cols:
                v = cells.get(key)
                cls = []
                attrs = ""
                if typ == "n" and isinstance(v, (int, float)) and not isinstance(v, bool):
                    cls.append("n")
                    attrs += f' data-v="{v}"'
                    txt = _fmt_num(v)
                elif typ == "n":
                    cls.append("n")
                    attrs += ' data-v="-1"'
                    txt = "" if v is None else str(v)
                else:
                    txt = "" if v is None else str(v)
                if typ == "w":
                    cls.append("wrap")
                    if txt and not tips.get(key):
                        attrs += f' data-tip="{_e(txt)}"'
                if alerts.get(key):
                    cls.append("alert")
                    txt = "⚠ " + txt
                if tips.get(key):
                    attrs += f' data-tip="{_e(tips[key])}"'
                cl = f' class="{" ".join(cls)}"' if cls else ""
                out.append(f"<td{cl}{attrs}>{_e(txt)}</td>")
            out.append("</tr>")
        out.append("</tbody></table></div>")
        return "".join(out)


def html_bars(items, legend=None, value_label="") -> str:
    """Barres horizontales. items : (libellé, sous-libellé, [v1, v2...], infobulle)."""
    vmax = max((sum(v) for _, _, v, _ in items), default=0) or 1
    out = []
    if legend:
        out.append('<div class="legend">' + "".join(
            f'<span><i class="s{i + 1}"></i>{_e(l)}</span>' for i, l in enumerate(legend)) + "</div>")
    out.append('<div class="bars">')
    for label, sub, vals, tip in items:
        total = sum(vals)
        sub_html = f" <small>{_e(sub)}</small>" if sub else ""
        out.append(f'<div class="lab">{_e(label)}{sub_html}</div>')
        segs = "".join(
            f'<div class="seg s{i + 1}" style="width:{100 * v / vmax:.3f}%"></div>'
            for i, v in enumerate(vals) if v > 0)
        out.append(f'<div class="track hit" data-tip="{_e(tip)}">{segs}</div>')
        out.append(f'<div class="val">{_fmt_num(total)}{_e(value_label)}</div>')
    out.append("</div>")
    return "".join(out)


def html_page(title: str, subtitle_lines: list[str], body: str) -> str:
    subs = "".join(f'<p class="sub">{_e(s)}</p>' for s in subtitle_lines)
    gen = datetime.now().strftime("%Y-%m-%d %H:%M")
    js = HTML_JS.replace("__ROWS__", _t("ligne(s)")).replace("__LANG__", LANG)
    footer = _t("Généré le {gen} par bw_http_errors.py. Données de géolocalisation : IP Geolocation by DB-IP "
                "(https://db-ip.com), CC-BY 4.0 (si GeoIP activé).", gen=gen)
    return (f'<!DOCTYPE html><html lang="{LANG}"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1">'
            f"<title>{_e(title)}</title><style>{HTML_CSS}</style></head><body><main>"
            f"<h1>{_e(title)}</h1>{subs}{body}"
            f"<footer>{_e(footer)}</footer></main><div id=\"tip\"></div>"
            f"<script>{js}</script></body></html>")


def html_kpis(kpis: list[tuple[str, object]]) -> str:
    return '<div class="kpis">' + "".join(
        f'<div class="kpi"><div class="v">{_e(_fmt_num(v))}</div><div class="l">{_e(l)}</div></div>'
        for l, v in kpis) + "</div>"


def _limit_rows(rows, args):
    n = args.html_rows
    return rows if not n else rows[:n]


def write_html(path: str, content: str):
    pth = Path(path)
    if pth.parent and not pth.parent.exists():
        pth.parent.mkdir(parents=True, exist_ok=True)
    pth.write_text(content, encoding="utf-8")
    print(_t("[i] rapport HTML : {path}", path=pth), file=sys.stderr)


# --- mode errors -------------------------------------------------------------

ERR_COL_LABELS = {
    "service": ("Service", "t"), "periode": ("Période", "t"), "ip": ("IP", "t"),
    "pays": ("Pays", "t"), "pays_nom": ("Nom pays", "t"), "ville": ("Ville", "t"),
    "asn": ("ASN", "t"), "operateur": ("Opérateur", "t"), "code": ("Code", "n"),
    "libelle": ("Libellé", "t"), "erreurs": ("Erreurs", "n"), "4xx": ("4xx", "n"),
    "5xx": ("5xx", "n"), "taux_erreur_%": ("% erreur", "n"), "%_requetes": ("% requêtes", "n"),
    "ips_distinctes": ("IP distinctes", "n"), "codes": ("Codes", "t"),
    "top_ips": ("IP principales", "w"), "premiere": ("Première", "t"),
    "derniere": ("Dernière", "t"), "top_urls": ("URL principales", "w"),
}


def html_errors_report(rows, stats, meta, args, geo) -> str:
    gb = args.group_by
    global_codes: Counter = Counter()
    ips_all = set()
    for b in stats.values():
        for e in b.values():
            global_codes.update(e["codes"])
            ips_all.update(e["ips"])
    total_err = sum(global_codes.values())
    c4 = sum(v for k, v in global_codes.items() if 400 <= k < 500)
    c5 = sum(v for k, v in global_codes.items() if 500 <= k < 600)

    body = [html_kpis([(_t("Requêtes analysées"), meta["requests_in_range"]),
                       (_t("Erreurs"), total_err), (_t("Erreurs 4xx"), c4), (_t("Erreurs 5xx"), c5),
                       (_t("IP distinctes en erreur"), len(ips_all))])]

    # répartition par code
    items = []
    for code, n in global_codes.most_common():
        vals = [n, 0] if code < 500 else [0, n]
        pct = 100 * n / meta["requests_in_range"] if meta["requests_in_range"] else 0
        items.append((str(code), status_label(code), vals,
                      _t("{code} {label}\n{n} erreurs ({pct} % des requêtes)", code=code,
                         label=status_label(code), n=n, pct=f"{pct:.2f}")))
    body.append(f'<div class="card"><h3>{_e(_t("Répartition par code HTTP"))}</h3>'
                + html_bars(items, legend=[_t("4xx (client)"), _t("5xx (serveur)")]) + "</div>")

    # tableaux par section (période / service)
    sections: dict[str, list] = defaultdict(list)
    for r in rows:
        sections[r["_bucket"]].append(r)
    order = list(sections)
    if args.by_service and args.bucket == "none":
        order.sort(key=lambda sec: -sum(e["total"] for e in stats[sec].values()))
    for sec in order:
        lst = sections[sec]
        keys = [k for k in dict.fromkeys(k for r in lst for k in r)
                if not k.startswith("_") and k not in ("periode", "service")
                or (k == "service" and gb == "service")]
        cols = [(k, _t(ERR_COL_LABELS.get(k, (k, "t"))[0]), ERR_COL_LABELS.get(k, (k, "t"))[1]) for k in keys]
        b = stats[sec]
        tot = sum(e["total"] for e in b.values())
        nips = len({ip for e in b.values() for ip in e["ips"]})
        title = _t("Total") if sec == "total" else sec
        t = HtmlTable(cols, title=_t("{title} — {tot} erreurs, {nips} IP distinctes", title=title,
                                     tot=_fmt_num(tot), nips=_fmt_num(nips)))
        for r in _limit_rows(lst, args):
            cells = dict(r)
            if "codes" in cells:
                cells["codes"] = _codes_str(cells["codes"])
            if "top_ips" in cells:
                cells["top_ips"] = " · ".join(
                    f"{x['ip']} ({x['erreurs']})" + (f" {x['geo']}" if x.get("geo") else "")
                    for x in cells["top_ips"])
            if "top_urls" in cells:
                cells["top_urls"] = " · ".join(f"{x['url']} ({x['erreurs']})" for x in cells["top_urls"])
            tips = {}
            if gb == "ip" and geo:
                tips["ip"] = geo.short(r["ip"])
            t.add(cells, tips=tips)
        body.append(f'<div class="card">{t.render()}</div>')

    subs = [_t("Période : {range}", range=meta["range"]),
            _t("Codes comptés : {codes}  ·  regroupement : {group}", codes=meta["status_filter"],
               group=_t(GROUP_LABELS[gb]))
            + (_t("  ·  services : {svcs}", svcs=", ".join(args.service)) if args.service else ""),
            _t("{files} fichier(s), {lines} lignes lues", files=meta["files"], lines=meta["lines_read"])]
    if geo:
        subs += [_t("GeoIP : {src}", src=s) for s in geo.sources]
    return html_page(_t("BunkerWeb — erreurs HTTP"), subs, "".join(body))


# --- mode rate ---------------------------------------------------------------

def html_rate_report(rows, meta, args, geo) -> str:
    bbm = meta["bad_behavior"]
    bb_t, lim_t = threshold_tables(rows, args)
    sug = suggest(rows, bb_t, lim_t, args)
    imp = _impacted(rows, args, sug)
    cand = [r for r in rows if not r["liste_blanche"]]
    n_pub = sum(1 for r in cand if not r["privee"])
    sim429 = sum(r["429_simules"] for r in rows)
    real429 = sum(r["429_reels"] for r in rows)

    body = [html_kpis([
        (_t("Requêtes analysées"), meta["requests_in_range"]),
        (_t("IP (couples service / IP)"), len(rows)),
        (_t("dont en liste blanche"), len(rows) - len(cand)),
        (_t("IP publiques soumises aux règles"), n_pub),
        (_t("429 simulés / réels"), f"{_fmt_num(sim429)} / {_fmt_num(real429)}"),
    ])]

    # configuration simulée
    cfg_rows = [("Bad Behavior", f"CODES=\"{' '.join(map(str, bbm['status_codes']))}\" · "
                                 f"THRESHOLD={bbm['threshold']} · COUNT_TIME={bbm['count_time_s']}s · "
                                 f"BAN_TIME={bbm['ban_time_s']}s · SCOPE={meta['scope']}")]
    for r in args.limit_rules:
        cfg_rows.append((r.var, f"LIMIT_REQ_URL={r.pattern} → {r.raw}"
                         + (_t(" (règle de repli)") if r.pattern == "/" else "")))
    cfg_rows.append(("WHITELIST_IP", " ".join(meta["whitelist"]) or _t("(aucune)")))
    cfg_rows.append((_t("Horloge Limit / débits"), meta["clock_limit"]))
    t = HtmlTable([("k", _t("Paramètre"), "t"), ("v", _t("Valeur simulée"), "w")],
                  title=_t("Configuration simulée")
                  + (_t(" (d'après {cfg})", cfg=Path(args.bw_config).name) if args.bw_config
                     else _t(" (défauts BunkerWeb)")),
                  note=" · ".join(args.config_notes) or None)
    for k, v in cfg_rows:
        t.add({"k": k, "v": v})
    body.append(f'<div class="card">{t.render()}</div>')

    # suggestions
    none_txt = _t("aucune valeur candidate")
    blocks = [f'<div class="card"><div class="sub">{_e(_t("BAD_BEHAVIOR_THRESHOLD suggéré"))}</div>'
              f'<div class="v">{_e(sug["BAD_BEHAVIOR_THRESHOLD"] or none_txt)}</div>'
              f'<p class="sub">{_e(_t("configuré : {val} (sur {sec}s)", val=bbm["threshold"], sec=bbm["count_time_s"]))}'
              '</p></div>']
    for s in sug["limit"]:
        blocks.append(f'<div class="card"><div class="sub">{_e(_t("{var} suggéré", var=s["variable"]))} '
                      f'(URL <code>{_e(s["url"])}</code>)</div>'
                      f'<div class="v">{_e(s["suggestion"] or none_txt)}</div>'
                      f'<p class="sub">{_e(_t("configuré : {val}", val=s["actuel"]))}</p></div>')
    crit = _t("Critère : au plus {pct} % des IP publiques hors liste blanche impactées. Les IP privées ne "
              "pilotent pas la suggestion : elles sont à mettre en liste blanche.", pct=args.target_pct)
    body.append(f'<h2>{_e(_t("Suggestions"))}</h2><p class="sub">{_e(crit)}</p><div class="sugg">'
                + "".join(blocks) + "</div>")
    if imp["private"]:
        body.append(f'<div class="card"><h3>{_e(_t("IP privées impactées, absentes de la liste blanche"))}</h3>'
                    f'<p class="sub">{_e(_t("À ajouter à WHITELIST_IP (ou couvrir par un réseau CIDR) :"))}</p>'
                    f'<code>{_e(" ".join(imp["private"]))}</code></div>')

    pub = [r for r in imp["bb"] if not r["privee"]]
    if pub:
        t = HtmlTable([("service", _t("Service"), "t"), ("ip", "IP", "t"), ("geo", _t("Pays / opérateur"), "t"),
                       ("bb_max_fenetre", _t("Max en {sec}s", sec=bbm["count_time_s"]), "n"),
                       ("bb_codes", _t("Codes bad behavior"), "n"), ("codes", _t("Codes"), "w")],
                      title=_t("IP publiques encore bannies avec THRESHOLD={thr}", thr=sug["BAD_BEHAVIOR_THRESHOLD"]),
                      note=_t("À vérifier : légitimes -> WHITELIST_IP, sinon le ban est justifié."))
        for r in pub[:200]:
            t.add({**r, "geo": geo.short(r["ip"]) if geo else "", "codes": _codes_str(r["codes"])})
        body.append(f'<div class="card">{t.render()}</div>')
    for s, col, hit in imp["limit"]:
        pub = [r for r in hit if not r["privee"]]
        if not pub:
            continue
        t = HtmlTable([("service", _t("Service"), "t"), ("ip", "IP", "t"), ("geo", _t("Pays / opérateur"), "t"),
                       ("pic", _t("Pic même URI"), "n"), ("lim_url", _t("URI du pic (toutes règles)"), "w"),
                       ("429_reels", _t("429 réels"), "n")],
                      title=_t("IP publiques encore limitées avec {var}={val} (URL {url})", var=s["variable"],
                               val=s["suggestion"], url=s["url"]),
                      note=_t("Clients légitimes : WHITELIST_IP ou règle dédiée LIMIT_REQ_URL_n / LIMIT_REQ_RATE_n."))
        for r in pub[:200]:
            t.add({**r, "pic": r[col], "geo": geo.short(r["ip"]) if geo else ""})
        body.append(f'<div class="card">{t.render()}</div>')

    # graphiques d'impact
    def _impact(lines, field, sug_val, verb):
        items = []
        for l in lines:
            tags = []
            if l["actuel"]:
                tags.append(_t("configuré"))
            if l[field] == sug_val:
                tags.append(_t("suggéré"))
            items.append((str(l[field]), " · ".join(tags), [l["ips_publiques"], l["ips_privees"]],
                          _t("{val}\n{n} IP {verb}\n  publiques : {pub}\n  privées : {priv}", val=l[field],
                             n=l["ips"], verb=_t(verb), pub=l["ips_publiques"], priv=l["ips_privees"])))
        return html_bars(items, legend=[_t("IP publiques"), _t("IP privées")])

    thresholds, mat = bb_matrix(rows, args)
    mcols = [("ct", "COUNT_TIME", "t")] + [(f"t{t}", _t("seuil {t}", t=t), "n") for t in thresholds] + \
            [("sug", _t("Seuil suggéré"), "t"), ("rate", _t("soit err/s"), "n")]
    mt = HtmlTable(mcols, title=_t("Bad Behavior : IP publiques bannies selon THRESHOLD × COUNT_TIME"),
                   note=_t("Hors liste blanche. Ligne marquée ⚠ = COUNT_TIME configuré ({sec}s), colonne seuil "
                           "{thr} = THRESHOLD configuré. Seuil suggéré : plus petit seuil bannissant au plus {pct} "
                           "% des IP publiques.", sec=bbm["count_time_s"], thr=bbm["threshold"], pct=args.target_pct))
    for l in mat:
        cells = {"ct": f"{l['count_time']} s", "sug": l["suggestion"] or "-",
                 "rate": round(l["suggestion"] / l["count_time"], 3) if l["suggestion"] else None}
        tips = {}
        for t in thresholds:
            pub, priv = l["cells"][t]
            cells[f"t{t}"] = pub
            tips[f"t{t}"] = _t("THRESHOLD={t} sur COUNT_TIME={ct}s\n{pub} IP publiques bannies\n{priv} IP "
                               "privées (hors liste blanche)", t=t, ct=l["count_time"], pub=pub, priv=priv)
        mt.add(cells, alerts={"ct": l["configure"],
                              f"t{bbm['threshold']}": l["configure"]}, tips=tips)
    body.append(f'<h2>{_e(_t("Calibrage Bad Behavior"))}</h2><div class="card">{mt.render()}</div>')

    charts = [f'<div class="card"><h3>BAD_BEHAVIOR_THRESHOLD (COUNT_TIME={bbm["count_time_s"]}s)</h3>'
              f'<p class="sub">{_e(_t("IP hors liste blanche qui auraient été bannies au moins une fois"))}</p>'
              + _impact(bb_t, "threshold", sug["BAD_BEHAVIOR_THRESHOLD"], "bannies") + "</div>"]
    for tb, s in zip(lim_t, sug["limit"]):
        unit = _t(UNIT_LABEL[args.limit_rules[lim_t.index(tb)].unit])
        charts.append(f'<div class="card"><h3>{_e(tb["variable"])} — URL <code>{_e(tb["url"])}</code></h3>'
                      '<p class="sub">' + _e(_t("IP hors liste blanche qui auraient reçu au moins un 429 · pic "
                                                "observé : {pic} req / {unit} sur une même URI",
                                                pic=tb["pic_max"], unit=unit)) + '</p>'
                      + _impact(tb["lines"], "rate", s["suggestion"], "limitées") + "</div>")
    body.append(f'<h2>{_e(_t("Impact des réglages"))}</h2><div class="grid2">' + "".join(charts) + "</div>")

    # tableaux par service
    by_svc: dict[str, list] = defaultdict(list)
    for r in rows:
        by_svc[r["service"]].append(r)
    svc_order = sorted(by_svc, key=lambda s: -sum(r["requetes"] for r in by_svc[s]))
    body.append(f"<h2>{_e(_t('Débit par IP'))}</h2>")
    legend = _t("p99/s = 99 % des secondes actives sous cette valeur · Pic règle = max de requêtes sur une même "
                "URI dans la fenêtre BunkerWeb de la règle LIMIT_REQ qui s'applique (pour r/s : seconde courante "
                "+ précédente, BunkerWeb comparant avec « <= ») · Charge = pic / limite de la règle · 429 simulés "
                "vs 429 réels (logs) · BB max = max de codes « bad behavior » en {sec}s · ⚠ = dépasse la "
                "configuration simulée · IP en liste blanche marquées (WL) : jamais limitées ni bannies. Cliquer "
                "un en-tête pour trier.", sec=bbm["count_time_s"])
    body.append(f'<p class="sub">{_e(legend)}</p>')
    cols = [("ip", "IP", "t")]
    if geo:
        cols += [("pays", _t("Pays"), "t"), ("operateur", _t("Opérateur"), "t")]
    cols += [(k, _t(lbl), typ) for k, lbl, typ in (
             ("requetes", "Requêtes", "n"), ("req_s_moyen", "moy/s", "n"), ("req_s_p99", "p99/s", "n"),
             ("req_s_pic", "pic/s", "n"), ("req_min_pic", "pic/min", "n"),
             ("lim_pic", "Pic règle", "n"), ("regle", "Règle", "t"), ("lim_charge_%", "Charge %", "n"),
             ("lim_url", "URI du pic", "w"), ("429_simules", "429 simulés", "n"),
             ("429_reels", "429 réels", "n"), ("bb_max_fenetre", "BB max", "n"),
             ("bb_bans_simules", "Bans simulés", "n"), ("bb_codes_%", "% bad", "n"),
             ("codes", "Codes", "w"))]
    for svc in svc_order:
        lst = by_svc[svc]
        tot = sum(r["requetes"] for r in lst)
        shown = _limit_rows(lst, args)
        note = (_t("{shown} IP affichées sur {total} (option --html-rows)", shown=len(shown), total=len(lst))
                if len(shown) < len(lst) else None)
        t = HtmlTable(cols, title=_t("{svc} — {tot} requêtes, {n} IP", svc=svc, tot=_fmt_num(tot),
                                     n=_fmt_num(len(lst))), note=note)
        for r in shown:
            cells = dict(r)
            cells["codes"] = _codes_str(r["codes"])
            cells["regle"] = f"{r['lim_regle']} → {r['lim_taux']}" if r["lim_regle"] else ""
            tag = " (WL)" if r["liste_blanche"] else (_t(" (privée)") if r["privee"] else "")
            cells["ip"] = r["ip"] + tag
            wl = r["liste_blanche"]
            t.add(cells,
                  alerts={"lim_charge_%": not wl and r["lim_charge_%"] > 100,
                          "lim_pic": not wl and r["lim_charge_%"] > 100,
                          "bb_max_fenetre": not wl and r["bb_max_fenetre"] >= bbm["threshold"],
                          "429_simules": r["429_simules"] > 0,
                          "bb_bans_simules": r["bb_bans_simules"] > 0},
                  tips={"req_s_pic": _t("pic à {at}", at=r["req_s_pic_a"]),
                        "lim_pic": f"{r['lim_a']}\n{r['lim_url']}",
                        "bb_max_fenetre": _t("atteint à {at}", at=r["bb_max_a"]) if r["bb_max_a"] else "",
                        "bb_bans_simules": _t("1er ban simulé : {at}", at=r["bb_premier_ban"])
                        if r["bb_premier_ban"] else "",
                        **({"ip": geo.short(r["ip"])} if geo else {})})
        body.append(f'<div class="card">{t.render()}</div>')

    subs = [_t("Période : {range}  ({first} -> {last})", range=meta["range"], first=meta["first"],
               last=meta["last"])
            + (_t(" · services : {svcs}", svcs=", ".join(args.service)) if args.service else ""),
            _t("{files} fichier(s), {lines} lignes lues. Les logs reflètent la configuration actuelle (IP déjà "
               "bannies -> 403/444, requêtes déjà limitées -> 429).", files=meta["files"], lines=meta["lines_read"])]
    if geo:
        subs += [_t("GeoIP : {src}", src=s) for s in geo.sources]
    return html_page(_t("BunkerWeb — débit par IP et calibrage Bad Behavior / Limit"), subs, "".join(body))


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Statistiques des erreurs HTTP 4xx/5xx (par IP, code, pays ou opérateur) "
                    "depuis les logs BunkerWeb.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__.split("Exemples :", 1)[1] if "Exemples :" in __doc__ else None,
    )
    p.add_argument("paths", nargs="*", default=["/var/log/bunkerweb"], metavar="CHEMIN",
                   help="fichier(s) et/ou dossier(s) de logs (.log, .gz, '-' pour stdin). "
                        "Un dossier est parcouru avec --pattern. Défaut : /var/log/bunkerweb")
    p.add_argument("--pattern", default="*.log*",
                   help="motif(s) des fichiers à lire dans un dossier, séparés par des espaces (défaut : '*.log*', "
                        "ex : access.log, access.log.2.gz, access.log-20261204.gz)")
    p.add_argument("-r", "--recursive", action="store_true",
                   help="parcourir aussi les sous-dossiers")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="lister les fichiers analysés")

    g = p.add_argument_group("plage temporelle (une seule méthode)")
    rng = g.add_mutually_exclusive_group()
    rng.add_argument("--last", metavar="DUREE",
                     help="fenêtre glissante : 30m, 24h, 7d, 1w, 1M (30 j), 1y")
    rng.add_argument("--period", choices=["day", "week", "month", "year"],
                     help="période calendaire (jour, semaine ISO, mois, année)")
    rng.add_argument("--since", type=parse_datetime, metavar="DATE",
                     help="début (ex : '2026-12-01' ou '2026-12-01 08:00')")
    g.add_argument("--until", type=parse_datetime, metavar="DATE",
                   help="fin exclue (avec --since)")
    g.add_argument("--date", type=parse_datetime, metavar="DATE",
                   help="date de référence pour --period (défaut : aujourd'hui), ex : 2026-11")
    g.add_argument("--previous", action="store_true",
                   help="avec --period : période précédente complète (hier, semaine/mois dernier)")

    p.add_argument("--bucket", choices=["none", "hour", "day", "week", "month"], default="none",
                   help="découper les stats par tranche de temps (défaut : none = total)")
    p.add_argument("--status", default="4xx,5xx",
                   help="codes à compter : '4xx,5xx' (défaut), '5xx', '404,403', '4xx,502'... "
                        "Préfixer par '-' pour exclure, ex : '4xx,5xx,-499'")
    p.add_argument("--service", "-s", action="append", default=[], metavar="FQDN",
                   help="ne garder que ce(s) service(s) : FQDN exact ou joker, répétable ou "
                        "séparé par des virgules (ex : -s www.example.com, -s '*.example.com')")
    p.add_argument("--host", metavar="REGEX", help="filtre service par expression régulière")
    p.add_argument("--by-service", action="store_true",
                   help="découper les résultats en une section par service")
    p.add_argument("--list-services", action="store_true",
                   help="lister les services présents dans les logs (nb de requêtes) et quitter")
    p.add_argument("--exclude", action="append", default=[], metavar="CIDR",
                   help="IP/réseau à exclure (répétable), ex : --exclude 10.0.0.0/8")
    p.add_argument("--mode", choices=["errors", "rate"], default="errors",
                   help="errors (défaut) : statistiques des codes d'erreur ; rate : débit req/s "
                        "par IP + simulation Bad Behavior / Limit Requests pour calibrer BunkerWeb")
    p.add_argument("--group-by", choices=["ip", "status", "country", "asn", "service"], default="ip",
                   help="(mode errors) regroupement : ip (défaut), status (code HTTP), "
                        "country (pays), asn (opérateur), service (FQDN). country/asn activent --geoip")
    p.add_argument("--top", type=int, default=20,
                   help="nombre de lignes (IP, codes, pays...) par période (0 = toutes)")
    p.add_argument("--top-ips", type=int, default=None, metavar="N",
                   help="avec --group-by status/country/asn : N IP principales par ligne "
                        "(défaut 3, 0 = aucune)")
    p.add_argument("--sort", choices=["count", "key"], default="count",
                   help="avec --group-by status : tri par nombre (défaut) ou par code")
    p.add_argument("--min-errors", type=int, default=1, help="seuil minimum d'erreurs par ligne")
    p.add_argument("--urls", type=int, default=0, metavar="N",
                   help="afficher les N URLs les plus en erreur par ligne")

    gr = p.add_argument_group(
        "mode rate (priorité : option > --bw-config > valeur par défaut de BunkerWeb)")
    gr.add_argument("--bw-config", metavar="FICHIER",
                    help="fichier de configuration BunkerWeb du service (KEY=VALUE, ex : export de "
                         "l'UI ou variables.env) : BAD_BEHAVIOR_*, LIMIT_REQ_URL[_n]/LIMIT_REQ_RATE[_n], "
                         "WHITELIST_IP, SERVER_NAME (filtre service si -s absent)")
    gr.add_argument("--bb-codes", default=None, metavar="CODES",
                    help="BAD_BEHAVIOR_STATUS_CODES (défaut BunkerWeb : '400 401 403 404 405 429 444')")
    gr.add_argument("--bb-threshold", type=int, default=None, metavar="N",
                    help="BAD_BEHAVIOR_THRESHOLD (défaut BunkerWeb : 10)")
    gr.add_argument("--bb-count-time", default=None, metavar="DUREE",
                    help="BAD_BEHAVIOR_COUNT_TIME (défaut BunkerWeb : 60 s ; ex : 120, 2m)")
    gr.add_argument("--bb-ban-time", default=None, metavar="DUREE",
                    help="BAD_BEHAVIOR_BAN_TIME (défaut BunkerWeb : 86400 s ; 0 = permanent)")
    gr.add_argument("--scope", choices=["service", "global"], default=None,
                    help="BAD_BEHAVIOR_BAN_SCOPE : compteurs par service+IP (défaut) ou par IP")
    gr.add_argument("--limit-rate", default=None, metavar="TAUX",
                    help="LIMIT_REQ_RATE de la règle '/' (repli) (défaut BunkerWeb : 2r/s)")
    gr.add_argument("--limit-rule", action="append", default=[], metavar="REGEX=TAUX",
                    help="règle supplémentaire LIMIT_REQ_URL_n=REGEX / LIMIT_REQ_RATE_n=TAUX, "
                         "répétable (ex : --limit-rule '/api=150r/s')")
    gr.add_argument("--whitelist", action="append", default=[], metavar="CIDR",
                    help="WHITELIST_IP à simuler (répétable, s'ajoute à celle de --bw-config)")
    gr.add_argument("--bb-windows", default="10,30,60,120,300,600", metavar="LISTE",
                    help="COUNT_TIME (s) comparés dans la matrice seuil x fenêtre "
                         "(défaut : 10,30,60,120,300,600 ; le COUNT_TIME configuré est ajouté)")
    gr.add_argument("--log-time", action="store_true",
                    help="calculer les débits sur l'heure du log (fin de requête) au lieu de l'heure "
                         "d'arrivée ($time_local - $request_time, comportement de BunkerWeb)")
    gr.add_argument("--reorder-window", type=int, default=180, metavar="SEC",
                    help="durée max d'une requête pour la remise en ordre d'arrivée (défaut : 180 s, "
                         "> REVERSE_PROXY_READ_TIMEOUT)")
    gr.add_argument("--rate-sort", choices=["peak", "bb", "requests", "uri", "limited"],
                    default="peak", help="tri : pic req/s (défaut), bb, requests, "
                                         "uri (charge vs limite), limited (429 simulés)")
    gr.add_argument("--min-requests", type=int, default=1, metavar="N",
                    help="ignorer les IP ayant moins de N requêtes")
    gr.add_argument("--target-pct", type=float, default=1.0, metavar="PCT",
                    help="suggestions : %% max d'IP impactées (défaut : 1)")

    gg = p.add_argument_group("GeoIP (bases locales .mmdb, aucune requête externe à l'analyse)")
    gg.add_argument("--geoip", action="store_true",
                    help="ajouter pays / opérateur (ASN) des IP")
    gg.add_argument("--geoip-dir", metavar="DOSSIER",
                    help=f"dossier des bases .mmdb (défaut : $BW_GEOIP_DIR ou {default_geoip_dir()})")
    gg.add_argument("--geoip-update", action="store_true",
                    help="télécharger / mettre à jour les bases DB-IP Lite dans --geoip-dir, puis quitter")
    gg.add_argument("--geoip-city", action="store_true",
                    help="avec --geoip-update : télécharger aussi la base ville (~130 Mo)")
    p.add_argument("--format", choices=["table", "csv", "json"], default="table",
                   help="format d'affichage (défaut : table)")
    p.add_argument("--csv", metavar="FICHIER",
                   help="exporter en plus les résultats complets (sans limite --top) dans ce "
                        "fichier CSV, prêt pour Excel (UTF-8, ';', décimales ','). En mode rate, "
                        "crée aussi FICHIER_seuils.csv (impact des seuils + suggestions)")
    p.add_argument("--html", metavar="FICHIER",
                   help="générer en plus un rapport HTML autonome (tableaux triables / filtrables, "
                        "graphiques), consultable hors ligne")
    p.add_argument("--html-rows", type=int, default=500, metavar="N",
                   help="avec --html : lignes max par tableau (défaut : 500, 0 = toutes)")
    p.add_argument("--lang", choices=["fr", "en"], default="fr",
                   help="langue des rapports, exports et messages (défaut : fr). En anglais, le CSV est séparé "
                        "par des virgules, avec des décimales en point")
    p.add_argument("--csv-dot", action="store_true",
                   help="avec --csv : décimales avec un point au lieu d'une virgule")

    return p


def rate_report(argv: list[str]) -> dict:
    """API utilisée par le plugin BunkerWeb : analyse 'rate' complète sans sortie console.

    argv = options de la ligne de commande (sans --mode). Lève ValueError en cas
    d'erreur de paramètre au lieu de quitter le processus.
    Retourne {"meta", "summary", "html", "csv"}.
    """
    import io

    class _Parser(argparse.ArgumentParser):
        def error(self, message):
            raise ValueError(message)

    p = build_parser()
    p.__class__ = _Parser
    args = p.parse_args(["--mode", "rate"] + list(argv))
    set_lang(args.lang)
    args.last_raw = args.last
    if args.last:
        args.last = parse_duration(args.last)
    args.files = expand_inputs(args.paths, args.pattern, args.recursive)
    if not args.files:
        raise ValueError(_t("aucun fichier de log trouvé ({paths}, motif {pattern})", paths=" ".join(args.paths),
                            pattern=args.pattern))
    rng_start, rng_end, _ = compute_range(args)
    args.files = select_files(args.files, rng_start, rng_end, False)
    if args.top_ips is None:
        args.top_ips = 3
    resolve_rate_settings(args)
    geo = None
    if args.geoip:
        geo = GeoIP(args.geoip_dir)
        if not geo.available:
            args.config_notes.append(_t("GeoIP demandé mais aucune base .mmdb trouvée"))
            geo = None
    entries, meta = analyse_rate(args, geo)
    rows = build_rate_rows(entries, args, geo)
    bb_t, lim_t = threshold_tables(rows, args)
    sug = suggest(rows, bb_t, lim_t, args)
    thresholds, mat = bb_matrix(rows, args)
    imp = _impacted(rows, args, sug)

    def _ip(r):
        d = {k: r.get(k) for k in ("ip", "privee", "liste_blanche", "pays", "operateur", "requetes",
                                   "req_s_p99", "req_s_pic", "lim_pic", "lim_regle", "lim_taux",
                                   "lim_charge_%", "lim_url", "429_simules", "429_reels",
                                   "bb_max_fenetre", "bb_bans_simules")}
        d["codes"] = _codes_str(r["codes"])
        return d

    summary = {
        "generated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "range": meta["range"], "first": meta["first"], "last": meta["last"],
        "requests": meta["requests_in_range"], "ips": len(rows),
        "ips_whitelisted": sum(1 for r in rows if r["liste_blanche"]),
        "429_simulated": sum(r["429_simules"] for r in rows),
        "429_real": sum(r["429_reels"] for r in rows),
        "bad_behavior": meta["bad_behavior"], "limit_rules": meta["limit_rules"],
        "whitelist": meta["whitelist"], "notes": meta["config_notes"],
        "clock": meta["clock_limit"], "target_pct": args.target_pct,
        "suggestions": sug,
        "bb_matrix": {"thresholds": thresholds,
                      "rows": [{"count_time": l["count_time"], "configure": l["configure"],
                                "suggestion": l["suggestion"],
                                "public": [l["cells"][t][0] for t in thresholds]} for l in mat]},
        "limit_tables": lim_t,
        "private_to_whitelist": imp["private"],
        "bb_still_banned": [_ip(r) for r in imp["bb"] if not r["privee"]][:30],
        "limit_still_limited": [{"variable": s["variable"], "url": s["url"], "suggestion": s["suggestion"],
                                 "ips": [dict(_ip(r), pic=r[col]) for r in hit if not r["privee"]][:30]}
                                for s, col, hit in imp["limit"]],
        "top_limit": [_ip(r) for r in sorted(rows, key=lambda r: -r["lim_charge_%"])
                      if not r["liste_blanche"]][:25],
        "top_bb": [_ip(r) for r in sorted(rows, key=lambda r: -r["bb_max_fenetre"])
                   if not r["liste_blanche"]][:25],
    }
    buf = io.StringIO()
    print_rate_csv(rows, buf, ",")
    return {"meta": meta, "summary": summary, "html": html_rate_report(rows, meta, args, geo),
            "csv": buf.getvalue()}


def main(argv=None):
    p = build_parser()
    raw = sys.argv[1:] if argv is None else argv
    if "en" in [b for a, b in zip(raw, raw[1:]) if a == "--lang"] or "--lang=en" in raw:
        set_lang("en")          # messages d'erreur de l'analyse des options
    args = p.parse_args(argv)
    set_lang(args.lang)

    if args.geoip_update:
        dest = Path(args.geoip_dir) if args.geoip_dir else default_geoip_dir()
        sys.exit(geoip_update(dest, args.geoip_city))
    if args.geoip_city:
        p.error(_t("--geoip-city s'utilise avec --geoip-update"))

    if args.until and not args.since and (args.last or args.period):
        p.error(_t("--until s'utilise avec --since"))
    if (args.date or args.previous) and not args.period:
        p.error(_t("--date / --previous s'utilisent avec --period"))
    args.last_raw = args.last
    if args.last:
        try:
            args.last = parse_duration(args.last)
        except argparse.ArgumentTypeError as e:
            p.error(str(e))
    try:
        build_status_filter(args.status)
    except argparse.ArgumentTypeError as e:
        p.error(str(e))

    args.files = expand_inputs(args.paths, args.pattern, args.recursive)
    if not args.files:
        p.error(_t("aucun fichier de log à analyser"))
    rng_start, rng_end, _ = compute_range(args)
    args.files = select_files(args.files, rng_start, rng_end, args.verbose)
    if args.verbose:
        print(_t("[i] {n} fichier(s) analysé(s) :", n=len(args.files)), file=sys.stderr)
        for f in args.files:
            print(f"    {f}", file=sys.stderr)

    if args.list_services:
        list_services(args, rng_start, rng_end)
        return

    if args.top_ips is None:
        args.top_ips = 3
    if args.by_service and args.group_by == "service":
        p.error(_t("--by-service et --group-by service ne se combinent pas"))
    if args.mode == "rate":
        try:
            resolve_rate_settings(args)
        except (argparse.ArgumentTypeError, OSError, ValueError) as e:
            p.error(str(e))
    elif args.bw_config:
        p.error(_t("--bw-config s'utilise avec --mode rate"))
    if args.mode == "rate" and args.bucket != "none":
        p.error(_t("--bucket n'est pas disponible en mode rate (utilisez --since/--until)"))
    geo = None
    if args.geoip or (args.mode == "errors" and args.group_by in ("country", "asn")):
        geo = GeoIP(args.geoip_dir, args.verbose)
        if not geo.available:
            p.error(_t("aucune base GeoIP trouvée : lancez d'abord '{prog} --geoip-update' (ou indiquez --geoip-dir)",
                       prog=Path(sys.argv[0]).name))
        if args.group_by == "country" and geo.loc is None:
            p.error(_t("--group-by country nécessite une base pays/ville"))
        if args.group_by == "asn" and geo.asn is None:
            p.error(_t("--group-by asn nécessite une base ASN"))

    if args.mode == "rate":
        entries, meta = analyse_rate(args, geo)
        rows = build_rate_rows(entries, args, geo)
        if args.csv:
            export_csv(args, rows, print_rate_csv,
                       extra=lambda pth, dec: write_thresholds_csv(pth, rows, args, dec))
        if args.html:
            write_html(args.html, html_rate_report(rows, meta, args, geo))
        if args.format == "json":
            bb_t, lim_t = threshold_tables(rows, args)
            json.dump(_tkeys({"meta": meta, "bad_behavior_thresholds": bb_t, "limit_rates": lim_t,
                       "suggestions": suggest(rows, bb_t, lim_t, args),
                       "results": rows[: args.top or None] if not args.by_service else rows}),
                      sys.stdout, indent=2, ensure_ascii=False)
            print()
        elif args.format == "csv":
            print_rate_csv(rows)
        else:
            print_rate_report(rows, meta, args, geo)
        return

    stats, requests_per_key, meta = analyse(args, geo)
    rows = build_rows(stats, requests_per_key, meta, args, geo)
    if args.csv:
        top = args.top
        args.top = 0
        all_rows = build_rows(stats, requests_per_key, meta, args, geo)
        args.top = top
        export_csv(args, all_rows, print_csv)
    if args.html:
        top = args.top
        args.top = 0
        all_rows = build_rows(stats, requests_per_key, meta, args, geo)
        args.top = top
        write_html(args.html, html_errors_report(all_rows, stats, meta, args, geo))

    if args.format == "json":
        rows = [{k: v for k, v in r.items() if not k.startswith("_")} for r in rows]
        json.dump(_tkeys({"meta": meta, "results": rows}), sys.stdout, indent=2, ensure_ascii=False)
        print()
    elif args.format == "csv":
        print_csv(rows)
    else:
        print_table(rows, stats, meta, args, geo)


if __name__ == "__main__":
    try:
        main()
    except BrokenPipeError:
        sys.exit(0)
    except KeyboardInterrupt:
        sys.exit(130)
