# Plugin BunkerWeb « HTTP Stats » (httpstats)

[English](https://github.com/guedz/bunkerweb-httpstats/blob/main/README.md) · Français

Interface web du script `bw_http_errors.py` dans BunkerWeb : **Plugins → HTTP Stats** (`/plugins/httpstats`).
Elle permet de faire depuis l'UI tout ce que fait le script en ligne de commande. Les résultats sont affichés
dans la page et restent exportables.

- **Mode erreurs 4xx/5xx**
  - Regroupements : par IP, code HTTP, pays, opérateur (ASN) ou service.
  - Découpages : par heure, jour, semaine ou mois.
  - Filtres : codes (exclusion possible, ex. `-499`), services (jokers), regex de service, IP/réseaux exclus.
  - Options : URLs les plus en erreur, une section par service.
- **Mode débit**
  - Débit req/s par IP.
  - Simulation Bad Behavior / Limit Requests, avec la configuration BunkerWeb du service ou des valeurs saisies.
  - Matrice THRESHOLD × COUNT_TIME et suggestions.
- **Période** : glissante (`7d`, `1M`…), calendaire (mois de novembre, semaine précédente…) ou plage de dates.
- **Exports** (téléchargeables) : rapport HTML complet (affiché dans la page ou dans un onglet), CSV complet,
  CSV des seuils (mode débit), sortie texte ou JSON, journal d'exécution.
- **Historique** des rapports : affichage, « Reprendre ces paramètres », suppression. La commande
  `bw_http_errors.py` équivalente est affichée pour chaque rapport.

> Ce projet est partagé tel quel. Il répond à mon besoin et je ne compte pas en faire un plus gros projet : pas de
> demandes d'évolution, merci. En cas de bug, ouvrez une issue, je regarderai quand je pourrai. Pour un autre besoin,
> libre à vous d'en faire votre version (AGPLv3).

Exemples de correspondance entre la ligne de commande et le formulaire :

| Ligne de commande | Dans le formulaire |
|---|---|
| `--mode errors --last 7d --geoip --by-service` | Erreurs · Glissante `7d` · *Une section par service* |
| `--mode rate --last 30d -s www.example.com --rate-sort uri --top 30` | Débit · Glissante `30d` · Services `www.example.com` · Trier par *Charge vs limite* · Lignes 30 |

## Langues

La page, les rapports et les exports s'affichent en **français** ou en **anglais**, selon la langue choisie par
l'utilisateur dans BunkerWeb (profil). Les autres langues affichent l'anglais.

Pour ajouter une langue à la page : copier `ui/locales/en.json` en `ui/locales/<code>.json` (ex. `de.json`)
et traduire les valeurs. Les clés manquantes restent en anglais. Les rapports et exports, eux, restent en
anglais pour ces langues.

Les noms de colonnes CSV et JSON suivent la langue. En français, le CSV utilise `;` et des virgules décimales ;
en anglais, `,` et des points. Les réglages du plugin sont en anglais, car BunkerWeb n'accepte qu'une langue.

En ligne de commande : `bw_http_errors.py --lang en` (défaut : `fr`).

## Fonctionnement

```
navigateur ──POST──▶ UI BunkerWeb (actions.py) ──lance──▶ httpstats_runner.py (processus détaché)
                                                          └─ httpstats_engine.py (= bw_http_errors.py)
                                                             lit les logs, écrit report.html / .csv / sortie
page /plugins/httpstats ◀── lit l'état et les fichiers dans HTTPSTATS_WORK_DIR (conteneur UI)
```

- **L'analyse tourne dans le conteneur de l'interface web.** C'est donc lui qui doit voir les logs.
  - Le scheduler n'intervient pas : il enregistre seulement le plugin en base, comme pour tout plugin.
  - Il n'y a pas de job planifié.
- La page se rafraîchit toute seule pendant l'analyse, qui peut être annulée. La durée dépend du volume de logs :
  - mode erreurs : environ 100 000 à 160 000 lignes par seconde ;
  - mode débit : environ deux fois plus lent (simulation Bad Behavior / Limit).
- La page et les rapports sont réservés aux **administrateurs** de l'UI, comme la page des logs de BunkerWeb : ils
  contiennent des adresses IP. Tous les champs du formulaire sont validés. Le chemin des logs n'est
  pas modifiable depuis le formulaire : il vient du réglage `HTTPSTATS_LOG_PATH`.
- **GeoIP** : la page réutilise les bases `country.mmdb` et `asn.mmdb` que BunkerWeb télécharge déjà (jobs
  `mmdb-country` / `mmdb-asn`). Elle les lit en base de données. Aucune requête externe. Si elles
  ne sont pas encore téléchargées, l'analyse se fait sans GeoIP.

## Installation

Dans l'environnement du **scheduler** :

```yaml
EXTERNAL_PLUGIN_URLS: "https://github.com/guedz/bunkerweb-httpstats/releases/download/v1.0.2/httpstats.zip"
USE_HTTPSTATS: "yes"
```

Dans celui de l'**UI** (Docker), pour conserver les rapports dans son volume `/data` :

```yaml
HTTPSTATS_WORK_DIR: "/data/httpstats"
```

Redémarrer le scheduler, puis l'UI. La page est dans **Plugins → HTTP Stats**.

> **L'UI doit voir les fichiers de logs d'accès.** Les fichiers compose de base de BunkerWeb n'en créent pas.
> La configuration pour chaque déploiement (Docker avec ou sans syslog, tout-en-un, Linux) et un exemple complet
> avec syslog sont dans le [guide de déploiement](https://github.com/guedz/bunkerweb-httpstats/blob/main/docs/deploiement.fr.md).

### Installation manuelle

Voir la [documentation BunkerWeb](https://docs.bunkerweb.io/latest/fr/plugins/#manuelle). Sous Docker, depuis le
dossier du fichier compose :

```bash
docker compose cp httpstats bw-scheduler:/data/plugins/httpstats
docker compose exec -u 0 bw-scheduler chown -R 101:101 /data/plugins/httpstats
docker compose restart bw-scheduler bw-ui
```

### Mise à jour

- **Par URL** : changer le numéro de version dans l'URL, puis recréer le scheduler et redémarrer l'UI.
- **Manuelle** : supprimer `/data/plugins/httpstats` dans le scheduler avant de copier la nouvelle version.
- **Passer d'une copie manuelle à l'URL** : supprimer d'abord `/data/plugins/httpstats` dans le scheduler, puis
  redémarrer le scheduler et l'UI. Sinon, BunkerWeb garde l'ancienne version.

## Réglages

| Réglage | Défaut | Rôle |
|---|---|---|
| `USE_HTTPSTATS` | `no` | Affiche la page du plugin. Il faut aussi que `USE_METRICS` ne soit pas à `no` : BunkerWeb masque les pages plugin dans ce cas. |
| `HTTPSTATS_LOG_PATH` | `/var/log/bunkerweb` | Dossier(s) ou fichier(s) de logs, séparés par des espaces, **tels que vus par l'UI**. |
| `HTTPSTATS_LOG_PATTERN` | `access.log* bunkerweb_access.log*` | Motif(s) par défaut des fichiers, séparés par des espaces (modifiables à chaque analyse). Les `.gz` sont lus. |
| `HTTPSTATS_KEEP_REPORTS` | `30` | Rapports conservés dans l'historique. |
| `HTTPSTATS_MAX_RUNNING` | `1` | Analyses simultanées maximum. Chaque analyse occupe un cœur CPU et de la mémoire pendant son exécution. |

Variable d'environnement de l'**UI** (ce n'est pas un réglage BunkerWeb) : `HTTPSTATS_WORK_DIR`, dossier des
rapports, par défaut `/var/tmp/bunkerweb/httpstats`.

Mode débit avec « Simuler la configuration BunkerWeb » :
- **Un seul service sélectionné** : ses variables `<service>_BAD_BEHAVIOR_*`, `LIMIT_REQ_URL/RATE[_n]` et
  `WHITELIST_IP[_n]` sont utilisées.
- **Aucun service, plusieurs services ou un joker** : les valeurs globales sont utilisées.

Dans les deux cas, chaque champ rempli dans le formulaire remplace la valeur correspondante.

## Mise à jour du moteur

`ui/httpstats_engine.py` est une copie de `bw_http_errors.py`. Après une modification du script :

```bash
./build-plugin.sh      # recopie le moteur et refait httpstats.zip
```

## Limites connues

- Les suggestions du mode débit sont des repères statistiques : vérifiez les IP listées avant d'appliquer.
- Sans `HTTPSTATS_WORK_DIR` dans un volume, l'historique disparaît quand le conteneur UI est recréé.
- Avec plusieurs conteneurs UI (réplicas), chaque conteneur a son propre historique.
