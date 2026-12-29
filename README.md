# Plugin BunkerWeb « HTTP Stats » (httpstats)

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

Exemples de correspondance entre la ligne de commande et le formulaire :

| Ligne de commande | Dans le formulaire |
|---|---|
| `--mode errors --last 7d --geoip --by-service` | Erreurs · Glissante `7d` · *Une section par service* |
| `--mode rate --last 30d -s www.example.com --rate-sort uri --top 30` | Débit · Glissante `30d` · Services `www.example.com` · Trier par *Charge vs limite* · Lignes 30 |

## Langues

La page et les rapports s'affichent en **français** ou en **anglais**, selon la langue choisie par
l'utilisateur dans BunkerWeb (profil). Les autres langues affichent l'anglais.

Pour ajouter une langue à la page : copier `ui/locales/en.json` en `ui/locales/<code>.json` (ex. `de.json`)
et traduire les valeurs. Les clés manquantes restent en anglais. Le rapport HTML, lui, reste en anglais
pour ces langues.

En ligne de commande, `bw_http_errors.py --lang en` produit le rapport HTML en anglais (défaut : `fr`).

## Fonctionnement

```
navigateur ──POST──▶ UI BunkerWeb (actions.py) ──lance──▶ httpstats_runner.py (processus détaché)
                                                          └─ httpstats_engine.py (= bw_http_errors.py)
                                                             lit les logs, écrit report.html / .csv / sortie
page /plugins/httpstats ◀── lit l'état et les fichiers dans /var/tmp/bunkerweb/httpstats (conteneur UI)
```

- **L'analyse tourne dans le conteneur de l'interface web.** C'est donc lui qui doit voir les logs.
  - Le scheduler n'intervient pas : il enregistre seulement le plugin en base, comme pour tout plugin.
  - Il n'y a pas de job planifié.
- La page se rafraîchit toute seule pendant l'analyse, qui peut être annulée. La durée dépend du volume de logs :
  - mode erreurs : environ 100 000 à 160 000 lignes par seconde ;
  - mode débit : environ deux fois plus lent (simulation Bad Behavior / Limit).
- Les **actions** (lancer, télécharger, supprimer) sont réservées aux **administrateurs** de l'UI : c'est une
  règle de BunkerWeb pour les POST des pages plugin. Tous les champs sont validés. Le chemin des logs n'est
  pas modifiable depuis le formulaire : il vient du réglage `HTTPSTATS_LOG_PATH`.
- **GeoIP** : la page réutilise les bases `country.mmdb` et `asn.mmdb` que BunkerWeb télécharge déjà (jobs
  `mmdb-country` / `mmdb-asn`). Elle les lit en base de données. Aucune requête externe.

## Installation

Documentation officielle : https://docs.bunkerweb.io/latest/fr/plugins/#manuelle

### Docker / autoconf / Swarm

1. Copier le plugin dans le volume `/data/plugins` du **scheduler**, qui l'enregistre en base :

   ```bash
   docker cp httpstats bw-scheduler:/data/plugins/httpstats
   docker exec -u 0 bw-scheduler chown -R 101:101 /data/plugins/httpstats
   docker restart bw-scheduler
   ```

2. Monter le dossier des logs **au même chemin dans le scheduler et dans l'UI**, par exemple
   `/var/log/bunkerweb`. Le plugin ne fait que lire les logs : la lecture seule suffit, la lecture-écriture
   fonctionne aussi. Un volume pour conserver l'historique des rapports est facultatif :

   ```yaml
     bw-scheduler:
       volumes:
         - /chemin/hote/des/logs:/var/log/bunkerweb:ro
     bw-ui:
       volumes:
         - /chemin/hote/des/logs:/var/log/bunkerweb:ro      # même chemin que dans le scheduler
         - bw-httpstats:/var/tmp/bunkerweb/httpstats        # historique des rapports (facultatif)
   volumes:
     bw-httpstats:
   ```

   Les fichiers doivent être lisibles par l'utilisateur de l'UI (UID 101) :

   ```bash
   docker exec bw-ui ls -l /var/log/bunkerweb
   ```

3. Réglages, dans l'environnement du **scheduler** (ou dans *Paramètres globaux → HTTP Stats* de l'UI) :

   ```yaml
       - USE_HTTPSTATS=yes
       - HTTPSTATS_LOG_PATH=/var/log/bunkerweb
       - HTTPSTATS_LOG_PATTERN=access.log*
   ```

   > **Important : le chemin des logs doit être identique dans le scheduler et dans l'UI**, et
   > `HTTPSTATS_LOG_PATH` doit contenir ce chemin. En syntaxe liste (`- CLE=valeur`), n'entourez pas la
   > valeur de guillemets : ils feraient partie du chemin.

4. Redémarrer l'UI (`docker restart bw-ui`), puis ouvrir **Plugins → HTTP Stats**. À côté du chemin des logs,
   la page doit afficher le badge **trouvé**.

### Mise à jour du plugin

Ne copiez pas une nouvelle version par-dessus l'ancienne : des fichiers obsolètes resteraient en place.

```bash
docker exec -u 0 bw-scheduler rm -rf /data/plugins/httpstats
docker cp httpstats bw-scheduler:/data/plugins/httpstats
docker exec -u 0 bw-scheduler chown -R 101:101 /data/plugins/httpstats
docker restart bw-scheduler
docker restart bw-ui
```

L'UI ne lit pas `/data/plugins`. Elle garde sa propre copie dans `/etc/bunkerweb/plugins/httpstats`, recréée
depuis la base au démarrage. Pour vérifier qu'elle a bien la nouvelle version :

```bash
docker exec bw-ui ls -R /etc/bunkerweb/plugins/httpstats
```

### Linux (paquets)

```bash
sudo cp -r httpstats /etc/bunkerweb/plugins/
sudo chown -R nginx:nginx /etc/bunkerweb/plugins/httpstats
sudo systemctl restart bunkerweb-scheduler bunkerweb-ui
```

L'utilisateur du service `bunkerweb-ui` doit pouvoir lire les fichiers de logs. Ici, UI et scheduler sont sur
la même machine : `HTTPSTATS_LOG_PATH` contient le chemin local des logs.

### Par URL (EXTERNAL_PLUGIN_URLS)

Ajoutez l'URL du fichier `httpstats.zip` de la release voulue à `EXTERNAL_PLUGIN_URLS`, dans l'environnement du
scheduler (plusieurs URL possibles, séparées par des espaces), puis redémarrez le scheduler et l'UI.

## Réglages

| Réglage | Défaut | Rôle |
|---|---|---|
| `USE_HTTPSTATS` | `no` | Affiche la page du plugin. Il faut aussi que `USE_METRICS` ne soit pas à `no` : BunkerWeb masque les pages plugin dans ce cas. |
| `HTTPSTATS_LOG_PATH` | `/var/log/bunkerweb` | Dossier(s) ou fichier(s) de logs, séparés par des espaces. **Chemin identique dans le scheduler et dans l'UI.** |
| `HTTPSTATS_LOG_PATTERN` | `access.log*` | Motif par défaut des fichiers (modifiable à chaque analyse). Les `.gz` sont lus. |
| `HTTPSTATS_KEEP_REPORTS` | `30` | Rapports conservés dans l'historique. |
| `HTTPSTATS_MAX_RUNNING` | `1` | Analyses simultanées maximum. Chaque analyse occupe un cœur CPU et de la mémoire pendant son exécution. |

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
- Sans volume monté sur `/var/tmp/bunkerweb/httpstats`, l'historique disparaît quand le conteneur UI est recréé.
- Avec plusieurs conteneurs UI (réplicas), chaque conteneur a son propre historique.
