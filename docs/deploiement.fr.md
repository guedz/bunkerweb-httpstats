# Déployer HTTP Stats

[English](deployment.md) · Français

HTTP Stats lit des **fichiers** de logs d'accès depuis le conteneur de l'**interface web**. Il faut donc :

1. que BunkerWeb écrive ses logs d'accès dans un fichier ;
2. que l'UI voie ce fichier (lecture seule suffisante) ;
3. que `HTTPSTATS_LOG_PATH` et `HTTPSTATS_LOG_PATTERN` désignent ce fichier, tel que l'UI le voit. Les valeurs par
   défaut (`/var/log/bunkerweb`, `access.log* bunkerweb_access.log*`) conviennent aux cas ci-dessous.

Le scheduler n'a pas besoin des logs. Il reçoit seulement les réglages et installe le plugin.

## Quelle configuration ?

| Déploiement BunkerWeb | Logs d'accès | À ajouter |
|---|---|---|
| Docker + UI, avec syslog (recommandé) | `bunkerweb_access.log` | [Variables](#docker--ui-avec-syslog) |
| Docker + UI, sans syslog | aucun fichier par défaut | [Variables et volume](#docker--ui-sans-syslog) |
| Image tout-en-un | `access.log` | [Variables](#image-tout-en-un) |
| Linux (paquets) | `access.log` | [Réglages](#linux-paquets) |

Les blocs ci-dessous montrent **uniquement les lignes à ajouter** aux fichiers officiels de BunkerWeb.

## Docker + UI, avec syslog

C'est la méthode de la [documentation BunkerWeb](https://docs.bunkerweb.io/latest/web-ui/) pour voir les logs dans
l'UI. Le volume des logs y est déjà monté dans `bw-ui`.

```yaml
services:
  bw-scheduler:
    environment:
      EXTERNAL_PLUGIN_URLS: "https://github.com/guedz/bunkerweb-httpstats/releases/download/v1.0.2/httpstats.zip"
      USE_HTTPSTATS: "yes"
  bw-ui:
    environment:
      HTTPSTATS_WORK_DIR: "/data/httpstats"   # conserve les rapports dans le volume bw-ui-data
```

Exemple complet, prêt à démarrer, avec les logs dans un dossier de l'hôte :
[examples/docker-syslog](../examples/docker-syslog).

**Vous avez déjà votre serveur syslog ?** Montez son dossier en lecture seule dans l'UI et adaptez le chemin et le
nom des fichiers :

```yaml
services:
  bw-scheduler:
    environment:
      HTTPSTATS_LOG_PATH: "/logs/waf"
      HTTPSTATS_LOG_PATTERN: "waf.log*"
  bw-ui:
    volumes:
      - /srv/syslog/waf:/logs/waf:ro
```

- Les fichiers doivent être lisibles par l'UID 101 (utilisateur de l'UI).
- Les archives sont lues aussi, compressées ou non : `waf.log.1`, `waf.log-20261201.gz`.
- Un fichier qui mélange logs d'accès et logs d'erreurs convient : les autres lignes sont ignorées.
- La période analysable dépend des archives conservées. L'exemple syslog-ng officiel garde 7 fichiers de 100 Mo.

## Docker + UI, sans syslog

Les fichiers compose de base envoient les logs dans `docker logs`, que l'UI ne peut pas lire. Il faut ajouter un
second log d'accès, dans un volume partagé avec l'UI :

```yaml
services:
  bunkerweb:
    volumes:
      - bw-logs:/var/log/bunkerweb
  bw-scheduler:
    environment:
      EXTERNAL_PLUGIN_URLS: "https://github.com/guedz/bunkerweb-httpstats/releases/download/v1.0.2/httpstats.zip"
      ACCESS_LOG_1: "/var/log/bunkerweb/bunkerweb_access.log"
      USE_HTTPSTATS: "yes"
  bw-ui:
    environment:
      HTTPSTATS_WORK_DIR: "/data/httpstats"
    volumes:
      - type: volume
        source: bw-logs
        target: /var/log/bunkerweb
        read_only: true
        volume:
          nocopy: true
volumes:
  bw-logs:
```

`docker logs` continue de fonctionner. **Rien ne limite la taille de ce fichier** : pour un usage durable, préférez
syslog.

## Image tout-en-un

L'UI doit être activée.

```yaml
services:
  bunkerweb-all-in-one:
    environment:
      SERVICE_UI: "yes"
      EXTERNAL_PLUGIN_URLS: "https://github.com/guedz/bunkerweb-httpstats/releases/download/v1.0.2/httpstats.zip"
      USE_HTTPSTATS: "yes"
      HTTPSTATS_WORK_DIR: "/data/httpstats"
```

## Linux (paquets)

Dans `/etc/bunkerweb/variables.env` :

```conf
EXTERNAL_PLUGIN_URLS=https://github.com/guedz/bunkerweb-httpstats/releases/download/v1.0.2/httpstats.zip
USE_HTTPSTATS=yes
```

Ce déploiement n'a pas encore été testé.

## Vérifier

1. Le scheduler a installé le plugin :

   ```bash
   docker compose logs bw-scheduler | grep httpstats
   ```

2. L'UI lit les logs (adapter le nom du fichier) :

   ```bash
   docker compose exec bw-ui sh -c 'head -n 1 /var/log/bunkerweb/bunkerweb_access.log'
   ```

3. Dans **Plugins → HTTP Stats**, lancer une analyse sur `24h`.

| Message | Cause |
|---|---|
| « introuvable depuis l'UI » | `HTTPSTATS_LOG_PATH` n'est pas un chemin visible dans le conteneur de l'UI. |
| « aucun fichier … » | Le dossier existe, mais aucun fichier ne correspond à `HTTPSTATS_LOG_PATTERN`. |
| « Permission denied » dans le journal | Fichiers non lisibles par l'UID 101. |
