# Deploying HTTP Stats

English · [Français](deploiement.fr.md)

HTTP Stats reads access log **files** from the **web interface** container. You therefore need:

1. BunkerWeb to write its access logs to a file;
2. the web UI to see that file (read-only is enough);
3. `HTTPSTATS_LOG_PATH` and `HTTPSTATS_LOG_PATTERN` to match that file, as seen by the web UI. The defaults
   (`/var/log/bunkerweb`, `access.log* bunkerweb_access.log*`) suit the setups below.

The scheduler does not need the logs. It only receives the settings and installs the plugin.

## Which configuration?

| BunkerWeb setup | Access logs | What to add |
|---|---|---|
| Docker + web UI, with syslog (recommended) | `bunkerweb_access.log` | [Variables](#docker--web-ui-with-syslog) |
| Docker + web UI, without syslog | no file by default | [Variables and a volume](#docker--web-ui-without-syslog) |
| All-in-one image | `access.log` | [Variables](#all-in-one-image) |
| Linux (packages) | `access.log` | [Settings](#linux-packages) |

The blocks below show **only the lines to add** to BunkerWeb's official files.

## Docker + web UI, with syslog

This is the method from the [BunkerWeb documentation](https://docs.bunkerweb.io/latest/web-ui/) for viewing logs in the
web UI. The log volume is already mounted in `bw-ui`.

```yaml
services:
  bw-scheduler:
    environment:
      EXTERNAL_PLUGIN_URLS: "https://github.com/guedz/bunkerweb-httpstats/releases/download/v1.0.2/httpstats.zip"
      USE_HTTPSTATS: "yes"
  bw-ui:
    environment:
      HTTPSTATS_WORK_DIR: "/data/httpstats"   # keeps the reports in the bw-ui-data volume
```

Complete example, ready to start, with the logs in a directory on the host:
[examples/docker-syslog](../examples/docker-syslog).

**Already have a syslog server?** Mount its directory read-only in the web UI and adjust the path and file name:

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

- The files must be readable by UID 101 (the web UI user).
- Archives are read too, compressed or not: `waf.log.1`, `waf.log-20261201.gz`.
- A file mixing access and error logs is fine: other lines are ignored.
- The period you can analyse depends on the archives you keep. The official syslog-ng example keeps 7 files of 100 MB.

## Docker + web UI, without syslog

The basic compose files send the logs to `docker logs`, which the web UI cannot read. Add a second access log in a volume
shared with the web UI:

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

`docker logs` keeps working. **Nothing limits the size of this file**: for long-term use, prefer syslog.

## All-in-one image

The web UI must be enabled.

```yaml
services:
  bunkerweb-all-in-one:
    environment:
      SERVICE_UI: "yes"
      EXTERNAL_PLUGIN_URLS: "https://github.com/guedz/bunkerweb-httpstats/releases/download/v1.0.2/httpstats.zip"
      USE_HTTPSTATS: "yes"
      HTTPSTATS_WORK_DIR: "/data/httpstats"
```

## Linux (packages)

In `/etc/bunkerweb/variables.env`:

```conf
EXTERNAL_PLUGIN_URLS=https://github.com/guedz/bunkerweb-httpstats/releases/download/v1.0.2/httpstats.zip
USE_HTTPSTATS=yes
```

This setup has not been tested yet.

## Checking

1. The scheduler has installed the plugin:

   ```bash
   docker compose logs bw-scheduler | grep httpstats
   ```

2. The web UI can read the logs (adjust the file name):

   ```bash
   docker compose exec bw-ui sh -c 'head -n 1 /var/log/bunkerweb/bunkerweb_access.log'
   ```

3. In **Plugins → HTTP Stats**, run an analysis over `24h`.

| Message | Cause |
|---|---|
| "not found from the UI" | `HTTPSTATS_LOG_PATH` is not a path visible in the web UI container. |
| "no … file" | The directory exists, but no file matches `HTTPSTATS_LOG_PATTERN`. |
| "Permission denied" in the log | Files not readable by UID 101. |
