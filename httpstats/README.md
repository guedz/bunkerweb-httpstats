# HTTP Stats, a BunkerWeb plugin

English · [Français](https://github.com/guedz/bunkerweb-httpstats/blob/main/README.fr.md)

HTTP Stats adds a page to the BunkerWeb web interface (**Plugins → HTTP Stats**) that analyses the access logs on
demand. Results are displayed in the page and can be exported.

- **4xx/5xx errors mode**
  - Group by IP, HTTP code, country, provider (ASN) or service.
  - Split by hour, day, week or month.
  - Filter by code (exclusions allowed, e.g. `-499`), service (wildcards), service regex, excluded IPs/networks.
  - Optionally show the URLs with the most errors, and one section per service.
- **Rate mode**
  - Requests per second for each IP.
  - Bad Behavior / Limit Requests simulation, with the service's BunkerWeb configuration or custom values.
  - THRESHOLD × COUNT_TIME matrix and suggestions.
- **Period**: rolling (`7d`, `1M`…), calendar (November, previous week…) or date range.
- **Exports**: full HTML report (shown in the page or in a tab), full CSV, thresholds CSV (rate mode), text or JSON
  output, execution log.
- **History** of reports: display, "Reuse these settings", deletion. The equivalent `bw_http_errors.py` command is shown
  for each report.

> This project is shared as is. It does what I need, and I do not plan to turn it into a bigger project, so I am not
> looking for feature requests. If you find a bug, open an issue and I will have a look when I can. If you need
> something different, feel free to fork it (AGPLv3).

## Installation

In the **scheduler** environment:

```yaml
EXTERNAL_PLUGIN_URLS: "https://github.com/guedz/bunkerweb-httpstats/releases/download/v1.0.2/httpstats.zip"
USE_HTTPSTATS: "yes"
```

In the **web UI** environment (Docker), to keep the reports in its `/data` volume:

```yaml
HTTPSTATS_WORK_DIR: "/data/httpstats"
```

Restart the scheduler, then the web UI. The page is under **Plugins → HTTP Stats**.

> **The web UI must be able to read the access log files.** BunkerWeb's basic compose files do not create any.
> The [deployment guide](https://github.com/guedz/bunkerweb-httpstats/blob/main/docs/deployment.md) gives the configuration for each setup (Docker with or
> without syslog, all-in-one, Linux) and a complete example with syslog.

### Manual installation

See the [BunkerWeb documentation](https://docs.bunkerweb.io/latest/plugins/). With Docker, from the directory of the
compose file:

```bash
docker compose cp httpstats bw-scheduler:/data/plugins/httpstats
docker compose exec -u 0 bw-scheduler chown -R 101:101 /data/plugins/httpstats
docker compose restart bw-scheduler bw-ui
```

### Updating

- **By URL**: change the version number in the URL, then recreate the scheduler and restart the web UI.
- **Manually**: delete `/data/plugins/httpstats` in the scheduler before copying the new version.
- **Switching from a manual copy to the URL**: first delete `/data/plugins/httpstats` in the scheduler, then restart the
  scheduler and the web UI. Otherwise BunkerWeb keeps the old version.

## Settings

| Setting | Default | Role |
|---|---|---|
| `USE_HTTPSTATS` | `no` | Shows the plugin page. `USE_METRICS` must not be `no` either: BunkerWeb hides plugin pages in that case. |
| `HTTPSTATS_LOG_PATH` | `/var/log/bunkerweb` | Log directories or files, separated by spaces, **as seen by the web UI**. |
| `HTTPSTATS_LOG_PATTERN` | `access.log* bunkerweb_access.log*` | Default file pattern(s), separated by spaces (can be changed for each analysis). `.gz` files are read. |
| `HTTPSTATS_KEEP_REPORTS` | `30` | Reports kept in the history. |
| `HTTPSTATS_MAX_RUNNING` | `1` | Maximum simultaneous analyses. Each one uses a CPU core and some memory while it runs. |

Environment variable of the **web UI** (not a BunkerWeb setting): `HTTPSTATS_WORK_DIR`, the report directory,
`/var/tmp/bunkerweb/httpstats` by default.

Rate mode with "Simulate the BunkerWeb configuration":
- **A single service selected**: its own `<service>_BAD_BEHAVIOR_*`, `LIMIT_REQ_URL/RATE[_n]` and `WHITELIST_IP[_n]`
  variables are used.
- **No service, several services or a wildcard**: the global values are used.

In both cases, each field filled in the form overrides the matching value.

## How it works

```
browser ──POST──▶ BunkerWeb UI (actions.py) ──starts──▶ httpstats_runner.py (detached process)
                                                        └─ httpstats_engine.py (= bw_http_errors.py)
                                                           reads the logs, writes report.html / .csv / output
/plugins/httpstats page ◀── reads the state and files in HTTPSTATS_WORK_DIR (web UI container)
```

- **The analysis runs in the web UI container**, only when requested. There is no scheduled job, and nothing runs on the
  request path. The scheduler only installs the plugin and passes on the settings.
- The page refreshes itself during the analysis, which can be cancelled. Duration depends on the log volume: about
  100,000 to 160,000 lines per second in errors mode, about half that in rate mode.
- The page and its reports are restricted to web UI **administrators**, like BunkerWeb's logs page: they contain IP
  addresses. The log path cannot be changed from the form.
- **GeoIP** uses the `country.mmdb` and `asn.mmdb` databases that BunkerWeb already downloads. No external request. If
  they are not downloaded yet, the analysis runs without GeoIP.

## Languages

The page, reports and exports are in **English** or **French**, following the user's language in BunkerWeb. Other
languages fall back to English.

To add a language to the page, copy `ui/locales/en.json` to `ui/locales/<code>.json` (e.g. `de.json`) and translate the
values. Missing keys stay in English. Reports and exports remain in English for these languages.

## Command line

The analysis script can also be used on its own, without BunkerWeb. Its `--help` is in French; use `--lang en` to get
reports, exports and messages in English:

```bash
./bw_http_errors.py /var/log/bunkerweb --mode errors --last 7d --by-service --html report.html --lang en
```

`httpstats/ui/httpstats_engine.py` is a copy of this script. After changing the script, run `./build-plugin.sh` to
update the copy and rebuild `httpstats.zip`.

## Known limitations

- Rate mode suggestions are statistical hints: check the listed IPs before applying them.
- Without `HTTPSTATS_WORK_DIR` in a volume, the history is lost when the web UI container is recreated.
- With several web UI containers (replicas), each one has its own history.
- Tested with BunkerWeb 1.6.19 on Docker and with the all-in-one image. Linux packages have not been tested.
