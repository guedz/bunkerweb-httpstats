"""Page HTTP Stats de l'interface web BunkerWeb (/plugins/httpstats).

- pre_render() prépare le formulaire (toutes les options du script bw_http_errors.py),
  l'historique des rapports et le rapport sélectionné, pour template.html (pre_render.data).
- httpstats() traite les POST du formulaire (réservés aux administrateurs par l'UI) :
  lancement d'une analyse en arrière-plan, liste des services, téléchargements,
  ouverture du rapport, annulation, suppression.

Les analyses tournent dans le conteneur de l'UI (processus détaché, httpstats_runner.py) :
le dossier des logs doit y être monté. Les rapports sont conservés dans WORK_DIR.
"""

import gzip
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime
from logging import getLogger
from pathlib import Path
from urllib.parse import urlencode

PLUGIN_ID = "httpstats"
DEFAULT_PATTERN = "access.log* bunkerweb_access.log*"   # paquets Linux et tout-en-un ; syslog officiel
LOGGER = getLogger("UI.HTTPSTATS")
UI_DIR = Path(__file__).resolve().parent
WORK = Path(os.getenv("HTTPSTATS_WORK_DIR", "/var/tmp/bunkerweb/httpstats"))
RUNS, BIN, GEO = WORK / "runs", WORK / "bin", WORK / "geoip"
LAST_FORM = WORK / "last_form.json"
RUN_ID = re.compile(r"^\d{8}-\d{6}-[0-9a-f]{4}$")
MAX_INLINE = 15 * 1024 * 1024      # rapport HTML affiché dans la page jusqu'à 15 Mo
MAX_OUTPUT = 400 * 1024            # sortie texte affichée (début)

# ----------------------------------------------------------------------------- formulaire
DEFAULTS = {
    "mode": "errors", "range_type": "last", "last": "7d", "period": "month", "date": "", "previous": "",
    "since": "", "until": "", "pattern": "", "recursive": "",
    "services": "", "host": "", "by_service": "", "exclude": "",
    "geoip": "on", "top": "", "urls": "", "html_rows": "500", "csv_dot": "", "text_format": "table",
    # mode errors
    "group_by": "ip", "bucket": "none", "status": "4xx,5xx", "top_ips": "", "sort": "count", "min_errors": "",
    # mode rate
    "use_bw_config": "on", "bb_codes": "", "bb_threshold": "", "bb_count_time": "", "bb_ban_time": "",
    "scope": "", "limit_rate": "", "limit_rules": "", "whitelist": "", "bb_windows": "10,30,60,120,300,600",
    "log_time": "", "reorder_window": "", "rate_sort": "peak", "min_requests": "", "target_pct": "1",
}
CHECKBOXES = {"previous", "recursive", "by_service", "geoip", "csv_dot", "use_bw_config", "log_time"}
CHOICES = {
    "mode": {"errors", "rate"}, "range_type": {"last", "period", "since"},
    "period": {"day", "week", "month", "year"}, "text_format": {"table", "json"},
    "group_by": {"ip", "status", "country", "asn", "service"}, "bucket": {"none", "hour", "day", "week", "month"},
    "sort": {"count", "key"}, "scope": {"", "service", "global"},
    "rate_sort": {"peak", "bb", "requests", "uri", "limited"},
}
PATTERNS = {
    "last": r"\d{1,5}[mhdwMy]", "date": r"\d{4}(-\d{2}(-\d{2})?)?",
    "since": r"\d{4}-\d{2}-\d{2}([ T]\d{2}:\d{2}(:\d{2})?)?", "until": r"\d{4}-\d{2}-\d{2}([ T]\d{2}:\d{2}(:\d{2})?)?",
    "pattern": r"[^/\\\s]{1,100}( +[^/\\\s]{1,100}){0,9}", "host": r".{1,200}", "status": r"[0-9xX,\- ]{1,100}",
    "bb_codes": r"\d{3}([ ,]+\d{3})*", "bb_count_time": r"\d{1,8}[smhd]?", "bb_ban_time": r"\d{1,9}[smhd]?",
    "limit_rate": r"\d{1,6}r/[smhd]", "bb_windows": r"\d{1,6}([ ,]+\d{1,6})*", "target_pct": r"\d{1,3}(\.\d{1,3})?",
}
INTEGERS = {"top": 100000, "urls": 100, "html_rows": 1000000, "top_ips": 100, "min_errors": 10**9,
            "reorder_window": 3600, "min_requests": 10**9, "bb_threshold": 10**6}
LABELS = {"bb_codes": "BAD_BEHAVIOR_STATUS_CODES", "bb_count_time": "BAD_BEHAVIOR_COUNT_TIME",
          "bb_ban_time": "BAD_BEHAVIOR_BAN_TIME", "limit_rate": "LIMIT_REQ_RATE (/)"}  # autres : clé lbl_<champ>
SERVICE_RX = re.compile(r"^[A-Za-z0-9*?._\-\[\]]{1,253}$")
CIDR_RX = re.compile(r"^[0-9A-Fa-f:.]{2,45}(/\d{1,3})?$")
RULE_RX = re.compile(r"^(.{1,200})=(\d{1,6}r/[smhd])$")

# Configuration BunkerWeb transmise au mode rate
FIXED_KEYS = ("USE_BAD_BEHAVIOR", "BAD_BEHAVIOR_STATUS_CODES", "BAD_BEHAVIOR_THRESHOLD", "BAD_BEHAVIOR_COUNT_TIME",
              "BAD_BEHAVIOR_BAN_TIME", "BAD_BEHAVIOR_BAN_SCOPE", "USE_LIMIT_REQ", "LIMIT_REQ_URL", "LIMIT_REQ_RATE",
              "USE_WHITELIST", "WHITELIST_IP")
NUMBERED = re.compile(r"^(LIMIT_REQ_URL|LIMIT_REQ_RATE|WHITELIST_IP)_\d+$")

# ----------------------------------------------------------------------------- langues
# Textes de la page et des messages : ui/locales/<langue>.json (clé -> texte, {nom} pour les valeurs).
# Langue = celle de l'utilisateur BunkerWeb ; anglais si elle n'a pas de fichier.
LOCALES_DIR = UI_DIR / "locales"
_LOCALES = {}


def _lang() -> str:
    try:
        from flask_login import current_user  # noqa: PLC0415
        lang = str(getattr(current_user, "language", "") or "en").lower()
    except Exception:  # noqa: BLE001
        lang = "en"
    return lang if (LOCALES_DIR / f"{lang}.json").is_file() else "en"


def _texts(lang: str) -> dict:
    if lang not in _LOCALES:
        base = {} if lang == "en" else _texts("en")
        _LOCALES[lang] = {**base, **(_read_json(LOCALES_DIR / f"{lang}.json", {}) or {})}
    return _LOCALES[lang]


def _t(key: str, **values) -> str:
    text = _texts(_lang()).get(key, key)
    return text.format(**values) if values else text


def _engine_lang() -> str:
    """Langue des rapports et exports : le moteur connaît fr et en."""
    return "fr" if _lang() == "fr" else "en"


DOWNLOADS = {  # type -> (fichier, mimetype, extension)
    "html": ("report.html", "text/html", "html"),
    "csv": ("report.csv", "text/csv", "csv"),
    "seuils": ("report_seuils.csv", "text/csv", "seuils.csv"),
    "output": ("output.txt", "text/plain", "txt"),
    "stderr": ("stderr.txt", "text/plain", "log"),
}


def _clean_form(raw) -> dict:
    """Valeurs du formulaire (dict ou MultiDict), bornées aux champs connus."""
    form = {}
    for key, default in DEFAULTS.items():
        value = raw.get(key)
        if key in CHECKBOXES:
            form[key] = "on" if value in ("on", "yes", "1", "true") else ""
        else:
            form[key] = (value if value is not None else default).strip()[:4000]
    return form


def _split(text: str) -> list:
    return [t for t in re.split(r"[\s,;]+", text or "") if t]


def _check(form: dict, key: str) -> str:
    value = form[key]
    if not value:
        return ""
    if key in CHOICES and value not in CHOICES[key]:
        raise ValueError(_t("err_choice", key=key, value=value))
    if key in PATTERNS and not re.fullmatch(PATTERNS[key], value):
        raise ValueError(_t("err_format", label=LABELS.get(key) or _t(f"lbl_{key}"), value=value))
    if key in INTEGERS:
        if not value.isdigit() or int(value) > INTEGERS[key]:
            raise ValueError(_t("err_int", key=key, max=INTEGERS[key]))
    return value


def build_argv(form: dict, cfg: dict, run_dir: Path, action: str):
    """Construit la ligne de commande du moteur. Retourne (argv, notes, contenu bw-config ou None)."""
    for key in form:
        _check(form, key)
    notes = []
    argv = [*(cfg.get("HTTPSTATS_LOG_PATH") or "/var/log/bunkerweb").split()]
    argv += ["--pattern", form["pattern"] or cfg.get("HTTPSTATS_LOG_PATTERN") or DEFAULT_PATTERN, "-v",
             "--lang", _engine_lang()]
    if form["recursive"]:
        argv.append("-r")

    if form["range_type"] == "last":
        if not form["last"]:
            raise ValueError(_t("err_last"))
        argv += ["--last", form["last"]]
    elif form["range_type"] == "period":
        argv += ["--period", form["period"]]
        if form["date"]:
            argv += ["--date", form["date"]]
        if form["previous"]:
            argv.append("--previous")
    else:
        if not form["since"]:
            raise ValueError(_t("err_since"))
        argv += ["--since", form["since"].replace("T", " ")]
        if form["until"]:
            argv += ["--until", form["until"].replace("T", " ")]

    services = _split(form["services"])
    for s in services:
        if not SERVICE_RX.match(s):
            raise ValueError(_t("err_service", v=s))
        argv += ["-s", s]
    if form["host"]:
        try:
            re.compile(form["host"])
        except re.error as e:
            raise ValueError(_t("err_host", v=e)) from None
        argv += ["--host", form["host"]]
    for net in _split(form["exclude"]):
        if not CIDR_RX.match(net):
            raise ValueError(_t("err_exclude", v=net))
        argv += ["--exclude", net]

    if action == "services":
        argv.append("--list-services")
        return argv, notes, None

    mode = form["mode"]
    argv += ["--mode", mode]
    if form["by_service"]:
        argv.append("--by-service")
    if form["geoip"] or (mode == "errors" and form["group_by"] in ("country", "asn")):
        argv += ["--geoip", "--geoip-dir", str(GEO)]
    for key, flag in (("top", "--top"), ("urls", "--urls"), ("html_rows", "--html-rows")):
        if form[key]:
            argv += [flag, form[key]]
    if form["csv_dot"]:
        argv.append("--csv-dot")
    if form["text_format"] == "json":
        argv += ["--format", "json"]
    argv += ["--html", str(run_dir / "report.html"), "--csv", str(run_dir / "report.csv")]

    bw_env = None
    if mode == "errors":
        argv += ["--group-by", form["group_by"], "--bucket", form["bucket"]]
        if form["status"]:
            argv += ["--status", form["status"].replace(" ", "")]
        if form["group_by"] == "status":
            argv += ["--sort", form["sort"]]
        for key, flag in (("top_ips", "--top-ips"), ("min_errors", "--min-errors")):
            if form[key]:
                argv += [flag, form[key]]
    else:
        if form["use_bw_config"]:
            bw_env, note = service_config(cfg, services)
            notes.append(note)
            argv += ["--bw-config", str(run_dir / "bw-config.env")]
        for key, flag in (("bb_threshold", "--bb-threshold"), ("bb_count_time", "--bb-count-time"),
                          ("bb_ban_time", "--bb-ban-time"), ("scope", "--scope"), ("limit_rate", "--limit-rate"),
                          ("reorder_window", "--reorder-window"), ("min_requests", "--min-requests"),
                          ("target_pct", "--target-pct"), ("rate_sort", "--rate-sort")):
            if form[key]:
                argv += [flag, form[key]]
        if form["bb_codes"]:
            argv += ["--bb-codes", " ".join(_split(form["bb_codes"]))]
        if form["bb_windows"]:
            argv += ["--bb-windows", ",".join(_split(form["bb_windows"]))]
        for line in (form["limit_rules"] or "").splitlines():
            line = line.strip()
            if not line:
                continue
            m = RULE_RX.match(line)
            if not m:
                raise ValueError(_t("err_rule", v=line))
            argv += ["--limit-rule", f"{m.group(1)}={m.group(2)}"]
        for net in _split(form["whitelist"]):
            if not CIDR_RX.match(net):
                raise ValueError(_t("err_whitelist", v=net))
            argv += ["--whitelist", net]
        if form["log_time"]:
            argv.append("--log-time")
    return argv, notes, bw_env


def service_config(cfg: dict, services: list):
    """Fichier KEY=VALUE de la configuration Bad Behavior / Limit / Whitelist à simuler."""
    exact = [s for s in services if not any(c in s for c in "*?[")]
    svc = exact[0] if len(services) == 1 and exact else None
    multisite = str(cfg.get("MULTISITE", "no")) == "yes"

    def value(key):
        if svc and multisite:
            v = cfg.get(f"{svc}_{key}")
            if v is not None:
                return v
        return cfg.get(key)

    out = {}
    for key in FIXED_KEYS:
        v = value(key)
        if v is not None:
            out[key] = str(v)
    prefix = f"{svc}_" if svc and multisite else None
    for name in cfg:
        key = name[len(prefix):] if prefix and name.startswith(prefix) else name
        if NUMBERED.match(key):
            v = value(key)
            if v:
                out[key] = str(v)
    extra_wl = [out.pop(k) for k in sorted(out) if k.startswith("WHITELIST_IP_")]
    if extra_wl:
        out["WHITELIST_IP"] = " ".join([out.get("WHITELIST_IP", "")] + extra_wl).strip()
    if svc:
        out["SERVER_NAME"] = svc
        note = _t("note_service", svc=svc)
    else:
        note = _t("note_global")
    return "\n".join(f"{k}={v}" for k, v in out.items()) + "\n", note


def _label(form: dict, action: str) -> str:
    if form["range_type"] == "last":
        rng = form["last"]
    elif form["range_type"] == "period":
        rng = f"{form['period']}{' ' + form['date'] if form['date'] else ''}{' ' + _t('run_previous') if form['previous'] else ''}"
    else:
        rng = f"{form['since']} → {form['until'] or _t('run_now')}".replace("T", " ")
    parts = ["services" if action == "services" else form["mode"], rng]
    if action != "services" and form["mode"] == "errors":
        parts.append(_t("run_by", v=form["group_by"]))
    parts.append(", ".join(_split(form["services"])) or _t("run_all_services"))
    if form["by_service"] and action != "services":
        parts.append(_t("run_section"))
    return " · ".join(parts)


# ----------------------------------------------------------------------------- exécution
def _read_json(path: Path, default=None):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def _write_json(path: Path, data) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)


def _alive(pid) -> bool:
    if not pid:
        return False
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
        cmd = Path(f"/proc/{pid}/cmdline").read_bytes()
        return stat.rsplit(")", 1)[1].split()[0] not in ("Z", "X") and b"httpstats_runner" in cmd
    except OSError:
        return False


def _status(run_dir: Path) -> dict:
    st = _read_json(run_dir / "status.json", {}) or {}
    state = st.get("state")
    if state == "running" and not _alive(st.get("pid")):
        st.update(state="failed", error=_t("err_interrupted"),
                  ended=st.get("ended") or time.time())
        _write_json(run_dir / "status.json", st)
    elif state == "queued" and time.time() - st.get("queued", 0) > 60:
        st.update(state="failed", error=_t("err_not_started"), ended=time.time())
        _write_json(run_dir / "status.json", st)
    return st


def _runs() -> list:
    out = []
    if not RUNS.is_dir():
        return out
    for d in sorted(RUNS.iterdir(), reverse=True):
        if not (d.is_dir() and RUN_ID.match(d.name)):
            continue
        meta = _read_json(d / "run.json", {}) or {}
        st = _status(d)
        started, ended = st.get("started") or st.get("queued"), st.get("ended")
        out.append({"id": d.name, "created": meta.get("created", ""), "user": meta.get("user", ""),
                    "label": meta.get("label", ""), "action": meta.get("action", "run"),
                    "state": st.get("state", "?"), "rc": st.get("rc"),
                    "duration": round((ended or time.time()) - started) if started else None})
    return out


def _prepare_bin() -> Path:
    """Copie moteur + lanceur hors du dossier temporaire de l'UI (supprimé après l'action)."""
    BIN.mkdir(parents=True, exist_ok=True)
    for name in ("httpstats_engine.py", "httpstats_runner.py"):
        src, dst = UI_DIR / name, BIN / name
        data = src.read_bytes()
        if not dst.exists() or dst.read_bytes() != data:
            tmp = dst.with_suffix(".tmp")
            tmp.write_bytes(data)
            os.replace(tmp, dst)
    return BIN / "httpstats_runner.py"


def _prepare_geoip(db) -> None:
    """Extrait les bases country.mmdb / asn.mmdb de BunkerWeb (cache des jobs mmdb-*) vers GEO."""
    GEO.mkdir(parents=True, exist_ok=True)
    for job, name in (("mmdb-country", "country.mmdb"), ("mmdb-asn", "asn.mmdb")):
        try:
            rows = [r for r in db.get_jobs_cache_files(job_name=job) if r.get("file_name") == name]
        except Exception as e:  # noqa: BLE001
            LOGGER.warning(f"HTTP Stats : lecture de {job} impossible : {e}")
            continue
        if not rows or not rows[0].get("data"):
            continue
        row, target, chk_file = rows[0], GEO / name, GEO / f"{name}.checksum"
        checksum = str(row.get("checksum") or row.get("last_update") or "")
        if target.exists() and chk_file.exists() and chk_file.read_text() == checksum and checksum:
            continue
        data = bytes(row["data"]) if not isinstance(row["data"], str) else row["data"].encode("latin-1")
        if data[:2] == b"\x1f\x8b":
            data = gzip.decompress(data)
        tmp = target.with_suffix(".tmp")
        tmp.write_bytes(data)
        os.replace(tmp, target)
        chk_file.write_text(checksum)


def _prune(keep: int) -> None:
    runs = [r for r in _runs() if r["state"] not in ("running", "queued")]
    for r in runs[keep:]:
        shutil.rmtree(RUNS / r["id"], ignore_errors=True)


def _is_admin() -> bool:
    """Même règle que la page des logs de BunkerWeb : les rapports contiennent des adresses IP."""
    try:
        from flask_login import current_user  # noqa: PLC0415
        return bool(current_user.admin)
    except Exception:  # noqa: BLE001
        return False


def _count_files(path: Path, pattern: str) -> int:
    """Fichiers de logs que l'analyse trouvera (hors sous-dossiers)."""
    try:
        if path.is_dir():
            return len({f for pat in pattern.split() for f in path.glob(pat) if f.is_file()})
        return int(path.is_file())
    except (OSError, ValueError):
        return 0


def _current_user() -> str:
    try:
        from flask_login import current_user  # noqa: PLC0415
        return str(current_user.get_id() or "")
    except Exception:  # noqa: BLE001
        return ""


def start_run(db, raw_form, action: str) -> str:
    cfg = db.get_config() or {}
    form = _clean_form(raw_form)
    WORK.mkdir(parents=True, exist_ok=True)
    _write_json(LAST_FORM, form)

    max_running = int(cfg.get("HTTPSTATS_MAX_RUNNING") or 1)
    running = [r for r in _runs() if r["state"] in ("running", "queued")]
    if len(running) >= max_running:
        raise ValueError(_t("err_max_running", n=len(running), max=max_running))

    rid = f"{datetime.now():%Y%m%d-%H%M%S}-{secrets.token_hex(2)}"
    run_dir = RUNS / rid
    argv, notes, bw_env = build_argv(form, cfg, run_dir, action)
    run_dir.mkdir(parents=True)
    if bw_env is not None:
        (run_dir / "bw-config.env").write_text(bw_env, encoding="utf-8")
    if "--geoip" in argv:
        _prepare_geoip(db)
        if not any(GEO.glob("*.mmdb")):   # bases pas encore téléchargées par BunkerWeb
            if form["mode"] == "errors" and form["group_by"] in ("country", "asn"):
                shutil.rmtree(run_dir, ignore_errors=True)
                raise ValueError(_t("err_geoip"))
            i = argv.index("--geoip")
            del argv[i:i + 3]             # --geoip --geoip-dir <dossier>
            notes.append(_t("note_no_geoip"))
    display = ["bw_http_errors.py"] + [a.replace(str(run_dir) + os.sep, "").replace(str(GEO), "geoip") for a in argv]
    _write_json(run_dir / "run.json", {
        "id": rid, "created": f"{datetime.now():%Y-%m-%d %H:%M:%S}", "user": _current_user(), "action": action,
        "label": _label(form, action), "form": form, "argv": argv, "command": shlex.join(display), "notes": notes,
    })
    _write_json(run_dir / "status.json", {"state": "queued", "queued": time.time()})

    runner = _prepare_bin()
    # double fork : le processus d'analyse est détaché du worker de l'UI (pas de zombie, survit au worker)
    spawn = ("import os,sys,subprocess;"
             "subprocess.Popen([sys.executable]+sys.argv[1:],start_new_session=True,close_fds=True,"
             "stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,"
             "stderr=open(os.path.join(sys.argv[2],'runner.log'),'w'))")
    subprocess.run([sys.executable, "-c", spawn, str(runner), str(run_dir)], cwd=str(run_dir), timeout=30, check=True)
    LOGGER.info(f"HTTP Stats : analyse {rid} lancée : {' '.join(display)}")
    _prune(int(cfg.get("HTTPSTATS_KEEP_REPORTS") or 30))
    return rid


def _tail(path: Path, lines: int = 80) -> str:
    try:
        return "\n".join(path.read_text(encoding="utf-8", errors="replace").splitlines()[-lines:])
    except OSError:
        return ""


def run_detail(rid: str) -> dict:
    run_dir = RUNS / rid
    meta = _read_json(run_dir / "run.json", {}) or {}
    st = _status(run_dir)
    started, ended = st.get("started") or st.get("queued"), st.get("ended")
    detail = {"id": rid, "label": meta.get("label", ""), "created": meta.get("created", ""),
              "user": meta.get("user", ""), "command": meta.get("command", ""), "notes": meta.get("notes", []),
              "action": meta.get("action", "run"), "state": st.get("state", "?"), "error": st.get("error"),
              "rc": st.get("rc"), "duration": round((ended or time.time()) - started) if started else None,
              "stderr": _tail(run_dir / "stderr.txt") or _tail(run_dir / "runner.log"),
              "files": {}, "report_html": None, "output": "", "output_truncated": False,
              "json": meta.get("form", {}).get("text_format") == "json"}
    for kind, (name, _mime, _ext) in DOWNLOADS.items():
        f = run_dir / name
        if f.is_file() and f.stat().st_size and (kind != "stderr" or detail["state"] != "running"):
            detail["files"][kind] = max(1, round(f.stat().st_size / 1024))
    if detail["state"] in ("done", "failed"):
        out = run_dir / "output.txt"
        if out.is_file():
            data = out.read_bytes()
            detail["output"] = data[:MAX_OUTPUT].decode("utf-8", errors="replace")
            detail["output_truncated"] = len(data) > MAX_OUTPUT
        rep = run_dir / "report.html"
        if detail["state"] == "done" and rep.is_file() and rep.stat().st_size <= MAX_INLINE:
            detail["report_html"] = rep.read_text(encoding="utf-8", errors="replace")
    return detail


# ----------------------------------------------------------------------------- points d'entrée UI
def pre_render(**kwargs):
    if not _is_admin():
        return {"restricted": True, "t": _texts(_lang())}
    try:
        db = kwargs["db"]
        args = kwargs.get("args") or {}
        cfg = db.get_config() or {}
        log_paths = (cfg.get("HTTPSTATS_LOG_PATH") or "/var/log/bunkerweb").split()

        pattern = cfg.get("HTTPSTATS_LOG_PATTERN") or DEFAULT_PATTERN
        form = dict(DEFAULTS, pattern=pattern)
        form.update(_read_json(LAST_FORM, {}) or {})
        src = args.get("from", "")
        if RUN_ID.match(src) and (RUNS / src / "run.json").is_file():
            form.update((_read_json(RUNS / src / "run.json", {}) or {}).get("form", {}))

        rid = args.get("run", "")
        current = run_detail(rid) if RUN_ID.match(rid) and (RUNS / rid).is_dir() else None
        runs = _runs()
        return {
            "form": form,
            "services": sorted(set(str(cfg.get("SERVER_NAME") or "").split())),
            "log_paths": [{"path": p, "exists": Path(p).exists(), "files": _count_files(Path(p), pattern)}
                          for p in log_paths],
            "pattern": pattern,
            "work_dir": str(WORK),
            "runs": runs,
            "running": sum(1 for r in runs if r["state"] in ("running", "queued")),
            "current": current,
            "t": _texts(_lang()),
            "error": (args.get("err") or "")[:500] or None,
        }
    except Exception as e:  # noqa: BLE001 - la page ne doit jamais casser l'UI
        LOGGER.exception("HTTP Stats : erreur de préparation de la page")
        return {"form": DEFAULTS, "services": [], "log_paths": [], "runs": [], "running": 0, "current": None,
                "error": _t("err_internal", v=e), "work_dir": str(WORK),
                "t": _texts(_lang())}


def _page_url(**params) -> str:
    from flask import request, url_for  # noqa: PLC0415
    try:
        base = url_for("plugins.custom_plugin_page", plugin=PLUGIN_ID)
    except Exception:  # noqa: BLE001
        base = request.path
    query = urlencode({k: v for k, v in params.items() if v})
    return base + (f"?{query}" if query else "")


def httpstats(**kwargs):
    """POST /plugins/httpstats : actions du formulaire (champ 'action')."""
    from flask import Response, g, redirect, request, send_file  # noqa: PLC0415

    form = request.form
    action = form.get("action", "")
    rid = form.get("run", "")
    try:
        if action in ("run", "services"):
            rid = start_run(kwargs["db"], form, action)
            return redirect(_page_url(run=rid), code=303)

        if not RUN_ID.match(rid) or not (RUNS / rid).is_dir():
            raise ValueError(_t("err_not_found"))
        run_dir = RUNS / rid

        if action == "download":
            kind = form.get("kind", "")
            if kind not in DOWNLOADS:
                raise ValueError(_t("err_kind"))
            name, mime, ext = DOWNLOADS[kind]
            if kind == "output" and (_read_json(run_dir / "run.json", {}) or {}).get("form", {}).get("text_format") == "json":
                mime, ext = "application/json", "json"
            if kind == "seuils" and _engine_lang() == "en":
                ext = "thresholds.csv"
            path = run_dir / name
            if not path.is_file():
                raise ValueError(_t("err_no_file"))
            return send_file(path, mimetype=mime, as_attachment=True, download_name=f"httpstats-{rid}.{ext}")

        if action == "view":
            path = run_dir / "report.html"
            if not path.is_file():
                raise ValueError(_t("err_no_html"))
            nonce = getattr(g, "script_nonce", "")
            html = path.read_text(encoding="utf-8", errors="replace").replace("<script>", f'<script nonce="{nonce}">')
            return Response(html, mimetype="text/html")

        if action == "cancel":
            st = _read_json(run_dir / "status.json", {}) or {}
            if st.get("state") == "running" and _alive(st.get("pid")):
                os.killpg(int(st["pid"]), signal.SIGTERM)
            if st.get("state") in ("running", "queued"):
                st.update(state="cancelled", ended=time.time())
                _write_json(run_dir / "status.json", st)
            return redirect(_page_url(run=rid), code=303)

        if action == "delete":
            st = _status(run_dir)
            if st.get("state") in ("running", "queued"):
                raise ValueError(_t("err_cancel_first"))
            shutil.rmtree(run_dir, ignore_errors=True)
            return redirect(_page_url(), code=303)

        raise ValueError(_t("err_action", v=action))
    except ValueError as e:
        return redirect(_page_url(err=str(e), run=rid if RUN_ID.match(rid or "") else ""), code=303)
    except Exception as e:  # noqa: BLE001
        LOGGER.exception("HTTP Stats : erreur pendant l'action")
        return redirect(_page_url(err=_t("err_internal", v=e)), code=303)
