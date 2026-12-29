#!/usr/bin/env python3
"""Exécute une analyse HTTP Stats en arrière-plan (lancé par actions.py, processus détaché).

Usage : httpstats_runner.py DOSSIER_DU_RAPPORT
Lit run.json (argv du moteur), écrit output.txt (sortie texte), stderr.txt (messages)
et status.json (état : running -> done / failed).
"""

import json
import os
import sys
import time
import traceback
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path


def write_status(run_dir: Path, **values) -> None:
    path = run_dir / "status.json"
    try:
        status = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        status = {}
    status.update(values)
    tmp = run_dir / "status.json.tmp"
    tmp.write_text(json.dumps(status), encoding="utf-8")
    os.replace(tmp, path)


def main() -> int:
    run_dir = Path(sys.argv[1]).resolve()
    params = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    write_status(run_dir, state="running", pid=os.getpid(), started=time.time())
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    sys.argv = ["bw_http_errors.py"]  # utilisé dans certains messages d'erreur du moteur
    rc = 0
    with open(run_dir / "output.txt", "w", encoding="utf-8") as out, \
            open(run_dir / "stderr.txt", "w", encoding="utf-8", buffering=1) as err, \
            redirect_stdout(out), redirect_stderr(err):
        try:
            import httpstats_engine as engine  # noqa: PLC0415
            engine.main(params["argv"])
        except SystemExit as e:
            rc = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
        except BaseException:  # noqa: BLE001
            traceback.print_exc()
            rc = 1
    write_status(run_dir, state="done" if rc == 0 else "failed", rc=rc, ended=time.time())
    return rc


if __name__ == "__main__":
    sys.exit(main())
