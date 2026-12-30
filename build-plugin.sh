#!/usr/bin/env bash
# Recopie le moteur dans le plugin et produit httpstats.zip (installation manuelle ou EXTERNAL_PLUGIN_URLS)
set -euo pipefail
cd "$(dirname "$0")"
cp bw_http_errors.py httpstats/ui/httpstats_engine.py
cp httpstats/README.md httpstats/README.fr.md .   # affichés à l'accueil du dépôt
chmod +x httpstats/ui/httpstats_runner.py
find httpstats -name __pycache__ -type d -prune -exec rm -rf {} +
rm -f httpstats.zip
python3 - <<'PY'
import zipfile, os
with zipfile.ZipFile("httpstats.zip", "w", zipfile.ZIP_DEFLATED) as z:
    for root, _, files in os.walk("httpstats"):
        for f in sorted(files):
            p = os.path.join(root, f); z.write(p, p)
PY
python3 -m py_compile httpstats/ui/*.py
find httpstats -name __pycache__ -type d -prune -exec rm -rf {} +
echo "OK : $(pwd)/httpstats.zip"
