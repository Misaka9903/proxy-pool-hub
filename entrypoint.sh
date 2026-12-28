#!/bin/sh
set -e
if [ -f /app/data/bin/mihomo ]; then
  chmod +x /app/data/bin/mihomo || true
fi
mkdir -p /app/data/pydeps /app/data/exports /app/data/mihomo
if ! python -c "import yaml" >/dev/null 2>&1; then
  pip install --no-cache-dir -i https://pypi.tuna.tsinghua.edu.cn/simple -t /app/data/pydeps pyyaml \
    || pip install --no-cache-dir -t /app/data/pydeps pyyaml
fi
cd /app
exec python /app/main.py --no-browser --host 0.0.0.0 --port 8765
