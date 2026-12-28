#!/bin/sh
set -e
if [ -f /app/data/bin/mihomo ]; then
  chmod +x /app/data/bin/mihomo || true
fi
mkdir -p /app/data/pydeps /app/data/exports /app/data/mihomo /app/data/bin
if ! python -c "import yaml" >/dev/null 2>&1; then
  pip install --no-cache-dir -i https://pypi.tuna.tsinghua.edu.cn/simple -t /app/data/pydeps pyyaml \
    || pip install --no-cache-dir -t /app/data/pydeps pyyaml
fi
if [ ! -x /usr/local/bin/mihomo ] && [ ! -x /app/data/bin/mihomo ] && [ "${RPP_AUTO_DOWNLOAD_MIHOMO:-1}" != "0" ]; then
  python -c "from pathlib import Path; from proxy_pool.mihomo_bridge import ensure_mihomo_binary; p, e = ensure_mihomo_binary(Path('/app')); print('mihomo:', p or e)" || true
fi
cd /app
exec python /app/main.py --no-browser --host 0.0.0.0 --port 8765
