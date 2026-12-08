#!/bin/bash
# slowpoke 下游包装器（A 线自验用）：第一次被拉起时睡 4 秒再起 stub，
# 让网关的 initialize（2 秒超时）先失败一次；重试拉起时 marker 已在，
# 立即起 stub，验证“启动发现重试能把慢下游救回来”。
# marker 路径固定在 /tmp，验证脚本每次跑前先清掉。
MARKER="/tmp/retry-verify-slowpoke.marker"
STUB="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/target/release/stub-downstream"
if [ ! -f "$MARKER" ]; then
  touch "$MARKER"
  sleep 4
fi
exec "$STUB" "$@"
