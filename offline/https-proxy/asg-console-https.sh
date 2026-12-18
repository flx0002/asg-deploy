#!/bin/bash
# ASG Console HTTPS wrapper：读 /etc/asg/console-https.conf 的 PORT/BACKEND，
# 联动防火墙（清旧端口、放行新端口且位于 REJECT 之前）后 exec socat。
# 改端口：编辑配置的 PORT 后 systemctl restart asg-console-https 即可生效。
set -euo pipefail
CONF=/etc/asg/console-https.conf
STATE=/etc/asg/.https-port-last
CERT=/etc/ssl/asg/console.crt
KEY=/etc/ssl/asg/console.key

PORT=$(grep -E '^PORT=' "$CONF" | tail -1 | cut -d= -f2 | tr -d '[:space:]' || true)
BACKEND=$(grep -E '^BACKEND=' "$CONF" | tail -1 | cut -d= -f2 | tr -d '[:space:]' || true)
case "$PORT" in ''|*[!0-9]*) echo "PORT invalid: $PORT" >&2; exit 1;; esac
[ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] || { echo "PORT out of range: $PORT" >&2; exit 1; }
[ -n "$BACKEND" ] || { echo "BACKEND empty" >&2; exit 1; }
[ -f "$CERT" ] && [ -f "$KEY" ] || { echo "cert/key missing" >&2; exit 1; }

OLD=""
if [ -f "$STATE" ]; then OLD=$(cat "$STATE" 2>/dev/null || true); fi

# 清掉新旧端口的 ACCEPT（保证位置正确、无残留），再统一插到 REJECT 之前
for p in "$PORT" "$OLD"; do
  [ -n "$p" ] || continue
  while iptables -C INPUT -p tcp --dport "$p" -j ACCEPT 2>/dev/null; do
    iptables -D INPUT -p tcp --dport "$p" -j ACCEPT >/dev/null 2>&1 || break
  done
done
POS=$(iptables -S INPUT | grep -n "REJECT --reject-with icmp-host-prohibited" | head -1 | cut -d: -f1 || true)
if [ -n "$POS" ]; then
  iptables -I INPUT "$((POS-1))" -p tcp --dport "$PORT" -j ACCEPT >/dev/null
else
  iptables -I INPUT 1 -p tcp --dport "$PORT" -j ACCEPT >/dev/null
fi

printf '%s' "$PORT" > "$STATE"
echo "asg-console-https: LISTEN $PORT -> $BACKEND (firewall ensured)"
exec /usr/bin/socat "OPENSSL-LISTEN:${PORT},fork,reuseaddr,cert=${CERT},key=${KEY},verify=0" "TCP:${BACKEND}"
