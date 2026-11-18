#!/usr/bin/env bash
# asg-console-srcip.sh — 让控制台（higress-console）审计记录真实来源 IP（L3 DNAT 方案）
#
# 背景：28080 原靠宿主机 socat 转发到 kind 节点 30080。socat 终止 TCP 后重建连接，
# 叠加 kube-proxy externalTrafficPolicy=Cluster 的 SNAT，console 看到的来源 IP 永远是
# 10.244.0.1。本脚本把 28080 改为 netfilter DNAT 直送 kind 节点（默认 172.22.0.2:30080），
# 配合 Service 的 externalTrafficPolicy=Local，来源 IP 全程保留（remoteAddr 即真实客户端）。
#
# 配套（一次性，不在本脚本内）：
#   helm/console values.yaml: service.externalTrafficPolicy: Local
#
# 用法：
#   asg-console-srcip.sh install    # 幂等；systemd 开机也执行这条
#   asg-console-srcip.sh uninstall  # 回滚：撤 DNAT（socat 不受影响）
# 部署：
#   install -m 0755 asg-console-srcip.sh /usr/local/sbin/
#   install -m 0644 asg-console-srcip.service /etc/systemd/system/
#   systemctl daemon-reload && systemctl enable --now asg-console-srcip
#
# console socat 保留运行（集群内回退路径）：
#   socat TCP-LISTEN:28080,fork,reuseaddr TCP:172.22.0.2:30080
# kindnet 会把 pod 源地址 MASQUERADE 成节点 IP，DNAT 后 src==dst 会被节点当火星源丢弃
# （发夹场景），所以 DNAT 规则刻意排除 172.22.0.0/16 来源、让这类流量继续走 socat。
set -euo pipefail

NODE_IP="${ASG_NODE_IP:-172.22.0.2}"
LISTEN_PORT=28080
TARGET_PORT=30080
NAT_CHAIN=ASG-CONSOLE-SRC
FWD_CHAIN=ASG-CONSOLE-SRC-FWD
SYSCTL_FILE=/etc/sysctl.d/99-asg-console-srcip.conf

die() { echo "asg-console-srcip: $*" >&2; exit 1; }
need_root() { [ "$(id -u)" = 0 ] || die "must run as root"; }

socat_pids_on_port() {
    local port=$1 pid
    for pid in $(ss -ltnp "sport = :$port" 2>/dev/null \
            | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u || true); do
        if tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | grep -q 'socat'; then
            echo "$pid"
        fi
    done
    return 0
}

# socat 是集群内来源的回退路径，install/uninstall 都只确保它在跑、不停它
ensure_console_socat() {
    if [ -n "$(socat_pids_on_port "$LISTEN_PORT")" ]; then
        return 0
    fi
    echo "starting fallback socat TCP-LISTEN:$LISTEN_PORT -> $NODE_IP:$TARGET_PORT"
    nohup socat "TCP-LISTEN:$LISTEN_PORT,fork,reuseaddr" "TCP:$NODE_IP:$TARGET_PORT" \
        >/dev/null 2>&1 &
    sleep 1
    if [ -z "$(socat_pids_on_port "$LISTEN_PORT")" ]; then
        echo "asg-console-srcip: WARNING: socat failed to start on :$LISTEN_PORT" >&2
    fi
}

install() {
    echo 'net.ipv4.ip_forward = 1' > "$SYSCTL_FILE"
    sysctl -q -w net.ipv4.ip_forward=1

    # DNAT：只吃目的地址是本机的包（--dst-type LOCAL），不影响过路转发；
    # 排除 172.22.0.0/16 来源（集群内发夹流量走 socat 回退）。
    iptables -t nat -N "$NAT_CHAIN" 2>/dev/null || iptables -t nat -F "$NAT_CHAIN"
    iptables -t nat -A "$NAT_CHAIN" -p tcp ! -s 172.22.0.0/16 \
        -m addrtype --dst-type LOCAL \
        --dport "$LISTEN_PORT" -j DNAT --to-destination "$NODE_IP:$TARGET_PORT"
    iptables -t nat -C PREROUTING -j "$NAT_CHAIN" 2>/dev/null \
        || iptables -t nat -I PREROUTING 1 -j "$NAT_CHAIN"
    iptables -t nat -C OUTPUT -j "$NAT_CHAIN" 2>/dev/null \
        || iptables -t nat -I OUTPUT 1 -j "$NAT_CHAIN"

    iptables -N "$FWD_CHAIN" 2>/dev/null || iptables -F "$FWD_CHAIN"
    iptables -A "$FWD_CHAIN" -p tcp -d "$NODE_IP" --dport "$TARGET_PORT" -j ACCEPT
    iptables -C FORWARD -j "$FWD_CHAIN" 2>/dev/null \
        || iptables -I FORWARD 1 -j "$FWD_CHAIN"

    ensure_console_socat
    echo "asg-console-srcip: install done"
}

uninstall() {
    while iptables -t nat -C PREROUTING -j "$NAT_CHAIN" 2>/dev/null; do
        iptables -t nat -D PREROUTING -j "$NAT_CHAIN"
    done
    while iptables -t nat -C OUTPUT -j "$NAT_CHAIN" 2>/dev/null; do
        iptables -t nat -D OUTPUT -j "$NAT_CHAIN"
    done
    while iptables -C FORWARD -j "$FWD_CHAIN" 2>/dev/null; do
        iptables -D FORWARD -j "$FWD_CHAIN"
    done
    iptables -t nat -F "$NAT_CHAIN" 2>/dev/null || true
    iptables -t nat -X "$NAT_CHAIN" 2>/dev/null || true
    iptables -F "$FWD_CHAIN" 2>/dev/null || true
    iptables -X "$FWD_CHAIN" 2>/dev/null || true
    rm -f "$SYSCTL_FILE"
    ensure_console_socat
    echo "asg-console-srcip: uninstall done (externalTrafficPolicy=Local 需另行 helm 回退)"
}

case "${1:-}" in
    install)   need_root; install ;;
    uninstall) need_root; uninstall ;;
    *) echo "usage: $0 install|uninstall" >&2; exit 2 ;;
esac
