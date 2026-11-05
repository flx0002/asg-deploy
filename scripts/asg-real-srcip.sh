#!/usr/bin/env bash
# asg-real-srcip.sh — 让数据面事件记录真实来源 IP（L3 DNAT 方案）
#
# 背景：32734(http)/31511(https) 原靠宿主机 socat 转发到 kind 节点。socat 终止
# TCP 后重建连接，叠加 kube-proxy externalTrafficPolicy=Cluster 的 SNAT，网关看到的
# 来源 IP 永远是 10.244.0.1。本脚本把两条数据面端口改为 netfilter DNAT 直送 kind
# 节点（默认 172.22.0.2），配合 Service 的 externalTrafficPolicy=Local，来源 IP
# 全程保留。
#
# 配套（一次性，不在本脚本内）：
#   helm upgrade higress ./helm/higress -n higress-system --reuse-values \
#     --set higress-core.gateway.service.externalTrafficPolicy=Local
#   （已固化到 values/values-prod.yaml）
#
# 用法：
#   asg-real-srcip.sh install    # 幂等；systemd 开机也执行这条
#   asg-real-srcip.sh uninstall  # 回滚：撤 DNAT（socat 不受影响）
# 部署：
#   install -m 0755 asg-real-srcip.sh /usr/local/sbin/
#   install -m 0644 asg-real-srcip.service /etc/systemd/system/
#   systemctl daemon-reload && systemctl enable --now asg-real-srcip
#
# 数据面 socat 保留运行（2026-11-04 用户确认）：
#   socat TCP-LISTEN:32734,fork,reuseaddr TCP:172.22.0.2:32734
#   socat TCP-LISTEN:31511,fork,reuseaddr TCP:172.22.0.2:31511
# 它们是集群内客户端（来源 172.22.0.0/16）的回退路径：kindnet 会把 pod 源地址
# MASQUERADE 成节点 IP，DNAT 后 src==dst 会被节点当火星源丢弃（发夹场景），
# 所以 DNAT 规则刻意排除 172.22.0.0/16 来源、让这类流量继续走 socat。
# 28080/30080 两条 console socat 不归本脚本管。
set -euo pipefail

NODE_IP="${ASG_NODE_IP:-172.22.0.2}"
PORTS="32734 31511"
NAT_CHAIN=ASG-REALSRC
FWD_CHAIN=ASG-REALSRC-FWD
SYSCTL_FILE=/etc/sysctl.d/99-asg-real-srcip.conf

die() { echo "asg-real-srcip: $*" >&2; exit 1; }

need_root() { [ "$(id -u)" = 0 ] || die "must run as root"; }

# 只挑 socat 进程的 PID，避免把同端口的其他监听误判为 socat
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
ensure_data_socat() {
    local port
    for port in $PORTS; do
        if [ -n "$(socat_pids_on_port "$port")" ]; then
            continue
        fi
        echo "starting fallback socat TCP-LISTEN:$port -> $NODE_IP:$port"
        nohup socat "TCP-LISTEN:$port,fork,reuseaddr" "TCP:$NODE_IP:$port" \
            >/dev/null 2>&1 &
        sleep 1
        if [ -z "$(socat_pids_on_port "$port")" ]; then
            echo "asg-real-srcip: WARNING: socat failed to start on :$port" >&2
        fi
    done
}

install() {
    # 1) 转发开关：运行时生效 + 持久化（sysctl.conf 里没有历史条目）
    echo 'net.ipv4.ip_forward = 1' > "$SYSCTL_FILE"
    sysctl -q -w net.ipv4.ip_forward=1

    # 2) DNAT：只吃目的地址是本机的包（--dst-type LOCAL），不影响过路转发；
    #    排除 172.22.0.0/16 来源（集群内发夹流量走 socat 回退，见头注释）。
    #    PREROUTING 覆盖外部访问，OUTPUT 覆盖宿主机本机访问。
    iptables -t nat -N "$NAT_CHAIN" 2>/dev/null || iptables -t nat -F "$NAT_CHAIN"
    local port
    for port in $PORTS; do
        iptables -t nat -A "$NAT_CHAIN" -p tcp ! -s 172.22.0.0/16 \
            -m addrtype --dst-type LOCAL \
            --dport "$port" -j DNAT --to-destination "$NODE_IP:$port"
    done
    iptables -t nat -C PREROUTING -j "$NAT_CHAIN" 2>/dev/null \
        || iptables -t nat -I PREROUTING 1 -j "$NAT_CHAIN"
    iptables -t nat -C OUTPUT -j "$NAT_CHAIN" 2>/dev/null \
        || iptables -t nat -I OUTPUT 1 -j "$NAT_CHAIN"

    # 3) FORWARD 显式放行（policy DROP；DNAT 后是转发包，DOCKER 链不会放）。
    #    回程由既有 -i br-xxx ! -o br-xxx ACCEPT / RELATED,ESTABLISHED 兜住。
    #    若 docker 重启后数据面不通，重跑 install 即可（幂等）。
    iptables -N "$FWD_CHAIN" 2>/dev/null || iptables -F "$FWD_CHAIN"
    for port in $PORTS; do
        iptables -A "$FWD_CHAIN" -p tcp -d "$NODE_IP" --dport "$port" -j ACCEPT
    done
    iptables -C FORWARD -j "$FWD_CHAIN" 2>/dev/null \
        || iptables -I FORWARD 1 -j "$FWD_CHAIN"

    # 4) 确保 socat 回退路径在跑（集群内客户端走它）
    ensure_data_socat
    echo "asg-real-srcip: install done"
}

uninstall() {
    # 只撤 DNAT；socat 回退路径不受影响
    # jump 可能被脚本外的操作重复插入，循环删到不存在为止。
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
    ensure_data_socat
    echo "asg-real-srcip: uninstall done (externalTrafficPolicy=Local 需另行 helm 回退)"
}

case "${1:-}" in
    install)   need_root; install ;;
    uninstall) need_root; uninstall ;;
    *) echo "usage: $0 install|uninstall" >&2; exit 2 ;;
esac
