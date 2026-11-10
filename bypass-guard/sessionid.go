package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// 会话定义（2026-11-09 用户拍板）：5 元组完全相同 = 一个会话。
// 5 元组 = L4 协议 | 源 IP | 源端口 | 目的 IP | 目的端口。
// 确定性 hash、无状态：采集器重启或多实例都得到同一个 session_id；
// 同一连接内的所有包自然折叠成一条会话，不同连接互不合并。
//
// parse.go 只解析请求方向（DNS query / TLS ClientHello / HTTP 请求），响应包返回 nil，
// 因此 5 元组天然是客户端到服务器方向，无需方向归一化。
// 业务 session（x-agent-session-id）不再参与会话 ID：它会把同一业务会话下的
// 多个 5 元组重新合并，与「不同连接不合并」冲突。

// sessionIdleTimeout 仅 legacy 模式（源 IP × 主域 × 30min 空闲访问会话）使用。
const sessionIdleTimeout = 30 * time.Minute

type sessionState struct {
	id       string
	lastSeen time.Time
}

// SessionResolver 给旁路事件生成会话标识。
// 默认 five_tuple；mode="domain" 时回退到阶段 1 的访问会话逻辑。
type SessionResolver struct {
	legacy  bool
	mu      sync.Mutex
	active  map[string]*sessionState
	lookups uint64
}

func NewSessionResolver(mode string) *SessionResolver {
	return &SessionResolver{
		legacy: mode == "domain",
		active: make(map[string]*sessionState),
	}
}

// Resolve 返回该事件所属会话 ID。
func (r *SessionResolver) Resolve(ev *ParsedEvent) string {
	if !r.legacy {
		return fiveTupleID(ev)
	}
	return r.legacyResolve(ev)
}

// fiveTupleID 以 5 元组做 SHA-256、取前 8 字节；b5: 前缀与旧 bp: 区分，便于核对口径。
func fiveTupleID(ev *ParsedEvent) string {
	key := strings.Join([]string{
		l4Protocol(ev.Protocol),
		ipKey(ev.SrcIP),
		strconv.Itoa(int(ev.SrcPort)),
		ipKey(ev.DstIP),
		strconv.Itoa(int(ev.DstPort)),
	}, "|")
	sum := sha256.Sum256([]byte(key))
	return "b5:" + hex.EncodeToString(sum[:8])
}

// l4Protocol 从应用协议还原传输层协议：parseUDP 只产生 dns，parseTCP 只产生 http/https。
func l4Protocol(appProto string) string {
	if appProto == "dns" {
		return "udp"
	}
	return "tcp"
}

func ipKey(ip net.IP) string {
	if ip == nil {
		return ""
	}
	return ip.String()
}

// legacyResolve 阶段 1 的访问会话逻辑，仅供 session_mode=domain 回退使用。
func (r *SessionResolver) legacyResolve(ev *ParsedEvent) string {
	if hint := sanitizeSessionID(ev.SessionHint); hint != "" {
		return hint
	}
	key := ev.SrcIP.String() + "|" + registeredDomain(ev.Domain)
	now := time.Now()

	r.mu.Lock()
	defer r.mu.Unlock()

	r.lookups++
	if r.lookups%1024 == 0 {
		for k, st := range r.active {
			if now.Sub(st.lastSeen) > sessionIdleTimeout {
				delete(r.active, k)
			}
		}
	}

	if st, ok := r.active[key]; ok && now.Sub(st.lastSeen) <= sessionIdleTimeout {
		st.lastSeen = now
		return st.id
	}
	sum := sha256.Sum256([]byte(key))
	id := fmt.Sprintf("bp:%s:%d", hex.EncodeToString(sum[:8]), now.UnixNano())
	r.active[key] = &sessionState{id: id, lastSeen: now}
	return id
}

// sanitizeSessionID 清洗外部传入的业务会话 ID，限制长度与字符集。
func sanitizeSessionID(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 128 {
		s = s[:128]
	}
	return strings.Map(func(c rune) rune {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '-' || c == '_' || c == '.' {
			return c
		}
		return -1
	}, s)
}

// registeredDomain 取主域（最后两级），仅供 legacy 回退模式使用。
func registeredDomain(d string) string {
	parts := strings.Split(d, ".")
	if len(parts) <= 2 {
		return d
	}
	return strings.Join(parts[len(parts)-2:], ".")
}
