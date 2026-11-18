package main

import (
	"os"
	"sync"

	"gopkg.in/yaml.v3"
)

// Config 旁路采集与阻断引擎配置
type Config struct {
	Interface          string            `yaml:"interface"`          // 单口（兼容旧配置）
	Interfaces         []string          `yaml:"interfaces"`         // 多口采集；优先于 interface
	ControlInterface   string            `yaml:"control_interface"`  // 单口回注（兼容旧配置）；空 = 同口收发
	ControlInterfaces  map[string]string `yaml:"control_interfaces"` // 每口回注映射：值 "" = 不注入，缺省 = 同口
	SnapLen            int               `yaml:"snap_len"`
	Promisc            bool              `yaml:"promisc"`
	Protocols          Protocols         `yaml:"protocols"`
	PortPolicy         string            `yaml:"port_policy"`
	FixedPorts         []uint16          `yaml:"fixed_ports"`
	Mode               string            `yaml:"mode"`
	ConsoleBase        string            `yaml:"console_base"`
	CollectorToken     string            `yaml:"collector_token"`
	PolicyPollSeconds  int               `yaml:"policy_poll_seconds"`
	MetricsPort        int               `yaml:"metrics_port"`
	DomainBlacklist    []string          `yaml:"domain_blacklist"`
	DNSPoison          string            `yaml:"dns_poison"`
	ReportDedupSeconds int               `yaml:"report_dedup_seconds"` // 入库去重窗口(秒)，默认 0=关闭(流水全量)；>0 仅作应急限流
	SessionMode        string            `yaml:"session_mode"`         // 会话口径：空/five_tuple=5元组；domain=回退阶段1访问会话
	ExcludeSrcIPs      []string          `yaml:"exclude_src_ips"`      // 额外排除的源 IP（采集器自身 IP 已自动纳入）
	// 运行时状态（由策略轮询更新，非配置）
	mu               sync.RWMutex
	blacklistMap     map[string]bool
	authorizedMap    map[string]bool   // Console 授权放行清单（dns-policy authorizedDomains）
	policyActive     bool              // Console 策略是否已联动（authorized 清单生效）
	overrideIfaces   []string          // Console 下发的采集口（overrideSet 时生效）
	overrideControls map[string]string // Console 下发的回注映射
	overrideSet      bool              // Console 是否已下发采集配置（区分「未配置」与「显式空」）
	// 零值即「关闭」（fail-closed）：策略轮询读到明确开启后才会开始采集。
	// 进程重启、Console 不可达、或任何绕过 LoadConfig 构造的场合都不会先抓包再等策略。
	featureEnabled bool
}

type Protocols struct {
	DNS   bool `yaml:"dns"`
	HTTP  bool `yaml:"http"`
	HTTPS bool `yaml:"https"`
}

// LoadConfig 加载 yaml 配置并填充默认值
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := &Config{}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, err
	}
	if cfg.Interface == "" {
		cfg.Interface = "enp3s0"
	}
	if cfg.SnapLen == 0 {
		cfg.SnapLen = 65535
	}
	if cfg.PolicyPollSeconds == 0 {
		cfg.PolicyPollSeconds = 30
	}
	if cfg.MetricsPort == 0 {
		cfg.MetricsPort = 9102
	}
	// 去重默认关闭：告警按会话折叠由 Console 负责，数据面只打 session_id、流水必须全量，
	// 否则折叠后的 hit_count 会失真。仅显式配置 report_dedup_seconds > 0 时作为应急限流阀。
	if cfg.Mode != "enforcement" {
		cfg.Mode = "monitoring"
	}
	if cfg.DNSPoison != "blackhole" {
		cfg.DNSPoison = "nxdomain"
	}
	cfg.blacklistMap = make(map[string]bool)
	for _, d := range cfg.DomainBlacklist {
		cfg.blacklistMap[d] = true
	}
	cfg.authorizedMap = make(map[string]bool)
	return cfg, nil
}

// SetFeatureEnabled 由策略轮询更新总开关，返回是否变化，供采集器决定是否热重载。
// 只在 CaptureIfaces 上做门控，不改写 Console 下发的采集口与本地 yaml，
// 所以重新开启时无需等 capture/config 拉取成功就能恢复原采集口。
func (c *Config) SetFeatureEnabled(v bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	changed := c.featureEnabled != v
	c.featureEnabled = v
	return changed
}

// FeatureEnabled 供 PolicyManager 取初值，保持与 Config 同一份状态。
func (c *Config) FeatureEnabled() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.featureEnabled
}

// IsBlocked 判断域名是否应阻断：本地黑名单（精确+子域）∪ Console 策略（AI 域名非授权）
// aiMatched：分类库（动态/兜底）命中标志，unknown 域名不参与非授权阻断判定
func (c *Config) IsBlocked(domain, category string, aiMatched bool) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	domain = normalizeDomain(domain)
	// 1. 本地兜底黑名单（精确 + 子域）
	if c.blacklistMap[domain] || subdomainIn(domain, c.blacklistMap) {
		return true
	}
	// 2. Console 策略已联动：授权清单优先放行，AI 分类命中且非授权即阻断
	if c.policyActive {
		if c.authorizedMap[domain] || subdomainIn(domain, c.authorizedMap) {
			return false
		}
		if aiMatched {
			return true
		}
	}
	return false
}

// subdomainIn 子域兜底匹配：xxx.chat.openai.com 命中 chat.openai.com
func subdomainIn(domain string, m map[string]bool) bool {
	for i := 0; i < len(domain); i++ {
		if domain[i] == '.' {
			if m[domain[i+1:]] {
				return true
			}
		}
	}
	return false
}

// SetBlacklist 由策略轮询更新阻断清单（合并兜底）
func (c *Config) SetBlacklist(domains []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	m := make(map[string]bool)
	for _, d := range c.DomainBlacklist {
		m[d] = true
	}
	for _, d := range domains {
		m[d] = true
	}
	c.blacklistMap = m
}

// SetAuthorized 由策略轮询更新授权放行清单（dns-policy authorizedDomains）
func (c *Config) SetAuthorized(domains []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	m := make(map[string]bool)
	for _, d := range domains {
		if d = normalizeDomain(d); d != "" {
			m[d] = true
		}
	}
	c.authorizedMap = m
	c.policyActive = true
}

// IsProtocolEnabled 协议开关
func (c *Config) IsProtocolEnabled(p string) bool {
	switch p {
	case "dns":
		return c.Protocols.DNS
	case "http":
		return c.Protocols.HTTP
	case "https":
		return c.Protocols.HTTPS
	}
	return false
}

// CaptureIfaces 当前生效的采集口：Console 下发优先，否则用 yaml 的 interfaces/interface。
// 总开关关闭时返回空（不采集），但不抹掉已保存的采集口配置。
func (c *Config) CaptureIfaces() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.featureEnabled {
		return nil
	}
	if c.overrideSet {
		return append([]string(nil), c.overrideIfaces...)
	}
	if len(c.Interfaces) > 0 {
		return append([]string(nil), c.Interfaces...)
	}
	return []string{c.Interface}
}

// ControlFor 采集口对应的回注口。返回 "" 表示不注入；映射缺省 = 同口。
// 兼容旧字段语义：单口模式下 control_interface 为空 = 同口收发。
func (c *Config) ControlFor(capture string) string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.overrideSet {
		if v, ok := c.overrideControls[capture]; ok {
			return v
		}
		return capture
	}
	if v, ok := c.ControlInterfaces[capture]; ok {
		return v
	}
	if len(c.Interfaces) <= 1 {
		if c.ControlInterface == "" {
			return capture
		}
		return c.ControlInterface
	}
	return capture
}

// SetCaptureOverride 由策略轮询更新采集配置。configured=false 表示 Console 未配置
// （保持本地 yaml），true 表示 Console 显式配置（含空列表 = 停止采集）。
// 返回是否有变化（供热重载判重）。
func (c *Config) SetCaptureOverride(ifaces []string, controls map[string]string, configured bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	changed := c.overrideSet != configured || !stringSliceSetEqual(c.overrideIfaces, ifaces) ||
		!stringMapEqual(c.overrideControls, controls)
	c.overrideIfaces = append([]string(nil), ifaces...)
	c.overrideControls = make(map[string]string, len(controls))
	for k, v := range controls {
		c.overrideControls[k] = v
	}
	c.overrideSet = configured
	return changed
}

// stringSliceSetEqual 无序比较（采集口集合与顺序无关）
func stringSliceSetEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	m := make(map[string]int, len(a))
	for _, s := range a {
		m[s]++
	}
	for _, s := range b {
		m[s]--
		if m[s] < 0 {
			return false
		}
	}
	return true
}

func stringMapEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if bv, ok := b[k]; !ok || bv != v {
			return false
		}
	}
	return true
}
