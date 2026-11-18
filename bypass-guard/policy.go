package main

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

// PolicyManager Console 策略联动轮询：
// - detect-mode：运行模式（monitoring/enforcement）
// - dns-policy：域名授权策略 + 影子AI总开关（提取 blocked 域名清单）
// - capture-config：旁路采集口/回注口配置（变更时热重载抓包）
// Console 不可达时保持本地兜底配置，不中断采集。
//
// featureEnabled 记住「上一次成功读到的总开关」。初值来自 Config 的 fail-closed 状态：
// 进程重启时即便 Console 不可达也不会先抓包再等策略；拉取失败时保持上次已知值，
// 关闭是持续不变式，一次网络抖动就把采集恢复回来，等于总开关失效。
type PolicyManager struct {
	cfg            *Config
	engine         *Engine
	captureMgr     *CaptureManager
	client         *http.Client
	done           chan struct{}
	featureEnabled bool
	policyRead     bool // 是否成功读到过一次总开关；用于区分「启动首轮」与「运行中翻转」
}

func NewPolicyManager(cfg *Config, engine *Engine, captureMgr *CaptureManager) *PolicyManager {
	return &PolicyManager{
		cfg:            cfg,
		engine:         engine,
		captureMgr:     captureMgr,
		client:         &http.Client{Timeout: 5 * time.Second},
		done:           make(chan struct{}),
		featureEnabled: cfg.FeatureEnabled(),
	}
}

// Run 轮询循环
func (p *PolicyManager) Run() {
	interval := time.Duration(p.cfg.PolicyPollSeconds) * time.Second
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	p.sync()
	for {
		select {
		case <-p.done:
			return
		case <-ticker.C:
			p.sync()
		}
	}
}

func (p *PolicyManager) Close() {
	close(p.done)
}

// sync 拉取一次策略
func (p *PolicyManager) sync() {
	// 1. 运行模式
	if mode, ok := p.fetchMode(); ok {
		p.engine.setMode(mode)
	}
	// 2. 域名策略（阻断清单 + 授权清单 + AI 分类库 + 总开关）
	if blocked, authorized, cats, enabled, ok := p.fetchPolicy(); ok {
		p.cfg.SetBlacklist(blocked)
		p.cfg.SetAuthorized(authorized)
		if len(cats) > 0 {
			SetDynamicCategories(cats)
			log.Printf("[policy] 策略更新: blocked=%d authorized=%d categories=%d（与网关同源）",
				len(blocked), len(authorized), len(cats))
		} else {
			log.Printf("[policy] 策略更新: blocked=%d authorized=%d categories=未下发（保留现有，当前=%d）",
				len(blocked), len(authorized), DynamicCategoryCount())
		}
		// Console 读取插件状态异常时会按「开启」降级返回。一次网络抖动就可能把
		// 已关闭的开关翻回开启、让旁路多抓一轮包，所以运行中的关→开翻转要留下痕迹。
		// 启动后第一轮由关变开是正常的，不算异常。
		if p.policyRead && !p.featureEnabled && enabled {
			log.Printf("[WARN][policy] 影子AI总开关由关变开：若非人工开启，请检查 Console 读取插件状态是否异常后按「开启」降级")
		}
		p.policyRead = true
		p.featureEnabled = enabled
	}
	// 3. 总开关直接门控采集口，关闭时旁路不采集；每轮都收敛，已存在的不一致也会被修正。
	//    不改写 override/本地 yaml，恢复采集不依赖 capture/config 这一轮是否成功。
	if p.cfg.SetFeatureEnabled(p.featureEnabled) {
		log.Printf("[policy] 影子AI总开关=%v，旁路采集随之切换（采集口配置保留）", p.featureEnabled)
	}
	// 4. 采集配置（采集口/回注口；Console 未配置时保持本地 yaml）
	if ifaces, controls, configured, ok := p.fetchCaptureConfig(); ok {
		if p.cfg.SetCaptureOverride(ifaces, controls, configured) {
			log.Printf("[policy] 采集配置变更: configured=%v ifaces=%v", configured, ifaces)
		}
	}
	// 5. 所有配置写完后统一收敛一次，而不是在 3、4 各重载一次：
	//    - 启动时第 3 步若用还没拉到的 override，会先按 yaml 的旧口抓一小会儿再切到 Console 下发的口；
	//    - 上一轮 OpenCapture 全部失败留下 0 句柄时，下一轮按 NeedsReload 自动重试，不会静默停采。
	if p.captureMgr.NeedsReload() {
		p.captureMgr.Reload()
	}
}

// fetchMode 拉取 detect-mode（兼容 JSON 与裸字符串两种返回）
func (p *PolicyManager) fetchMode() (string, bool) {
	url := p.cfg.ConsoleBase + "/v1/ai-shadow/detect-mode"
	resp, err := p.client.Get(url)
	if err != nil {
		log.Printf("[policy] detect-mode 拉取失败: %v", err)
		return "", false
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", false
	}
	// 结构 1：{"mode":"enforcement"}
	var r struct {
		Mode string `json:"mode"`
	}
	if err := json.Unmarshal(data, &r); err == nil && r.Mode != "" {
		return r.Mode, true
	}
	// 结构 2：裸字符串（Console 当前实现）
	mode := strings.TrimSpace(string(data))
	if mode != "" {
		return mode, true
	}
	return "", false
}

// fetchPolicy 拉取域名策略：返回 (blocked 清单, authorized 清单, AI 分类库, 总开关, 是否成功)
// 兼容三种返回结构：{data:{enabled, authorizedDomains, categories}} / {data:[{domain,authorized}]} / 直接数组。
// enabled 缺省（旧版 Console 或数组结构）按开启处理，保持原有行为；只有明确下发 false 才停采集。
func (p *PolicyManager) fetchPolicy() (blocked, authorized []string, cats []CategoryRule, enabled, ok bool) {
	enabled = true
	url := p.cfg.ConsoleBase + "/v1/ai-shadow/dns-policy"
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, nil, nil, enabled, false
	}
	req.Header.Set("X-Collector-Token", p.cfg.CollectorToken)
	resp, err := p.client.Do(req)
	if err != nil {
		log.Printf("[policy] dns-policy 拉取失败: %v", err)
		return nil, nil, nil, enabled, false
	}
	defer resp.Body.Close()
	// 非 200 的响应体可能是 {"data":{}} 之类的包装体：不检查状态码就会把它当成
	// 「策略读取成功、总开关缺省按开启」，把本该保持关闭的旁路重新打开。
	if resp.StatusCode != http.StatusOK {
		log.Printf("[policy] dns-policy 返回 %d，保持上次总开关状态", resp.StatusCode)
		return nil, nil, nil, enabled, false
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, nil, nil, enabled, false
	}
	// 结构 1：{data: {mode, enabled, authorizedDomains, categories}}（Console 当前实现，categories 可选）
	var r1 struct {
		Data *struct {
			Enabled           *bool          `json:"enabled"`
			AuthorizedDomains []string       `json:"authorizedDomains"`
			Categories        []CategoryRule `json:"categories"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &r1); err == nil && r1.Data != nil {
		if r1.Data.Enabled != nil {
			enabled = *r1.Data.Enabled
		}
		return nil, r1.Data.AuthorizedDomains, r1.Data.Categories, enabled, true
	}
	// 结构 2：{data: [{domain, authorized}]}
	var r2 struct {
		Data []policyEntry `json:"data"`
	}
	if err := json.Unmarshal(data, &r2); err == nil && len(r2.Data) > 0 {
		b, a := splitAuthorized(r2.Data)
		return b, a, nil, enabled, true
	}
	// 结构 3：直接数组
	var arr []policyEntry
	if err := json.Unmarshal(data, &arr); err == nil && len(arr) > 0 {
		b, a := splitAuthorized(arr)
		return b, a, nil, enabled, true
	}
	return nil, nil, nil, enabled, false
}

// fetchCaptureConfig 拉取旁路采集配置。
// interfaces 为 null/缺失 = Console 未配置（沿用本地 yaml，configured=false）；
// 显式空数组 = 停止采集（configured=true）。
func (p *PolicyManager) fetchCaptureConfig() (ifaces []string, controls map[string]string, configured, ok bool) {
	url := p.cfg.ConsoleBase + "/v1/ai-shadow/capture/config"
	resp, err := p.client.Get(url)
	if err != nil {
		log.Printf("[policy] capture-config 拉取失败: %v", err)
		return nil, nil, false, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		log.Printf("[policy] capture-config 返回 %d", resp.StatusCode)
		return nil, nil, false, false
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, nil, false, false
	}
	// Console 统一包装 {success,data:{interfaces,controlInterfaces}}；
	// interfaces 用指针区分 null（未配置）与 []（显式关闭）。
	var r struct {
		Data *struct {
			Interfaces        *[]string         `json:"interfaces"`
			ControlInterfaces map[string]string `json:"controlInterfaces"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &r); err != nil || r.Data == nil {
		log.Printf("[policy] capture-config 解析失败: %v", err)
		return nil, nil, false, false
	}
	if r.Data.Interfaces == nil {
		return nil, nil, false, true
	}
	return *r.Data.Interfaces, r.Data.ControlInterfaces, true, true
}

type policyEntry struct {
	Domain     string `json:"domain"`
	Authorized bool   `json:"authorized"`
}

// splitAuthorized 按授权标记拆分清单
func splitAuthorized(list []policyEntry) (blocked, authorized []string) {
	for _, e := range list {
		if e.Authorized {
			authorized = append(authorized, e.Domain)
		} else {
			blocked = append(blocked, e.Domain)
		}
	}
	return
}
