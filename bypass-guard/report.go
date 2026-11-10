package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Reporter Console 事件上报（批量窗口） + Prometheus 指标
type Reporter struct {
	cfg     *Config
	client  *http.Client
	queue   chan EventBody
	done    chan struct{}
	dedupMu sync.Mutex
	dedup   map[string]time.Time
}

// EventBody 与 Console DetectEventReportRequest.DetectEvent 对齐
// 上报体: {"events": [DetectEvent, ...]}，POST /v1/ai-shadow/detect-events
type EventBody struct {
	DetectType string `json:"detectType"`
	Domain     string `json:"domain"`
	Category   string `json:"category"`
	RiskLevel  string `json:"riskLevel"`
	Status     string `json:"status"`
	Source     string `json:"source"`
	SrcIP      string `json:"srcIp"`
	SessionID  string `json:"sessionId,omitempty"`
	Detail     string `json:"detail"`
	Reason     string `json:"reason,omitempty"`
	EventTime  int64  `json:"eventTime"`
}

type eventBatch struct {
	Events []EventBody `json:"events"`
}

const reportQueueSize = 4096

func NewReporter(cfg *Config) *Reporter {
	r := &Reporter{
		cfg:    cfg,
		client: &http.Client{Timeout: 8 * time.Second},
		queue:  make(chan EventBody, reportQueueSize),
		done:   make(chan struct{}),
		dedup:  make(map[string]time.Time),
	}
	go r.sendLoop()
	return r
}

func (r *Reporter) Close() {
	close(r.done)
}

// Report 入队上报（异步批量，不阻塞抓包循环）
// risk：分类库对齐后的风险等级（saas_ai=high / embedded_ai=medium / ai_agent=critical /
// 兜底库 official/proxy=high opensource=medium / unknown=low）；阻断事件恒 critical
func (r *Reporter) Report(ev *ParsedEvent, category string, risk string, blocked bool, sessionID string, reason string) {
	status := "monitored"
	if blocked {
		status = "blocked"
		risk = "critical"
	}
	// Prometheus 指标（每次命中都计数，保留真实流量观测）
	bypassRequests.WithLabelValues(ev.Protocol, ev.Domain, category, status).Inc()
	if blocked {
		bypassBlocked.WithLabelValues(ev.Protocol).Inc()
	}
	// 入库去重默认关闭（ReportDedupSeconds<=0）：告警按会话折叠由 Console 负责，
	// 数据面只打 session_id、流水必须全量，否则折叠后的 hit_count 会失真。
	// 显式配置 >0 时作为应急限流阀：窗口内非阻断的重复 (proto,domain,srcIP) 只落一条；
	// 阻断事件恒不经去重（安全审计不可丢）。
	if !blocked && r.dedupHit(ev) {
		return
	}
	// detail：基础字段 + TLS 指纹（HTTPS 场景）
	detail := fmt.Sprintf(`{"protocol":"%s","dstIp":"%s","srcPort":%d,"dstPort":%d,"method":"%s","uri":"%s"}`, ev.Protocol, ev.DstIP.String(), ev.SrcPort, ev.DstPort, ev.Method, ev.URI)
	if ev.JA3 != "" || ev.JA4 != "" {
		detail = fmt.Sprintf(`{"protocol":"%s","dstIp":"%s","srcPort":%d,"dstPort":%d,"method":"%s","uri":"%s","ja3":"%s","ja4":"%s"}`,
			ev.Protocol, ev.DstIP.String(), ev.SrcPort, ev.DstPort, ev.Method, ev.URI, ev.JA3, ev.JA4)
	}
	body := EventBody{
		DetectType: "bypass_ai_shadow",
		Domain:     ev.Domain,
		Category:   category,
		RiskLevel:  risk,
		Status:     status,
		Source:     "bypass",
		SrcIP:      ev.SrcIP.String(),
		SessionID:  sessionID,
		Detail:     detail,
		Reason:     reason,
		EventTime:  time.Now().UnixMilli(),
	}
	select {
	case r.queue <- body:
	default:
		// 队列满丢弃（采集优先，指标仍计数）
		bypassDropped.Inc()
	}
}

// dedupHit 判断非阻断事件在去重窗口内是否已入库过（命中=抑制本次入库）。
// 窗口由 cfg.ReportDedupSeconds 控制，<=0 关闭去重；map 过大时惰性清理过期项防长跑内存增长。
func (r *Reporter) dedupHit(ev *ParsedEvent) bool {
	win := time.Duration(r.cfg.ReportDedupSeconds) * time.Second
	if win <= 0 {
		return false
	}
	key := ev.Protocol + "|" + ev.Domain + "|" + ev.SrcIP.String()
	now := time.Now()
	r.dedupMu.Lock()
	defer r.dedupMu.Unlock()
	if last, ok := r.dedup[key]; ok && now.Sub(last) < win {
		return true
	}
	r.dedup[key] = now
	if len(r.dedup) > 4096 {
		for k, t := range r.dedup {
			if now.Sub(t) >= win {
				delete(r.dedup, k)
			}
		}
	}
	return false
}

// sendLoop 批量窗口发送：满 20 条或 5 秒超时即发
func (r *Reporter) sendLoop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	batch := make([]EventBody, 0, 20)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		events := batch
		batch = make([]EventBody, 0, 20)
		r.postBatch(events)
	}
	for {
		select {
		case <-r.done:
			flush()
			return
		case ev := <-r.queue:
			batch = append(batch, ev)
			if len(batch) >= 20 {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

func (r *Reporter) postBatch(events []EventBody) {
	data, err := json.Marshal(eventBatch{Events: events})
	if err != nil {
		return
	}
	url := r.cfg.ConsoleBase + "/v1/ai-shadow/detect-events"
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(data))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Collector-Token", r.cfg.CollectorToken)
	resp, err := r.client.Do(req)
	if err != nil {
		log.Printf("[report] 上报失败 %s: %v", url, err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		log.Printf("[report] 上报响应异常: %d (events=%d)", resp.StatusCode, len(events))
		return
	}
	log.Printf("[report] 批量上报成功: %d 条事件", len(events))
}

// ---- Prometheus 指标 ----

var (
	// ai_shadow_detect_bypass_requests_total 旁路数据面检出事件（新指标）
	bypassRequests = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "ai_shadow_detect_bypass_requests_total",
		Help: "Bypass data-plane detected requests by protocol/domain/category/status",
	}, []string{"protocol", "domain", "category", "status"})
	// ai_shadow_detect_bypass_blocked_total 旁路注入阻断次数
	bypassBlocked = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "ai_shadow_detect_bypass_blocked_total",
		Help: "Bypass injected block actions by protocol",
	}, []string{"protocol"})
	// ai_shadow_bypass_packets_total 旁路总处理包数
	bypassPackets = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "ai_shadow_bypass_packets_total",
		Help: "Total packets processed by bypass collector",
	})
	// ai_shadow_bypass_dropped_total 上报队列丢弃数
	bypassDropped = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "ai_shadow_bypass_dropped_total",
		Help: "Events dropped due to full report queue",
	})
	// ai_shadow_bypass_guard_build_info 构建版本信息（恒为 1，标签携带版本，供舰队可观测“现网跑的是哪版”）
	bypassBuildInfo = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "ai_shadow_bypass_guard_build_info",
		Help: "Bypass collector build info (constant 1; labels carry version/commit/date)",
	}, []string{"version", "commit", "date"})
	// ai_shadow_bypass_promisc_enabled 采集口混杂是否生效；0 = 镜像流量不可见、旁路检测整体失效
	bypassPromiscEnabled = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "ai_shadow_bypass_promisc_enabled",
		Help: "Capture iface promiscuous mode (1=active; 0=disabled or setup failed, SPAN mirror traffic invisible)",
	}, []string{"iface"})
)

func init() {
	prometheus.MustRegister(bypassRequests, bypassBlocked, bypassPackets, bypassDropped, bypassBuildInfo, bypassPromiscEnabled)
	bypassBuildInfo.WithLabelValues(version, commit, buildDate).Set(1)
}

// StartMetrics 启动 Prometheus 指标服务（/metrics + /nics 网口探测）
func StartMetrics(port int) *http.Server {
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.Handler())
	mux.HandleFunc("/nics", handleNics)
	srv := &http.Server{Addr: fmt.Sprintf(":%d", port), Handler: mux}
	go func() {
		log.Printf("[metrics] Prometheus 指标服务启动 :%d", port)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("[metrics] 服务异常: %v", err)
		}
	}()
	return srv
}

// nicInfo 物理网口实况（供 Console 采集配置页展示）
type nicInfo struct {
	Name  string `json:"name"`
	Oper  string `json:"oper"`  // up / down（operstate）
	Speed string `json:"speed"` // 如 "1000Mb/s"；链路不通时为空
}

// virtualIfacePrefixes 非物理网口前缀：网口清单只报硬件口（镜像口对接用），
// veth/网桥/docker 等虚拟口混进来会把配置页淹掉
var virtualIfacePrefixes = []string{"lo", "veth", "br-", "docker", "flannel", "cni", "calico", "weave", "virbr", "tun", "tap", "kube"}

func isVirtualIface(name string) bool {
	for _, prefix := range virtualIfacePrefixes {
		if name == prefix || strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// probeNics 探测本机物理网口清单（name/oper/speed）
func probeNics() []nicInfo {
	ifaces, err := net.Interfaces()
	if err != nil {
		log.Printf("[nics] 网口探测失败: %v", err)
		return []nicInfo{}
	}
	out := make([]nicInfo, 0, len(ifaces))
	for _, iface := range ifaces {
		name := iface.Name
		if isVirtualIface(name) {
			continue
		}
		oper := "down"
		if data, err := os.ReadFile("/sys/class/net/" + name + "/operstate"); err == nil {
			if strings.TrimSpace(string(data)) == "up" {
				oper = "up"
			}
		}
		speed := ""
		if data, err := os.ReadFile("/sys/class/net/" + name + "/speed"); err == nil {
			if v, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil && v > 0 {
				speed = fmt.Sprintf("%dMb/s", v)
			}
		}
		out = append(out, nicInfo{Name: name, Oper: oper, Speed: speed})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func handleNics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(probeNics()); err != nil {
		log.Printf("[nics] 响应序列化失败: %v", err)
	}
}
