// asg-bypass-guard 旁路数据面采集与阻断引擎
//
// 定位：IR-079 模式3（旁路流量接入）生产级实现
//   - 采集：AF_PACKET 抓包 + 任意端口协议识别（DNS/HTTP/HTTPS-TLS-SNI），
//     不依赖默认端口 53/443/80——用户改端口仍可检出
//   - 阻断：注入式（业界成熟方案：TCP RST / DNS 污染响应），
//     替代 iptables（旁路场景业务流量不经本机，iptables 无效）
//   - 联动：Console detect-events 上报 + Prometheus 9102 + 策略轮询
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
)

// 构建期由 -ldflags -X 注入（见 build-release.sh / deploy.sh），默认值用于源码直跑
var (
	version   = "dev"
	commit    = "none"
	buildDate = "unknown"
)

func main() {
	cfgPath := flag.String("config", "config.yaml", "配置文件路径")
	showVer := flag.Bool("version", false, "打印版本信息并退出")
	flag.Parse()

	if *showVer {
		fmt.Printf("asg-bypass-guard %s (commit=%s, built=%s)\n", version, commit, buildDate)
		return
	}

	cfg, err := LoadConfig(*cfgPath)
	if err != nil {
		log.Fatalf("配置加载失败: %v", err)
	}
	log.Printf("[init] asg-bypass-guard 启动: version=%s commit=%s ifaces=%v mode=%s port_policy=%s",
		version, commit, cfg.CaptureIfaces(), cfg.Mode, cfg.PortPolicy)
	if !cfg.FeatureEnabled() {
		// 上面的 ifaces 为空不是配置丢了：策略轮询读到明确开启后会自动恢复采集。
		log.Printf("[init] 影子AI总开关待策略轮询确认，确认开启前不采集（fail-closed）")
	}

	// 1. 指标服务（含 /nics 网口探测）
	StartMetrics(cfg.MetricsPort)

	// 2. 引擎（注入器按回注口懒创建，启动时预建校验）
	sessions := NewSessionTable()
	reporter := NewReporter(cfg)
	defer reporter.Close()
	engine := NewEngine(cfg, sessions, reporter)
	if err := engine.EnsureInjectors(); err != nil {
		log.Fatalf("注入器初始化失败: %v", err)
	}

	// 3. 采集管理器（多网口抓包，支持策略轮询热重载）
	capture, err := OpenCapture(cfg)
	if err != nil {
		log.Fatalf("抓包初始化失败: %v", err)
	}
	capMgr := NewCaptureManager(cfg, engine, capture)
	defer capMgr.Close()
	go capture.Run(engine)

	// 4. 策略联动
	pm := NewPolicyManager(cfg, engine, capMgr)
	go pm.Run()
	defer pm.Close()

	// 5. 信号处理
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Printf("[init] 收到退出信号，优雅停止")
	engine.Close()
}
