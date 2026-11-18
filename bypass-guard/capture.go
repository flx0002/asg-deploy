package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/afpacket"
	"github.com/google/gopacket/layers"
	"golang.org/x/sys/unix"
)

// Capture 旁路流量采集器（AF_PACKET 零拷贝收包，多网口）
type Capture struct {
	handles []*afpacket.TPacket
	ifaces  []string
	cfg     *Config
	done    chan struct{}
	once    sync.Once
}

// openHandle 打开单个网口的 AF_PACKET 句柄
// afpacket 限制：block size 必须能被 page size(4096) 整除，
// 且 block size 必须是 frame size 的整数倍。
// 默认组合：frame=65536 (2^16)，block=1MB = 65536*16 = 4096*256
func openHandle(ifaceName string, snapLen int) (*afpacket.TPacket, error) {
	frameSize := snapLen
	if frameSize <= 0 || frameSize%4096 != 0 || (1<<20)%frameSize != 0 {
		frameSize = 65536
	}
	blockSize := frameSize * (1 << 20 / frameSize)
	return afpacket.NewTPacket(
		afpacket.OptInterface(ifaceName),
		afpacket.OptFrameSize(frameSize),
		afpacket.OptBlockSize(blockSize),
		afpacket.OptPollTimeout(1*time.Millisecond),
		// TPacketV3 的 poll 是 block retire 语义：默认 block timeout 下
		// 新包要等内核 retire 后才对用户可见（实测 26~58ms 抖动），
		// DNS 污染竞速、RST 注入时效都依赖低收包延迟，故压到 1ms。
		afpacket.OptBlockTimeout(1*time.Millisecond),
	)
}

// promiscFds 持有已开启混杂模式的 AF_PACKET socket。PACKET_MR_PROMISC
// membership 与 socket 生命周期绑定，socket 关闭即自动撤销，故必须持有而不能
// 在 enablePromisc 内关闭；按网口去重避免采集口热重载时重复累加 promiscuity。
var (
	promiscMu  sync.Mutex
	promiscFds = map[string]int{}
)

// enablePromisc 把采集口置入混杂模式。SPAN 镜像帧的目的 MAC 不是采集机，
// 非混杂状态下网卡在硬件层就会丢弃；gopacket/afpacket 自身不提供混杂选项，
// 缺了这一步采集器只能收到本机发出的包（注入测试必成功、真实镜像流量全零）。
func enablePromisc(ifaceName string) error {
	promiscMu.Lock()
	defer promiscMu.Unlock()
	if _, ok := promiscFds[ifaceName]; ok {
		return nil
	}
	ifi, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return err
	}
	// protocol 需为网络字节序；该 socket 只用于 setsockopt，不读取数据包。
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0x0300) // htons(ETH_P_ALL)
	if err != nil {
		return err
	}
	mreq := &unix.PacketMreq{Ifindex: int32(ifi.Index), Type: unix.PACKET_MR_PROMISC}
	if err := unix.SetsockoptPacketMreq(fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP, mreq); err != nil {
		unix.Close(fd)
		return err
	}
	promiscFds[ifaceName] = fd
	return nil
}

// recordPromisc 记录采集口混杂状态。SPAN 镜像帧的目的 MAC 不是采集机，混杂未生效时
// 网卡在硬件层就丢包，旁路检测整体失效；因此失败不能只留一行普通日志后静默继续跑，
// 必须报 [ERROR] 并把 gauge 置 0，供 journald 检索与告警规则发现。
func recordPromisc(iface string, enabled bool, reason error) {
	if enabled {
		bypassPromiscEnabled.WithLabelValues(iface).Set(1)
		log.Printf("[capture] 网口 %s 已开启混杂模式", iface)
		return
	}
	bypassPromiscEnabled.WithLabelValues(iface).Set(0)
	log.Printf("[ERROR] [capture] 网口 %s 混杂模式未生效：镜像流量将完全不可见，旁路检测不会工作（原因: %v）", iface, reason)
}

// OpenCapture 打开当前配置的全部采集口。单口失败只跳过该口并告警
// （热重载时个别口名失效不应拖垮其余口）；全部失败才返回错误。
// 链路 DOWN 的口同样打开——AF_PACKET 可先绑定，链路 UP 后自动开始收包。
func OpenCapture(cfg *Config) (*Capture, error) {
	ifaces := cfg.CaptureIfaces()
	c := &Capture{cfg: cfg, done: make(chan struct{})}
	var failed []string
	for _, name := range ifaces {
		h, err := openHandle(name, cfg.SnapLen)
		if err != nil {
			log.Printf("[capture] 网口 %s 打开失败，跳过: %v", name, err)
			bypassPromiscEnabled.WithLabelValues(name).Set(0)
			failed = append(failed, name)
			continue
		}
		c.handles = append(c.handles, h)
		c.ifaces = append(c.ifaces, name)
		if cfg.Promisc {
			err := enablePromisc(name)
			recordPromisc(name, err == nil, err)
		} else {
			recordPromisc(name, false, fmt.Errorf("配置 promisc=false"))
		}
	}
	if len(c.handles) == 0 && len(failed) > 0 {
		return nil, fmt.Errorf("所有采集口打开失败: %v", failed)
	}
	return c, nil
}

func (c *Capture) Close() {
	c.once.Do(func() {
		close(c.done)
		for _, h := range c.handles {
			h.Close()
		}
	})
}

func containsPort(ports []uint16, p uint16) bool {
	for _, x := range ports {
		if x == p {
			return true
		}
	}
	return false
}

// Run 主采集循环（每口一个读包 goroutine）
// 处理链：抓包 → 协议识别 → 命中策略（黑名单）→ 上报 + enforcement 注入阻断
// 同时维护 TCP 会话表（seq/ack 跟踪，供 RST 注入）
func (c *Capture) Run(engine *Engine) {
	var wg sync.WaitGroup
	for i := range c.handles {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c.runLoop(c.handles[idx], c.ifaces[idx], engine)
		}(i)
	}
	wg.Wait()
}

func (c *Capture) runLoop(handle *afpacket.TPacket, iface string, engine *Engine) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-c.done:
			return
		case <-engine.done:
			return
		default:
		}
		// 同步读包循环（绕过 PacketSource 的 goroutine+channel 转发，
		// 消除调度延迟——注入阻断对处理路径延迟敏感）
		data, _, err := handle.ZeroCopyReadPacketData()
		if err != nil {
			// 句柄被热重载关闭时退出；其余错误（poll 超时等）继续等
			select {
			case <-c.done:
				return
			default:
			}
			time.Sleep(1 * time.Millisecond)
			continue
		}
		pkt := gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.DecodeOptions{NoCopy: true, Lazy: true})
		c.handlePacket(pkt, engine, iface)
		select {
		case <-ticker.C:
			engine.sessions.Cleanup(2 * time.Minute)
		default:
		}
	}
}

func (c *Capture) handlePacket(pkt gopacket.Packet, engine *Engine, iface string) {
	ipLayer := pkt.Layer(layers.LayerTypeIPv4)
	if ipLayer == nil {
		return
	}
	ip := ipLayer.(*layers.IPv4)

	// DNS 包到达打点（测注入耗时链路）
	if ip.Protocol == layers.IPProtocolUDP {
		engine.t0 = time.Now()
	}

	var sess *TcpSession
	var key FlowKey
	// TCP 会话跟踪（供 RST 注入 + 跨包首部提取）
	if tcpLayer, ok := pkt.Layer(layers.LayerTypeTCP).(*layers.TCP); ok {
		var srcMAC [6]byte
		if eth, ok := pkt.Layer(layers.LayerTypeEthernet).(*layers.Ethernet); ok {
			copy(srcMAC[:], eth.SrcMAC)
		}
		key = NewFlowKey(ip.SrcIP, uint16(tcpLayer.SrcPort), ip.DstIP, uint16(tcpLayer.DstPort))
		sess = engine.sessions.GetOrCreate(key, ip.SrcIP, uint16(tcpLayer.SrcPort), ip.DstIP, uint16(tcpLayer.DstPort), srcMAC)
		// 服务器方向学习服务器 MAC（服务器方向 RST 注入直发目标，避免伪造包绕网关被丢弃）
		if uint16(tcpLayer.SrcPort) == sess.ServerPort && sess.ServerMAC == [6]byte{} {
			sess.ServerMAC = srcMAC
		}
		engine.sessions.UpdateSeq(sess, uint16(tcpLayer.SrcPort), tcpLayer.Seq, tcpLayer.Ack, len(tcpLayer.Payload))
		// blocked 会话跟随重扫：客户端 RCV.NXT 前进（如服务器响应先于 RST 到达）时补扫
		engine.recheckBlocked(sess, iface)
		// 仅客户端→服务器方向拼接首部缓冲（避免服务器响应污染提取）
		if len(tcpLayer.Payload) > 0 && uint16(tcpLayer.SrcPort) == sess.ClientPort {
			sess.AppendPayload(tcpLayer.Payload)
		}
		// DEBUG：31511 端口包跟踪（BYPASS_DEBUG=1 时开启）
		if os.Getenv("BYPASS_DEBUG") != "" && (uint16(tcpLayer.SrcPort) == 31511 || uint16(tcpLayer.DstPort) == 31511) {
			head := tcpLayer.Payload
			if len(head) > 12 {
				head = head[:12]
			}
			log.Printf("[dbg] tcp src=%s:%d dst=%s:%d syn=%v ack=%v psh=%v payload=%d head=%x client=%s:%d server=%s:%d cseq=%d cack=%d sseq=%d sack=%d",
				ip.SrcIP, tcpLayer.SrcPort, ip.DstIP, tcpLayer.DstPort,
				tcpLayer.SYN, tcpLayer.ACK, tcpLayer.PSH, len(tcpLayer.Payload), head,
				sess.ClientIP, sess.ClientPort, sess.ServerIP, sess.ServerPort,
				sess.ClientSeq, sess.ClientAck, sess.ServerSeq, sess.ServerAck)
		}
	}

	// 协议识别：先单包，跨包 HTTP/TLS 回退会话 buffer（仅客户端方向，防服务器响应触发重复检出）
	ev := ParsePacket(pkt)
	if ev == nil {
		if tcpLayer, ok := pkt.Layer(layers.LayerTypeTCP).(*layers.TCP); ok && sess != nil && uint16(tcpLayer.SrcPort) == sess.ClientPort && len(sess.payloadBuf) > 0 {
			ev = parseTCPPayload(sess.payloadBuf, ip.SrcIP, ip.DstIP, uint16(tcpLayer.SrcPort), uint16(tcpLayer.DstPort))
		}
	}
	if ev == nil {
		return
	}
	// 端口策略过滤
	if c.cfg.PortPolicy == "fixed" && !containsPort(c.cfg.FixedPorts, ev.SrcPort) && !containsPort(c.cfg.FixedPorts, ev.DstPort) {
		return
	}
	// 协议开关过滤
	if !c.cfg.IsProtocolEnabled(ev.Protocol) {
		return
	}
	engine.handleEvent(ev, ip, iface)
}

// CaptureManager 采集口热重载管理：配置变更时原子切换抓包句柄集合
type CaptureManager struct {
	mu      sync.Mutex
	cfg     *Config
	engine  *Engine
	capture *Capture
	// desired 是上一次成功收敛时的「期望采集口」，不是实际打开的口。
	// 部分网口打开失败时实际口只是期望口的子集，拿实际口比较会每轮都判不一致，
	// 导致 30 秒一次重开全部句柄、周期性断采。
	desired []string
}

func NewCaptureManager(cfg *Config, engine *Engine, capture *Capture) *CaptureManager {
	return &CaptureManager{cfg: cfg, engine: engine, capture: capture, desired: cfg.CaptureIfaces()}
}

// NeedsReload 上次收敛时记下的期望采集口是否落后于当前配置。
// 比较「期望」而不是实际打开的句柄：
//   - 全部打开失败时 Reload 不更新 desired，下一轮会继续重试，不会静默停采；
//   - 部分打开失败时按 desired 视为已收敛，避免每轮重开全部句柄造成周期性断采；
//   - 总开关关闭时期望为空，收敛后不会反复空转重开。
func (m *CaptureManager) NeedsReload() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return !stringSliceSetEqual(m.desired, m.cfg.CaptureIfaces())
}

// Reload 采集口集合变化时重开抓包；打开失败保留旧句柄继续采集（宁可晚一拍，不可断采）。
func (m *CaptureManager) Reload() {
	m.mu.Lock()
	defer m.mu.Unlock()
	desired := m.cfg.CaptureIfaces()
	if stringSliceSetEqual(m.desired, desired) {
		return
	}
	next, err := OpenCapture(m.cfg)
	if err != nil {
		log.Printf("[capture] 热重载失败，保留现有采集口 %v: %v", m.capture.ifaces, err)
		return
	}
	old := m.capture
	m.capture = next
	m.desired = desired
	go next.Run(m.engine)
	old.Close()
	// 回注口按新配置收敛：不再被引用的注入器及时释放
	keep := make(map[string]bool, len(desired))
	for _, name := range desired {
		if ctrl := m.cfg.ControlFor(name); ctrl != "" {
			keep[ctrl] = true
		}
	}
	m.engine.pruneInjectors(keep)
	log.Printf("[capture] 采集口热重载: %v -> %v", old.ifaces, next.ifaces)
}

func (m *CaptureManager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.capture.Close()
}
