package probe

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultBenchDuration = 2400 * time.Millisecond
	minBenchDuration     = 150 * time.Millisecond
	maxBenchDuration     = 8 * time.Second

	defaultBitrateMbps = 20
	minBitrateMbps     = 2
	maxBitrateMbps     = 50

	helloMaxTries = 3
	helloTimeout  = 250 * time.Millisecond

	mtuMinPayload = 500
	mtuMaxPayload = 1472
	mtuMaxTries   = 2
	mtuTimeout    = 110 * time.Millisecond
	mtuStep       = 8

	maxBurstPktSize   = 1200
	maxBurstPackets   = maxPacketsPerRun
	burstDrainTimeout = 150 * time.Millisecond
	maxFrameSamples   = 120

	downlinkReqMaxTries      = 3
	downlinkReqRetryWait     = 200 * time.Millisecond
	downlinkHeartbeatEvery   = 350 * time.Millisecond
	downlinkFinTailDrain     = 40 * time.Millisecond
	downlinkOverallGraceWait = 1500 * time.Millisecond
)

var mtuCheckpoints = [...]int{548, 1200, 1364, 1444, 1472}

// BenchConfig 定义探针客户端压测参数。
type BenchConfig struct {
	Target         PairingTarget
	Direction      string        // "" / "uplink"（默认）或 "downlink"
	Duration       time.Duration // 默认 2400ms，钳制在 150ms..8s
	BitrateMbps    int           // 默认 20，钳制在 2..50
	PacketDropHook func(msgType uint8, wireSize int, seq uint32) bool
}

// BenchResult 保存一次双端 UDP 串流探针的实测结果。
type BenchResult struct {
	Target          string    `json:"target"`
	Direction       string    `json:"direction"`
	Reachable       bool      `json:"reachable"`
	DFEnforced      bool      `json:"df_enforced"`
	MaxPayloadBytes int       `json:"max_payload_bytes"`
	PathMTU         int       `json:"path_mtu"`
	SentPackets     int       `json:"sent_packets"`
	RecvPackets     int       `json:"recv_packets"`
	LossPct         float64   `json:"loss_pct"`
	ReorderPct      float64   `json:"reorder_pct"`
	RTTMinMS        float64   `json:"rtt_min_ms"`
	RTTP50MS        float64   `json:"rtt_p50_ms"`
	RTTP95MS        float64   `json:"rtt_p95_ms"`
	RTTP99MS        float64   `json:"rtt_p99_ms"`
	RTTMaxMS        float64   `json:"rtt_max_ms"`
	JitterMS        float64   `json:"jitter_ms"`
	AchievedMbps    float64   `json:"achieved_mbps"`
	FrameRTTMS      []float64 `json:"frame_rtt_ms"`
	ElapsedMS       int64     `json:"elapsed_ms"`
}

type sentBurstMeta struct {
	seq     uint32
	frameID uint16
	sentAt  time.Time
}

type recvBurstSample struct {
	seq       uint32
	frameID   uint16
	recvAt    time.Time
	recvBytes int
}

type recvDownlinkSample struct {
	seq            uint32
	frameID        uint16
	serverSendNano int64
	recvNano       int64
	recvBytes      int
}

// RunBench 执行三阶段双端 UDP 探针：认证握手、DF 路径 MTU 二分探测、60fps 突发压测。
func RunBench(ctx context.Context, cfg BenchConfig) (BenchResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if !cfg.Target.Addr.IsValid() || cfg.Target.Port < 1 || cfg.Target.Port > 65535 {
		return BenchResult{}, errors.New("探针目标地址或端口无效")
	}
	if err := validateToken(cfg.Target.Token); err != nil {
		return BenchResult{}, err
	}

	direction := cfg.Direction
	switch direction {
	case "", "uplink":
		direction = "uplink"
	case "downlink":
	default:
		return BenchResult{}, fmt.Errorf("不支持的测速方向 %q（仅支持 uplink 或 downlink）", cfg.Direction)
	}

	duration := cfg.Duration
	if duration <= 0 {
		duration = defaultBenchDuration
	} else if duration < minBenchDuration {
		duration = minBenchDuration
	} else if duration > maxBenchDuration {
		duration = maxBenchDuration
	}

	bitrate := cfg.BitrateMbps
	if bitrate <= 0 {
		bitrate = defaultBitrateMbps
	} else if bitrate < minBitrateMbps {
		bitrate = minBitrateMbps
	} else if bitrate > maxBitrateMbps {
		bitrate = maxBitrateMbps
	}

	start := time.Now()
	targetAddr := cfg.Target.Addr.Unmap()
	isIPv6 := targetAddr.Is6()
	network := "udp4"
	overhead := IPv4Overhead
	if isIPv6 {
		network = "udp6"
		overhead = IPv6Overhead
	}

	res := BenchResult{
		Target:    cfg.Target.String(),
		Direction: direction,
	}

	raddr := &net.UDPAddr{
		IP:   net.IP(targetAddr.AsSlice()),
		Port: cfg.Target.Port,
	}
	conn, err := net.DialUDP(network, nil, raddr)
	if err != nil {
		return res, fmt.Errorf("创建 UDP 探针连接失败：%w", err)
	}
	defer conn.Close()
	_ = conn.SetReadBuffer(udpSocketBufSize)
	_ = conn.SetWriteBuffer(udpSocketBufSize)

	res.DFEnforced = setDontFragment(conn, isIPv6)

	var seq atomic.Uint32
	nextSeq := func() uint32 {
		return seq.Add(1)
	}
	shouldDrop := func(msgType uint8, wireSize int, s uint32) bool {
		return cfg.PacketDropHook != nil && cfg.PacketDropHook(msgType, wireSize, s)
	}

	txBuf := make([]byte, mtuMaxPayload)
	rxBuf := make([]byte, 2048)

	var sessionCookie [CookieSize]byte
	var hasCookie bool
	var helloRTTMS float64
	var haveHelloRTT bool

	// Phase 0: TypeHello 认证握手（64B，带源地址 Cookie；最多 3 次 × 250ms）。
	for attempt := 0; attempt < helloMaxTries; attempt++ {
		if err := ctx.Err(); err != nil {
			res.ElapsedMS = time.Since(start).Milliseconds()
			return res, err
		}
		s := nextSeq()
		sentAt := time.Now()
		pkt, err := EncodePacket(txBuf, Header{
			Type:               TypeHello,
			Seq:                s,
			ClientSendUnixNano: sentAt.UnixNano(),
		}, HelloV2Size, cfg.Target.Token)
		if err != nil {
			res.ElapsedMS = time.Since(start).Milliseconds()
			return res, err
		}
		if shouldDrop(TypeHello, len(pkt), s) {
			continue
		}
		if _, err := conn.Write(pkt); err != nil {
			continue
		}

		deadline := time.Now().Add(helloTimeout)
		if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(deadline) {
			deadline = ctxDL
		}
		_ = conn.SetReadDeadline(deadline)
		for {
			if err := ctx.Err(); err != nil {
				res.ElapsedMS = time.Since(start).Milliseconds()
				return res, err
			}
			n, err := conn.Read(rxBuf)
			if err != nil {
				break
			}
			hdr, _, cookie, okCookie, err := DecodeHelloAckCookie(rxBuf[:n], cfg.Target.Token)
			if err != nil {
				continue
			}
			if hdr.Type == TypeHelloAck && hdr.Seq == s {
				res.Reachable = true
				sessionCookie = cookie
				hasCookie = okCookie
				helloRTTMS = time.Since(sentAt).Seconds() * 1000.0
				if helloRTTMS < 0 {
					helloRTTMS = 0
				}
				haveHelloRTT = true
				break
			}
		}
		if res.Reachable {
			break
		}
	}

	if !res.Reachable {
		res.ElapsedMS = time.Since(start).Milliseconds()
		return res, nil
	}

	if direction == "downlink" && !hasCookie {
		res.ElapsedMS = time.Since(start).Milliseconds()
		return res, errors.New("对端探针版本过旧，不支持下行测速（未返回源地址 Cookie）")
	}

	// Phase 1: Path MTU 二分探测（500..1472B，检查点 + 8B 粒度二分）。
	probeMTU := func(wireSize int) (bool, error) {
		for attempt := 0; attempt < mtuMaxTries; attempt++ {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			s := nextSeq()
			pkt, err := EncodePacket(txBuf, Header{
				Type:               TypeMTUProbe,
				Seq:                s,
				ClientSendUnixNano: time.Now().UnixNano(),
			}, wireSize, cfg.Target.Token)
			if err != nil {
				return false, err
			}
			if shouldDrop(TypeMTUProbe, len(pkt), s) {
				continue
			}
			if _, err := conn.Write(pkt); err != nil {
				if isMsgTooLong(err) {
					return false, nil
				}
				continue
			}

			deadline := time.Now().Add(mtuTimeout)
			if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(deadline) {
				deadline = ctxDL
			}
			_ = conn.SetReadDeadline(deadline)
			for {
				if err := ctx.Err(); err != nil {
					return false, err
				}
				n, err := conn.Read(rxBuf)
				if err != nil {
					break
				}
				hdr, ack, err := DecodeAck(rxBuf[:n], cfg.Target.Token)
				if err != nil {
					continue
				}
				if hdr.Type == TypeMTUAck && hdr.Seq == s && ack.HasBody && ack.ReceivedLen == uint32(wireSize) {
					return true, nil
				}
			}
		}
		return false, nil
	}

	low := 0
	high := mtuMaxPayload
	for _, cp := range mtuCheckpoints {
		ok, err := probeMTU(cp)
		if err != nil {
			res.ElapsedMS = time.Since(start).Milliseconds()
			return res, err
		}
		if ok {
			low = cp
		} else {
			high = cp - 1
			break
		}
	}
	if low == 0 {
		ok, err := probeMTU(mtuMinPayload)
		if err != nil {
			res.ElapsedMS = time.Since(start).Milliseconds()
			return res, err
		}
		if ok {
			low = mtuMinPayload
		}
	}
	if low > 0 {
		for high-low >= mtuStep {
			mid := low + ((high-low)/(2*mtuStep))*mtuStep
			if mid <= low {
				mid = low + mtuStep
			}
			if mid > high {
				break
			}
			ok, err := probeMTU(mid)
			if err != nil {
				res.ElapsedMS = time.Since(start).Milliseconds()
				return res, err
			}
			if ok {
				low = mid
			} else {
				high = mid - 1
			}
		}
		res.MaxPayloadBytes = low
		res.PathMTU = low + overhead
	}

	// Phase 2: 60fps 帧节拍微突发压测。
	burstPktSize := res.MaxPayloadBytes
	if burstPktSize <= 0 {
		burstPktSize = mtuMinPayload
	}
	if burstPktSize > maxBurstPktSize {
		burstPktSize = maxBurstPktSize
	}
	if burstPktSize < AckFullSize {
		burstPktSize = AckFullSize
	}

	if direction == "downlink" {
		if err := runDownlinkBench(ctx, conn, &res, cfg, duration, bitrate, burstPktSize, sessionCookie, helloRTTMS, haveHelloRTT, &seq, txBuf); err != nil {
			res.ElapsedMS = time.Since(start).Milliseconds()
			return res, err
		}
		res.ElapsedMS = time.Since(start).Milliseconds()
		return res, nil
	}

	totalFrames := int(duration / frameInterval)
	if totalFrames < 1 {
		totalFrames = 1
	}
	basePktsPerFrame := computeBasePktsPerFrame(bitrate, burstPktSize)

	burstStartSeq := seq.Load() + 1
	var finalSent atomic.Int64
	finalSent.Store(-1)
	var uniqueRecvCount atomic.Int64

	readerDone := make(chan struct{})
	allRecvDone := make(chan struct{})
	var samples []recvBurstSample

	_ = conn.SetReadDeadline(time.Time{})
	go func() {
		defer close(readerDone)
		localBuf := make([]byte, 2048)
		seen := make(map[uint32]bool)
		allClosed := false
		for {
			n, err := conn.Read(localBuf)
			if err != nil {
				return
			}
			recvAt := time.Now()
			hdr, ack, err := DecodeAck(localBuf[:n], cfg.Target.Token)
			if err != nil || hdr.Type != TypeBurstAck || hdr.Seq < burstStartSeq {
				continue
			}
			if seen[hdr.Seq] {
				continue
			}
			seen[hdr.Seq] = true
			recvBytes := burstPktSize
			if ack.HasBody && ack.ReceivedLen > 0 {
				recvBytes = int(ack.ReceivedLen)
			}
			frameID, _ := UnpackFrameMeta(hdr.FrameMeta)
			samples = append(samples, recvBurstSample{
				seq:       hdr.Seq,
				frameID:   frameID,
				recvAt:    recvAt,
				recvBytes: recvBytes,
			})
			c := uniqueRecvCount.Add(1)
			if !allClosed {
				if target := finalSent.Load(); target >= 0 && c >= target {
					allClosed = true
					close(allRecvDone)
				}
			}
		}
	}()

	burstStart := time.Now()
	sent := make([]sentBurstMeta, 0, totalFrames*basePktsPerFrame)
	var sendErr error

	for frameID := 0; frameID < totalFrames; frameID++ {
		if err := ctx.Err(); err != nil {
			sendErr = err
			break
		}
		targetTime := burstStart.Add(time.Duration(frameID) * frameInterval)
		if wait := time.Until(targetTime); wait > 0 {
			if !sleepCtx(ctx, wait) {
				sendErr = ctx.Err()
				break
			}
		}

		pktsThisFrame := framePacketCount(frameID, basePktsPerFrame)
		if len(sent)+pktsThisFrame > maxBurstPackets {
			pktsThisFrame = maxBurstPackets - len(sent)
		}
		if pktsThisFrame <= 0 {
			break
		}

		batches := 1
		if pktsThisFrame >= microPaceThreshold {
			batches = microPaceBatches
		}
		for b := 0; b < batches; b++ {
			if b > 0 {
				batchTarget := targetTime.Add(time.Duration(b) * microPaceInterval)
				if wait := time.Until(batchTarget); wait > 0 {
					if !sleepCtx(ctx, wait) {
						sendErr = ctx.Err()
						break
					}
				}
			}
			lo, hi := subBatchBounds(pktsThisFrame, b, batches)
			for pktIdx := lo; pktIdx < hi; pktIdx++ {
				s := nextSeq()
				sentAt := time.Now()
				pkt, err := EncodePacket(txBuf, Header{
					Type:               TypeBurst,
					Seq:                s,
					FrameMeta:          PackFrameMeta(uint16(frameID), uint16(pktIdx)),
					ClientSendUnixNano: sentAt.UnixNano(),
				}, burstPktSize, cfg.Target.Token)
				if err != nil {
					sendErr = err
					break
				}
				sent = append(sent, sentBurstMeta{
					seq:     s,
					frameID: uint16(frameID),
					sentAt:  sentAt,
				})
				if shouldDrop(TypeBurst, len(pkt), s) {
					continue
				}
				_, _ = conn.Write(pkt)
			}
			if sendErr != nil {
				break
			}
		}
		if sendErr != nil {
			break
		}
	}

	burstSendEnd := time.Now()
	finalSent.Store(int64(len(sent)))

	if sendErr != nil {
		_ = conn.SetReadDeadline(time.Now())
		<-readerDone
		res.ElapsedMS = time.Since(start).Milliseconds()
		return res, sendErr
	}

	if uniqueRecvCount.Load() >= int64(len(sent)) {
		_ = conn.SetReadDeadline(time.Now())
		<-readerDone
	} else {
		drainDL := time.Now().Add(burstDrainTimeout)
		if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(drainDL) {
			drainDL = ctxDL
		}
		_ = conn.SetReadDeadline(drainDL)
		select {
		case <-allRecvDone:
			_ = conn.SetReadDeadline(time.Now())
		case <-ctx.Done():
			_ = conn.SetReadDeadline(time.Now())
		case <-readerDone:
		}
		<-readerDone
	}

	// 汇总突发统计指标（此时 reader 已退出，无并发访问）。
	sentAtBySeq := make(map[uint32]time.Time, len(sent))
	for _, m := range sent {
		sentAtBySeq[m.seq] = m.sentAt
	}

	rtts := make([]float64, 0, len(samples))
	frameMaxRTT := make(map[uint16]float64)
	var maxFrameSeen int = -1
	var maxSeqSeen uint32
	var reorderCount int
	var jitter float64
	var prevRTT float64
	var havePrev bool
	var totalRecvBytes int64
	var lastRecvAt time.Time

	for _, s := range samples {
		sentAt, ok := sentAtBySeq[s.seq]
		if !ok {
			continue
		}
		rttMS := s.recvAt.Sub(sentAt).Seconds() * 1000.0
		if rttMS < 0 {
			rttMS = 0
		}
		rtts = append(rtts, rttMS)
		totalRecvBytes += int64(s.recvBytes)
		if s.recvAt.After(lastRecvAt) {
			lastRecvAt = s.recvAt
		}
		if havePrev {
			diff := math.Abs(rttMS - prevRTT)
			jitter += (diff - jitter) / 16.0
		}
		prevRTT = rttMS
		havePrev = true

		if s.seq < maxSeqSeen {
			reorderCount++
		} else {
			maxSeqSeen = s.seq
		}

		if cur, exists := frameMaxRTT[s.frameID]; !exists || rttMS > cur {
			frameMaxRTT[s.frameID] = rttMS
		}
		if int(s.frameID) > maxFrameSeen {
			maxFrameSeen = int(s.frameID)
		}
	}

	res.SentPackets = len(sent)
	res.RecvPackets = len(rtts)
	if res.SentPackets > 0 {
		loss := float64(res.SentPackets-res.RecvPackets) / float64(res.SentPackets) * 100.0
		if loss < 0 {
			loss = 0
		} else if loss > 100 {
			loss = 100
		}
		res.LossPct = loss
	}
	if res.RecvPackets > 1 {
		res.ReorderPct = float64(reorderCount) / float64(res.RecvPackets) * 100.0
	}
	res.JitterMS = jitter

	if len(rtts) > 0 {
		sorted := make([]float64, len(rtts))
		copy(sorted, rtts)
		sort.Float64s(sorted)
		res.RTTMinMS = sorted[0]
		res.RTTP50MS = percentile(sorted, 0.50)
		res.RTTP95MS = percentile(sorted, 0.95)
		res.RTTP99MS = percentile(sorted, 0.99)
		res.RTTMaxMS = sorted[len(sorted)-1]

		span := burstSendEnd.Sub(burstStart)
		if lastRecvAt.After(burstSendEnd) {
			span = lastRecvAt.Sub(burstStart)
		}
		if span < frameInterval {
			span = frameInterval
		}
		res.AchievedMbps = float64(totalRecvBytes*8) / span.Seconds() / 1_000_000.0
	}

	if len(frameMaxRTT) > 0 {
		frameIDs := make([]int, 0, len(frameMaxRTT))
		for fid := range frameMaxRTT {
			frameIDs = append(frameIDs, int(fid))
		}
		sort.Ints(frameIDs)
		rawFrames := make([]float64, len(frameIDs))
		for i, fid := range frameIDs {
			rawFrames[i] = frameMaxRTT[uint16(fid)]
		}
		res.FrameRTTMS = downsampleMax(rawFrames, maxFrameSamples)
	}

	// 尽力发送 TypeBye 通知服务端本轮结束。
	byeSeq := nextSeq()
	if byePkt, err := EncodePacket(txBuf, Header{
		Type:               TypeBye,
		Seq:                byeSeq,
		ClientSendUnixNano: time.Now().UnixNano(),
	}, HeaderSize, cfg.Target.Token); err == nil && !shouldDrop(TypeBye, len(byePkt), byeSeq) {
		_, _ = conn.Write(byePkt)
	}

	res.ElapsedMS = time.Since(start).Milliseconds()
	return res, nil
}

func runDownlinkBench(
	ctx context.Context,
	conn *net.UDPConn,
	res *BenchResult,
	cfg BenchConfig,
	duration time.Duration,
	bitrate int,
	payloadBytes int,
	cookie [CookieSize]byte,
	helloRTTMS float64,
	haveHelloRTT bool,
	seq *atomic.Uint32,
	txBuf []byte,
) error {
	if payloadBytes < minDownlinkPayload {
		payloadBytes = minDownlinkPayload
	}
	if payloadBytes > mtuMaxPayload {
		payloadBytes = mtuMaxPayload
	}
	durMS := int(duration.Milliseconds())
	if durMS < minDownlinkDurationMS {
		durMS = minDownlinkDurationMS
	} else if durMS > maxDownlinkDurationMS {
		durMS = maxDownlinkDurationMS
	}

	dlStartSeq := seq.Load() + 1
	shouldDrop := func(msgType uint8, wireSize int, s uint32) bool {
		return cfg.PacketDropHook != nil && cfg.PacketDropHook(msgType, wireSize, s)
	}

	var startedOnce sync.Once
	startedCh := make(chan struct{})
	markStarted := func() {
		startedOnce.Do(func() {
			close(startedCh)
		})
	}
	var finOnce sync.Once
	finCh := make(chan struct{})
	var gotFin atomic.Bool
	var finInfo DownlinkFin
	var uniqueRecv atomic.Int64
	readerDone := make(chan struct{})

	var samples []recvDownlinkSample
	var hbRTTs []float64

	_ = conn.SetReadDeadline(time.Time{})
	go func() {
		defer close(readerDone)
		localBuf := make([]byte, 2048)
		seen := make(map[uint32]bool)
		for {
			n, err := conn.Read(localBuf)
			if err != nil {
				return
			}
			recvAt := time.Now()
			hdr, err := DecodeHeader(localBuf[:n], cfg.Target.Token)
			if err != nil {
				continue
			}
			switch hdr.Type {
			case TypeDownlinkData:
				if seen[hdr.Seq] {
					continue
				}
				seen[hdr.Seq] = true
				frameID, _ := UnpackFrameMeta(hdr.FrameMeta)
				samples = append(samples, recvDownlinkSample{
					seq:            hdr.Seq,
					frameID:        frameID,
					serverSendNano: hdr.ClientSendUnixNano,
					recvNano:       recvAt.UnixNano(),
					recvBytes:      n,
				})
				uniqueRecv.Add(1)
				markStarted()
			case TypeHelloAck:
				if hdr.Seq >= dlStartSeq {
					if hdr.ClientSendUnixNano > 0 {
						rttMS := float64(recvAt.UnixNano()-hdr.ClientSendUnixNano) / 1e6
						if rttMS >= 0 {
							hbRTTs = append(hbRTTs, rttMS)
						}
					}
					markStarted()
				}
			case TypeDownlinkFin:
				_, fin, err := DecodeDownlinkFin(localBuf[:n], cfg.Target.Token)
				if err != nil {
					continue
				}
				finOnce.Do(func() {
					finInfo = fin
					gotFin.Store(true)
					close(finCh)
				})
				markStarted()
			}
		}
	}()

	req := DownlinkReq{
		Cookie:       cookie,
		DurationMS:   uint16(durMS),
		BitrateMbps:  uint16(bitrate),
		PayloadBytes: uint16(payloadBytes),
	}

	started := false
	for attempt := 0; attempt < downlinkReqMaxTries; attempt++ {
		if err := ctx.Err(); err != nil {
			_ = conn.SetReadDeadline(time.Now())
			<-readerDone
			return err
		}
		s := seq.Add(1)
		pkt, err := EncodeDownlinkReq(txBuf, Header{
			Seq:                s,
			ClientSendUnixNano: time.Now().UnixNano(),
		}, req, cfg.Target.Token)
		if err != nil {
			_ = conn.SetReadDeadline(time.Now())
			<-readerDone
			return err
		}
		if !shouldDrop(TypeDownlinkReq, len(pkt), s) {
			_, _ = conn.Write(pkt)
		}

		timer := time.NewTimer(downlinkReqRetryWait)
		select {
		case <-startedCh:
			timer.Stop()
			started = true
		case <-ctx.Done():
			timer.Stop()
			_ = conn.SetReadDeadline(time.Now())
			<-readerDone
			return ctx.Err()
		case <-timer.C:
		}
		if started {
			break
		}
	}

	totalFrames := int(time.Duration(durMS) * time.Millisecond / frameInterval)
	if totalFrames < 1 {
		totalFrames = 1
	}
	basePktsPerFrame := computeBasePktsPerFrame(bitrate, payloadBytes)
	expectedPkts := 0
	for fid := 0; fid < totalFrames; fid++ {
		expectedPkts += framePacketCount(fid, basePktsPerFrame)
	}
	if expectedPkts > maxPacketsPerRun {
		expectedPkts = maxPacketsPerRun
	}

	if !started {
		_ = conn.SetReadDeadline(time.Now())
		<-readerDone
		res.SentPackets = expectedPkts
		res.RecvPackets = 0
		res.LossPct = 100.0
		byeSeq := seq.Add(1)
		if byePkt, err := EncodePacket(txBuf, Header{
			Type:               TypeBye,
			Seq:                byeSeq,
			ClientSendUnixNano: time.Now().UnixNano(),
		}, HeaderSize, cfg.Target.Token); err == nil && !shouldDrop(TypeBye, len(byePkt), byeSeq) {
			_, _ = conn.Write(byePkt)
		}
		return nil
	}

	// 启动下行保活心跳协程（每 350ms 发送一次 56B 心跳，用于服务端存活判定与实时 RTT 采样）。
	hbCtx, hbCancel := context.WithCancel(ctx)
	hbDone := make(chan struct{})
	go func() {
		defer close(hbDone)
		var hbBuf [DownlinkHeartbeatSize]byte
		sendHB := func() {
			s := seq.Add(1)
			pkt, err := EncodeDownlinkHeartbeat(hbBuf[:], Header{
				Seq:                s,
				ClientSendUnixNano: time.Now().UnixNano(),
			}, cookie, cfg.Target.Token)
			if err == nil && !shouldDrop(TypeDownlinkHeartbeat, len(pkt), s) {
				_, _ = conn.Write(pkt)
			}
		}
		sendHB()
		ticker := time.NewTicker(downlinkHeartbeatEvery)
		defer ticker.Stop()
		for {
			select {
			case <-hbCtx.Done():
				return
			case <-ticker.C:
				sendHB()
			}
		}
	}()

	overallTimer := time.NewTimer(time.Duration(durMS)*time.Millisecond + downlinkOverallGraceWait)
	var waitErr error
	select {
	case <-finCh:
		overallTimer.Stop()
	case <-ctx.Done():
		overallTimer.Stop()
		waitErr = ctx.Err()
	case <-overallTimer.C:
	}

	if waitErr == nil && gotFin.Load() {
		target := int64(finInfo.TotalSentPackets)
		if target > 0 && uniqueRecv.Load() < target {
			drainDeadline := time.Now().Add(downlinkFinTailDrain)
			for uniqueRecv.Load() < target && time.Now().Before(drainDeadline) {
				if !sleepCtx(ctx, 2*time.Millisecond) {
					waitErr = ctx.Err()
					break
				}
			}
		}
	}

	hbCancel()
	<-hbDone
	_ = conn.SetReadDeadline(time.Now())
	<-readerDone

	if waitErr != nil {
		return waitErr
	}

	// 尽力发送 TypeBye 通知服务端收尾。
	byeSeq := seq.Add(1)
	if byePkt, err := EncodePacket(txBuf, Header{
		Type:               TypeBye,
		Seq:                byeSeq,
		ClientSendUnixNano: time.Now().UnixNano(),
	}, HeaderSize, cfg.Target.Token); err == nil && !shouldDrop(TypeBye, len(byePkt), byeSeq) {
		_, _ = conn.Write(byePkt)
	}

	// 汇总下行统计指标（此时 reader/hb 已退出，无并发访问）。
	type frameWindow struct {
		firstSendNano int64
		lastRecvNano  int64
	}
	frameWindows := make(map[uint16]frameWindow)
	var maxSeqSeen uint32
	var reorderCount int
	var jitter float64
	var prevSample recvDownlinkSample
	var havePrev bool
	var totalRecvBytes int64
	var firstRecvNano int64
	var lastRecvNano int64

	for _, s := range samples {
		totalRecvBytes += int64(s.recvBytes)
		if firstRecvNano == 0 || s.recvNano < firstRecvNano {
			firstRecvNano = s.recvNano
		}
		if s.recvNano > lastRecvNano {
			lastRecvNano = s.recvNano
		}
		if havePrev {
			recvDeltaMS := float64(s.recvNano-prevSample.recvNano) / 1e6
			sendDeltaMS := float64(s.serverSendNano-prevSample.serverSendNano) / 1e6
			diff := math.Abs(recvDeltaMS - sendDeltaMS)
			jitter += (diff - jitter) / 16.0
		}
		prevSample = s
		havePrev = true

		if s.seq < maxSeqSeen {
			reorderCount++
		} else {
			maxSeqSeen = s.seq
		}

		fw, exists := frameWindows[s.frameID]
		if !exists {
			frameWindows[s.frameID] = frameWindow{
				firstSendNano: s.serverSendNano,
				lastRecvNano:  s.recvNano,
			}
		} else {
			if s.serverSendNano < fw.firstSendNano {
				fw.firstSendNano = s.serverSendNano
			}
			if s.recvNano > fw.lastRecvNano {
				fw.lastRecvNano = s.recvNano
			}
			frameWindows[s.frameID] = fw
		}
	}

	sentTotal := expectedPkts
	if gotFin.Load() && finInfo.TotalSentPackets > 0 {
		sentTotal = int(finInfo.TotalSentPackets)
	} else if int(maxSeqSeen) > sentTotal {
		sentTotal = int(maxSeqSeen)
	}

	res.SentPackets = sentTotal
	res.RecvPackets = len(samples)
	if res.SentPackets > 0 {
		loss := float64(res.SentPackets-res.RecvPackets) / float64(res.SentPackets) * 100.0
		if loss < 0 {
			loss = 0
		} else if loss > 100 {
			loss = 100
		}
		res.LossPct = loss
	}
	if res.RecvPackets > 0 {
		res.ReorderPct = float64(reorderCount) / float64(res.RecvPackets) * 100.0
	}
	res.JitterMS = jitter

	if len(samples) > 0 {
		span := time.Duration(durMS) * time.Millisecond
		if gotFin.Load() && finInfo.ActualDurationMS > 0 {
			span = time.Duration(finInfo.ActualDurationMS) * time.Millisecond
		}
		if lastRecvNano > firstRecvNano {
			recvSpan := time.Duration(lastRecvNano - firstRecvNano)
			if recvSpan > span {
				span = recvSpan
			}
		}
		if span < frameInterval {
			span = frameInterval
		}
		res.AchievedMbps = float64(totalRecvBytes*8) / span.Seconds() / 1_000_000.0
	}

	// 计算无时钟偏移的 FrameRTTMS：oneWayDelta - minOneWayDelta + baseRTTMS。
	baseRTTMS := 0.0
	haveBase := false
	if haveHelloRTT {
		baseRTTMS = helloRTTMS
		haveBase = true
	}
	for _, r := range hbRTTs {
		if !haveBase || r < baseRTTMS {
			baseRTTMS = r
			haveBase = true
		}
	}

	var rttSeries []float64
	if len(frameWindows) > 0 {
		frameIDs := make([]int, 0, len(frameWindows))
		for fid := range frameWindows {
			frameIDs = append(frameIDs, int(fid))
		}
		sort.Ints(frameIDs)

		oneWayDeltas := make([]float64, len(frameIDs))
		minOneWay := 0.0
		for i, fid := range frameIDs {
			fw := frameWindows[uint16(fid)]
			d := float64(fw.lastRecvNano-fw.firstSendNano) / 1e6
			oneWayDeltas[i] = d
			if i == 0 || d < minOneWay {
				minOneWay = d
			}
		}

		rawFrames := make([]float64, len(frameIDs))
		for i, d := range oneWayDeltas {
			v := (d - minOneWay) + baseRTTMS
			if v < 0 {
				v = 0
			}
			rawFrames[i] = v
		}
		res.FrameRTTMS = downsampleMax(rawFrames, maxFrameSamples)
		rttSeries = rawFrames
	} else {
		rttSeries = append([]float64(nil), hbRTTs...)
		if len(rttSeries) == 0 && haveHelloRTT {
			rttSeries = []float64{helloRTTMS}
		}
	}

	if len(rttSeries) > 0 {
		sorted := make([]float64, len(rttSeries))
		copy(sorted, rttSeries)
		sort.Float64s(sorted)
		res.RTTMinMS = sorted[0]
		res.RTTP50MS = percentile(sorted, 0.50)
		res.RTTP95MS = percentile(sorted, 0.95)
		res.RTTP99MS = percentile(sorted, 0.99)
		res.RTTMaxMS = sorted[len(sorted)-1]
	}

	return nil
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if len(sorted) == 1 {
		return sorted[0]
	}
	idx := int(math.Ceil(p*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

// downsampleMax 将帧 RTT 序列压缩到最多 limit 个点，分桶取最大值以保留卡顿尖峰。
func downsampleMax(vals []float64, limit int) []float64 {
	if len(vals) <= limit || limit <= 0 {
		return vals
	}
	out := make([]float64, limit)
	for i := 0; i < limit; i++ {
		lo := i * len(vals) / limit
		hi := (i + 1) * len(vals) / limit
		if hi <= lo {
			hi = lo + 1
		}
		maxVal := vals[lo]
		for j := lo + 1; j < hi; j++ {
			if vals[j] > maxVal {
				maxVal = vals[j]
			}
		}
		out[i] = maxVal
	}
	return out
}
