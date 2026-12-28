package nat

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/lllujohn/tongle/internal/platform"
)

const (
	stunHeaderSize      = 20
	stunMagicCookie     = uint32(0x2112A442)
	stunBindingRequest  = uint16(0x0001)
	stunBindingResponse = uint16(0x0101)
	attrMappedAddress   = uint16(0x0001)
	attrXORMappedAddr   = uint16(0x0020)
)

// Target 是一个解析好 IP 的 STUN 探测目标。
type Target struct {
	Host string
	Port int
	IP   netip.Addr
}

// Sample 是一次成功的 STUN 响应样本。
type Sample struct {
	Target Target
	Mapped netip.AddrPort
	RTT    time.Duration
}

// Prober 抽象 STUN 探针收发，便于测试注入。
type Prober interface {
	Probe(ctx context.Context, targets []Target, timeout time.Duration) ([]Sample, error)
}

type udpProber struct{}

func isDefaultUDPProber(p Prober) bool {
	if p == nil {
		return true
	}
	switch p.(type) {
	case udpProber, *udpProber:
		return true
	default:
		return false
	}
}

func (udpProber) Probe(ctx context.Context, targets []Target, timeout time.Duration) ([]Sample, error) {
	if len(targets) == 0 {
		return nil, nil
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, fmt.Errorf("打开本地 UDP 端口失败：%w", err)
	}
	defer conn.Close()
	return probeWithConn(ctx, conn, targets, timeout)
}

// defaultBoundProbe 将单个 IPv4 UDP socket 绑定到指定物理网卡后再发 STUN 探测包。
// 绑定失败时立刻关闭 socket 并返回 boundOK=false，不发出任何数据包。
func defaultBoundProbe(ctx context.Context, iface platform.Interface, targets []Target, timeout time.Duration) ([]Sample, bool, error) {
	if len(targets) == 0 {
		return nil, false, nil
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, false, fmt.Errorf("打开本地 UDP 端口失败：%w", err)
	}
	if !bindUDPToInterface(conn, iface) {
		_ = conn.Close()
		return nil, false, nil
	}
	defer conn.Close()
	samples, perr := probeWithConn(ctx, conn, targets, timeout)
	return samples, true, perr
}

func probeWithConn(ctx context.Context, conn *net.UDPConn, targets []Target, timeout time.Duration) ([]Sample, error) {

	type pending struct {
		idx    int
		target Target
		addr   *net.UDPAddr
		req    []byte
		sentAt time.Time
		done   bool
	}
	reqs := make([]*pending, len(targets))
	byTxID := make(map[[12]byte]*pending, len(targets))

	for i, tgt := range targets {
		var txID [12]byte
		if _, err := rand.Read(txID[:]); err != nil {
			return nil, err
		}
		p := &pending{
			idx:    i,
			target: tgt,
			addr:   &net.UDPAddr{IP: tgt.IP.AsSlice(), Port: tgt.Port},
			req:    buildBindingRequest(txID),
			sentAt: time.Now(),
		}
		reqs[i] = p
		byTxID[txID] = p
	}

	// 同一个 UDP socket 向所有不同 IP 的服务器发送 Binding Request，确保本机源端口一致。
	sentAny := false
	for _, p := range reqs {
		p.sentAt = time.Now()
		if _, werr := conn.WriteToUDP(p.req, p.addr); werr == nil {
			sentAny = true
		} else {
			p.done = true // 发送直接失败的跳过等待
		}
	}
	if !sentAny {
		return nil, errors.New("所有 STUN 服务器 UDP 发送均失败")
	}

	deadline := time.Now().Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}

	// 若单次等待 >= 800ms，在过半时对未回应的目标重发一次（UDP 可能偶发丢包）。
	retried := false
	retryAt := time.Now().Add(timeout / 2)
	if timeout < 800*time.Millisecond {
		retried = true
	}

	doneCtx := make(chan struct{})
	defer close(doneCtx)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetReadDeadline(time.Now())
		case <-doneCtx:
		}
	}()

	results := make([]*Sample, len(targets))
	answered := 0
	buf := make([]byte, 1500)

	for answered < len(targets) && time.Now().Before(deadline) && ctx.Err() == nil {
		readDL := deadline
		if !retried && retryAt.Before(readDL) {
			readDL = retryAt
		}
		_ = conn.SetReadDeadline(readDL)
		n, _, rerr := conn.ReadFromUDP(buf)
		if rerr != nil {
			if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
				if !retried && time.Now().Before(deadline) && ctx.Err() == nil {
					retried = true
					for _, p := range reqs {
						if !p.done {
							p.sentAt = time.Now()
							_, _ = conn.WriteToUDP(p.req, p.addr)
						}
					}
					continue
				}
				break
			}
			break
		}
		if n < stunHeaderSize {
			continue
		}
		var txID [12]byte
		copy(txID[:], buf[8:20])
		p, ok := byTxID[txID]
		if !ok || p.done {
			continue
		}
		mapped, perr := parseBindingResponse(buf[:n], txID)
		if perr != nil {
			continue
		}
		p.done = true
		answered++
		results[p.idx] = &Sample{
			Target: p.target,
			Mapped: mapped,
			RTT:    time.Since(p.sentAt),
		}
	}

	out := make([]Sample, 0, answered)
	for _, s := range results {
		if s != nil {
			out = append(out, *s)
		}
	}
	return out, nil
}

// buildBindingRequest 构造标准 20 字节 RFC 5389 STUN Binding Request。
func buildBindingRequest(txID [12]byte) []byte {
	pkt := make([]byte, stunHeaderSize)
	binary.BigEndian.PutUint16(pkt[0:2], stunBindingRequest)
	binary.BigEndian.PutUint16(pkt[2:4], 0)
	binary.BigEndian.PutUint32(pkt[4:8], stunMagicCookie)
	copy(pkt[8:20], txID[:])
	return pkt
}

// parseBindingResponse 解析 RFC 5389 Binding Success Response 中的映射地址。
func parseBindingResponse(pkt []byte, txID [12]byte) (netip.AddrPort, error) {
	if len(pkt) < stunHeaderSize {
		return netip.AddrPort{}, errors.New("STUN 响应过短")
	}
	msgType := binary.BigEndian.Uint16(pkt[0:2])
	if msgType != stunBindingResponse {
		return netip.AddrPort{}, fmt.Errorf("非 Binding Success 响应：0x%04x", msgType)
	}
	msgLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if stunHeaderSize+msgLen > len(pkt) {
		return netip.AddrPort{}, errors.New("STUN 响应长度越界")
	}
	if binary.BigEndian.Uint32(pkt[4:8]) != stunMagicCookie {
		return netip.AddrPort{}, errors.New("STUN Magic Cookie 不匹配")
	}
	if !bytes.Equal(pkt[8:20], txID[:]) {
		return netip.AddrPort{}, errors.New("STUN Transaction ID 不匹配")
	}

	var xorAddr, mappedAddr netip.AddrPort
	off := stunHeaderSize
	end := stunHeaderSize + msgLen

	for off+4 <= end {
		attrType := binary.BigEndian.Uint16(pkt[off : off+2])
		attrLen := int(binary.BigEndian.Uint16(pkt[off+2 : off+4]))
		valStart := off + 4
		valEnd := valStart + attrLen
		if valEnd > end {
			break
		}
		val := pkt[valStart:valEnd]
		switch attrType {
		case attrXORMappedAddr:
			if ap, ok := decodeMappedAttr(val, true, txID); ok {
				xorAddr = ap
			}
		case attrMappedAddress:
			if ap, ok := decodeMappedAttr(val, false, txID); ok {
				mappedAddr = ap
			}
		}
		off = valEnd
		if rem := attrLen % 4; rem != 0 {
			off += 4 - rem
		}
	}

	if xorAddr.IsValid() {
		return xorAddr, nil
	}
	if mappedAddr.IsValid() {
		return mappedAddr, nil
	}
	return netip.AddrPort{}, errors.New("STUN 响应未包含映射地址")
}

func decodeMappedAttr(val []byte, xor bool, txID [12]byte) (netip.AddrPort, bool) {
	if len(val) < 8 {
		return netip.AddrPort{}, false
	}
	family := val[1]
	port := binary.BigEndian.Uint16(val[2:4])
	if xor {
		port ^= uint16(stunMagicCookie >> 16)
	}
	var cookie [4]byte
	binary.BigEndian.PutUint32(cookie[:], stunMagicCookie)

	switch family {
	case 0x01: // IPv4
		var b [4]byte
		copy(b[:], val[4:8])
		if xor {
			for i := 0; i < 4; i++ {
				b[i] ^= cookie[i]
			}
		}
		return netip.AddrPortFrom(netip.AddrFrom4(b), port), true
	case 0x02: // IPv6
		if len(val) < 20 {
			return netip.AddrPort{}, false
		}
		var b [16]byte
		copy(b[:], val[4:20])
		if xor {
			var mask [16]byte
			copy(mask[0:4], cookie[:])
			copy(mask[4:16], txID[:])
			for i := 0; i < 16; i++ {
				b[i] ^= mask[i]
			}
		}
		return netip.AddrPortFrom(netip.AddrFrom16(b), port), true
	default:
		return netip.AddrPort{}, false
	}
}
