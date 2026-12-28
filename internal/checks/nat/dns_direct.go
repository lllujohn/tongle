package nat

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/lllujohn/tongle/internal/netx"
	"github.com/lllujohn/tongle/internal/platform"
)

const (
	directDNSTimeout = 1200 * time.Millisecond
	dnsTypeA         = uint16(1)
	dnsClassIN       = uint16(1)
	dnsHeaderSize    = 12
)

var directDNSServers = []string{
	"223.5.5.5:53",
	"119.29.29.29:53",
}

var errDirectBindFailed = errors.New("物理网卡绑定失败，无法发送直连 DNS 查询")

// defaultDirectResolveIP4 绕开系统 Fake-IP DNS，直接把 RFC 1035 UDP DNS A 查询
// 绑定到物理网卡发往国内公共 DNS（先 223.5.5.5:53，失败回退 119.29.29.29:53）。
func defaultDirectResolveIP4(ctx context.Context, iface platform.Interface, host string) (netip.Addr, error) {
	bindFn := func(conn *net.UDPConn) bool {
		return bindUDPToInterface(conn, iface)
	}
	return resolveIP4DirectWithServers(ctx, bindFn, directDNSServers, host, directDNSTimeout)
}

func resolveIP4DirectWithServers(
	ctx context.Context,
	bindFn func(*net.UDPConn) bool,
	servers []string,
	host string,
	timeout time.Duration,
) (netip.Addr, error) {
	host = strings.TrimSpace(host)
	if a, err := netip.ParseAddr(host); err == nil {
		a = a.Unmap()
		if !a.Is4() {
			return netip.Addr{}, fmt.Errorf("非 IPv4 地址：%s", host)
		}
		if netx.Classify(a) == netx.ClassFakeIP {
			return netip.Addr{}, fmt.Errorf("目标本身是 fake-ip 地址：%s", a)
		}
		return a, nil
	}

	if len(servers) == 0 {
		return netip.Addr{}, errors.New("未配置直连 DNS 服务器")
	}

	overallDeadline := time.Now().Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(overallDeadline) {
		overallDeadline = dl
	}

	var lastErr error
	for i, srv := range servers {
		if ctx.Err() != nil {
			return netip.Addr{}, ctx.Err()
		}
		remaining := time.Until(overallDeadline)
		if remaining <= 0 {
			if lastErr == nil {
				lastErr = context.DeadlineExceeded
			}
			break
		}
		perTry := remaining / time.Duration(len(servers)-i)
		addr, err := queryDNSAOnce(ctx, bindFn, srv, host, perTry)
		if err == nil {
			return addr, nil
		}
		if errors.Is(err, errDirectBindFailed) {
			return netip.Addr{}, err
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("直连 DNS 未解析出 %s 的 IPv4 地址", host)
	}
	return netip.Addr{}, lastErr
}

func queryDNSAOnce(
	ctx context.Context,
	bindFn func(*net.UDPConn) bool,
	server string,
	host string,
	timeout time.Duration,
) (netip.Addr, error) {
	raddr, err := net.ResolveUDPAddr("udp4", server)
	if err != nil {
		return netip.Addr{}, err
	}

	var idBuf [2]byte
	if _, err := rand.Read(idBuf[:]); err != nil {
		return netip.Addr{}, err
	}
	txID := binary.BigEndian.Uint16(idBuf[:])
	query, err := encodeDNSQuery(txID, host)
	if err != nil {
		return netip.Addr{}, err
	}

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return netip.Addr{}, err
	}
	defer conn.Close()

	if bindFn != nil && !bindFn(conn) {
		return netip.Addr{}, errDirectBindFailed
	}

	deadline := time.Now().Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	doneCtx := make(chan struct{})
	defer close(doneCtx)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetReadDeadline(time.Now())
		case <-doneCtx:
		}
	}()

	if _, err := conn.WriteToUDP(query, raddr); err != nil {
		return netip.Addr{}, err
	}

	buf := make([]byte, 1500)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		n, _, rerr := conn.ReadFromUDP(buf)
		if rerr != nil {
			return netip.Addr{}, rerr
		}
		if n < dnsHeaderSize {
			continue
		}
		// 忽略 transaction ID 不匹配或非响应包，继续等到超时。
		if binary.BigEndian.Uint16(buf[0:2]) != txID {
			continue
		}
		if binary.BigEndian.Uint16(buf[2:4])&0x8000 == 0 {
			continue
		}
		return parseDNSAResponse(buf[:n], txID)
	}
	if ctx.Err() != nil {
		return netip.Addr{}, ctx.Err()
	}
	return netip.Addr{}, fmt.Errorf("直连 DNS（%s）查询 %s 超时", server, host)
}

// encodeDNSQuery 构造标准 RFC 1035 UDP DNS A 记录查询报文（RD=1）。
func encodeDNSQuery(txID uint16, host string) ([]byte, error) {
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if host == "" {
		return nil, errors.New("DNS 域名为空")
	}
	labels := strings.Split(host, ".")
	qnameLen := 1 // 结尾 0x00
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("DNS 域名标签非法：%q", host)
		}
		qnameLen += 1 + len(label)
	}
	if qnameLen > 255 {
		return nil, fmt.Errorf("DNS 域名过长：%q", host)
	}

	pkt := make([]byte, dnsHeaderSize+qnameLen+4)
	binary.BigEndian.PutUint16(pkt[0:2], txID)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100) // RD = 1
	binary.BigEndian.PutUint16(pkt[4:6], 1)      // QDCOUNT = 1

	off := dnsHeaderSize
	for _, label := range labels {
		pkt[off] = byte(len(label))
		off++
		copy(pkt[off:], label)
		off += len(label)
	}
	pkt[off] = 0
	off++
	binary.BigEndian.PutUint16(pkt[off:off+2], dnsTypeA)
	binary.BigEndian.PutUint16(pkt[off+2:off+4], dnsClassIN)
	return pkt, nil
}

// parseDNSAResponse 解析 RFC 1035 响应中的首个非 fake-ip IPv4 A 记录，
// 支持 0xC0 压缩指针并自动跳过 CNAME 等非 A 记录。
func parseDNSAResponse(pkt []byte, txID uint16) (netip.Addr, error) {
	if len(pkt) < dnsHeaderSize {
		return netip.Addr{}, errors.New("DNS 响应过短")
	}
	if binary.BigEndian.Uint16(pkt[0:2]) != txID {
		return netip.Addr{}, errors.New("DNS Transaction ID 不匹配")
	}
	flags := binary.BigEndian.Uint16(pkt[2:4])
	if flags&0x8000 == 0 {
		return netip.Addr{}, errors.New("非 DNS 响应报文")
	}
	if rcode := flags & 0x000F; rcode != 0 {
		return netip.Addr{}, fmt.Errorf("DNS 返回错误码 RCODE=%d", rcode)
	}

	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))

	off := dnsHeaderSize
	for i := 0; i < qdCount; i++ {
		var err error
		off, err = skipDNSName(pkt, off)
		if err != nil {
			return netip.Addr{}, err
		}
		if off+4 > len(pkt) {
			return netip.Addr{}, errors.New("DNS Question 段越界")
		}
		off += 4
	}

	sawFakeIP := false
	for i := 0; i < anCount; i++ {
		var err error
		off, err = skipDNSName(pkt, off)
		if err != nil {
			return netip.Addr{}, err
		}
		if off+10 > len(pkt) {
			return netip.Addr{}, errors.New("DNS Answer 记录越界")
		}
		rrType := binary.BigEndian.Uint16(pkt[off : off+2])
		rrClass := binary.BigEndian.Uint16(pkt[off+2 : off+4])
		rdLen := int(binary.BigEndian.Uint16(pkt[off+8 : off+10]))
		off += 10
		if off+rdLen > len(pkt) {
			return netip.Addr{}, errors.New("DNS RDATA 越界")
		}
		if rrType == dnsTypeA && rrClass == dnsClassIN && rdLen == 4 {
			addr := netip.AddrFrom4([4]byte{pkt[off], pkt[off+1], pkt[off+2], pkt[off+3]})
			if netx.Classify(addr) == netx.ClassFakeIP {
				sawFakeIP = true
			} else {
				return addr, nil
			}
		}
		off += rdLen
	}

	if sawFakeIP {
		return netip.Addr{}, errors.New("DNS 响应仅包含 fake-ip 地址")
	}
	return netip.Addr{}, errors.New("DNS 响应未包含有效 IPv4 A 记录")
}

// skipDNSName 跳过 RFC 1035 域名字段，正确处理 0xC0 压缩指针并防止越界/向前指针。
func skipDNSName(pkt []byte, off int) (int, error) {
	if off < 0 || off >= len(pkt) {
		return 0, errors.New("DNS 域名偏移越界")
	}
	for labels := 0; labels <= 128; labels++ {
		if off >= len(pkt) {
			return 0, errors.New("DNS 域名截断")
		}
		length := int(pkt[off])
		if length == 0 {
			return off + 1, nil
		}
		if length&0xC0 == 0xC0 {
			if off+1 >= len(pkt) {
				return 0, errors.New("DNS 压缩指针截断")
			}
			ptr := ((length & 0x3F) << 8) | int(pkt[off+1])
			if ptr >= len(pkt) || ptr >= off {
				return 0, errors.New("DNS 压缩指针非法")
			}
			return off + 2, nil
		}
		if length&0xC0 != 0 {
			return 0, errors.New("DNS 未知标签类型")
		}
		off += 1 + length
		if off > len(pkt) {
			return 0, errors.New("DNS 域名越界")
		}
	}
	return 0, errors.New("DNS 域名标签过多")
}
