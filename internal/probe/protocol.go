// Package probe 实现通了（tongle）的双端 90 秒带认证 UDP 串流探针协议。
//
// 仅依赖 Go 1.22 标准库，无 CGO、无外部命令调用。
package probe

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

const (
	// Magic 是 4 字节协议魔数。
	Magic = "TGLP"
	// ProtocolVersion 是当前探针协议版本号。
	ProtocolVersion uint8 = 1

	// 报文类型。
	TypeHello             uint8 = 1
	TypeHelloAck          uint8 = 2
	TypeMTUProbe          uint8 = 3
	TypeMTUAck            uint8 = 4
	TypeBurst             uint8 = 5
	TypeBurstAck          uint8 = 6
	TypeBye               uint8 = 7
	TypeDownlinkReq       uint8 = 8
	TypeDownlinkData      uint8 = 9
	TypeDownlinkHeartbeat uint8 = 10
	TypeDownlinkFin       uint8 = 11

	// Flags 位掩码。
	FlagDFEnforced uint16 = 1 << 0

	// 报文尺寸常量（字节）。
	HeaderSize            = 36
	AckBodySize           = 12 // 8B ServerRecvUnixNano + 4B ReceivedLen
	AckFullSize           = HeaderSize + AckBodySize
	CookieSize            = 8
	HelloV2Size           = 64
	HelloAckV2Size        = AckFullSize + CookieSize // 56: 36B Header + 12B AckPayload + 8B Cookie
	DownlinkReqSize       = 64                       // 36B Header + 8B Cookie + 2B DurationMS + 2B BitrateMbps + 2B PayloadBytes + 14B zero
	DownlinkHeartbeatSize = 56                       // 36B Header + 8B Cookie + 12B zero
	DownlinkFinSize       = 48                       // 36B Header + 4B TotalSentPackets + 4B TotalFrames + 4B ActualDurationMS
	IPv4Overhead          = 28                       // 20B IPv4 + 8B UDP
	IPv6Overhead          = 48                       // 40B IPv6 + 8B UDP

	tokenMinLen  = 8
	tokenMaxLen  = 64
	macPrefixLen = 8
	headerMACOff = 28
)

var (
	magicBytes = [4]byte{'T', 'G', 'L', 'P'}

	// ErrInvalidPacket 表示报文长度、魔数、版本、类型或校验失败。
	ErrInvalidPacket = errors.New("无效的探针报文")
)

// PairingTarget 描述解析后的配对目标。
type PairingTarget struct {
	Host  string
	Addr  netip.Addr
	Port  int
	Token string
}

// String 输出规范化的配对码格式 `<host>:<port>#<token>`（IPv6 自动加方括号）。
func (p PairingTarget) String() string {
	host := p.Host
	if host == "" && p.Addr.IsValid() {
		host = p.Addr.String()
	}
	if p.Addr.IsValid() && p.Addr.Unmap().Is6() {
		host = p.Addr.Unmap().String()
	}
	return net.JoinHostPort(host, strconv.Itoa(p.Port)) + "#" + p.Token
}

// GenerateToken 生成 6 字节随机令牌，编码为 12 位小写十六进制字符。
func GenerateToken() (string, error) {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("生成随机令牌失败：%w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

func validateToken(token string) error {
	if len(token) < tokenMinLen || len(token) > tokenMaxLen {
		return fmt.Errorf("配对令牌长度需在 %d 到 %d 个字符之间", tokenMinLen, tokenMaxLen)
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		isDigit := c >= '0' && c <= '9'
		isLower := c >= 'a' && c <= 'z'
		isUpper := c >= 'A' && c <= 'Z'
		if !isDigit && !isLower && !isUpper {
			return fmt.Errorf("配对令牌只能包含字母或数字")
		}
	}
	return nil
}

// ParsePairingCode 解析 `<host>:<port>#<token>` 格式配对码。
// 支持可选的 `tongle://` 前缀以及 IPv6 `[addr]:port#token` 形式。
func ParsePairingCode(raw string) (PairingTarget, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return PairingTarget{}, errors.New("配对码不能为空，格式为 <IP>:<端口>#<令牌>")
	}
	if len(s) >= len("tongle://") && strings.EqualFold(s[:len("tongle://")], "tongle://") {
		s = s[len("tongle://"):]
	}

	addrPart, token, ok := strings.Cut(s, "#")
	if !ok {
		return PairingTarget{}, errors.New("配对码缺少 # 令牌部分，格式为 <IP>:<端口>#<令牌>")
	}
	if strings.Contains(token, "#") {
		return PairingTarget{}, errors.New("配对码格式有误：包含多余的 # 字符")
	}
	if err := validateToken(token); err != nil {
		return PairingTarget{}, err
	}

	host, portStr, err := net.SplitHostPort(addrPart)
	if err != nil {
		return PairingTarget{}, errors.New("配对码地址或端口格式有误；IPv6 请写成 [地址]:端口#令牌")
	}
	if portStr == "" {
		return PairingTarget{}, errors.New("配对码端口不能为空")
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return PairingTarget{}, fmt.Errorf("配对码端口 %q 不是有效数字", portStr)
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return PairingTarget{}, fmt.Errorf("配对码端口 %q 超出有效范围（1–65535）", portStr)
	}

	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.IsValid() || addr.Zone() != "" {
		return PairingTarget{}, fmt.Errorf("配对码地址 %q 不是有效的 IP 地址", host)
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() {
		return PairingTarget{}, fmt.Errorf("配对码地址 %q 不能是未指定地址（0.0.0.0 或 ::）", host)
	}

	return PairingTarget{
		Host:  addr.String(),
		Addr:  addr,
		Port:  port,
		Token: token,
	}, nil
}

// Header 是 36 字节大端探针报文头（不包含尾部 8 字节 HMAC 字段本身）。
type Header struct {
	Version            uint8
	Type               uint8
	Flags              uint16
	Seq                uint32
	FrameMeta          uint32
	ClientSendUnixNano int64
	PayloadLen         uint32
}

// AckPayload 是 48 字节完整 ACK 报文携带的 12 字节正文。
type AckPayload struct {
	ServerRecvUnixNano int64
	ReceivedLen        uint32
	HasBody            bool
}

// PackFrameMeta 将帧号和帧内包序号编码进 32 位元数据字段。
func PackFrameMeta(frameID, pktIdx uint16) uint32 {
	return uint32(frameID)<<16 | uint32(pktIdx)
}

// UnpackFrameMeta 从 32 位元数据字段解出帧号和帧内包序号。
func UnpackFrameMeta(meta uint32) (frameID, pktIdx uint16) {
	return uint16(meta >> 16), uint16(meta & 0xffff)
}

func isValidMsgType(t uint8) bool {
	return t >= TypeHello && t <= TypeDownlinkFin
}

// computeCookie 计算绑定源 IP:端口与令牌的 8 字节防放大源地址 Cookie。
func computeCookie(secret [16]byte, addr *net.UDPAddr, token string) [CookieSize]byte {
	var ip16 [16]byte
	var port uint16
	if addr != nil {
		if addr.IP != nil {
			if ip := addr.IP.To16(); ip != nil {
				copy(ip16[:], ip)
			}
		}
		if addr.Port >= 0 && addr.Port <= 65535 {
			port = uint16(addr.Port)
		}
	}
	var portBE [2]byte
	binary.BigEndian.PutUint16(portBE[:], port)

	mac := hmac.New(sha256.New, secret[:])
	_, _ = mac.Write(ip16[:])
	_, _ = mac.Write(portBE[:])
	_, _ = mac.Write([]byte(token))
	var full [32]byte
	mac.Sum(full[:0])
	var out [CookieSize]byte
	copy(out[:], full[:CookieSize])
	return out
}

// DownlinkReq 描述下行压测请求报文正文。
type DownlinkReq struct {
	Cookie       [CookieSize]byte
	DurationMS   uint16
	BitrateMbps  uint16
	PayloadBytes uint16
}

// DownlinkFin 描述下行压测结束统计报文正文。
type DownlinkFin struct {
	TotalSentPackets uint32
	TotalFrames      uint32
	ActualDurationMS uint32
}

func computeMAC(header28 []byte, token string) [macPrefixLen]byte {
	mac := hmac.New(sha256.New, []byte(token))
	_, _ = mac.Write(header28[:headerMACOff])
	var full [32]byte
	mac.Sum(full[:0])
	var out [macPrefixLen]byte
	copy(out[:], full[:macPrefixLen])
	return out
}

// EncodeHeader 将 36 字节报文头写入 dst，并计算 HMAC-SHA256 前 8 字节签名。
func EncodeHeader(dst []byte, h Header, token string) error {
	if len(dst) < HeaderSize {
		return fmt.Errorf("报文缓冲区太小：%d < %d", len(dst), HeaderSize)
	}
	if !isValidMsgType(h.Type) {
		return fmt.Errorf("未知的探针报文类型：%d", h.Type)
	}
	ver := h.Version
	if ver == 0 {
		ver = ProtocolVersion
	}
	copy(dst[0:4], magicBytes[:])
	dst[4] = ver
	dst[5] = h.Type
	binary.BigEndian.PutUint16(dst[6:8], h.Flags)
	binary.BigEndian.PutUint32(dst[8:12], h.Seq)
	binary.BigEndian.PutUint32(dst[12:16], h.FrameMeta)
	binary.BigEndian.PutUint64(dst[16:24], uint64(h.ClientSendUnixNano))
	binary.BigEndian.PutUint32(dst[24:28], h.PayloadLen)
	tag := computeMAC(dst[:headerMACOff], token)
	copy(dst[28:36], tag[:])
	return nil
}

// DecodeHeader 解析并校验 36 字节报文头及其 HMAC 签名（使用常量时间比较）。
func DecodeHeader(src []byte, token string) (Header, error) {
	if len(src) < HeaderSize {
		return Header{}, ErrInvalidPacket
	}
	if src[0] != magicBytes[0] || src[1] != magicBytes[1] || src[2] != magicBytes[2] || src[3] != magicBytes[3] {
		return Header{}, ErrInvalidPacket
	}
	if src[4] != ProtocolVersion {
		return Header{}, ErrInvalidPacket
	}
	msgType := src[5]
	if !isValidMsgType(msgType) {
		return Header{}, ErrInvalidPacket
	}
	expected := computeMAC(src[:headerMACOff], token)
	if !hmac.Equal(src[28:36], expected[:]) {
		return Header{}, ErrInvalidPacket
	}
	return Header{
		Version:            src[4],
		Type:               msgType,
		Flags:              binary.BigEndian.Uint16(src[6:8]),
		Seq:                binary.BigEndian.Uint32(src[8:12]),
		FrameMeta:          binary.BigEndian.Uint32(src[12:16]),
		ClientSendUnixNano: int64(binary.BigEndian.Uint64(src[16:24])),
		PayloadLen:         binary.BigEndian.Uint32(src[24:28]),
	}, nil
}

// EncodePacket 构造总长度为 totalSize 的请求报文并填入确定性负载字节。
func EncodePacket(dst []byte, h Header, totalSize int, token string) ([]byte, error) {
	if totalSize < HeaderSize {
		return nil, fmt.Errorf("报文长度不能小于 %d 字节", HeaderSize)
	}
	if len(dst) < totalSize {
		return nil, fmt.Errorf("报文缓冲区太小：%d < %d", len(dst), totalSize)
	}
	payloadLen := totalSize - HeaderSize
	h.Version = ProtocolVersion
	h.PayloadLen = uint32(payloadLen)
	if err := EncodeHeader(dst[:totalSize], h, token); err != nil {
		return nil, err
	}
	for i := HeaderSize; i < totalSize; i++ {
		dst[i] = byte(i + int(h.Seq))
	}
	return dst[:totalSize], nil
}

// EncodeAckPacket 构造受防放大约束的 ACK 响应：
// 请求 >= 48B 时返回完整 48B ACK；请求在 36..47B 时截断为 36B 报文头。
// 在所有合法输入下严格保证 len(response) <= len(request)。
func EncodeAckPacket(dst []byte, req Header, ackType uint8, flags uint16, serverRecvUnixNano int64, incomingLen int, token string) ([]byte, error) {
	if incomingLen < HeaderSize {
		return nil, ErrInvalidPacket
	}
	if incomingLen < AckFullSize {
		if len(dst) < HeaderSize {
			return nil, fmt.Errorf("ACK 缓冲区太小：%d < %d", len(dst), HeaderSize)
		}
		h := Header{
			Version:            ProtocolVersion,
			Type:               ackType,
			Flags:              flags,
			Seq:                req.Seq,
			FrameMeta:          req.FrameMeta,
			ClientSendUnixNano: req.ClientSendUnixNano,
			PayloadLen:         0,
		}
		if err := EncodeHeader(dst[:HeaderSize], h, token); err != nil {
			return nil, err
		}
		return dst[:HeaderSize], nil
	}

	if len(dst) < AckFullSize {
		return nil, fmt.Errorf("ACK 缓冲区太小：%d < %d", len(dst), AckFullSize)
	}
	h := Header{
		Version:            ProtocolVersion,
		Type:               ackType,
		Flags:              flags,
		Seq:                req.Seq,
		FrameMeta:          req.FrameMeta,
		ClientSendUnixNano: req.ClientSendUnixNano,
		PayloadLen:         AckBodySize,
	}
	if err := EncodeHeader(dst[:AckFullSize], h, token); err != nil {
		return nil, err
	}
	binary.BigEndian.PutUint64(dst[HeaderSize:HeaderSize+8], uint64(serverRecvUnixNano))
	binary.BigEndian.PutUint32(dst[HeaderSize+8:AckFullSize], uint32(incomingLen))
	return dst[:AckFullSize], nil
}

// DecodeAck 解析并验证服务端返回的 ACK 报文（兼容 36B 截断版与 48B 完整版）。
func DecodeAck(src []byte, token string) (Header, AckPayload, error) {
	hdr, err := DecodeHeader(src, token)
	if err != nil {
		return Header{}, AckPayload{}, err
	}
	if hdr.PayloadLen >= AckBodySize && len(src) >= AckFullSize {
		return hdr, AckPayload{
			ServerRecvUnixNano: int64(binary.BigEndian.Uint64(src[HeaderSize : HeaderSize+8])),
			ReceivedLen:        binary.BigEndian.Uint32(src[HeaderSize+8 : AckFullSize]),
			HasBody:            true,
		}, nil
	}
	return hdr, AckPayload{}, nil
}

// EncodeHelloAckPacket 构造 TypeHelloAck 响应：
// 请求 >= 56B 时返回 56B（附带 8B 源地址 Cookie）；请求 < 56B 时退化为 48B/36B，严格保证 len(resp) <= len(req)。
func EncodeHelloAckPacket(dst []byte, req Header, flags uint16, serverRecvUnixNano int64, incomingLen int, cookie [CookieSize]byte, token string) ([]byte, error) {
	if incomingLen < HelloAckV2Size {
		return EncodeAckPacket(dst, req, TypeHelloAck, flags, serverRecvUnixNano, incomingLen, token)
	}
	if len(dst) < HelloAckV2Size {
		return nil, fmt.Errorf("HelloAckV2 缓冲区太小：%d < %d", len(dst), HelloAckV2Size)
	}
	h := Header{
		Version:            ProtocolVersion,
		Type:               TypeHelloAck,
		Flags:              flags,
		Seq:                req.Seq,
		FrameMeta:          req.FrameMeta,
		ClientSendUnixNano: req.ClientSendUnixNano,
		PayloadLen:         AckBodySize + CookieSize,
	}
	if err := EncodeHeader(dst[:HelloAckV2Size], h, token); err != nil {
		return nil, err
	}
	binary.BigEndian.PutUint64(dst[HeaderSize:HeaderSize+8], uint64(serverRecvUnixNano))
	binary.BigEndian.PutUint32(dst[HeaderSize+8:AckFullSize], uint32(incomingLen))
	copy(dst[AckFullSize:HelloAckV2Size], cookie[:])
	return dst[:HelloAckV2Size], nil
}

// DecodeHelloAckCookie 解析 TypeHelloAck 并提取可选的 8 字节源地址 Cookie。
func DecodeHelloAckCookie(src []byte, token string) (Header, AckPayload, [CookieSize]byte, bool, error) {
	hdr, ack, err := DecodeAck(src, token)
	if err != nil {
		return Header{}, AckPayload{}, [CookieSize]byte{}, false, err
	}
	var cookie [CookieSize]byte
	if hdr.PayloadLen >= AckBodySize+CookieSize && len(src) >= HelloAckV2Size {
		copy(cookie[:], src[AckFullSize:HelloAckV2Size])
		return hdr, ack, cookie, true, nil
	}
	return hdr, ack, cookie, false, nil
}

// EncodeDownlinkReq 构造 64 字节下行压测请求报文。
func EncodeDownlinkReq(dst []byte, h Header, req DownlinkReq, token string) ([]byte, error) {
	if len(dst) < DownlinkReqSize {
		return nil, fmt.Errorf("DownlinkReq 缓冲区太小：%d < %d", len(dst), DownlinkReqSize)
	}
	clear(dst[HeaderSize:DownlinkReqSize])
	h.Version = ProtocolVersion
	h.Type = TypeDownlinkReq
	h.PayloadLen = DownlinkReqSize - HeaderSize
	if err := EncodeHeader(dst[:DownlinkReqSize], h, token); err != nil {
		return nil, err
	}
	copy(dst[HeaderSize:HeaderSize+CookieSize], req.Cookie[:])
	binary.BigEndian.PutUint16(dst[HeaderSize+CookieSize:HeaderSize+CookieSize+2], req.DurationMS)
	binary.BigEndian.PutUint16(dst[HeaderSize+CookieSize+2:HeaderSize+CookieSize+4], req.BitrateMbps)
	binary.BigEndian.PutUint16(dst[HeaderSize+CookieSize+4:HeaderSize+CookieSize+6], req.PayloadBytes)
	return dst[:DownlinkReqSize], nil
}

// DecodeDownlinkReq 解析并验证 64 字节下行压测请求报文（Cookie 需由调用方常量时间核验）。
func DecodeDownlinkReq(src []byte, token string) (Header, DownlinkReq, error) {
	if len(src) < DownlinkReqSize {
		return Header{}, DownlinkReq{}, ErrInvalidPacket
	}
	hdr, err := DecodeHeader(src, token)
	if err != nil {
		return Header{}, DownlinkReq{}, err
	}
	if hdr.Type != TypeDownlinkReq || uint64(hdr.PayloadLen) > uint64(len(src)-HeaderSize) || hdr.PayloadLen < CookieSize+6 {
		return Header{}, DownlinkReq{}, ErrInvalidPacket
	}
	var req DownlinkReq
	copy(req.Cookie[:], src[HeaderSize:HeaderSize+CookieSize])
	req.DurationMS = binary.BigEndian.Uint16(src[HeaderSize+CookieSize : HeaderSize+CookieSize+2])
	req.BitrateMbps = binary.BigEndian.Uint16(src[HeaderSize+CookieSize+2 : HeaderSize+CookieSize+4])
	req.PayloadBytes = binary.BigEndian.Uint16(src[HeaderSize+CookieSize+4 : HeaderSize+CookieSize+6])
	return hdr, req, nil
}

// EncodeDownlinkHeartbeat 构造 56 字节下行保活心跳报文。
func EncodeDownlinkHeartbeat(dst []byte, h Header, cookie [CookieSize]byte, token string) ([]byte, error) {
	if len(dst) < DownlinkHeartbeatSize {
		return nil, fmt.Errorf("DownlinkHeartbeat 缓冲区太小：%d < %d", len(dst), DownlinkHeartbeatSize)
	}
	clear(dst[HeaderSize:DownlinkHeartbeatSize])
	h.Version = ProtocolVersion
	h.Type = TypeDownlinkHeartbeat
	h.PayloadLen = DownlinkHeartbeatSize - HeaderSize
	if err := EncodeHeader(dst[:DownlinkHeartbeatSize], h, token); err != nil {
		return nil, err
	}
	copy(dst[HeaderSize:HeaderSize+CookieSize], cookie[:])
	return dst[:DownlinkHeartbeatSize], nil
}

// DecodeDownlinkHeartbeat 解析并验证 56 字节下行保活心跳报文（Cookie 需由调用方常量时间核验）。
func DecodeDownlinkHeartbeat(src []byte, token string) (Header, [CookieSize]byte, error) {
	if len(src) < DownlinkHeartbeatSize {
		return Header{}, [CookieSize]byte{}, ErrInvalidPacket
	}
	hdr, err := DecodeHeader(src, token)
	if err != nil {
		return Header{}, [CookieSize]byte{}, err
	}
	if hdr.Type != TypeDownlinkHeartbeat || uint64(hdr.PayloadLen) > uint64(len(src)-HeaderSize) || hdr.PayloadLen < CookieSize {
		return Header{}, [CookieSize]byte{}, ErrInvalidPacket
	}
	var cookie [CookieSize]byte
	copy(cookie[:], src[HeaderSize:HeaderSize+CookieSize])
	return hdr, cookie, nil
}

// EncodeDownlinkFin 构造 48 字节下行结束统计报文。
func EncodeDownlinkFin(dst []byte, h Header, fin DownlinkFin, token string) ([]byte, error) {
	if len(dst) < DownlinkFinSize {
		return nil, fmt.Errorf("DownlinkFin 缓冲区太小：%d < %d", len(dst), DownlinkFinSize)
	}
	h.Version = ProtocolVersion
	h.Type = TypeDownlinkFin
	h.PayloadLen = DownlinkFinSize - HeaderSize
	if err := EncodeHeader(dst[:DownlinkFinSize], h, token); err != nil {
		return nil, err
	}
	binary.BigEndian.PutUint32(dst[HeaderSize:HeaderSize+4], fin.TotalSentPackets)
	binary.BigEndian.PutUint32(dst[HeaderSize+4:HeaderSize+8], fin.TotalFrames)
	binary.BigEndian.PutUint32(dst[HeaderSize+8:DownlinkFinSize], fin.ActualDurationMS)
	return dst[:DownlinkFinSize], nil
}

// DecodeDownlinkFin 解析并验证 48 字节下行结束统计报文。
func DecodeDownlinkFin(src []byte, token string) (Header, DownlinkFin, error) {
	if len(src) < DownlinkFinSize {
		return Header{}, DownlinkFin{}, ErrInvalidPacket
	}
	hdr, err := DecodeHeader(src, token)
	if err != nil {
		return Header{}, DownlinkFin{}, err
	}
	if hdr.Type != TypeDownlinkFin || uint64(hdr.PayloadLen) > uint64(len(src)-HeaderSize) || hdr.PayloadLen < 12 {
		return Header{}, DownlinkFin{}, ErrInvalidPacket
	}
	return hdr, DownlinkFin{
		TotalSentPackets: binary.BigEndian.Uint32(src[HeaderSize : HeaderSize+4]),
		TotalFrames:      binary.BigEndian.Uint32(src[HeaderSize+4 : HeaderSize+8]),
		ActualDurationMS: binary.BigEndian.Uint32(src[HeaderSize+8 : DownlinkFinSize]),
	}, nil
}
