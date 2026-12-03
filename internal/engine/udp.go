package engine

import (
	"context"
	"encoding/binary"
	"math/rand"
	"net"
	"strings"
)

const udpSocketsPerWorker = 4

func (s *Session) startUDP(ctx context.Context, cfg Config) {
	dstIP := net.ParseIP(cfg.IP).To4()
	if dstIP == nil {
		return
	}
	dst := &net.UDPAddr{IP: dstIP, Port: cfg.Port}
	for i := 0; i < cfg.Threads; i++ {
		s.wg.Add(1)
		go s.udpWorker(ctx, dst, cfg.PayloadSize)
	}
}

func (s *Session) udpWorker(ctx context.Context, dst *net.UDPAddr, size int) {
	defer s.wg.Done()
	r := newRand()

	conns := make([]*net.UDPConn, 0, udpSocketsPerWorker)
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	for i := 0; i < udpSocketsPerWorker; i++ {
		c, err := net.DialUDP("udp", nil, dst)
		if err != nil {
			s.stats.errors.Add(1)
			continue
		}
		conns = append(conns, c)
	}
	if len(conns) == 0 {
		return
	}

	buf := make([]byte, size)
	idx := 0
	for ctx.Err() == nil {
		if !s.lim.acquire(ctx) {
			break
		}
		r.Read(buf)
		n, err := conns[idx%len(conns)].Write(buf)
		idx++
		s.stats.sent.Add(1)
		if n > 0 {
			s.stats.bytes.Add(uint64(n))
		}
		if err != nil {
			s.stats.errors.Add(1)
		}
	}
}

func (s *Session) startDNS(ctx context.Context, cfg Config) {
	dstIP := net.ParseIP(cfg.IP).To4()
	if dstIP == nil {
		return
	}
	dst := &net.UDPAddr{IP: dstIP, Port: cfg.Port}
	for i := 0; i < cfg.Threads; i++ {
		s.wg.Add(1)
		go s.dnsWorker(ctx, dst, cfg.Target)
	}
}

func (s *Session) dnsWorker(ctx context.Context, dst *net.UDPAddr, target string) {
	defer s.wg.Done()
	r := newRand()
	conn, err := net.DialUDP("udp", nil, dst)
	if err != nil {
		s.stats.errors.Add(1)
		return
	}
	defer conn.Close()

	suffix := dnsName(target)
	for ctx.Err() == nil {
		if !s.lim.acquire(ctx) {
			break
		}
		txid := uint16(r.Uint32())
		q := buildDNSQuery(txid, randomLabel(r)+"."+suffix)
		n, err := conn.Write(q)
		s.stats.sent.Add(1)
		if n > 0 {
			s.stats.bytes.Add(uint64(n))
		}
		if err != nil {
			s.stats.errors.Add(1)
		}
	}
}

func randomLabel(r *rand.Rand) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	n := 6 + r.Intn(6)
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[r.Intn(len(alphabet))]
	}
	return string(b)
}

func dnsName(target string) string {
	name := strings.TrimSuffix(target, ".")
	if len(name) > 200 {
		name = name[:200]
	}
	return name
}

// buildDNSQuery encodes a recursion-desired A/IN question for name.
func buildDNSQuery(id uint16, name string) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[0:2], id)
	b[2] = 0x01 // RD
	binary.BigEndian.PutUint16(b[4:6], 1)
	for _, label := range strings.Split(name, ".") {
		if len(label) > 63 {
			label = label[:63]
		}
		if label == "" {
			continue
		}
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	b = append(b, 0)
	b = append(b, 0x00, 0x01, 0x00, 0x01) // A, IN
	return b
}
