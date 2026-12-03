package engine

import (
	"encoding/binary"
	"math/rand"
	"net"
)

const (
	protoICMP = 1
	protoTCP  = 6
	protoUDP  = 17

	tcpFlagSYN = 0x02
	tcpFlagACK = 0x10
)

// sumBytes folds a byte slice into a 32-bit ones-complement accumulator.
func sumBytes(sum uint32, b []byte) uint32 {
	i := 0
	for ; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if i < len(b) {
		sum += uint32(b[i]) << 8
	}
	return sum
}

func foldChecksum(sum uint32) uint16 {
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func checksum(b []byte) uint16 {
	return foldChecksum(sumBytes(0, b))
}

func sumPseudo(src, dst net.IP, proto uint8, length int) uint32 {
	var sum uint32
	sum = sumBytes(sum, src.To4())
	sum = sumBytes(sum, dst.To4())
	sum += uint32(proto)
	sum += uint32(length)
	return sum
}

// fillIPv4 writes a 20-byte IPv4 header. payloadLen is the length after the header.
func fillIPv4(h []byte, src, dst net.IP, proto uint8, payloadLen int, id uint16, ttl uint8) {
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], uint16(20+payloadLen))
	binary.BigEndian.PutUint16(h[4:6], id)
	binary.BigEndian.PutUint16(h[6:8], 0x4000) // DF
	h[8] = ttl
	h[9] = proto
	copy(h[12:16], src.To4())
	copy(h[16:20], dst.To4())
	binary.BigEndian.PutUint16(h[10:12], checksum(h[:20]))
}

// buildTCPPacket returns a complete 40-byte IPv4+TCP segment.
func buildTCPPacket(src, dst net.IP, srcPort, dstPort uint16, seq, ack uint32, flags uint8, id uint16) []byte {
	pkt := make([]byte, 40)
	fillIPv4(pkt[:20], src, dst, protoTCP, 20, id, 64)
	tcp := pkt[20:]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = 5 << 4
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	sum := sumPseudo(src, dst, protoTCP, len(tcp))
	sum = sumBytes(sum, tcp)
	binary.BigEndian.PutUint16(tcp[16:18], foldChecksum(sum))
	return pkt
}

// buildUDPPacket returns a complete IPv4+UDP datagram.
func buildUDPPacket(src, dst net.IP, srcPort, dstPort uint16, payload []byte, id uint16) []byte {
	pkt := make([]byte, 20+8+len(payload))
	fillIPv4(pkt[:20], src, dst, protoUDP, 8+len(payload), id, 64)
	udp := pkt[20 : 20+8]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(8+len(payload)))
	copy(pkt[28:], payload)
	sum := sumPseudo(src, dst, protoUDP, 8+len(payload))
	sum = sumBytes(sum, udp)
	sum = sumBytes(sum, payload)
	cs := foldChecksum(sum)
	if cs == 0 {
		cs = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:8], cs)
	return pkt
}

// buildICMPEcho returns an ICMP echo request without an IP header.
func buildICMPEcho(id, seq uint16, payload []byte) []byte {
	msg := make([]byte, 8+len(payload))
	msg[0] = 8
	msg[1] = 0
	binary.BigEndian.PutUint16(msg[4:6], id)
	binary.BigEndian.PutUint16(msg[6:8], seq)
	copy(msg[8:], payload)
	binary.BigEndian.PutUint16(msg[2:4], checksum(msg))
	return msg
}

// randomSpoofIP picks a globally routable-looking unicast v4 address.
// Excluded: 0/8, 127/8, and 224/4 (multicast + reserved 240/4).
func randomSpoofIP(r *rand.Rand) net.IP {
	for {
		ip := make(net.IP, 4)
		binary.BigEndian.PutUint32(ip, r.Uint32())
		if ip[0] == 0 || ip[0] == 127 || ip[0] >= 224 {
			continue
		}
		return ip
	}
}

func newRand() *rand.Rand {
	return rand.New(rand.NewSource(rand.Int63()))
}
