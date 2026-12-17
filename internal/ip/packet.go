package ip

import (
	"encoding/binary"
	"net/netip"
)

const (
	ipv4HeaderLength = 20
	ipv6HeaderLength = 40
	udpHeaderLength  = 8
	protocolICMPv6   = 58
	protocolUDP      = 17
)

func ipv6Packet(src, dst netip.Addr, protocol, hopLimit byte, size int) []byte {
	packet := make([]byte, ipv6HeaderLength+size)
	packet[0] = 0x60
	binary.BigEndian.PutUint16(packet[4:], uint16(size))
	packet[6], packet[7] = protocol, hopLimit
	copy(packet[8:24], src.AsSlice())
	copy(packet[24:40], dst.AsSlice())
	return packet
}

func udpPacket(src, dst netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	size := udpHeaderLength + len(payload)
	var packet, udp []byte
	offset := 8
	if src.Is4() {
		packet = make([]byte, ipv4HeaderLength+size)
		packet[0], packet[8], packet[9] = 0x45, 64, protocolUDP
		binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
		copy(packet[12:16], src.AsSlice())
		copy(packet[16:20], dst.AsSlice())
		binary.BigEndian.PutUint16(packet[10:], checksum(packet[:ipv4HeaderLength], 0))
		udp = packet[ipv4HeaderLength:]
		offset = 12
	} else {
		packet = ipv6Packet(src, dst, protocolUDP, 1, size)
		udp = packet[ipv6HeaderLength:]
	}
	binary.BigEndian.PutUint16(udp, srcPort)
	binary.BigEndian.PutUint16(udp[2:], dstPort)
	binary.BigEndian.PutUint16(udp[4:], uint16(size))
	copy(udp[8:], payload)
	value := checksum(packet[offset:], uint32(protocolUDP+size))
	if value == 0 {
		value = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:], value)
	return packet
}

func udpPayload(packet []byte, offset int, srcPort, dstPort uint16) []byte {
	if len(packet) < offset+udpHeaderLength {
		return nil
	}
	udp := packet[offset:]
	if binary.BigEndian.Uint16(udp) != srcPort || binary.BigEndian.Uint16(udp[2:]) != dstPort {
		return nil
	}
	size := int(binary.BigEndian.Uint16(udp[4:]))
	if size < udpHeaderLength || size > len(udp) {
		return nil
	}
	return udp[udpHeaderLength:size]
}

func checksum(data []byte, sum uint32) uint16 {
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data))
		data = data[2:]
	}
	if len(data) != 0 {
		sum += uint32(data[0]) << 8
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}
