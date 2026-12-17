package ip

import (
	"encoding/binary"
	"net/netip"
	"time"

	"github.com/insomniacslk/dhcp/rfc1035label"
)

const (
	routerSolicitation    = 133
	routerAdvertisement   = 134
	neighborSolicitation  = 135
	neighborAdvertisement = 136

	optionPrefix = 3
	optionMTU    = 5
	optionRoute  = 24
	optionRDNSS  = 25
	optionDNSSL  = 31

	flagManaged    = 0x80
	flagOther      = 0x40
	flagAutonomous = 0x40
	flagOnLink     = 0x80

	advertisementInterval = 600 * time.Second
	routerLifetime        = 1800
	validLifetime         = 2592000
	preferredLifetime     = 604800
)

var (
	allNodes   = netip.MustParseAddr("ff02::1")
	allRouters = netip.MustParseAddr("ff02::2")
)

func ndpMessage(packet []byte) []byte {
	if len(packet) < ipv6HeaderLength+8 || packet[7] != 255 || packet[41] != 0 {
		return nil
	}
	size := int(binary.BigEndian.Uint16(packet[4:]))
	if size < 8 || size > len(packet)-ipv6HeaderLength {
		return nil
	}
	return packet[ipv6HeaderLength : ipv6HeaderLength+size]
}

func writeICMPChecksum(packet []byte) {
	value := checksum(packet[8:], uint32(protocolICMPv6+len(packet)-ipv6HeaderLength))
	binary.BigEndian.PutUint16(packet[ipv6HeaderLength+2:], value)
}

func routerSolicit(local netip.Addr) []byte {
	packet := ipv6Packet(local, allRouters, protocolICMPv6, 255, 8)
	packet[ipv6HeaderLength] = routerSolicitation
	writeICMPChecksum(packet)
	return packet
}

func neighborAdvertise(target, destination netip.Addr, router bool) []byte {
	var flags byte = 0x20
	if router {
		flags |= 0x80
	}
	if destination.IsUnspecified() {
		destination = allNodes
	} else {
		flags |= 0x40
	}
	packet := ipv6Packet(target, destination, protocolICMPv6, 255, 24)
	message := packet[ipv6HeaderLength:]
	message[0], message[4] = neighborAdvertisement, flags
	copy(message[8:], target.AsSlice())
	writeICMPChecksum(packet)
	return packet
}

func (r *router) handleIPv6(packet []byte, now time.Time) ([]byte, bool) {
	if len(packet) < ipv6HeaderLength {
		return nil, false
	}
	switch packet[6] {
	case protocolICMPv6:
		message := ndpMessage(packet)
		if message == nil {
			return nil, false
		}
		src := netip.AddrFrom16([16]byte(packet[8:24]))
		switch message[0] {
		case routerSolicitation:
			if src.IsUnspecified() {
				src = allNodes
			}
			r.advertise(src)
			return r.nextAdvertisement(now), true
		case neighborSolicitation:
			if len(message) >= 24 {
				target := netip.AddrFrom16([16]byte(message[8:24]))
				if target == r.local6 || target == r.lease.Local6 {
					return neighborAdvertise(target, src, true), true
				}
			}
			return nil, true
		case neighborAdvertisement, routerAdvertisement:
			return nil, true
		}
	case protocolUDP:
		payload := udpPayload(packet, ipv6HeaderLength, dhcp6ClientPort, dhcp6ServerPort)
		if payload != nil {
			return r.handleDHCP6(netip.AddrFrom16([16]byte(packet[8:24])), payload), true
		}
	}
	return nil, false
}

func (r *router) advertise(destination netip.Addr) {
	dns := addressesForFamily(r.dns, false)
	var flags byte
	if !r.slaac.IsValid() {
		flags |= flagManaged
	}
	if len(dns) > 0 || len(r.searchDomains) > 0 {
		flags |= flagOther
	}
	limit := int(r.mtu) - ipv6HeaderLength - 16
	options := make([]byte, 0, limit)
	flush := func() {
		packet := ipv6Packet(r.local6, destination, protocolICMPv6, 255, 16+len(options))
		message := packet[ipv6HeaderLength:]
		message[0], message[4], message[5] = routerAdvertisement, 64, flags
		binary.BigEndian.PutUint16(message[6:], routerLifetime)
		copy(message[16:], options)
		writeICMPChecksum(packet)
		r.pending = append(r.pending, packet)
		options = options[:0]
	}
	reserve := func(kind byte, length int) []byte {
		if len(options)+length > limit {
			flush()
		}
		start := len(options)
		options = append(options, make([]byte, length)...)
		option := options[start:]
		option[0], option[1] = kind, byte(length/8)
		return option
	}
	mtu := reserve(optionMTU, 8)
	binary.BigEndian.PutUint32(mtu[4:], r.mtu)
	if r.slaac.IsValid() {
		prefix := netip.PrefixFrom(r.slaac, 64).Masked()
		option := reserve(optionPrefix, 32)
		option[2], option[3] = 64, flagAutonomous
		binary.BigEndian.PutUint32(option[4:], validLifetime)
		binary.BigEndian.PutUint32(option[8:], preferredLifetime)
		copy(option[16:], prefix.Addr().AsSlice())
	}
	for len(dns) > 0 {
		count := min(len(dns), 127, (limit-8)/16)
		option := reserve(optionRDNSS, 8+16*count)
		binary.BigEndian.PutUint32(option[4:], routerLifetime)
		for index, address := range dns[:count] {
			copy(option[8+index*16:], address)
		}
		dns = dns[count:]
	}
	for domains := r.searchDomains; len(domains) > 0; {
		length, count := 8, 0
		for _, domain := range domains {
			size := len(domain) + 2
			if length+size > min(limit&^7, 255*8) {
				break
			}
			length += size
			count++
		}
		if count == 0 {
			domains = domains[1:]
			continue
		}
		option := reserve(optionDNSSL, (length+7)&^7)
		binary.BigEndian.PutUint32(option[4:], routerLifetime)
		copy(option[8:], (&rfc1035label.Labels{Labels: domains[:count]}).ToBytes())
		domains = domains[count:]
	}
	for _, route := range r.routes {
		if !route.Addr().Is6() {
			continue
		}
		units := (route.Bits() + 63) / 64
		option := reserve(optionRoute, 8+8*units)
		option[2] = byte(route.Bits())
		binary.BigEndian.PutUint32(option[4:], routerLifetime)
		copy(option[8:], route.Addr().AsSlice())
	}
	flush()
}

func (r *router) nextAdvertisement(now time.Time) []byte {
	packet := r.pending[0]
	r.pending = r.pending[1:]
	if len(r.pending) == 0 {
		r.pending = nil
		r.next = now.Add(advertisementInterval)
	} else {
		r.next = now
	}
	return packet
}
