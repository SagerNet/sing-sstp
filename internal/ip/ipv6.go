package ip

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"time"

	"github.com/insomniacslk/dhcp/rfc1035label"
)

const solicitationInterval = 4 * time.Second

type ipv6Host struct {
	pendingUntil  time.Time
	dnsPending    bool
	local         netip.Addr
	peer          netip.Addr
	mtu           uint32
	next          time.Time
	retry         time.Duration
	addresses     records[netip.Addr]
	dns           records[netip.Addr]
	routes        records[netip.Prefix]
	searchDomains records[string]
	expires       time.Time
	dhcp          dhcp6Client
}

type record[T comparable] struct {
	value     T
	valid     time.Time
	preferred time.Time
}

type records[T comparable] []record[T]

func (r *records[T]) set(value T, now time.Time, valid, preferred uint32) {
	index := slices.IndexFunc(*r, func(entry record[T]) bool {
		return entry.value == value
	})
	if valid == 0 {
		if index >= 0 {
			*r = slices.Delete(*r, index, index+1)
		}
		return
	}
	entry := record[T]{value: value, valid: now.Add(time.Duration(valid) * time.Second)}
	if preferred > 0 {
		entry.preferred = now.Add(time.Duration(preferred) * time.Second)
	}
	if index < 0 {
		*r = append(*r, entry)
	} else {
		(*r)[index] = entry
	}
}

func (r records[T]) deadline(next time.Time) time.Time {
	for _, entry := range r {
		next = earlier(next, entry.valid)
		next = earlier(next, entry.preferred)
	}
	return next
}

func (r *records[T]) expire(now time.Time) {
	*r = slices.DeleteFunc(*r, func(entry record[T]) bool {
		return !entry.valid.After(now)
	})
	for i := range *r {
		if !(*r)[i].preferred.After(now) {
			(*r)[i].preferred = time.Time{}
		}
	}
}

func (h *ipv6Host) deadline() time.Time {
	return earlier(earlier(h.next, h.dhcp.next), earlier(h.expires, h.pendingUntil))
}

func (h *ipv6Host) updateExpiry() {
	next := h.addresses.deadline(time.Time{})
	next = h.dhcp.addresses.deadline(next)
	next = h.dns.deadline(next)
	next = h.routes.deadline(next)
	h.expires = h.searchDomains.deadline(next)
}

func (h *ipv6Host) tick(now time.Time) []byte {
	if !h.pendingUntil.After(now) {
		h.pendingUntil = time.Time{}
	}
	if !h.expires.IsZero() && !h.expires.After(now) {
		hadAddress := len(h.addresses) > 0
		h.addresses.expire(now)
		if hadAddress && len(h.addresses) == 0 {
			h.next, h.retry = now, 0
		}
		h.dhcp.expire(now)
		h.dns.expire(now)
		h.routes.expire(now)
		h.searchDomains.expire(now)
		h.updateExpiry()
	}
	if !h.dhcp.next.IsZero() && !h.dhcp.next.After(now) {
		h.dnsPending = false
		return h.dhcp.tick(h.local, now)
	}
	if h.next.IsZero() || h.next.After(now) {
		return nil
	}
	if h.retry == 0 {
		h.retry = solicitationInterval
	} else {
		h.dnsPending = false
		h.retry = min(h.retry*2, time.Hour)
	}
	h.next = now.Add(h.retry)
	return routerSolicit(h.local)
}

func (h *ipv6Host) configure(config *Configuration) {
	config.MTU = h.mtu
	config.IPv6Pending = !h.pendingUntil.IsZero()
	config.DNSPending = config.DNSPending || h.dnsPending
	for _, deprecated := range []bool{false, true} {
		for _, group := range []records[netip.Addr]{h.addresses, h.dhcp.addresses} {
			for _, address := range group {
				if address.preferred.IsZero() != deprecated {
					continue
				}
				prefix := netip.PrefixFrom(address.value, 128)
				if !slices.Contains(config.Addresses, prefix) {
					config.Addresses = append(config.Addresses, prefix)
				}
			}
		}
	}
	for _, resolver := range h.dns {
		config.DNS = append(config.DNS, resolver.value)
	}
	for _, address := range h.dhcp.dns {
		if !slices.Contains(config.DNS, address) {
			config.DNS = append(config.DNS, address)
		}
	}
	for _, domain := range h.searchDomains {
		config.SearchDomains = appendDomains(config.SearchDomains, domain.value)
	}
	config.SearchDomains = appendDomains(config.SearchDomains, h.dhcp.searchDomains...)
	for _, route := range h.routes {
		config.Routes = append(config.Routes, route.value)
	}
}

func (h *ipv6Host) handle(packet []byte, now time.Time, linkMTU uint32) ([]byte, bool) {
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
		case routerAdvertisement:
			if len(message) < 16 || !src.IsLinkLocalUnicast() {
				return nil, true
			}
			return h.advertisement(message, now, linkMTU), true
		case neighborSolicitation:
			if len(message) >= 24 {
				target := netip.AddrFrom16([16]byte(message[8:24]))
				matches := func(address record[netip.Addr]) bool { return address.value == target }
				if target == h.local || slices.ContainsFunc(h.dhcp.addresses, matches) || slices.ContainsFunc(h.addresses, matches) {
					return neighborAdvertise(target, src, false), true
				}
			}
			return nil, true
		case routerSolicitation, neighborAdvertisement:
			return nil, true
		}
	case protocolUDP:
		payload := udpPayload(packet, ipv6HeaderLength, dhcp6ServerPort, dhcp6ClientPort)
		if payload != nil {
			reply := h.dhcp.handle(h.local, payload, now)
			h.updateExpiry()
			if len(h.dhcp.addresses) != 0 || h.dhcp.unavailable {
				h.pendingUntil = time.Time{}
			}
			if h.dhcp.request == nil || h.dhcp.unavailable {
				h.dnsPending = false
			}
			return reply, true
		}
	}
	return nil, false
}

func (h *ipv6Host) advertisement(message []byte, now time.Time, linkMTU uint32) []byte {
	defer h.updateExpiry()
	for options := message[16:]; len(options) >= 2; {
		length := int(options[1]) * 8
		if length == 0 || length > len(options) {
			return nil
		}
		option := options[:length]
		options = options[length:]
		value := binary.BigEndian.Uint32(option[4:])
		switch option[0] {
		case optionPrefix:
			if length != 32 || option[2] > 128 {
				continue
			}
			prefix := netip.PrefixFrom(netip.AddrFrom16([16]byte(option[16:])), int(option[2])).Masked()
			if !prefix.Addr().IsGlobalUnicast() {
				continue
			}
			if option[3]&flagOnLink != 0 {
				h.routes.set(prefix, now, value, 0)
			}
			preferred := binary.BigEndian.Uint32(option[8:])
			if prefix.Bits() == 64 && option[3]&flagAutonomous != 0 && preferred <= value {
				h.addresses.set(slaac(prefix.Addr(), h.local), now, value, preferred)
			}
		case optionMTU:
			if value >= 1280 && value <= linkMTU {
				h.mtu = value
			}
		case optionRoute:
			bits := int(option[2])
			if bits > 128 || length > 24 || bits > (length-8)*8 {
				continue
			}
			var address [16]byte
			copy(address[:], option[8:])
			prefix := netip.PrefixFrom(netip.AddrFrom16(address), bits).Masked()
			h.routes.set(prefix, now, value, 0)
		case optionDNSSL:
			if names, err := rfc1035label.FromBytes(option[8:]); err == nil {
				for _, domain := range appendDomains(nil, names.Labels...) {
					h.searchDomains.set(domain, now, value, 0)
				}
			}
		case optionRDNSS:
			for data := option[8:]; len(data) >= 16; data = data[16:] {
				h.dns.set(netip.AddrFrom16([16]byte(data)), now, value, 0)
			}
		}
	}
	h.next = time.Time{}
	if len(h.addresses) > 0 || message[5]&flagManaged == 0 {
		h.pendingUntil = time.Time{}
	}
	if message[5]&(flagManaged|flagOther) != 0 {
		return h.dhcp.start(h.local, message[5]&flagManaged != 0, now)
	}
	h.dnsPending = false
	return nil
}
