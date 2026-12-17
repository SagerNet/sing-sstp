package ppp

import (
	"crypto/rand"
	"net/netip"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	optionInterfaceID = 1
	minimumIPv6MTU    = 1280
)

type interfaceID [8]byte

func newInterfaceID(address netip.Addr) interfaceID {
	if address.Is6() {
		value := address.As16()
		return interfaceID(value[8:])
	}
	return interfaceID{}
}

func randomInterfaceID() interfaceID {
	var id interfaceID
	for id == (interfaceID{}) {
		rand.Read(id[:])
		id[0] &^= 2
	}
	return id
}

func (i interfaceID) linkLocal() netip.Addr {
	if i == (interfaceID{}) {
		return netip.Addr{}
	}
	address := [16]byte{0xfe, 0x80}
	copy(address[8:], i[:])
	return netip.AddrFrom16(address)
}

type ipv6cpOptions struct {
	local      interfaceID
	peer       interfaceID
	suggestion interfaceID
}

func (o *ipv6cpOptions) check(options []option) (byte, []byte, error) {
	var reply response
	var peer interfaceID
	var present bool
	for _, opt := range options {
		if opt.kind != optionInterfaceID || len(opt.value) != 8 || present {
			reply.reject = append(reply.reject, opt.raw...)
			continue
		}
		peer = interfaceID(opt.value)
		present = true
	}
	if len(reply.reject) > 0 {
		return reply.reply()
	}
	if peer == (interfaceID{}) || peer == o.local {
		if !present && o.suggestion != (interfaceID{}) {
			return configureAck, nil, nil
		}
		if present && peer == (interfaceID{}) && o.local == (interfaceID{}) {
			return configureReject, appendOption(nil, optionInterfaceID, peer[:]), nil
		}
		o.suggestion = o.peer
		if o.suggestion == (interfaceID{}) || o.suggestion == o.local {
			o.suggestion = randomInterfaceID()
		}
		return configureNak, appendOption(nil, optionInterfaceID, o.suggestion[:]), nil
	}
	o.peer = peer
	return configureAck, nil, nil
}

func (o *ipv6cpOptions) request() []byte {
	return appendOption(nil, optionInterfaceID, o.local[:])
}

func (o *ipv6cpOptions) adjust(code byte, options []option) error {
	for _, opt := range options {
		if opt.kind != optionInterfaceID {
			continue
		}
		if code == configureReject {
			return E.New("peer rejected IPv6 interface identifier")
		}
		if len(opt.value) == 8 {
			o.local = interfaceID(opt.value)
			if o.local == (interfaceID{}) || o.local == o.suggestion || o.local == o.peer {
				o.local = randomInterfaceID()
			}
		}
	}
	return nil
}
