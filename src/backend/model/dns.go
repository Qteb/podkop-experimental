package model

import (
	"strings"

	"github.com/podkop-net/podkop-experimental/src/backend/uci"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	DNSRoutingVPN   = "vpn"
	DNSRoutingSplit = "split"
)

var dnsPresets = map[string]DNSUpstream{
	"cloudflare": {Type: "doh", Server: "1.0.0.1/dns-query"},
	"google":     {Type: "doh", Server: "dns.google/dns-query"},
	"quad9":      {Type: "doh", Server: "dns.quad9.net/dns-query"},
	"provider":   {Type: DNSTypeProvider},
}

// applyDNSRouting turns an explicit DNS policy into the rows the engine uses.
// Older files retain their per-server routing until a policy is saved.
func (s *Settings) applyDNSRouting(settings *uci.Section) error {
	mode := settings.Get("dns_routing")
	switch mode {
	case "":
		return nil
	case DNSRoutingVPN, DNSRoutingSplit:
		s.DNSRouting = mode
	default:
		return E.New("unknown DNS routing mode ", mode)
	}

	resolver := settings.Get("dns_resolver")
	if mode == DNSRoutingSplit {
		resolver = settings.Get("dns_split_resolver")
	}
	if resolver != "custom" {
		preset, found := dnsPresets[resolver]
		if !found {
			return E.New("choose a DNS service or a custom server")
		}
		s.DNSUpstreams = []DNSUpstream{preset}
		s.EmptyDNSRows = 0
	}
	if mode == DNSRoutingSplit {
		for i := range s.DNSUpstreams {
			s.DNSUpstreams[i].Via = ""
		}
		return nil
	}

	rule := strings.TrimSpace(settings.Get("dns_rule"))
	if rule == "" {
		return E.New("choose a VPN rule for DNS")
	}
	s.DNSRule = rule
	s.DNSDirectFallback = settings.Bool("dns_direct_fallback", false)
	var fallback []DNSUpstream
	for i := range s.DNSUpstreams {
		row := &s.DNSUpstreams[i]
		if row.Type == DNSTypeProvider {
			return E.New("the provider's DNS cannot use the VPN")
		}
		row.Via = rule
		if s.DNSDirectFallback {
			fallback = append(fallback, DNSUpstream{Type: row.Type, Server: row.Server})
		}
	}
	if s.DNSDirectFallback {
		s.DNSMode = DNSModeOrder
		s.DNSUpstreams = append(s.DNSUpstreams, fallback...)
	}
	return nil
}
