package plan

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// dnsServersOf are the DNS servers of a built configuration by their tags.
func dnsServersOf(t *testing.T, settings string) (map[string]map[string]any, []string) {
	t.Helper()
	result, err := buildRules(t, settings, nil)
	require.NoError(t, err)
	config, _ := outboundsOf(t, result)
	byTag := make(map[string]map[string]any)
	var tags []string
	for _, server := range config.DNS.Servers {
		tag := server["tag"].(string)
		byTag[tag] = server
		tags = append(tags, tag)
	}
	return byTag, tags
}

func dnsRow(serverType string, server string) string {
	text := "\nconfig dns_server\n\toption type '" + serverType + "'\n"
	if server != "" {
		text += "\toption server '" + server + "'\n"
	}
	return text
}

func TestDNSOfOneServer(t *testing.T) {
	t.Parallel()
	// a file without the list: the server of the options before it
	servers, tags := dnsServersOf(t, "")
	require.Equal(t, []string{"bootstrap-dns-server", "dns-server", "fakeip-server"}, tags)
	require.Equal(t, "udp", servers["dns-server"]["type"])
	require.Equal(t, "8.8.8.8", servers["dns-server"]["server"])

	// one row is the server itself, its name resolved by the bootstrap server
	servers, _ = dnsServersOf(t, dnsRow("doh", "dns.example/q"))
	require.Equal(t, map[string]any{"type": "https", "tag": "dns-server", "server": "dns.example", "server_port": float64(443), "path": "/q", "domain_resolver": "bootstrap-dns-server"}, servers["dns-server"])

	// the provider alone
	servers, _ = dnsServersOf(t, dnsRow("provider", ""))
	require.Equal(t, map[string]any{"type": "provider", "tag": "dns-server"}, servers["dns-server"])
}

func TestDNSOfList(t *testing.T) {
	t.Parallel()
	rows := dnsRow("doh", "1.1.1.1") + dnsRow("provider", "") + dnsRow("dot", "dns.example:8853") + dnsRow("udp", "77.88.8.8")
	servers, tags := dnsServersOf(t, rows)
	require.Equal(t, []string{"bootstrap-dns-server", "dns-server-1", "dns-server-2", "dns-server-3", "dns-server-4", "dns-server", "fakeip-server"}, tags)
	require.Equal(t, map[string]any{"type": "group", "tag": "dns-server", "servers": []any{"dns-server-1", "dns-server-2", "dns-server-3", "dns-server-4"}, "strategy": "order"}, servers["dns-server"])
	require.Equal(t, "https", servers["dns-server-1"]["type"])
	require.Nil(t, servers["dns-server-1"]["domain_resolver"], "an address needs no resolver")
	require.Equal(t, map[string]any{"type": "provider", "tag": "dns-server-2"}, servers["dns-server-2"])
	require.Equal(t, float64(8853), servers["dns-server-3"]["server_port"])
	require.Equal(t, "bootstrap-dns-server", servers["dns-server-3"]["domain_resolver"])
	require.Equal(t, "udp", servers["dns-server-4"]["type"])

	servers, _ = dnsServersOf(t, "\toption dns_mode 'fastest'\n"+rows)
	require.Equal(t, "fastest", servers["dns-server"]["strategy"])
	// a mode the engine does not know is the strict order
	servers, _ = dnsServersOf(t, "\toption dns_mode 'random'\n"+rows)
	require.Equal(t, "order", servers["dns-server"]["strategy"])
}

func TestDNSOfListGivenTwice(t *testing.T) {
	t.Parallel()
	// a row given twice is asked once: one left is the server itself
	servers, tags := dnsServersOf(t, dnsRow("udp", "77.88.8.8")+dnsRow("udp", "77.88.8.8"))
	require.Equal(t, []string{"bootstrap-dns-server", "dns-server", "fakeip-server"}, tags)
	require.Equal(t, "udp", servers["dns-server"]["type"])
	servers, _ = dnsServersOf(t, dnsRow("provider", "")+dnsRow("udp", "77.88.8.8")+dnsRow("provider", ""))
	require.Equal(t, []any{"dns-server-1", "dns-server-2"}, servers["dns-server"]["servers"])
}

func TestDNSOfListRefused(t *testing.T) {
	t.Parallel()
	for _, rows := range []string{dnsRow("doh", ""), dnsRow("udp", "1.1.1.1") + dnsRow("quic", "1.1.1.1")} {
		_, err := buildRules(t, rows, nil)
		require.Error(t, err, rows)
	}
}

// A row with neither a type nor an address (staged by the Add of the page, applied later as it
// is) is left out with a warning; a row with a type and no address is still refused.
func TestDNSOfListEmptyRow(t *testing.T) {
	t.Parallel()
	empty := "\nconfig dns_server\n"
	result, err := buildRules(t, dnsRow("udp", "77.88.8.8")+empty+dnsRow("provider", ""), nil)
	require.NoError(t, err)
	config, _ := outboundsOf(t, result)
	var group map[string]any
	for _, server := range config.DNS.Servers {
		if server["tag"] == "dns-server" {
			group = server
		}
	}
	require.Equal(t, []any{"dns-server-1", "dns-server-2"}, group["servers"])
	require.Contains(t, strings.Join(result.Warnings, "\n"), "1 row(s) of the DNS server list have neither a type nor an address")

	// only empty rows: the server of the options, as without the list
	servers, tags := dnsServersOf(t, empty)
	require.Equal(t, []string{"bootstrap-dns-server", "dns-server", "fakeip-server"}, tags)
	require.Equal(t, "8.8.8.8", servers["dns-server"]["server"])

	_, err = buildRules(t, dnsRow("udp", "77.88.8.8")+dnsRow("doh", ""), nil)
	require.Error(t, err)
}

// TestDNSOfServerVia covers each type of detour and rejects invalid routes.
func TestDNSOfServerVia(t *testing.T) {
	t.Parallel()
	base := "\nconfig source 'own'\n\toption type 'links'\n\tlist link 'vless://u@own.example:443?security=reality#Own'\n" +
		ruleText("main", row("server", "own")) +
		"\nconfig source 'if1'\n\toption type 'interface'\n\toption interface 'awg0'\n"
	via := "\nconfig dns_server\n\toption type 'doh'\n\toption server 'dns.example/q'\n\toption via '%s'\n"

	servers, _ := dnsServersOf(t, base+fmt.Sprintf(via, "main"))
	require.Equal(t, "main-out", servers["dns-server"]["detour"])

	servers, _ = dnsServersOf(t, base+fmt.Sprintf(via, "if1"))
	require.Equal(t, "awg0", servers["dns-server"]["detour"])

	_, err := buildRules(t, base+fmt.Sprintf(via, "nope"), nil)
	require.ErrorContains(t, err, "is no rule or source")
	_, err = buildRules(t, base+ruleText("direct_only", row("server", "direct"))+fmt.Sprintf(via, "direct_only"), nil)
	require.ErrorContains(t, err, "must be enabled and use servers")
	withFallback := ruleText("fallback_rule", row("server", "own"), row("fallback", "direct"))
	_, err = buildRules(t, base+withFallback+fmt.Sprintf(via, "fallback_rule"), nil)
	require.ErrorContains(t, err, "the route can go directly")
	_, err = buildRules(t, base+dnsRow("provider", "")+"\toption via 'main'\n", nil)
	require.ErrorContains(t, err, "the provider's DNS cannot use a detour")

	subscription := "\nconfig source 'sub'\n\toption type 'subscription'\n\toption url 'https://vpn.example/sub'\n"
	servers, _ = dnsServersOf(t, base+subscription+fmt.Sprintf(via, "sub"))
	require.Equal(t, tagBlockOutbound, servers["dns-server"]["detour"])
}

// TestDNSOfServerViaResolver: the names sing-box looks up itself (the addresses of the servers)
// must use the bootstrap server if any DNS server goes through a detour.
func TestDNSOfServerViaResolver(t *testing.T) {
	t.Parallel()
	base := "\nconfig source 'own'\n\toption type 'links'\n\tlist link 'vless://u@own.example:443?security=reality#Own'\n" +
		ruleText("main", row("server", "own"))
	via := "\nconfig dns_server\n\toption type 'udp'\n\toption server '77.88.8.8'\n\toption via '%s'\n"

	result, err := buildRules(t, base+fmt.Sprintf(via, "main"), nil)
	require.NoError(t, err)
	config, _ := outboundsOf(t, result)
	require.Equal(t, "bootstrap-dns-server", config.Route.DefaultDomainResolver)

	result, err = buildRules(t, base+dnsRow("doh", "1.1.1.1")+fmt.Sprintf(via, "main"), nil)
	require.NoError(t, err)
	config, _ = outboundsOf(t, result)
	require.Equal(t, "bootstrap-dns-server", config.Route.DefaultDomainResolver)
	servers, _ := dnsServersOf(t, base+dnsRow("doh", "1.1.1.1")+fmt.Sprintf(via, "main"))
	require.Nil(t, servers["dns-server-1"]["detour"])
	require.Equal(t, "main-out", servers["dns-server-2"]["detour"])

	servers, _ = dnsServersOf(t, "\toption dns_detour_section 'main'\n"+base)
	require.Equal(t, "main-out", servers["dns-server"]["detour"])

	// without a detour the single server itself resolves, as before
	result, err = buildRules(t, base+"\nconfig dns_server\n\toption type 'udp'\n\toption server '77.88.8.8'\n", nil)
	require.NoError(t, err)
	config, _ = outboundsOf(t, result)
	require.Equal(t, "dns-server", config.Route.DefaultDomainResolver)
}

func TestDNSRoutingPresets(t *testing.T) {
	t.Parallel()
	base := "\nconfig source 'own'\n\toption type 'links'\n\tlist link 'vless://u@own.example:443?security=reality#Own'\n" +
		ruleText("main", row("server", "own"))
	all := "\toption dns_routing 'vpn'\n\toption dns_rule 'main'\n\toption dns_resolver 'cloudflare'\n"
	servers, tags := dnsServersOf(t, all+dnsRow("provider", "")+base)
	require.Equal(t, []string{tagBootstrapDNSServer, tagDNSServer, tagFakeIPServer}, tags)
	require.Equal(t, "1.0.0.1", servers[tagDNSServer]["server"])
	require.Equal(t, "/dns-query", servers[tagDNSServer]["path"])
	require.Equal(t, "main-out", servers[tagDNSServer]["detour"])

	split := "\toption dns_routing 'split'\n\toption dns_split_resolver 'provider'\n"
	servers, _ = dnsServersOf(t, split+base)
	require.Equal(t, map[string]any{"type": "provider", "tag": tagDNSServer}, servers[tagDNSServer])
	split = "\toption dns_routing 'split'\n\toption dns_split_resolver 'google'\n"
	result, err := buildRules(t, split+base, nil)
	require.NoError(t, err)
	config, _ := outboundsOf(t, result)
	require.Contains(t, string(result.Config), `"main-user-domains-ruleset"`)
	require.Equal(t, tagDNSServer, config.Route.DefaultDomainResolver)
	servers, _ = dnsServersOf(t, split+base)
	require.Equal(t, "dns.google", servers[tagDNSServer]["server"])
	require.Nil(t, servers[tagDNSServer]["detour"])

	optional := "\toption dns_direct_fallback '1'\n\toption dns_mode 'fastest'\n"
	servers, _ = dnsServersOf(t, all+optional+base)
	require.Equal(t, "order", servers[tagDNSServer]["strategy"])
	require.Equal(t, []any{"dns-server-1", "dns-server-2"}, servers[tagDNSServer]["servers"])
	require.Equal(t, "main-out", servers["dns-server-1"]["detour"])
	require.Nil(t, servers["dns-server-2"]["detour"])
}

func TestDNSRoutingCustomAndUnsafeRules(t *testing.T) {
	t.Parallel()
	base := "\nconfig source 'own'\n\toption type 'links'\n\tlist link 'vless://u@own.example:443?security=reality#Own'\n"
	vpn := "\toption dns_routing 'vpn'\n\toption dns_rule 'main'\n\toption dns_resolver 'custom'\n"
	split := "\toption dns_routing 'split'\n\toption dns_split_resolver 'custom'\n"
	main := ruleText("main", row("server", "own"))
	rows := dnsRow("doh", "1.0.0.1") + "\toption via 'old'\n" + dnsRow("dot", "1.1.1.1")
	servers, _ := dnsServersOf(t, vpn+base+main+rows)
	require.Equal(t, "main-out", servers["dns-server-1"]["detour"])
	require.Equal(t, "main-out", servers["dns-server-2"]["detour"])
	servers, _ = dnsServersOf(t, split+base+main+rows)
	require.Nil(t, servers["dns-server-1"]["detour"])
	require.Nil(t, servers["dns-server-2"]["detour"])

	unsafe := ruleText("main", row("server", "own"), row("fallback", "direct"))
	for _, mode := range []string{vpn, split} {
		_, err := buildRules(t, mode+base+unsafe+rows, nil)
		require.ErrorContains(t, err, "the route can go directly")
	}
	_, err := buildRules(t, vpn+base+rows, nil)
	require.ErrorContains(t, err, "DNS rule")
	_, err = buildRules(t, vpn+base+main+dnsRow("provider", ""), nil)
	require.ErrorContains(t, err, "the provider's DNS cannot use the VPN")
	realIPs := strings.Replace(main, "config section 'main'\n", "config section 'main'\n\toption resolve_real_ip_for_routing '1'\n", 1)
	_, err = buildRules(t, split+base+realIPs+rows, nil)
	require.ErrorContains(t, err, "resolves real IPs with the primary DNS")
}
