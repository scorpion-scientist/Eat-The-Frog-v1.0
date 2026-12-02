// Resolver tests use real loopback sockets to check DNS behavior without
// administrative access or changing the host's resolver configuration.
package resolver

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type blockExample struct{}

func (blockExample) Blocks(name string) bool { return name == "blocked.example." }

func TestLoopbackNXDOMAINAndAllowedForwarding(t *testing.T) {
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		response := new(dns.Msg)
		response.SetReply(r)
		response.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30}, A: net.IPv4(192, 0, 2, 1)}}
		_ = w.WriteMsg(response)
	})
	// The proxy correctly refuses loopback upstreams in production. Feed a
	// non-loopback test interface address to exercise forwarding without recursion.
	addresses, _ := net.InterfaceAddrs()
	var host string
	for _, address := range addresses {
		if value, ok := address.(*net.IPNet); ok && value.IP.To4() != nil && !value.IP.IsLoopback() {
			host = value.IP.String()
			break
		}
	}
	if host == "" {
		t.Skip("No non-loopback test interface")
	}
	upstream, err := net.ListenPacket("udp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{PacketConn: upstream, Net: "udp", Handler: handler}
	go func() { _ = server.ActivateAndServe() }()
	defer server.Shutdown()
	proxy := &Proxy{Rules: blockExample{}, Upstreams: []string{upstream.LocalAddr().String()}}
	if err = proxy.Start("0"); err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	address := proxy.servers[0].PacketConn.LocalAddr().String()
	client := &dns.Client{Timeout: time.Second}
	for _, kind := range []uint16{dns.TypeA, dns.TypeAAAA} {
		query := new(dns.Msg)
		query.SetQuestion("blocked.example.", kind)
		response, _, err := client.Exchange(query, address)
		if err != nil {
			t.Fatal(err)
		}
		if response.Rcode != dns.RcodeNameError || len(response.Ns) != 1 {
			t.Fatal("blocked name did not produce bounded NXDOMAIN")
		}
	}
	query := new(dns.Msg)
	query.SetQuestion("allowed.example.", dns.TypeA)
	response, _, err := client.Exchange(query, address)
	if err != nil {
		t.Fatal(err)
	}
	if len(response.Answer) != 1 || response.Rcode != dns.RcodeSuccess {
		t.Fatal("allowed upstream response lost")
	}
}
