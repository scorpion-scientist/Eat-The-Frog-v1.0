// Package resolver serves loopback-only UDP and TCP DNS. Blocked names receive
// NXDOMAIN with a short negative TTL; allowed requests use captured upstreams.
// No query names or answers are logged. DNS-over-HTTPS is outside this path.
package resolver

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Blocker is intentionally small so matching can be exercised without an OS.
type Blocker interface{ Blocks(string) bool }

// Proxy owns resolver sockets and a stable upstream set captured before setup.
type Proxy struct {
	Rules     Blocker
	Upstreams []string
	servers   []*dns.Server
	mu        sync.Mutex
}

// ServeDNS validates shape, blocks at label boundaries, and retries truncation
// over TCP. It never forwards to a loopback resolver (which would recurse).
func (p *Proxy) ServeDNS(w dns.ResponseWriter, request *dns.Msg) {
	reply := new(dns.Msg)
	reply.SetReply(request)
	reply.RecursionAvailable = true
	if len(request.Question) != 1 || request.Opcode != dns.OpcodeQuery {
		reply.Rcode = dns.RcodeFormatError
		_ = w.WriteMsg(reply)
		return
	}
	question := request.Question[0]
	if p.Rules.Blocks(question.Name) {
		reply.Rcode = dns.RcodeNameError
		reply.Ns = []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 5}, Ns: "localhost.", Mbox: "hostmaster.localhost.", Serial: 1, Refresh: 60, Retry: 60, Expire: 60, Minttl: 5}}
		_ = w.WriteMsg(reply)
		return
	}
	for _, upstream := range p.Upstreams {
		host, _, err := net.SplitHostPort(upstream)
		if err != nil || net.ParseIP(host) == nil || net.ParseIP(host).IsLoopback() {
			continue
		}
		network := "udp"
		if strings.HasPrefix(w.RemoteAddr().Network(), "tcp") {
			network = "tcp"
		}
		client := &dns.Client{Net: network, Timeout: 2 * time.Second}
		answer, _, err := client.Exchange(request, upstream)
		if err == nil && answer.Truncated && network == "udp" {
			client.Net = "tcp"
			answer, _, err = client.Exchange(request, upstream)
		}
		if err == nil {
			_ = w.WriteMsg(answer)
			return
		}
	}
	reply.Rcode = dns.RcodeServerFailure
	_ = w.WriteMsg(reply)
}

// Start binds every required socket before the caller changes Windows DNS.
// Partial bind failure closes all sockets and leaves system settings untouched.
func (p *Proxy) Start(port string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, address := range []string{"127.0.0.1", "::1"} {
		for _, network := range []string{"udp", "tcp"} {
			server := &dns.Server{Addr: net.JoinHostPort(address, port), Net: network, Handler: p}
			if network == "udp" {
				conn, err := net.ListenPacket("udp", server.Addr)
				if err != nil {
					p.closeLocked()
					return err
				}
				server.PacketConn = conn
			} else {
				listener, err := net.Listen("tcp", server.Addr)
				if err != nil {
					p.closeLocked()
					return err
				}
				server.Listener = listener
			}
			p.servers = append(p.servers, server)
		}
	}
	for _, server := range p.servers {
		go func(s *dns.Server) { _ = s.ActivateAndServe() }(server)
	}
	return nil
}

func (p *Proxy) closeLocked() {
	for _, s := range p.servers {
		if s.Listener != nil {
			_ = s.Listener.Close()
		}
		if s.PacketConn != nil {
			_ = s.PacketConn.Close()
		}
	}
	p.servers = nil
}

// Close releases only this process's resolver sockets.
func (p *Proxy) Close() { p.mu.Lock(); defer p.mu.Unlock(); p.closeLocked() }

// Probe asks the actual loopback resolver path for a known blocked name.
// Receiving NXDOMAIN confirms this path, not all applications or encrypted DNS.
func Probe(ctx context.Context, name string) error {
	query := new(dns.Msg)
	query.SetQuestion(dns.Fqdn(name), dns.TypeA)
	result, _, err := (&dns.Client{Timeout: time.Second}).ExchangeContext(ctx, query, "127.0.0.1:53")
	if err != nil {
		return err
	}
	if result.Rcode != dns.RcodeNameError {
		return errors.New("blocked resolver probe did not return NXDOMAIN")
	}
	return nil
}
