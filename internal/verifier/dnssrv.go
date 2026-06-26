package verifier

import (
	"fmt"
	"net"
	"time"

	"github.com/miekg/dns"
)

func ResolveQuery(qname string, qtype uint16, nameservers []string, checkDNSSEC bool) (*dns.Msg, bool, error) {
	c := &dns.Client{Timeout: 2 * time.Second}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(qname), qtype)
	if checkDNSSEC {
		m.SetEdns0(4096, true)
	}

	var lastErr error
	for _, ns := range nameservers {
		host, port, err := net.SplitHostPort(ns)
		if err != nil {
			host = ns
			port = "53"
		}
		addr := net.JoinHostPort(host, port)

		r, _, err := c.Exchange(m, addr)
		if err != nil {
			lastErr = err
			continue
		}
		if r != nil && r.Rcode == dns.RcodeServerFailure {
			lastErr = fmt.Errorf("SERVFAIL (possible DNSSEC validation failure)")
			continue
		}
		return r, r.AuthenticatedData, nil
	}
	return nil, false, lastErr
}
