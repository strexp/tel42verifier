// internal/verifier/dnsquery.go
package verifier

import (
	"net"
	"strings"

	"github.com/miekg/dns"
)

type NAPTRFilter func(n *dns.NAPTR) bool
type TerminalHandler func(n *dns.NAPTR) bool

func (vs *VerifyState) checkAAAA(host string, realIP net.IP) bool {
	targetIP := net.ParseIP(host)
	if targetIP != nil {
		return realIP.Equal(targetIP)
	}

	// A
	if msgA, err := vs.ResolveQuery(host, dns.TypeA); err == nil && msgA != nil {
		for _, aAns := range msgA.Answer {
			if aRecord, ok := aAns.(*dns.A); ok {
				if realIP.Equal(aRecord.A) {
					return true
				}
			}
		}
	}

	// AAAA
	if msgAAAA, err := vs.ResolveQuery(host, dns.TypeAAAA); err == nil && msgAAAA != nil {
		for _, aaaaAns := range msgAAAA.Answer {
			if aaaaRecord, ok := aaaaAns.(*dns.AAAA); ok {
				if realIP.Equal(aaaaRecord.AAAA) {
					return true
				}
			}
		}
	}

	return false
}

func (vs *VerifyState) checkSRV(target string, realIP net.IP) bool {
	msgSRV, err := vs.ResolveQuery(target, dns.TypeSRV)
	if err == nil && msgSRV != nil {
		for _, srvAns := range msgSRV.Answer {
			if srvRecord, ok := srvAns.(*dns.SRV); ok {
				if vs.checkAAAA(srvRecord.Target, realIP) {
					return true
				}
			}
		}
	}
	return false
}

// do queries recursively until terminal NAPTR
func (vs *VerifyState) processNAPTRs(domain, aus string, depth int, filter NAPTRFilter, handleTerminal TerminalHandler) (hasRecords bool, matched bool) {
	if depth > 10 {
		return false, false
	}

	msg, err := vs.ResolveQuery(domain, dns.TypeNAPTR)
	if err != nil || msg == nil || len(msg.Answer) == 0 {
		return false, false
	}

	var naptrs []*dns.NAPTR
	for _, ans := range msg.Answer {
		if naptr, ok := ans.(*dns.NAPTR); ok {
			if filter == nil || filter(naptr) {
				naptrs = append(naptrs, naptr)
			}
		}
	}
	sortNAPTR(naptrs)

	if len(naptrs) > 0 {
		hasRecords = true
	}

	for _, n := range naptrs {
		flags := strings.ToLower(n.Flags)

		if flags == "" {
			nextTarget := ""
			if n.Replacement != "" && n.Replacement != "." {
				nextTarget = n.Replacement
			} else if n.Regexp != "" {
				nextTarget = EvaluateNAPTR(n.Regexp, aus)
			}

			if nextTarget != "" {
				childHas, childMatched := vs.processNAPTRs(nextTarget, aus, depth+1, filter, handleTerminal)
				if childHas {
					hasRecords = true
				}
				if childMatched {
					return true, true
				}
			}
			continue
		}

		if handleTerminal(n) {
			return true, true
		}
	}

	return hasRecords, false
}
