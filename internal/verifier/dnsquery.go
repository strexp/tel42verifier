package verifier

import (
	"net"
	"strings"

	"tel42verifier/internal/config"

	"github.com/miekg/dns"
)

type TerminalHandler func(n *dns.NAPTR) bool

func checkAAAA(host string, realIP net.IP, rule config.Rule, useDNSSEC bool) bool {
	targetIP := net.ParseIP(host)
	if targetIP != nil {
		return realIP.Equal(targetIP)
	}

	// A
	if msgA, err := ResolveQuery(host, dns.TypeA, rule.Nameservers, useDNSSEC); err == nil && msgA != nil {
		for _, aAns := range msgA.Answer {
			if aRecord, ok := aAns.(*dns.A); ok {
				if realIP.Equal(aRecord.A) {
					return true
				}
			}
		}
	}

	// AAAA
	if msgAAAA, err := ResolveQuery(host, dns.TypeAAAA, rule.Nameservers, useDNSSEC); err == nil && msgAAAA != nil {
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

func checkSRV(target string, realIP net.IP, rule config.Rule, useDNSSEC bool) bool {
	msgSRV, err := ResolveQuery(target, dns.TypeSRV, rule.Nameservers, useDNSSEC)
	if err == nil && msgSRV != nil {
		for _, srvAns := range msgSRV.Answer {
			if srvRecord, ok := srvAns.(*dns.SRV); ok {
				if checkAAAA(srvRecord.Target, realIP, rule, useDNSSEC) {
					return true
				}
			}
		}
	}
	return false
}

// do queries recursively until terminal NAPTR
func processNAPTRs(domain, aus string, rule config.Rule, useDNSSEC bool, depth int, handleTerminal TerminalHandler) (hasRecords bool, matched bool) {
	if depth > 10 {
		return false, false
	}

	msg, err := ResolveQuery(domain, dns.TypeNAPTR, rule.Nameservers, useDNSSEC)
	if err != nil || msg == nil || len(msg.Answer) == 0 {
		return false, false
	}

	var naptrs []*dns.NAPTR
	for _, ans := range msg.Answer {
		if naptr, ok := ans.(*dns.NAPTR); ok {
			naptrs = append(naptrs, naptr)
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
				childHas, childMatched := processNAPTRs(nextTarget, aus, rule, useDNSSEC, depth+1, handleTerminal)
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
