package verifier

import (
	"net"
	"strings"

	"tel42verifier/internal/config"

	"github.com/miekg/dns"
)

// validate non-terminal NAPTR
func checkENUM(domain, aus string, realIP net.IP, rule config.Rule, useDNSSEC bool) (hasRecords bool, matched bool) {
	return processNAPTRs(domain, aus, rule, useDNSSEC, 0, func(n *dns.NAPTR) bool {
		service := strings.ToLower(n.Service)
		if !strings.HasPrefix(service, "e2u+sip") && !strings.Contains(service, "sip+e2u") {
			return false
		}

		flags := strings.ToLower(n.Flags)
		if strings.Contains(flags, "u") {
			if n.Regexp == "" {
				return false
			}
			uri := EvaluateNAPTR(n.Regexp, aus)
			if uri == "" {
				return false
			}
			host := ExtractSIPHost(uri)
			if host == "" {
				return false
			}
			return checkSIPHost(host, realIP, rule, useDNSSEC)
		} else if strings.Contains(flags, "s") {
			if n.Replacement != "" && n.Replacement != "." {
				return checkSRV(n.Replacement, realIP, rule, useDNSSEC)
			}
		} else if strings.Contains(flags, "a") {
			if n.Replacement != "" && n.Replacement != "." {
				return checkAAAA(n.Replacement, realIP, rule, useDNSSEC)
			}
		}
		return false
	})
}

// validate terminal NAPTR: NAPTR -> SRV -> A/AAAA
func checkSIPHost(host string, realIP net.IP, rule config.Rule, useDNSSEC bool) bool {
	if ip := net.ParseIP(host); ip != nil {
		return realIP.Equal(ip)
	}

	// 1. NAPTR to check if D2T/D2U is set (only S/A is allowed in terminal nested NAPTR)
	_, matched := processNAPTRs(host, host, rule, useDNSSEC, 0, func(n *dns.NAPTR) bool {
		service := strings.ToLower(n.Service)
		if service == "sip+d2u" || service == "sip+d2t" || service == "sips+d2t" {
			flags := strings.ToLower(n.Flags)
			if strings.Contains(flags, "s") && n.Replacement != "" && n.Replacement != "." {
				return checkSRV(n.Replacement, realIP, rule, useDNSSEC)
			} else if strings.Contains(flags, "a") && n.Replacement != "" && n.Replacement != "." {
				return checkAAAA(n.Replacement, realIP, rule, useDNSSEC)
			}
		}
		return false
	})

	if matched {
		return true
	}

	// 2. SRV
	for _, srvPrefix := range []string{"_sips._tcp.", "_sip._tcp.", "_sip._udp."} {
		if checkSRV(srvPrefix+host, realIP, rule, useDNSSEC) {
			return true
		}
	}

	// 3. A/AAAA
	return checkAAAA(host, realIP, rule, useDNSSEC)
}
