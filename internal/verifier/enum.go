package verifier

import (
	"net"
	"strings"

	"github.com/miekg/dns"
)

// validate non-terminal NAPTR
func (vs *VerifyState) checkENUM(domain, aus string, realIP net.IP) (hasRecords bool, matched bool) {
	return vs.processNAPTRs(domain, aus, 0, func(n *dns.NAPTR) bool {
		service := strings.ToLower(n.Service)
		if service == "" && n.Flags == "" {
			return true
		}

		allowed := false
		for _, p := range vs.Protocols {
			switch p {
			case "sip":
				if strings.HasPrefix(service, "e2u+sip") || strings.Contains(service, "sip+e2u") {
					allowed = true
				}
			case "sips":
				if strings.HasPrefix(service, "e2u+sips") || strings.Contains(service, "sips+e2u") {
					allowed = true
				}
			case "iax2":
				if strings.HasPrefix(service, "e2u+iax") || strings.Contains(service, "iax+e2u") || strings.HasPrefix(service, "e2u+iax2") || strings.Contains(service, "iax2+e2u") {
					allowed = true
				}
			}
		}
		return allowed
	}, func(n *dns.NAPTR) bool {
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

			scheme := "sip"
			lowerURI := strings.ToLower(uri)
			if strings.HasPrefix(lowerURI, "sips:") {
				scheme = "sips"
			} else if strings.HasPrefix(lowerURI, "iax2:") || strings.HasPrefix(lowerURI, "iax:") {
				scheme = "iax2"
			}

			return vs.checkSIPHost(host, realIP, scheme)
		} else if strings.Contains(flags, "s") {
			if n.Replacement != "" && n.Replacement != "." {
				return vs.checkSRV(n.Replacement, realIP)
			}
		} else if strings.Contains(flags, "a") {
			if n.Replacement != "" && n.Replacement != "." {
				return vs.checkAAAA(n.Replacement, realIP)
			}
		}
		return false
	})
}

// validate terminal NAPTR: NAPTR -> SRV -> A/AAAA
func (vs *VerifyState) checkSIPHost(host string, realIP net.IP, scheme string) bool {
	if ip := net.ParseIP(host); ip != nil {
		return realIP.Equal(ip)
	}

	// 1. NAPTR to check if D2T/D2U is set (only S/A is allowed in terminal nested NAPTR)
	_, matched := vs.processNAPTRs(host, host, 0, func(n *dns.NAPTR) bool {
		service := strings.ToLower(n.Service)
		if service == "" && n.Flags == "" {
			return true
		}

		allowed := false
		switch scheme {
		case "sip":
			{
				for _, p := range vs.Protocols {
					if p == "sip" && (service == "sip+d2u" || service == "sip+d2t") {
						allowed = true
					}
				}
			}

		case "sips":
			{
				for _, p := range vs.Protocols {
					if p == "sips" && service == "sips+d2t" {
						allowed = true
					}
				}
			}
		case "iax2":
			{
				for _, p := range vs.Protocols {
					if p == "iax2" && (service == "iax+d2u" || service == "iax2+d2u") {
						allowed = true
					}
				}
			}
		}
		return allowed
	}, func(n *dns.NAPTR) bool {
		flags := strings.ToLower(n.Flags)
		if strings.Contains(flags, "s") && n.Replacement != "" && n.Replacement != "." {
			return vs.checkSRV(n.Replacement, realIP)
		} else if strings.Contains(flags, "a") && n.Replacement != "" && n.Replacement != "." {
			return vs.checkAAAA(n.Replacement, realIP)
		}
		return false
	})

	if matched {
		return true
	}

	// 2. SRV
	var srvPrefixes []string
	switch scheme {
	case "sip":
		{
			for _, p := range vs.Protocols {
				if p == "sip" {
					srvPrefixes = append(srvPrefixes, "_sip._udp.")
					srvPrefixes = append(srvPrefixes, "_sip._tcp.")
				}
			}
		}
	case "sips":
		{
			for _, p := range vs.Protocols {
				if p == "sips" {
					srvPrefixes = append(srvPrefixes, "_sips._tcp.")
				}
			}
		}
	case "iax2":
		{
			for _, p := range vs.Protocols {
				if p == "iax2" {
					srvPrefixes = append(srvPrefixes, "_iax2._udp.", "_iax._udp.")
				}
			}
		}
	}

	for _, srvPrefix := range srvPrefixes {
		if vs.checkSRV(srvPrefix+host, realIP) {
			return true
		}
	}

	// 3. A/AAAA
	return vs.checkAAAA(host, realIP)
}
