package verifier

import (
	"net"
	"regexp"
	"strings"

	"tel42verifier/internal/config"

	"github.com/miekg/dns"
)

type VerifyResult string

const (
	ResultPass               VerifyResult = "PASS"
	ResultSpoofed            VerifyResult = "SPOOFED"
	ResultNoEnumRecord       VerifyResult = "NO_ENUM_RECORD"
	ResultErrorInvalidIP     VerifyResult = "ERROR_INVALID_IP"
	ResultErrorInvalidNumber VerifyResult = "ERROR_INVALID_NUMBER"
	ResultErrorMissingArgs   VerifyResult = "ERROR_MISSING_ARGS"
	ResultErrorConfig        VerifyResult = "ERROR_CONFIG"
)

func checkHost(host string, realIP net.IP, rule config.Rule, useDNSSEC bool) bool {
	targetIP := net.ParseIP(host)
	if targetIP != nil {
		return realIP.Equal(targetIP)
	}

	// A Records
	if msgA, err := ResolveQuery(host, dns.TypeA, rule.Nameservers, useDNSSEC); err == nil && msgA != nil {
		for _, aAns := range msgA.Answer {
			if aRecord, ok := aAns.(*dns.A); ok {
				if realIP.Equal(aRecord.A) {
					return true
				}
			}
		}
	}

	// AAAA Records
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

func Verify(callerID, realIPStr string, rule config.Rule) VerifyResult {
	realIP, err := CleanRealIP(realIPStr)
	if err != nil {
		return ResultErrorInvalidIP
	}

	reDigit := regexp.MustCompile(`\D`)
	cleanNumber := reDigit.ReplaceAllString(callerID, "")
	if cleanNumber == "" {
		return ResultErrorInvalidNumber
	}

	enumDomain := ReverseNumber(cleanNumber) + "." + strings.Trim(rule.EnumDomain, ".")
	useDNSSEC := true
	if rule.DNSSEC != nil {
		useDNSSEC = *rule.DNSSEC
	}

	msg, err := ResolveQuery(enumDomain, dns.TypeNAPTR, rule.Nameservers, useDNSSEC)
	if err != nil || msg == nil || len(msg.Answer) == 0 {
		return ResultNoEnumRecord
	}

	aus := "+" + cleanNumber

	for _, ans := range msg.Answer {
		naptr, ok := ans.(*dns.NAPTR)
		if !ok {
			continue
		}

		service := strings.ToLower(naptr.Service)
		if !strings.HasPrefix(service, "e2u+sip") && !strings.Contains(service, "sip+e2u") {
			continue
		}

		flags := strings.ToLower(naptr.Flags)
		var hostsToCheck []string

		if strings.Contains(flags, "u") {
			if naptr.Regexp == "" {
				continue
			}

			uri := EvaluateNAPTR(naptr.Regexp, aus)
			if uri == "" {
				continue
			}

			host := ExtractSIPHost(uri)
			if host == "" {
				continue
			}

			hostsToCheck = append(hostsToCheck, host)

		} else if strings.Contains(flags, "s") {
			if naptr.Replacement == "" || naptr.Replacement == "." {
				continue
			}

			msgSRV, err := ResolveQuery(naptr.Replacement, dns.TypeSRV, rule.Nameservers, useDNSSEC)
			if err == nil && msgSRV != nil {
				for _, srvAns := range msgSRV.Answer {
					if srvRecord, ok := srvAns.(*dns.SRV); ok {
						hostsToCheck = append(hostsToCheck, srvRecord.Target)
					}
				}
			}
		} else if strings.Contains(flags, "a") {
			if naptr.Replacement != "" && naptr.Replacement != "." {
				hostsToCheck = append(hostsToCheck, naptr.Replacement)
			}
		}

		for _, host := range hostsToCheck {
			if checkHost(host, realIP, rule, useDNSSEC) {
				return ResultPass
			}
		}
	}

	return ResultSpoofed
}
