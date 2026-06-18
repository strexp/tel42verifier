package verifier

import (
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

func Verify(callerID, realIPStr string, rule config.Rule) (VerifyResult, string) {
	realIP, err := CleanRealIP(realIPStr)
	if err != nil {
		return ResultErrorInvalidIP, ""
	}

	cleanNumber := CleanNumber(callerID)
	if cleanNumber == "" || strings.HasPrefix(cleanNumber, "*") {
		return ResultErrorInvalidNumber, ""
	}

	enumDomain := BuildENUMDomain(cleanNumber, rule.EnumDomain)
	useDNSSEC := true
	if rule.DNSSEC != nil {
		useDNSSEC = *rule.DNSSEC
	}

	// resolve: CID
	var cidName string
	msgTXT, errTXT := ResolveQuery(enumDomain, dns.TypeTXT, rule.Nameservers, useDNSSEC)
	if errTXT == nil && msgTXT != nil {
		for _, ans := range msgTXT.Answer {
			if txt, ok := ans.(*dns.TXT); ok && len(txt.Txt) > 0 {
				cidName = strings.Join(txt.Txt, "")
				break
			}
		}
	}

	// Strip out ISN notation
	aus := "+" + strings.Split(cleanNumber, "*")[0]

	hasRecords, matched := checkENUM(enumDomain, aus, realIP, rule, useDNSSEC)

	if matched {
		return ResultPass, cidName
	}
	if hasRecords {
		return ResultSpoofed, cidName
	}

	return ResultNoEnumRecord, cidName
}
