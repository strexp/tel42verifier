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

type VerifyState struct {
	Rule       config.Rule
	UseDNSSEC  bool
	Protocols  []string
	HasFail    bool
	HasNone    bool
	HasSuccess bool
}

func (vs *VerifyState) ResolveQuery(qname string, qtype uint16) (*dns.Msg, error) {
	msg, ad, err := ResolveQuery(qname, qtype, vs.Rule.Nameservers, vs.UseDNSSEC)
	if vs.UseDNSSEC {
		if err != nil && strings.Contains(err.Error(), "SERVFAIL") {
			vs.HasFail = true
		} else if err == nil && msg != nil {
			if ad {
				vs.HasSuccess = true
			} else {
				vs.HasNone = true
			}
		}
	}
	return msg, err
}

func (vs *VerifyState) GetDNSSECStatus() string {
	if !vs.UseDNSSEC {
		return "NONE"
	}
	if vs.HasFail {
		return "FAIL"
	}
	if vs.HasNone {
		return "NONE"
	}
	if vs.HasSuccess {
		return "SUCCESS"
	}
	return "NONE"
}

func Verify(callerID, realIPStr string, rule config.Rule, protocols []string) (VerifyResult, string, string) {
	realIP, err := CleanRealIP(realIPStr)
	if err != nil {
		return ResultErrorInvalidIP, "", "NONE"
	}

	cleanNumber := CleanNumber(callerID)
	if cleanNumber == "" || strings.HasPrefix(cleanNumber, "*") {
		return ResultErrorInvalidNumber, "", "NONE"
	}

	enumDomain := BuildENUMDomain(cleanNumber, rule.EnumDomain)
	useDNSSEC := true
	if rule.DNSSEC != nil {
		useDNSSEC = *rule.DNSSEC
	}

	vs := &VerifyState{
		Rule:      rule,
		UseDNSSEC: useDNSSEC,
		Protocols: protocols,
	}

	// resolve: CID
	var cidName string
	msgTXT, errTXT := vs.ResolveQuery(enumDomain, dns.TypeTXT)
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

	hasRecords, matched := vs.checkENUM(enumDomain, aus, realIP)

	if matched {
		return ResultPass, cidName, vs.GetDNSSECStatus()
	}
	if hasRecords {
		return ResultSpoofed, cidName, vs.GetDNSSECStatus()
	}

	return ResultNoEnumRecord, cidName, vs.GetDNSSECStatus()
}
