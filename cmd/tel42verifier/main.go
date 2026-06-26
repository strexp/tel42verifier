package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/zaf/agi"

	"tel42verifier/internal/config"
	"tel42verifier/internal/verifier"
)

var Version = "dev" // Populated at build time

func setResult(session *agi.Session, result verifier.VerifyResult, cidName string, dnssecStatus string) {
	_, _ = session.SetVariable("ENUM_VERIFY_RESULT", string(result))
	if cidName != "" {
		_, _ = session.SetVariable("ENUM_CID_NAME", cidName)
	}
	if dnssecStatus != "" {
		_, _ = session.SetVariable("ENUM_DNSSEC_STATUS", dnssecStatus)
	}
}

func main() {
	configPath := flag.String("config", "/etc/tel42verifier/enum_config.yaml", "Path to the configuration YAML file")
	cmdDomain := flag.String("domain", "", "Override ENUM domain (e.g. e164.arpa)")
	cmdDNS := flag.String("dns", "", "Override DNS servers (comma separated, e.g. 8.8.8.8,1.1.1.1)")
	cmdDNSSEC := flag.Bool("dnssec", true, "Enable DNSSEC validation (sets DO bit)")
	cmdProtocols := flag.String("protocols", "sip", "Comma separated list of protocols to check")
	cmdVersion := flag.Bool("version", false, "Print version and exit")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "tel42verifier version %s\n\n", Version)
		fmt.Fprintf(os.Stderr, "Usage: %s [OPTIONS] <CALLER_ID> <REAL_IP>\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "Verify SIP calls by matching the Caller ID's ENUM records against the sender's IP.\n\n")
		fmt.Fprintf(os.Stderr, "Positional Arguments:\n")
		fmt.Fprintf(os.Stderr, "  CALLER_ID    The phone number to verify (e.g. 8613800000000)\n")
		fmt.Fprintf(os.Stderr, "  REAL_IP      The actual source IP of the SIP signaling (e.g. 192.168.1.100)\n\n")
		fmt.Fprintf(os.Stderr, "Options:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExample:\n")
		fmt.Fprintf(os.Stderr, "  %s -config=./config.yaml 8613800000000 192.168.1.100\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "\n")
	}

	flag.Parse()

	if *cmdVersion {
		fmt.Printf("tel42verifier version %s\n", Version)
		os.Exit(0)
	}

	args := flag.Args()

	session := agi.New()
	if err := session.Init(nil); err != nil {
		os.Exit(1)
	}

	if len(args) < 2 {
		setResult(session, verifier.ResultErrorMissingArgs, "", "")
		os.Exit(1)
	}

	protocols := strings.Split(*cmdProtocols, ",")
	for i := range protocols {
		protocols[i] = strings.TrimSpace(strings.ToLower(protocols[i]))
	}

	callerID := args[0]
	realIP := args[1]

	dnssecExplicitlySet := false
	flag.CommandLine.Visit(func(f *flag.Flag) {
		if f.Name == "dnssec" {
			dnssecExplicitlySet = true
		}
	})

	cfg, err := config.Load(*configPath)
	if err != nil && !os.IsNotExist(err) {
		setResult(session, verifier.ResultErrorConfig, "", "")
		os.Exit(1)
	}

	cleanNumber := verifier.CleanNumber(callerID)
	if cleanNumber == "" || strings.HasPrefix(cleanNumber, "*") {
		setResult(session, verifier.ResultErrorInvalidNumber, "", "")
		os.Exit(1)
	}

	activeRule := cfg.Default
	for _, r := range cfg.Rules {
		if strings.HasPrefix(cleanNumber, r.Prefix) {
			activeRule = r
			break
		}
	}

	if *cmdDomain != "" {
		activeRule.EnumDomain = *cmdDomain
	}
	if *cmdDNS != "" {
		activeRule.Nameservers = strings.Split(*cmdDNS, ",")
	}
	if dnssecExplicitlySet {
		activeRule.DNSSEC = cmdDNSSEC
	}

	result, cidName, dnssecStatus := verifier.Verify(callerID, realIP, activeRule, protocols)
	setResult(session, result, cidName, dnssecStatus)
}
