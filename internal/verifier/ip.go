package verifier

import (
	"fmt"
	"net"
	"strings"
)

func CleanRealIP(raw string) (net.IP, error) {
	host, _, err := net.SplitHostPort(raw)
	if err != nil {
		host = raw
	}
	host = strings.Trim(host, "[]")
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, fmt.Errorf("invalid IP")
	}
	return ip, nil
}

func CleanHost(raw string) string {
	if strings.HasPrefix(raw, "[") {
		end := strings.Index(raw, "]")
		if end != -1 {
			return raw[1:end]
		}
	}
	if strings.Count(raw, ":") == 1 {
		return strings.Split(raw, ":")[0]
	}
	return raw
}
