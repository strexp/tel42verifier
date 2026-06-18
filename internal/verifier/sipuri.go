package verifier

import "strings"

func ExtractSIPHost(uri string) string {
	if uri == "" {
		return ""
	}
	lower := strings.ToLower(uri)
	if !strings.HasPrefix(lower, "sip:") && !strings.HasPrefix(lower, "sips:") {
		return ""
	}

	if strings.HasPrefix(lower, "sip:") {
		uri = uri[4:]
	} else {
		uri = uri[5:]
	}

	// Strip URI headers
	uri = strings.SplitN(uri, "?", 2)[0]

	// Remove username/auth segments to avoid colliding with User parameters
	if idx := strings.LastIndex(uri, "@"); idx != -1 {
		uri = uri[idx+1:]
	}

	// Remove URI parameters
	uri = strings.SplitN(uri, ";", 2)[0]

	return CleanHost(uri)
}
