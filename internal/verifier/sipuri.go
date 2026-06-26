package verifier

import "strings"

func ExtractSIPHost(uri string) string {
	if uri == "" {
		return ""
	}
	lower := strings.ToLower(uri)
	if !strings.HasPrefix(lower, "sip:") && !strings.HasPrefix(lower, "sips:") && !strings.HasPrefix(lower, "iax2:") && !strings.HasPrefix(lower, "iax:") {
		return ""
	}

	if strings.HasPrefix(lower, "sips:") || strings.HasPrefix(lower, "iax2:") {
		uri = uri[5:]
	} else if strings.HasPrefix(lower, "sip:") || strings.HasPrefix(lower, "iax:") {
		uri = uri[4:]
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
