package verifier

import (
	"fmt"
	"net"
	"regexp"
	"strings"
)

func ReverseNumber(num string) string {
	var sb strings.Builder
	for i := len(num) - 1; i >= 0; i-- {
		sb.WriteByte(num[i])
		if i != 0 {
			sb.WriteString(".")
		}
	}
	return sb.String()
}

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

func EvaluateNAPTR(naptrRegexp, aus string) string {
	if len(naptrRegexp) == 0 {
		return ""
	}

	delim := naptrRegexp[0]
	var parts []string
	var current strings.Builder
	escaped := false

	for i := 1; i < len(naptrRegexp); i++ {
		c := naptrRegexp[i]
		if escaped {
			if c == delim {
				current.WriteByte(c) // Unescape delimited char
			} else if c == '\\' {
				current.WriteByte('\\') // Unescape literal backslash
			} else {
				// Convert backreferences '\1'..'\9' into '$1'..'$9'
				if len(parts) == 1 && c >= '1' && c <= '9' {
					current.WriteByte('$')
					current.WriteByte(c)
				} else {
					// Keeps unhandled escape sequence
					current.WriteByte('\\')
					// Escape literal '$' to '$$' for regex
					if len(parts) == 1 && c == '$' {
						current.WriteString("$$")
					} else {
						current.WriteByte(c)
					}
				}
			}
			escaped = false
		} else {
			if c == '\\' {
				escaped = true
			} else if c == delim {
				parts = append(parts, current.String())
				current.Reset()
			} else {
				// Escape literal '$' to '$$' to avoid interpret it as a group
				if len(parts) == 1 && c == '$' {
					current.WriteString("$$")
				} else {
					current.WriteByte(c)
				}
			}
		}
	}
	parts = append(parts, current.String())

	if len(parts) < 3 {
		return "" // Malformed Regexp syntax
	}

	pattern := parts[0]
	replacement := parts[1]
	flags := parts[2]

	regexPrefix := ""
	if strings.Contains(strings.ToLower(flags), "i") {
		regexPrefix = "(?i)"
	}

	re, err := regexp.Compile(regexPrefix + pattern)
	if err != nil {
		return ""
	}

	return re.ReplaceAllString(aus, replacement)
}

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

	// Remove username/auth segments to avoid colliding with User parameters (e.g., sip:user;user=phone@host)
	if idx := strings.LastIndex(uri, "@"); idx != -1 {
		uri = uri[idx+1:]
	}

	// Remove URI parameters
	uri = strings.SplitN(uri, ";", 2)[0]

	return CleanHost(uri)
}
