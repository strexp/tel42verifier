package verifier

import (
	"regexp"
	"sort"
	"strings"

	"github.com/miekg/dns"
)

func sortNAPTR(naptrs []*dns.NAPTR) {
	sort.SliceStable(naptrs, func(i, j int) bool {
		if naptrs[i].Order == naptrs[j].Order {
			return naptrs[i].Preference < naptrs[j].Preference
		}
		return naptrs[i].Order < naptrs[j].Order
	})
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
