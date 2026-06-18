package verifier

import "strings"

func BuildENUMDomain(cleanNumber, suffix string) string {
	parts := strings.SplitN(cleanNumber, "*", 2)
	reversed := ReverseNumber(parts[0])
	if len(parts) > 1 {
		return reversed + "." + parts[1] + "." + strings.Trim(suffix, ".")
	}
	return reversed + "." + strings.Trim(suffix, ".")
}
