package verifier

import (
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

func CleanNumber(raw string) string {
	re := regexp.MustCompile(`[^\d\*]`)
	return re.ReplaceAllString(raw, "")
}
