package verifier

import "testing"

func TestBuildENUMDomain(t *testing.T) {
	tests := []struct {
		cleanNumber string
		suffix      string
		expected    string
	}{
		{"1234", "e164.arpa", "4.3.2.1.e164.arpa"},
		{"1234*256", "e164.arpa", "4.3.2.1.256.e164.arpa"},
		{"123", "tel.dn42.", "3.2.1.tel.dn42"},
	}

	for _, tc := range tests {
		got := BuildENUMDomain(tc.cleanNumber, tc.suffix)
		if got != tc.expected {
			t.Errorf("BuildENUMDomain(%q, %q) = %q; want %q", tc.cleanNumber, tc.suffix, got, tc.expected)
		}
	}
}
