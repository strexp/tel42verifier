package verifier

import "testing"

func TestExtractSIPHost(t *testing.T) {
	tests := []struct {
		uri      string
		expected string
	}{
		{"sip:alice@example.com", "example.com"},
		{"sips:bob@secure.example.com:5061", "secure.example.com"},
		{"sip:alice;day=tuesday@example.com;user=phone?header=1", "example.com"},
		{"sip:example.com", "example.com"},
		{"sip:[2001:db8::1]:5060", "2001:db8::1"},
		{"mailto:alice@example.com", ""}, // Not a SIP URI
		{"sip:user@[2001:db8::2];lr", "2001:db8::2"},
		{"iax2:alice@iax.example.com", "iax.example.com"},
		{"iax:bob@iax2.example.com", "iax2.example.com"},
	}

	for _, tc := range tests {
		got := ExtractSIPHost(tc.uri)
		if got != tc.expected {
			t.Errorf("ExtractSIPHost(%q) = %q; want %q", tc.uri, got, tc.expected)
		}
	}
}
