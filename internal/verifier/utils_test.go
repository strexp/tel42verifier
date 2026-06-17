package verifier

import (
	"net"
	"testing"
)

func TestReverseNumber(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"861380000000", "0.0.0.0.0.0.0.8.3.1.6.8"},
		{"123", "3.2.1"},
		{"", ""},
		{"0", "0"},
		{"042", "2.4.0"},
	}

	for _, tc := range tests {
		got := ReverseNumber(tc.input)
		if got != tc.expected {
			t.Errorf("ReverseNumber(%q) = %q; want %q", tc.input, got, tc.expected)
		}
	}
}

func TestCleanRealIP(t *testing.T) {
	tests := []struct {
		input       string
		expected    net.IP
		expectError bool
	}{
		{"192.168.1.100", net.ParseIP("192.168.1.100"), false},
		{"192.168.1.100:5060", net.ParseIP("192.168.1.100"), false},
		{"[192.168.1.100]", net.ParseIP("192.168.1.100"), false},
		{"[192.168.1.100]:5060", net.ParseIP("192.168.1.100"), false},
		{"[2001:db8::1]", net.ParseIP("2001:db8::1"), false},
		{"[2001:db8::1]:5061", net.ParseIP("2001:db8::1"), false},
		{"2001:db8::1", net.ParseIP("2001:db8::1"), false},
		{"invalid_ip", nil, true},
		{"192.168.1.999", nil, true},
		{"fffg::1", nil, true},
		{"", nil, true},
	}

	for _, tc := range tests {
		got, err := CleanRealIP(tc.input)
		if tc.expectError {
			if err == nil {
				t.Errorf("CleanRealIP(%q) expected error, got nil", tc.input)
			}
		} else {
			if err != nil {
				t.Errorf("CleanRealIP(%q) unexpected error: %v", tc.input, err)
			} else if !got.Equal(tc.expected) {
				t.Errorf("CleanRealIP(%q) = %v; want %v", tc.input, got, tc.expected)
			}
		}
	}
}

func TestEvaluateNAPTR(t *testing.T) {
	tests := []struct {
		name        string
		naptrRegexp string
		aus         string
		expected    string
	}{
		{
			name:        "Basic match and replace",
			naptrRegexp: "!^.*$!sip:alice@example.com!",
			aus:         "+1234",
			expected:    "sip:alice@example.com",
		},
		{
			name:        "Backreference mapping",
			naptrRegexp: "!^\\+44(.*)$!sip:\\1@example.com!",
			aus:         "+441234",
			expected:    "sip:1234@example.com",
		},
		{
			name:        "Escaped delimiter inside pattern and replacement",
			naptrRegexp: "!^\\+123(.*)$!sip:a\\!b@example.com!",
			aus:         "+1234",
			expected:    "sip:a!b@example.com",
		},
		{
			name:        "Literal dollar sign in replacement",
			naptrRegexp: "/^.*$/sip:cost=$10@example.com/",
			aus:         "+123",
			expected:    "sip:cost=$10@example.com",
		},
		{
			name:        "Case insensitive flag",
			naptrRegexp: "!^\\+A(.*)$!sip:\\1@test.com!i",
			aus:         "+a5678",
			expected:    "sip:5678@test.com",
		},
		{
			name:        "Invalid regex format",
			naptrRegexp: "!^.*$sip:error@",
			aus:         "+123",
			expected:    "", // less than 3 parts means malformed regexp string
		},
		{
			name:        "Extracting CID domain via backreference 2",
			naptrRegexp: "!^urn:cid:.+@([^\\.]+\\.)(.*)$!\\2!i",
			aus:         "urn:cid:199606081200.2@thumper.bellcore.com",
			expected:    "bellcore.com",
		},
		{
			name:        "Mapping URN to mailto scheme",
			naptrRegexp: "!^urn:cs:(.*)$!mailto:info@\\1!i",
			aus:         "urn:cs:303-555-1212",
			expected:    "mailto:info@303-555-1212",
		},
		{
			name:        "Catch-all literal replacement",
			naptrRegexp: "!^.*$!http://www.bellcore.com/foo!",
			aus:         "urn:any:string",
			expected:    "http://www.bellcore.com/foo",
		},
		{
			name:        "Literal backslash escape mechanism",
			naptrRegexp: "!^.*$!example\\\\path!",
			aus:         "any",
			expected:    "example\\path",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := EvaluateNAPTR(tc.naptrRegexp, tc.aus)
			if got != tc.expected {
				t.Errorf("EvaluateNAPTR(%q, %q) = %q; want %q", tc.naptrRegexp, tc.aus, got, tc.expected)
			}
		})
	}
}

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
	}

	for _, tc := range tests {
		got := ExtractSIPHost(tc.uri)
		if got != tc.expected {
			t.Errorf("ExtractSIPHost(%q) = %q; want %q", tc.uri, got, tc.expected)
		}
	}
}
