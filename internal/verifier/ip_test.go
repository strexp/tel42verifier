package verifier

import (
	"net"
	"testing"
)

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
