package verifier

import "testing"

func TestCleanNumber(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"8613800000000", "8613800000000"},
		{"+123*456", "123*456"},
		{"a1*b2", "1*2"},
		{"", ""},
		{"*", "*"},
	}

	for _, tc := range tests {
		if got := CleanNumber(tc.input); got != tc.expected {
			t.Errorf("CleanNumber(%q) = %q; want %q", tc.input, got, tc.expected)
		}
	}
}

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
