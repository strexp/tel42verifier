package verifier

import "testing"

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
