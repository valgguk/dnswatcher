package analyzer

import "testing"

func TestValidateTCPSupport(t *testing.T) {
	supported := true
	unsupported := false

	tests := []struct {
		name         string
		results      []TCPCheckResult
		expected     bool
		nonTCPCount  int
		unverifiable int
	}{
		{
			name: "all servers support TCP",
			results: []TCPCheckResult{
				{Server: "ns1.example", TCPSupported: &supported},
				{Server: "ns2.example", TCPSupported: &supported},
			},
			expected: true,
		},
		{
			name: "protocol error is classified as non-TCP",
			results: []TCPCheckResult{
				{Server: "ns1.example", TCPSupported: &supported},
				{Server: "ns2.example", TCPSupported: &unsupported, Error: "tcp_invalid_response"},
			},
			nonTCPCount: 1,
		},
		{
			name: "no verifiable server",
			results: []TCPCheckResult{
				{Server: "ns1.example", Error: "tcp_timeout"},
			},
			unverifiable: 1,
		},
		{
			name: "partial responses are not successful",
			results: []TCPCheckResult{
				{Server: "ns1.example", TCPSupported: &supported},
				{Server: "ns2.example", Error: "tcp_timeout"},
			},
			unverifiable: 1,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			diagnosis := ValidateTCPSupport(test.results)
			if diagnosis.TCPSupportValidation != test.expected {
				t.Fatalf("validation = %v, want %v", diagnosis.TCPSupportValidation, test.expected)
			}
			if len(diagnosis.NonTCPServers) != test.nonTCPCount {
				t.Fatalf("non-TCP servers = %d, want %d", len(diagnosis.NonTCPServers), test.nonTCPCount)
			}
			if len(diagnosis.UnverifiableServers) != test.unverifiable {
				t.Fatalf("unverifiable servers = %d, want %d", len(diagnosis.UnverifiableServers), test.unverifiable)
			}
		})
	}
}
