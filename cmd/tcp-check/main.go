package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/niclabs/Observatorio/internal/analyzer"
)

type serverCheck struct {
	Server       string  `json:"server"`
	TCPSupported *bool   `json:"tcp_supported,omitempty"`
	Error        string  `json:"error,omitempty"`
	Rcode        *int    `json:"rcode,omitempty"`
	RcodeName    string  `json:"rcode_name,omitempty"`
	LatencyMS    float64 `json:"latency_ms"`
}

type output struct {
	Domain   string                `json:"domain"`
	TestName string                `json:"test_name"`
	Status   string                `json:"status"`
	Checks   []serverCheck         `json:"checks"`
	Result   analyzer.TCPDiagnosis `json:"result"`
}

func main() {
	domain := flag.String("domain", "", "dominio a evaluar (ej. niclabs.cl)")
	server := flag.String("server", "", "nameserver específico opcional")
	resolver := flag.String("resolver", "1.1.1.1:53", "resolver UDP para descubrir NS")
	timeout := flag.Duration("timeout", 4*time.Second, "timeout de consulta DNS")
	flag.Parse()

	if strings.TrimSpace(*domain) == "" {
		fmt.Fprintln(os.Stderr, "Uso: go run ./cmd/tcp-check -domain niclabs.cl [-server ns1.niclabs.cl]")
		os.Exit(2)
	}
	if *timeout <= 0 {
		fmt.Fprintln(os.Stderr, "El timeout debe ser mayor que cero")
		os.Exit(2)
	}

	fqdn := dns.Fqdn(strings.TrimSpace(*domain))
	var targets []string
	if strings.TrimSpace(*server) != "" {
		targets = []string{dns.Fqdn(strings.TrimSpace(*server))}
	} else {
		var err error
		targets, err = discoverNS(fqdn, *resolver, *timeout)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error obteniendo NS para %s: %v\n", fqdn, err)
			os.Exit(1)
		}
	}

	results := make([]analyzer.TCPCheckResult, 0, len(targets))
	checks := make([]serverCheck, 0, len(targets))
	for _, target := range targets {
		result, check := checkTCP(target, fqdn, *timeout)
		results = append(results, result)
		checks = append(checks, check)
	}

	diagnosis := analyzer.ValidateTCPSupport(results)
	status := "ok"
	if !diagnosis.TCPSupportValidation {
		status = "warning"
	}
	response := output{
		Domain:   strings.TrimSuffix(fqdn, "."),
		TestName: "tcp_support",
		Status:   status,
		Checks:   checks,
		Result:   diagnosis,
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(response); err != nil {
		fmt.Fprintf(os.Stderr, "Error generando resultado JSON: %v\n", err)
		os.Exit(1)
	}
}

func discoverNS(fqdn, resolver string, timeout time.Duration) ([]string, error) {
	client := &dns.Client{Timeout: timeout}
	message := new(dns.Msg)
	message.SetQuestion(fqdn, dns.TypeNS)

	response, _, err := client.Exchange(message, resolver)
	if err != nil {
		return nil, err
	}
	if response == nil {
		return nil, errors.New("respuesta DNS nula")
	}
	if response.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("consulta NS respondió con Rcode %s", dns.RcodeToString[response.Rcode])
	}

	servers := make([]string, 0, len(response.Answer))
	seen := make(map[string]struct{})
	for _, answer := range response.Answer {
		if ns, ok := answer.(*dns.NS); ok {
			name := dns.Fqdn(ns.Ns)
			if _, exists := seen[name]; !exists {
				servers = append(servers, name)
				seen[name] = struct{}{}
			}
		}
	}
	if len(servers) == 0 {
		return nil, errors.New("no se encontraron registros NS")
	}
	return servers, nil
}

func checkTCP(nsServer, fqdn string, timeout time.Duration) (analyzer.TCPCheckResult, serverCheck) {
	result := analyzer.TCPCheckResult{Server: nsServer}
	check := serverCheck{Server: nsServer}
	client := &dns.Client{Net: "tcp", Timeout: timeout}
	message := new(dns.Msg)
	message.SetQuestion(fqdn, dns.TypeSOA)

	started := time.Now()
	response, _, err := client.Exchange(message, net.JoinHostPort(strings.TrimSuffix(nsServer, "."), "53"))
	check.LatencyMS = float64(time.Since(started)) / float64(time.Millisecond)
	if err != nil {
		result.Error = "tcp_connection_failed"
		var timeoutErr net.Error
		if errors.As(err, &timeoutErr) && timeoutErr.Timeout() {
			result.Error = "tcp_timeout"
		}
		check.Error = result.Error
		return result, check
	}
	if response == nil {
		result.Error = "tcp_null_response"
		check.Error = result.Error
		return result, check
	}

	rcode := response.Rcode
	check.Rcode = &rcode
	check.RcodeName = dns.RcodeToString[rcode]
	supported := response.Rcode == dns.RcodeSuccess
	if supported {
		supported = false
		for _, answer := range response.Answer {
			if _, ok := answer.(*dns.SOA); ok {
				supported = true
				break
			}
		}
		if !supported {
			result.Error = "tcp_no_soa"
		}
	} else {
		result.Error = "tcp_invalid_response"
	}

	result.TCPSupported = &supported
	check.TCPSupported = &supported
	check.Error = result.Error
	return result, check
}
