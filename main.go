package main

import (
	"bufio"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

type DNSRecord struct {
	Domain    string
	Type      string
	Value     string
	TTL       int
	Timestamp time.Time
}

type DNSRecon struct {
	Target      string
	Records     []DNSRecord
	Subdomains  []string
	Nameservers []string
	mu          sync.Mutex
	workers     int
}

func NewDNSRecon(target string, workers int) *DNSRecon {
	return &DNSRecon{
		Target:     target,
		Records:    make([]DNSRecord, 0),
		Subdomains: make([]string, 0),
		workers:    workers,
	}
}

func (dr *DNSRecon) ResolveA(domain string) ([]string, error) {
	ips, err := net.LookupIP(domain)
	if err != nil {
		return nil, err
	}

	var results []string
	for _, ip := range ips {
		if ip.To4() != nil {
			results = append(results, ip.String())
		}
	}
	return results, nil
}

func (dr *DNSRecon) ResolveAAAA(domain string) ([]string, error) {
	ips, err := net.LookupIP(domain)
	if err != nil {
		return nil, err
	}

	var results []string
	for _, ip := range ips {
		if ip.To4() == nil && ip.To16() != nil {
			results = append(results, ip.String())
		}
	}
	return results, nil
}

func (dr *DNSRecon) ResolveMX(domain string) ([]string, error) {
	mxs, err := net.LookupMX(domain)
	if err != nil {
		return nil, err
	}

	var results []string
	for _, mx := range mxs {
		results = append(results, mx.Host)
	}
	return results, nil
}

func (dr *DNSRecon) ResolveNS(domain string) ([]string, error) {
	nss, err := net.LookupNS(domain)
	if err != nil {
		return nil, err
	}

	var results []string
	for _, ns := range nss {
		results = append(results, ns.Host)
	}
	dr.Nameservers = results
	return results, nil
}

func (dr *DNSRecon) ResolveTXT(domain string) ([]string, error) {
	txts, err := net.LookupTXT(domain)
	if err != nil {
		return nil, err
	}
	return txts, nil
}

func (dr *DNSRecon) BruteForceSubdomains(domain string, wordlist string) {
	file, err := os.Open(wordlist)
	if err != nil {
		fmt.Printf("[!] Could not open wordlist: %v\n", err)
		return
	}
	defer file.Close()

	jobs := make(chan string, dr.workers)
	var wg sync.WaitGroup

	// Start workers
	for i := 0; i < dr.workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for subdomain := range jobs {
				testDomain := subdomain + "." + domain
				ips, err := net.LookupIP(testDomain)
				if err == nil && len(ips) > 0 {
					dr.mu.Lock()
					dr.Subdomains = append(dr.Subdomains, testDomain)
					dr.mu.Unlock()
					fmt.Printf("[+] Found: %s -> %v\n", testDomain, ips)
				}
			}
		}()
	}

	// Send jobs
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		subdomain := strings.TrimSpace(scanner.Text())
		if subdomain != "" {
			jobs <- subdomain
		}
	}
	close(jobs)
	wg.Wait()
}

func (dr *DNSRecon) Reversedns(ip string) ([]string, error) {
	names, err := net.LookupAddr(ip)
	if err != nil {
		return nil, err
	}
	return names, nil
}

func (dr *DNSRecon) EnumerateAll() {
	fmt.Printf("\n[*] DNS Reconnaissance starting for: %s\n", dr.Target)
	fmt.Println("[*] ====================================")

	// A Records
	if aRecords, err := dr.ResolveA(dr.Target); err == nil {
		fmt.Printf("[+] A Records: %v\n", aRecords)
		for _, ip := range aRecords {
			dr.Records = append(dr.Records, DNSRecord{
				Domain:    dr.Target,
				Type:      "A",
				Value:     ip,
				Timestamp: time.Now(),
			})
		}
	} else {
		fmt.Printf("[-] A lookup failed: %v\n", err)
	}

	// AAAA Records
	if aaaaRecords, err := dr.ResolveAAAA(dr.Target); err == nil && len(aaaaRecords) > 0 {
		fmt.Printf("[+] AAAA Records: %v\n", aaaaRecords)
		for _, ip := range aaaaRecords {
			dr.Records = append(dr.Records, DNSRecord{
				Domain:    dr.Target,
				Type:      "AAAA",
				Value:     ip,
				Timestamp: time.Now(),
			})
		}
	}

	// MX Records
	if mxRecords, err := dr.ResolveMX(dr.Target); err == nil {
		fmt.Printf("[+] MX Records: %v\n", mxRecords)
		for _, mx := range mxRecords {
			dr.Records = append(dr.Records, DNSRecord{
				Domain:    dr.Target,
				Type:      "MX",
				Value:     mx,
				Timestamp: time.Now(),
			})
		}
	} else {
		fmt.Printf("[-] MX lookup failed: %v\n", err)
	}

	// NS Records
	if nsRecords, err := dr.ResolveNS(dr.Target); err == nil {
		fmt.Printf("[+] NS Records: %v\n", nsRecords)
		for _, ns := range nsRecords {
			dr.Records = append(dr.Records, DNSRecord{
				Domain:    dr.Target,
				Type:      "NS",
				Value:     ns,
				Timestamp: time.Now(),
			})
		}
	} else {
		fmt.Printf("[-] NS lookup failed: %v\n", err)
	}

	// TXT Records
	if txtRecords, err := dr.ResolveTXT(dr.Target); err == nil {
		fmt.Printf("[+] TXT Records: %v\n", txtRecords)
		for _, txt := range txtRecords {
			dr.Records = append(dr.Records, DNSRecord{
				Domain:    dr.Target,
				Type:      "TXT",
				Value:     txt,
				Timestamp: time.Now(),
			})
		}
	} else {
		fmt.Printf("[-] TXT lookup failed: %v\n", err)
	}

	fmt.Printf("\n[*] Enumeration complete. Found %d records.\n", len(dr.Records))
}

func (dr *DNSRecon) PrintResults() {
	fmt.Printf("\n%-20s %-10s %-30s\n", "Domain", "Type", "Value")
	fmt.Println(strings.Repeat("-", 60))

	for _, record := range dr.Records {
		fmt.Printf("%-20s %-10s %-30s\n", record.Domain, record.Type, record.Value)
	}

	if len(dr.Subdomains) > 0 {
		fmt.Printf("\n[*] Subdomains Found: %d\n", len(dr.Subdomains))
		for _, sub := range dr.Subdomains {
			fmt.Printf("  - %s\n", sub)
		}
	}
}

func main() {
	domain := flag.String("d", "", "Target domain")
	wordlist := flag.String("w", "", "Subdomain wordlist")
	workers := flag.Int("t", 10, "Number of worker threads")

	flag.Parse()

	if *domain == "" {
		fmt.Println("Usage: dns-recon -d domain.com [-w wordlist.txt] [-t 10]")
		os.Exit(1)
	}

	recon := NewDNSRecon(*domain, *workers)
	recon.EnumerateAll()

	if *wordlist != "" {
		fmt.Printf("\n[*] Starting subdomain brute force with %d workers\n", *workers)
		recon.BruteForceSubdomains(*domain, *wordlist)
	}

	recon.PrintResults()
}
