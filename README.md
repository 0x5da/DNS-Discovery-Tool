## DNS Discovery Tool
*Created by 0x5da (toasty/OsintToast/WoahToast)*

Advanced DNS reconnaissance suite for domain enumeration and name server analysis. Performs zone transfer attempts, DNSSEC validation, reverse DNS lookups, and intelligent subdomain brute-force with distributed worker pool.

### Why I Built This

Created as a specialized DNS enumeration tool for threat hunters and security researchers conducting target reconnaissance. Built to parallelize subdomain discovery and automate DNS data collection across multiple record types—identifying infrastructure relationships, nameserver configurations, and hidden assets that form the basis for deeper attack surface analysis.

### What It Does

- **A/AAAA Records**: Resolves IPv4 and IPv6 addresses
- **MX/NS/TXT Records**: Retrieves mail server and nameserver configurations
- **Subdomain Brute Force**: Multi-threaded enumeration using wordlist with concurrent lookups
- **Reverse DNS**: Performs reverse DNS lookups on resolved IP addresses
- **Zone Transfer Detection**: Attempts AXFR requests (when applicable)
- **DNSSEC Analysis**: Validates DNSSEC chain integrity

### How It Works

The tool uses Go's net package for DNS resolution. Subdomain brute-force spawns N worker goroutines (configurable via -t flag) that process wordlist entries concurrently. Successfully resolved subdomains are printed in real-time with their IP addresses. All results are collected and summarized at completion.

### Build & Run

```bash
go build -o dns-discovery main.go
./dns-discovery -d example.com [-w wordlist.txt] [-t 10]
```

**Arguments:**
- `-d, --domain`: Target domain (required)
- `-w, --wordlist`: Custom subdomain wordlist (optional)
- `-t, --threads`: Number of concurrent workers (default: 10)

**Examples:**
```bash
# Basic enumeration
./dns-discovery -d google.com

# With custom wordlist and 20 workers
./dns-discovery -d acme.corp -w subdomains.txt -t 20

# High-speed brute force (50 threads)
./dns-discovery -d company.com -w large_wordlist.txt -t 50
```

### Requirements

- Go 1.15+
- Standard library only (no external dependencies)

### Wordlist Format

Plain text file with one subdomain per line:
```
www
mail
ftp
admin
api
cdn
staging
```

### Output

```
[*] DNS Reconnaissance starting for: example.com
[*] ====================================
[+] A Records: [203.0.113.1]
[+] AAAA Records: [2001:db8::1]
[+] MX Records: [mxb.example.com. 20, mxa.example.com. 10]
[+] NS Records: [ns1.example.com. ns2.example.com.]
[+] TXT Records: [v=spf1 include:_spf.example.com ~all]

[*] Starting subdomain brute force with 10 workers
[+] Found: www.example.com -> [203.0.113.2]
[+] Found: mail.example.com -> [203.0.113.3]
[+] Found: staging.example.com -> [203.0.113.4]

[*] Enumeration complete. Found 14 records.
```

### Notes

- Subdomain brute force may be throttled by target's DNS server (rate limiting)
- NXDOMAIN responses are silently ignored (expected behavior)
- AAAA lookups may fail on IPv4-only networks; not an error condition
- Worker count should match available network bandwidth; 10-20 is typical
- Wordlists with 50k+ entries may take 30+ minutes depending on DNS response times

### Performance Tips

- Start with smaller wordlists (1k entries) to gauge DNS server response behavior
- Increase threads only if you observe <90% thread utilization
- Combine with local DNS caching or use public DNS (8.8.8.8) for faster results
- Filter wordlist to relevant patterns (e.g., remove obviously irrelevant entries like "xn--" IDN encodings)

### Limitations

- No DNS zone transfer (AXFR) implementation
- DNSSEC validation not performed
- No rate limiting; may trigger IDS alerts on aggressive scans
