#!/bin/bash

# Configuration for ZhuFan
USER="ZhuFan"
EMAIL="zhufan@bugcrowdninja.com"
REPORT_DIR="~/nm-hunt-results-$(date +%F)"
mkdir -p $REPORT_DIR

echo "[*] Starting Northwestern Mutual Overnight Hunt for $USER..."

# 1. Scope Cleaning: Remove forbidden domains
echo "[*] Cleaning subdomain list..."
grep -vE "calculator.northwesternmutual.com|themint.org" all_subdomains.txt > cleaned_subs.txt

# 2. Live Host Discovery: httpx
# Identifies tech stacks and live web servers at 5 req/sec
echo "[*] Identifying live hosts and tech stacks..."
httpx -l cleaned_subs.txt -title -tech-detect -status-code -ip -rl 5 \
      -H "User-Agent: Bugcrowd-$USER ($EMAIL)" \
      -o $REPORT_DIR/alive_hosts.txt

# 3. Custom Nuclei Scan: High-Value Shadow IT
# Focuses on BeyondTrust (CVE-2026-1731) and Splunk (CVE-2024-36991)
echo "[*] Running Custom NM Templates..."
nuclei -l $REPORT_DIR/alive_hosts.txt -t ~/nm-custom-templates/ -rl 5 \
       -H "X-Bug-Bounty: $USER" \
       -o $REPORT_DIR/custom_findings.txt

# 4. General Nuclei Scan: Critical & High Only
# Broad scan for common CVEs, misconfigurations, and takeovers
echo "[*] Running General High/Critical Nuclei Scan..."
nuclei -l $REPORT_DIR/alive_hosts.txt -severity critical,high -rl 5 \
       -H "User-Agent: Bugcrowd-$USER" \
       -o $REPORT_DIR/general_findings.txt

# 5. Sensitive File Fuzzing: ffuf
# Target dev/test environments for .env and .git/config
echo "[*] Fuzzing Dev/Test environments for sensitive files..."
grep -E "dev|test|stage" $REPORT_DIR/alive_hosts.txt > dev_targets.txt
while read url; do
    ffuf -u "$url/FUZZ" -w ~/wordlists/sensitive_files.txt -p 0.2 -mc 200 \
         -H "X-Bug-Bounty: $USER" -o "$REPORT_DIR/fuzz_$(echo $url | sed 's/[^a-zA-Z0-0]/_/g').json"
done < dev_targets.txt

echo "[+] Hunt complete. Findings are saved in $REPORT_DIR"
