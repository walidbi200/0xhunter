#!/bin/bash

# Configuration for ZhuFan
USER="ZhuFan"
EMAIL="zhufan@bugcrowdninja.com"
REPORT_DIR="~/nm-full-results-$(date +%F)"
mkdir -p $REPORT_DIR

echo "[*] Starting FULL Northwestern Mutual Hunt for $USER..."

# 1. ENUMERATION PHASE
echo "[*] Enumerating subdomains for all apex domains..."
subfinder -d northwesternmutual.com,nml.com,nmfn.com -o raw_subs.txt

# 2. SCOPE CLEANING
# Exclude forbidden domains and ranges
echo "[*] Applying scope exclusions..."
grep -vE "calculator.northwesternmutual.com|themint.org" raw_subs.txt | sort -u > $REPORT_DIR/cleaned_subdomains.txt

# 3. LIVE HOST DISCOVERY
echo "[*] Checking for live web servers (5 req/sec)..."
httpx -l $REPORT_DIR/cleaned_subdomains.txt -title -tech-detect -status-code -ip -rl 5 \
      -H "User-Agent: Bugcrowd-$USER ($EMAIL)" \
      -o $REPORT_DIR/alive_hosts.txt

# 4. CUSTOM VULNERABILITY SCAN
# Check for BeyondTrust CVE-2026-1731 and Splunk CVE-2024-36991
echo "[*] Running Custom NM Templates..."
nuclei -l $REPORT_DIR/alive_hosts.txt -t ~/nm-custom-templates/ -rl 5 \
       -H "X-Bug-Bounty: $USER" \
       -o $REPORT_DIR/custom_findings.txt

# 5. GENERAL CRITICAL/HIGH SCAN
echo "[*] Running General High/Critical Scan..."
nuclei -l $REPORT_DIR/alive_hosts.txt -severity critical,high -rl 5 \
       -H "User-Agent: Bugcrowd-$USER" \
       -o $REPORT_DIR/general_findings.txt

echo "[+] Full Hunt Complete! Results are in $REPORT_DIR"
