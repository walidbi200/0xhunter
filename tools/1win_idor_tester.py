#!/usr/bin/env python3
import os
import sys
import argparse
import requests
from urllib.parse import urlparse
import json

# Terminal Colors
GREEN = '\033[92m'
RED = '\033[91m'
YELLOW = '\033[93m'
RESET = '\033[0m'

def load_env(env_path):
    env_vars = {}
    if os.path.exists(env_path):
        with open(env_path, 'r') as f:
            for line in f:
                if line.strip() and not line.startswith('#'):
                    if '=' in line:
                        k, v = line.strip().split('=', 1)
                        env_vars[k.strip()] = v.strip()
    return env_vars

def print_banner():
    print(f"{YELLOW}===============================================")
    print("      1WIN AUTOMATED IDOR FUZZER (VDP)")
    print(f"==============================================={RESET}\n")

def get_session(cookie_string, h1_handle):
    session = requests.Session()
    # Add mandatory headers
    headers = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko)',
        'X-HackerOne-Research': h1_handle or 'unknown'
    }
    
    if cookie_string:
        headers['Cookie'] = cookie_string
        
    session.headers.update(headers)
    return session

def test_connectivity(session_a, session_b):
    print(f"[*] Testing connectivity with both sessions...")
    test_url = "https://1win.com/"
    
    try:
        resp_a = session_a.get(test_url, timeout=10)
        resp_b = session_b.get(test_url, timeout=10)
        
        print(f"    Account A -> {test_url} : [{resp_a.status_code}]")
        print(f"    Account B -> {test_url} : [{resp_b.status_code}]")
        
        if resp_a.status_code == 200 and resp_b.status_code == 200:
            print(f"{GREEN}[+] Connectivity OK! Cookies appear active.{RESET}")
            return True
        else:
            print(f"{RED}[!] Received unexpected status codes. Check cookies or firewall.{RESET}")
            return False
    except Exception as e:
        print(f"{RED}[!] Connection failed: {e}{RESET}")
        return False

def fuzz_idor(session_a, session_b, base_url):
    print(f"[*] Fuzzing standard endpoints on {base_url}...")
    
    endpoints = [
        "/api/v1/profile",
        "/api/user/settings",
        "/api/wallet/transactions",
        "/api/wallet/deposit",
        "/api/wallet/withdrawals",
        "/api/user/vouchers",
        "/user/details",
        "/api/account/details",
    ]
    
    for ep in endpoints:
        test_url = f"{base_url.rstrip('/')}{ep}"
        vuln = False
        print(f"\n[>] Testing: {test_url}")
        try:
            # 1. Fetch as A (Victim)
            resp_a = session_a.get(test_url, timeout=5)
            len_a = len(resp_a.content)
            
            # If 404 or not found, skip
            if resp_a.status_code in [404, 403, 401]:
                print(f"    [-] Account A returned {resp_a.status_code}. Skipping...")
                continue
            
            # 2. Fetch as B (Attacker)
            resp_b = session_b.get(test_url, timeout=5)
            len_b = len(resp_b.content)
            
            if resp_b.status_code == 200:
                print(f"    [!] B got 200 OK. Comparing content...")
                
                # Check if it's the exact same content leak
                if len_a == len_b and len_a > 100:
                    vuln = True
                    print(f"{RED}    [!!!] POTENTIAL IDOR: Response lengths match perfectly ({len_a} bytes)!{RESET}")
                else:
                    print(f"{YELLOW}    [?] Responses differ (A: {len_a}b, B: {len_b}b). Manual check required.{RESET}")
            else:
                 print(f"    [v] Secure. B got {resp_b.status_code}.")
                 
        except Exception as e:
            print(f"    [!] Request error: {e}")

def custom_idor_test(session_a, session_b, target_url):
    print(f"\n[*] Custom IDOR Test for: {target_url}")
    try:
        resp_a = session_a.get(target_url, timeout=5)
        resp_b = session_b.get(target_url, timeout=5)
        
        print(f"    Account A: {resp_a.status_code} ({len(resp_a.content)} bytes)")
        print(f"    Account B: {resp_b.status_code} ({len(resp_b.content)} bytes)")
        
        if resp_b.status_code == 200:
            if resp_a.content == resp_b.content:
                print(f"{RED}[!!!] EXACT CONTENT MATCH! Vulnerability likely!{RESET}")
            else:
                print(f"{YELLOW}[?] Responses differ, but both returned 200. Check B's response body manually.{RESET}")
        else:
             print(f"{GREEN}[+] Access Denied for Account B. Appears secure.{RESET}")
             
    except Exception as e:
         print(f"{RED}[!] Error: {e}{RESET}")

def main():
    parser = argparse.ArgumentParser(description="1win IDOR / Logic Flaw Tester")
    parser.add_argument("--test-connectivity", action="store_true", help="Test tracking and cookies availability")
    parser.add_argument("--run-fuzz", action="store_true", help="Fuzz standard endpoints")
    parser.add_argument("--url", help="A specific URL to test cross-account access")
    args = parser.parse_args()
    
    print_banner()
    
    env_vars = load_env(".env")
    cookie_a = env_vars.get("1WIN_SESSION_COOKIE", "")
    cookie_b = env_vars.get("SECOND_ACCOUNT_1WIN_SESSION_COOKIE", "")
    h1_handle = env_vars.get("H1_RESEARCH_HANDLE", "anonymous")
    
    if not cookie_a or not cookie_b:
        print(f"{RED}[!] Missing session cookies in .env.{RESET}")
        print("Please ensure 1WIN_SESSION_COOKIE and SECOND_ACCOUNT_1WIN_SESSION_COOKIE exist.")
        sys.exit(1)
        
    print(f"[*] Account A (Victim)   : Cookie Loaded [{len(cookie_a)} chars]")
    print(f"[*] Account B (Attacker) : Cookie Loaded [{len(cookie_b)} chars]")
    print(f"[*] HackerOne Handle     : {h1_handle}\n")
    
    s_a = get_session(cookie_a, h1_handle)
    s_b = get_session(cookie_b, h1_handle)
    
    if args.test_connectivity:
        test_connectivity(s_a, s_b)
        
    if args.run_fuzz:
        fuzz_idor(s_a, s_b, "https://1win.com")
        
    if args.url:
        custom_idor_test(s_a, s_b, args.url)
        
    if not any([args.test_connectivity, args.run_fuzz, args.url]):
        parser.print_help()

if __name__ == "__main__":
    main()
