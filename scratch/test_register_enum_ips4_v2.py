import requests
import re
import sys

url = "https://forum.1win.com/register/"
headers = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/123.0.0.0",
    "X-Requested-With": "XMLHttpRequest"
}

session = requests.Session()
r = session.get(url, headers=headers)
html = r.text

csrf_match = re.search(r'name="csrfKey" value="([a-f0-9]+)"', html)
if not csrf_match:
    print("Could not find CSRF key")
    sys.exit(1)

csrf = csrf_match.group(1)

def check_username(name):
    print(f"Testing username: {name}")
    # Try the AJAX validation style for IPS4
    # It often uses ?do=validateField or similar
    # But subagent said it posts to /register/
    data = {
        "username": name,
        "csrfKey": csrf,
    }
    # Some IPS versions use a 'validate' parameter
    resp = session.post(url, data=data, headers=headers)
    return resp.text

body_admin = check_username("admin")
if "in use" in body_admin or "already" in body_admin:
    print("Enumeration Signal Found in 'admin' response!")
else:
    print("No signal in 'admin' response.")
    # Print where the error might be
    print(body_admin[:2000])

print("=" * 50)
body_fake = check_username("xzxzxzxz_fake_unique_999")
if body_admin != body_fake:
    print("RESPONSES DIFFER!")
else:
    print("Responses are identical.")
