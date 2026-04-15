import requests
import re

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
print(f"Using CSRF: {csrf}")

def check_username(name):
    print(f"Testing username: {name}")
    data = {
        "username": name,
        "csrfKey": csrf,
        "ajax": "1" # often needed in IPS
    }
    # Some versions use a specific field validation endpoint or do=
    # Based on IPS4 standards, it might be ?do=validate
    resp = session.post(url, data=data, headers=headers)
    print(f"Status: {resp.status_code}")
    print(f"Body: {resp.text[:500]}")
    print("-" * 40)

check_username("admin")
check_username("xzxzxzxz_fake_unique_999")
