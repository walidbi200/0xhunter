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
csrf = re.search(r'name="csrfKey" value="([a-f0-9]+)"', html).group(1)

def get_error(field, value):
    resp = session.post(url, data={field: value, "csrfKey": csrf}, headers=headers)
    # Search for common IPS4 error patterns in the partial HTML response
    match = re.search(r"<div[^>]*class='ipsType_error[^']*'[^>]*>(.*?)</div>", resp.text, re.DOTALL)
    if not match:
        match = re.search(r"data-ipsField_error[^>]*>(.*?)<", resp.text, re.DOTALL)
    if match:
        return match.group(1).strip()
    return "No explicit error found"

print(f"Admin Username Error: {get_error('username', 'admin')}")
print(f"Fake Username Error: {get_error('username', 'xzxzxzxz_fake_777')}")
print(f"Admin Email Error: {get_error('email_address', 'admin@1win.pro')}")
print(f"Fake Email Error: {get_error('email_address', 'fake_xzxzxzxz_777@gmail.com')}")
