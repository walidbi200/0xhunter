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

def save_response(field, value, filename):
    print(f"Saving response for {field}={value} to {filename}")
    resp = session.post(url, data={field: value, "csrfKey": csrf}, headers=headers)
    with open(filename, "w") as f:
        f.write(resp.text)

save_response("username", "admin", "/home/huan/claude-bug-bounty/scratch/resp_admin_user.html")
save_response("username", "xzxzxzxz_fake_777", "/home/huan/claude-bug-bounty/scratch/resp_fake_user.html")
save_response("email_address", "admin@1win.pro", "/home/huan/claude-bug-bounty/scratch/resp_admin_email.html")
save_response("email_address", "fake_xzxzxzxz_777@gmail.com", "/home/huan/claude-bug-bounty/scratch/resp_fake_email.html")
