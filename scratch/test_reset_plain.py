import subprocess
import os

def curl_text(url, data=None):
    cmd = ["curl", "-sk", "-A", "Mozilla/5.0", "-H", "X-HackerOne-Research: zhufan"]
    if data:
        cmd += ["-X", "POST", "-H", "Content-Type: application/x-www-form-urlencoded", "--data-raw", data]
    cmd.append(url)
    result = subprocess.run(cmd, capture_output=True, text=True)
    return result.stdout

url = "https://forum.1win.com/index.php?app=core&module=system&controller=lostpass"
# Get CSRF first
html = curl_text(url)
import re
csrf_match = re.search(r'name="csrfKey" value="([a-f0-9]+)"', html)
csrf = csrf_match.group(1) if csrf_match else "none"
print(f"CSRF: {csrf}")

body_inv = curl_text(url, f"email=nonexistent_xyz_12345%40gmail.com&csrfKey={csrf}")
body_val = curl_text(url, f"email=admin%401win.pro&csrfKey={csrf}")

if body_inv == body_val:
    print("Identical.")
else:
    print(f"Different. Lengths: {len(body_inv)} vs {len(body_val)}")
    # Find diff
    for i in range(min(len(body_inv), len(body_val))):
        if body_inv[i] != body_val[i]:
            print(f"Diff start at {i}: {body_inv[i:i+60]} vs {body_val[i:i+60]}")
            break
