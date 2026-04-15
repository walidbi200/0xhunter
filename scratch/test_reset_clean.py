import subprocess
import re

def curl_text(url, data=None):
    cmd = ["curl", "-sk", "-A", "Mozilla/5.0", "-H", "X-HackerOne-Research: zhufan"]
    if data:
        cmd += ["-X", "POST", "-H", "Content-Type: application/x-www-form-urlencoded", "--data-raw", data]
    cmd.append(url)
    result = subprocess.run(cmd, capture_output=True, text=True)
    return result.stdout

def clean_body(body):
    # Remove dynamic tokens
    body = re.sub(r'name="csrfKey" value="[a-f0-9]+"', 'name="csrfKey" value="TOKEN"', body)
    body = re.sub(r'csrfKey: "[a-f0-9]+"', 'csrfKey: "TOKEN"', body)
    body = re.sub(r'antiCache: "[a-f0-9]+"', 'antiCache: "TOKEN"', body)
    body = re.sub(r'jsAntiCache: "[a-f0-9]+"', 'jsAntiCache: "TOKEN"', body)
    body = re.sub(r'r:\'[a-f0-9]+\'', 'r:\'TOKEN\'', body) # Cloudflare ray or similar
    return body

url = "https://forum.1win.com/index.php?app=core&module=system&controller=lostpass"
html = curl_text(url)
csrf = re.search(r'name="csrfKey" value="([a-f0-9]+)"', html).group(1)

body_inv = clean_body(curl_text(url, f"email=nonexistent_xyz_12345%40gmail.com&csrfKey={csrf}"))
body_val = clean_body(curl_text(url, f"email=admin%401win.pro&csrfKey={csrf}"))

if body_inv == body_val:
    print("Identical after cleaning.")
else:
    print(f"Different. Lengths: {len(body_inv)} vs {len(body_val)}")
    # Find next diff
    for i in range(min(len(body_inv), len(body_val))):
        if body_inv[i] != body_val[i]:
            print(f"Diff start at {i}: {body_inv[i:i+100]}")
            print(f"VS: {body_val[i:i+100]}")
            break
