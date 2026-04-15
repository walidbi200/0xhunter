import subprocess
import re

def curl_headers(url, data=None):
    cmd = ["curl", "-sk", "-I", "-A", "Mozilla/5.0", "-H", "X-HackerOne-Research: zhufan"]
    if data:
        cmd = ["curl", "-sk", "-D", "-", "-o", "/dev/null", "-A", "Mozilla/5.0", "-H", "X-HackerOne-Research: zhufan", "-X", "POST", "-H", "Content-Type: application/x-www-form-urlencoded", "--data-raw", data, url]
    else:
        cmd += [url]
    result = subprocess.run(cmd, capture_output=True, text=True)
    return result.stdout

url = "https://forum.1win.com/index.php?app=core&module=system&controller=lostpass"
csrf = "any" # Just to test headers

h1 = curl_headers(url, f"email=nonexistent_xyz_123@gmail.com&csrfKey={csrf}")
h2 = curl_headers(url, f"email=admin@1win.pro&csrfKey={csrf}")

print("--- Invalid Headers ---")
print(h1)
print("--- Valid Headers ---")
print(h2)
