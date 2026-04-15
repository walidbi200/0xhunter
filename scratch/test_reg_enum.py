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
    body = re.sub(r'name="csrfKey" value="[a-f0-9]+"', 'TOKEN', body)
    body = re.sub(r'csrfKey: "[a-f0-9]+"', 'TOKEN', body)
    return body

url = "https://forum.1win.com/register/"
res1 = clean_body(curl_text(url + "?do=checkName&name=nonexistent_user_99999"))
res2 = clean_body(curl_text(url + "?do=checkName&name=admin"))

if res1 != res2:
    print("Registration Check: RESPONSES DIFFER!")
    print(f"Diff at index {res1.find(res2[0:10]) if res1.find(res2[0:10]) != -1 else 'none'}")
    # Show context around diff
    for i in range(min(len(res1), len(res2))):
        if res1[i] != res2[i]:
            print(f"Context: {res1[i-50:i+50]}")
            print(f"VS: {res2[i-50:i+50]}")
            break
else:
    print("Registration Check: Identical.")
