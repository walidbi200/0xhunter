import subprocess
import re

def get_ips_version():
    url = "https://forum.1win.com/applications/core/interface/js/js.php"
    cmd = ["curl", "-sk", "-H", "X-HackerOne-Research: zhufan", "--compressed", url]
    result = subprocess.run(cmd, capture_output=True, text=True)
    body = result.stdout
    # Try multiple patterns
    v1 = re.search(r'IPS_VERSION\s*=\s*"([^"]+)"', body)
    v2 = re.search(r'ips.getSetting\(\s*\'version\'\s*,\s*\'([^\']+)\'', body)
    return v1.group(1) if v1 else v2.group(1) if v2 else "Not Found"

print(f"IPS Version: {get_ips_version()}")
