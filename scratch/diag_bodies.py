import sys; sys.path.insert(0, '.')
from tools.session_harvester import SessionHarvester
import os

h = SessionHarvester('https://forum.1win.com')
h.harvest_homepage()
paths = ['/', '/login/', '/register/', '/search/', '/forum/', '/index.php?app=core&module=system&controller=lostpass']
print("=== Diagnostic: Page Bodies ===")
for p in paths:
    resp = h._curl_browser(h.target + p)
    body = resp["body"][:300].replace("\n", " ").replace("\r", " ")
    print(f"PATH: {p}")
    print(f"STATUS: {resp['status']}")
    print(f"BODY: {body}")
    print("-" * 50)
