import sys; sys.path.insert(0, '.')
from tools.session_harvester import SessionHarvester
import os

class CleanHarvester(SessionHarvester):
    def __init__(self, target):
        super().__init__(target)
        self.BROWSER_HEADERS = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/123.0.0.0",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Connection": "keep-alive",
        }

h = CleanHarvester('https://forum.1win.com')
h.harvest_homepage()
paths = ['/', '/login/', '/register/', '/search/', '/forum/', '/index.php?app=core&module=system&controller=lostpass']
print("=== Diagnostic: Page Bodies (Plain Text) ===")
for p in paths:
    resp = h._curl_browser(h.target + p)
    body = resp["body"][:300].replace("\n", " ").replace("\r", " ")
    print(f"PATH: {p}")
    print(f"STATUS: {resp['status']}")
    print(f"BODY: {body}")
    print("-" * 50)
