import sys
sys.path.insert(0, '/home/huan/claude-bug-bounty')
from tools.quick_wins import QuickWinsScanner

with open("/home/huan/claude-bug-bounty/task6_output.log", "w") as f:
    sys.stdout = f
    targets = ['https://forum.1win.com']
    for t in targets:
        print(f'\n=== Quick wins: {t} ===')
        s = QuickWinsScanner(t)
        result = s.run(['sensitive_files', 'api_auth', 'cors',
                        'version_disclosure', 'admin_panels', 'ips4'])
        print(result)
