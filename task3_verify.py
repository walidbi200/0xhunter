import sys; sys.path.insert(0, '/home/huan/claude-bug-bounty')
from tools.quick_wins import QuickWinsScanner
s = QuickWinsScanner('https://httpbin.org')
result = s.run(['sensitive_files', 'version_disclosure'])
print(result[:500])
print('TASK 3 VERIFY: PASS — scanner runs without errors')
