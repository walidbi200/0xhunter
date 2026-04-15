import sys
sys.path.insert(0, '/home/huan/claude-bug-bounty/')
import agent

try:
    print("Forcing agent._h()...")
    hunt_module = agent._h()
    print("agent._h() loaded successfully!")
except Exception as e:
    print("agent._h() FAILED:")
    print(e)
