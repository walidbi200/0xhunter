import sys
sys.path.insert(0, '/home/huan/claude-bug-bounty/')
try:
    import tools.hunt
    print("tools.hunt OK")
except Exception as e:
    print("tools.hunt FAILED:")
    print(e)

try:
    import tools.tool_wrappers
    print("tools.tool_wrappers OK")
except Exception as e:
    print("tools.tool_wrappers FAILED:")
    print(e)
    
try:
    import tools.recon_adapter
    print("tools.recon_adapter OK")
except Exception as e:
    print("tools.recon_adapter FAILED:")
    print(e)
    
try:
    import agent
    import inspect
    print("agent imports _hunt:")
    print(agent._hunt)
except Exception as e:
    print("agent _h FAILED:")
    print(e)
