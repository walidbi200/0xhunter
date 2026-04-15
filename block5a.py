import os
from pathlib import Path

env_path = Path(".env")
if not env_path.exists():
    env_path.write_text("")
content = env_path.read_text()

additions = []

if "ANTHROPIC_API_KEY" not in content:
    or_key = ""
    for line in content.splitlines():
        if line.startswith("OPENROUTER_API_KEY="):
            or_key = line.split("=", 1)[1].strip()
    if or_key:
        additions.append(f"ANTHROPIC_API_KEY={or_key}  # mirrors OpenRouter key for Claude Code")

if "ANTHROPIC_BASE_URL" not in content:
    additions.append("ANTHROPIC_BASE_URL=https://openrouter.ai/api/v1")

if "BRAIN_PROVIDER" not in content:
    additions.append("BRAIN_PROVIDER=openrouter")

if additions:
    with open(env_path, "a") as f:
        f.write("\n# Claude Code + OpenRouter bridge\n")
        for line in additions:
            f.write(line + "\n")
    print("Added to .env:", additions)
else:
    print(".env already has all required keys")
