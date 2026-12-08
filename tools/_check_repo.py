import os
import urllib.request
import json

tok = os.environ.get("GITHUB_TOKEN")
if not tok:
    print("No token in env")
    exit(1)

req = urllib.request.Request(
    "https://api.github.com/repos/gzq7657/smartwan",
    headers={"Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}", "User-Agent": "smartwan-push"}
)
try:
    with urllib.request.urlopen(req, timeout=20) as r:
        data = json.load(r)
        print("REPO EXISTS:", data["full_name"], "default:", data.get("default_branch"))
except Exception as e:
    print("ERROR:", e)
