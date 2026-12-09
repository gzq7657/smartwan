# -*- coding: utf-8 -*-
import re, json, urllib.request, ssl, time, sys

token = re.search(r'^TOKEN = "(.+)"', open("watch8.py", encoding="utf-8").read(), re.M).group(1)

def api(path):
    req = urllib.request.Request("https://api.github.com" + path, headers={
        "Authorization": "Bearer " + token,
        "Accept": "application/vnd.github+json",
        "User-Agent": "smartwan"})
    with urllib.request.urlopen(req, timeout=40, context=ssl.create_default_context()) as r:
        return json.loads(r.read())

RUN = 48401010889
deadline = time.time() + 45 * 60
last = ""

while time.time() < deadline:
    try:
        run = api(f"/actions/runs/{RUN}")
    except Exception as e:
        print("api err:", e, flush=True)
        time.sleep(60)
        continue

    st, cc = run["status"], run["conclusion"]
    if (st, cc) != last:
        print(f"[{time.strftime('%H:%M:%S')}] run status={st} conclusion={cc}", flush=True)
        last = (st, cc)

    if st == "completed":
        jobs = api(f"/actions/runs/{RUN}/jobs?per_page=30")
        print("\n=== jobs ===", flush=True)
        for j in jobs.get("jobs", []):
            print(f"  {j['name']:45s} {j['status']:10s} {j['conclusion']}", flush=True)
        ok = (cc == "success")
        print("\nRESULT:", "SUCCESS" if ok else "FAILED", flush=True)
        sys.exit(0 if ok else 1)

    time.sleep(60)

print("TIMEOUT", flush=True)
sys.exit(1)
