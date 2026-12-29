# -*- coding: utf-8 -*-
"""CDP helper: launch a headed Chrome, run Google searches, dump result titles/snippets/URLs.

Usage: set PYTHONIOENCODING=utf-8
       python analysis/cdp_search.py "query1" "query2" ...

Dependency: pip install websocket-client  (the only non-stdlib tool in analysis/)

How it works:
  1. Launch Chrome with --remote-debugging-port=9223 + temp --user-data-dir (headed).
  2. Get the first page target's webSocketDebuggerUrl from http://127.0.0.1:9223/json.
  3. Drive it over CDP WebSocket: Page.navigate -> google.com/search?q=... -> Runtime.evaluate.
  4. Parse organic results (title/cite/text) + AI overview; print and exit (Chrome closes).

DOM notes (learned 2026-12-21, current Google SERP):
  - Plain curl/urllib on html.duckduckgo.com returns nothing (JS challenge); a real
    browser engine is required — CDP headed Chrome is the lightweight route.
  - Organic results no longer wrap the h3 in an <a>. Correct approach: for each h3,
    walk up the ancestor chain looking for a link (google.com/goto?url=...) and a
    <cite> element (which carries the real domain). The first h3 is usually the
    "AI 模式針對...的回覆" block — filter it out and expose it as the AI summary.
  - Result URLs are google.com/goto wrappers; use cite for the domain.
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request
import urllib.parse

import websocket  # websocket-client

PORT = 9223
CHROME = os.environ.get("CHROME_PATH", r"C:\Program Files\Google\Chrome\Application\chrome.exe")


def http_json(path):
    with urllib.request.urlopen(f"http://127.0.0.1:{PORT}{path}", timeout=10) as r:
        return json.loads(r.read().decode())


def wait_for_devtools(proc, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        try:
            return http_json("/json/version")
        except Exception:
            time.sleep(0.5)
    raise RuntimeError("DevTools endpoint not reachable")


JS_EXTRACT = r"""
(() => {
  const out = [];
  document.querySelectorAll('h3').forEach(h3 => {
    let el = h3, link = null, cite = '';
    for (let k = 0; k < 8 && el.parentElement; k++) {
      el = el.parentElement;
      if (!link) {
        const a = el.querySelector('a[href*="goto?url="], a[href^="http"]:not([href*="google"])');
        if (a) link = a;
      }
      const c = el.querySelector('cite, div[cite], span[cite]');
      if (c) cite = c.innerText;
      if (link && cite) break;
    }
    let txt = (el.innerText || '').replace(h3.innerText, '').trim();
    out.push({title: h3.innerText.trim(), href: link ? link.href : '', cite: cite, text: txt.slice(0, 300)});
  });
  // AI overview block: first h3 is usually the AI answer header
  let ai = '';
  const first = out[0];
  if (first && /AI/.test(first.title)) ai = first.text;
  return JSON.stringify({results: out.filter(r => !/AI/.test(r.title)).slice(0, 8), ai: ai});
})()
"""


def search(ws_url, query, nav_wait=6):
    ws = websocket.create_connection(ws_url, timeout=30, suppress_origin=True)

    def send(method, params=None, _id=[0]):
        _id[0] += 1
        ws.send(json.dumps({"id": _id[0], "method": method, "params": params or {}}))
        while True:
            msg = json.loads(ws.recv())
            if msg.get("id") == _id[0]:
                return msg

    send("Page.enable")
    send("Runtime.enable")
    url = "https://www.google.com/search?q=" + urllib.parse.quote(query) + "&hl=zh-TW"
    send("Page.navigate", {"url": url})
    time.sleep(nav_wait)
    res = send("Runtime.evaluate", {"expression": JS_EXTRACT, "returnByValue": True})
    ws.close()
    val = res.get("result", {}).get("result", {}).get("value")
    try:
        return json.loads(val) if val else {"results": [], "ai": ""}
    except Exception:
        return {"results": [], "ai": ""}


def main():
    queries = sys.argv[1:]
    if not queries:
        print("need at least one query")
        sys.exit(1)
    if not os.path.exists(CHROME):
        print(f"Chrome not found at {CHROME}; set CHROME_PATH env var to override")
        sys.exit(1)
    try:
        import websocket  # noqa: F401
    except ImportError:
        print("missing dependency: pip install websocket-client")
        sys.exit(1)
    profile = tempfile.mkdtemp(prefix="cdpchrome_")
    proc = subprocess.Popen([
        CHROME,
        f"--remote-debugging-port={PORT}",
        f"--user-data-dir={profile}",
        "--no-first-run", "--no-default-browser-check",
        "--window-size=1280,900",
        "about:blank",
    ])
    try:
        wait_for_devtools(proc)
        # use the first page target's webSocketDebuggerUrl
        targets = [t for t in http_json("/json") if t["type"] == "page"]
        ws_url = targets[0]["webSocketDebuggerUrl"]
        for q in queries:
            print("=" * 90)
            print("QUERY:", q)
            data = search(ws_url, q)
            if data.get("ai"):
                print("  [AI Summary]")
                for line in data["ai"].splitlines():
                    if line.strip():
                        print("    " + line.strip()[:200])
            results = data.get("results", [])
            if not results:
                print("  (no organic results parsed)")
            for i, r in enumerate(results, 1):
                print(f"  [{i}] {r['title']}")
                if r["cite"]:
                    print(f"      cite: {r['cite']}")
                print(f"      {r['href'][:140]}")
                if r["text"]:
                    print(f"      {r['text'][:300]}")
            time.sleep(2)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except Exception:
            proc.kill()


if __name__ == "__main__":
    main()