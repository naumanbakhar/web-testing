#!/usr/bin/env python3
"""Reproducible, loopback-only HTTP configuration assessment (stdlib only)."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.client import HTTPConnection
from threading import Thread
from pathlib import Path
from datetime import datetime, timezone
import argparse, json, platform

class TrainingHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/":
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        if self.server.hardened:
            self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Set-Cookie", "demo=training; Path=/; HttpOnly; SameSite=Lax")
        else:
            self.send_header("Set-Cookie", "demo=training; Path=/")
        self.end_headers()
        self.wfile.write(b"<html><title>Local Training Lab</title><h1>Local HTTP Security Lab</h1><p>Non-sensitive demonstration response.</p></html>")
    def log_message(self, fmt, *args):
        pass

def capture(hardened):
    with ThreadingHTTPServer(("127.0.0.1", 0), TrainingHandler) as server:
        server.hardened = hardened
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        port = server.server_port
        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request("GET", "/", headers={"User-Agent":"Loopback-Header-Assessment/1.0"})
            response = conn.getresponse()
            body = response.read().decode("utf-8")
            result = {"target":f"http://127.0.0.1:{port}/", "status":response.status,
                      "reason":response.reason, "headers":dict(response.getheaders()),
                      "body":body}
        finally:
            conn.close()
            server.shutdown()
            worker.join()
    return result

def checks(r):
    h = {k.lower():v for k,v in r["headers"].items()}
    cookie = {part.strip().lower() for part in h.get("set-cookie","").split(";")}
    return {
        "Content-Security-Policy present":bool(h.get("content-security-policy")),
        "X-Frame-Options DENY":h.get("x-frame-options","").upper()=="DENY",
        "X-Content-Type-Options nosniff":h.get("x-content-type-options","").lower()=="nosniff",
        "Referrer-Policy no-referrer":h.get("referrer-policy","").lower()=="no-referrer",
        "Demo cookie HttpOnly":"httponly" in cookie,
        "Demo cookie SameSite=Lax":"samesite=lax" in cookie,
    }

def format_http(r):
    return "\n".join([f"GET {r['target']} (loopback only)",f"HTTP/1.0 {r['status']} {r['reason']}", *[f"{k}: {v}" for k,v in r["headers"].items()], "", r["body"], ""])

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("evidence"))
    parser.add_argument("--serve", choices=["baseline", "retest"], help="Keep a local training server running for manual inspection.")
    parser.add_argument("--port", type=int, default=8765, help="Loopback port for --serve only.")
    args=parser.parse_args()
    if args.serve:
        with ThreadingHTTPServer(("127.0.0.1", args.port), TrainingHandler) as server:
            server.hardened = args.serve == "retest"
            print(f"Serving {args.serve} lab on http://127.0.0.1:{server.server_port}/ (Ctrl+C to stop)", flush=True)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass
        return
    args.output.mkdir(parents=True, exist_ok=True)
    before, after = capture(False), capture(True)
    b, a=checks(before),checks(after)
    report={"timestamp_utc":datetime.now(timezone.utc).isoformat(),"tool":f"Python {platform.python_version()} http.client",
            "scope":"Self-contained training HTTP server bound to IPv4 loopback; no external target.",
            "baseline":before,"retest":after,
            "checks":[{"control":name,"baseline":b[name],"retest":a[name]} for name in b],
            "limitations":["HTTP-only lab: TLS, HSTS and Secure cookie behavior not tested.","Configuration observations only; no exploitation demonstrated.","Burp Suite and OWASP ZAP were not used in this run."]}
    (args.output/"results.json").write_text(json.dumps(report,indent=2)+"\n")
    (args.output/"baseline-http.txt").write_text(format_http(before)+"\n")
    (args.output/"retest-http.txt").write_text(format_http(after)+"\n")
    lines=["LOOPBACK HTTP SECURITY ASSESSMENT",f"Run: {report['timestamp_utc']}",f"Tool: {report['tool']}",f"Baseline: {before['target']}    HTTP {before['status']}",f"Retest:   {after['target']}    HTTP {after['status']}","",
          f"{'CONTROL':43} {'BEFORE':>8} {'AFTER':>8}", "-"*62]
    for i in report["checks"]:
        lines.append(f"{i['control']:43} {'PASS' if i['baseline'] else 'FAIL':>8} {'PASS' if i['retest'] else 'FAIL':>8}")
    lines += ["-"*62, f"Baseline: {sum(b.values())}/{len(b)} controls passed", f"Retest:   {sum(a.values())}/{len(a)} controls passed",
              "", "No external systems tested.", "No active exploit attempts or vulnerability scanner ran.", "HTTP-only: TLS, HSTS, and Secure cookie behavior not tested."]
    summary="\n".join(lines)+"\n"
    (args.output/"assessment.txt").write_text(summary)
    print(summary)
    if not all(a.values()) or before["status"] != 200 or after["status"] != 200:
        raise SystemExit("Retest did not pass")
if __name__ == "__main__":
    main()
