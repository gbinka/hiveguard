#!/usr/bin/env python3
"""Request gate end to end: the real daemon, a real nginx in Docker and an application that echoes
what reached it.  Usage: run.py HIVEGUARD_BINARY [NGINX_IMAGE_TAG ...]   (default 1.20 1.24 1.30)

Needs Docker and Python 3; nothing outside a temporary directory is touched, no firewall either
(enforcer.observe). Versions run side by side on their own ports."""
import concurrent.futures as cf, hashlib, http.client, http.server, os, pathlib, shutil, signal, subprocess
import sys, tempfile, threading, time

HERE = pathlib.Path(__file__).resolve().parent
DOCS = HERE.parent.parent / "docs/nginx"
FORM = {"Content-Type": "application/x-www-form-urlencoded"}
SQLI = b"id=1%27+UNION+ALL+SELECT+1%2C2%2C3--+-"


class App(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def answer(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        gone = "gone" in self.path
        out = f"{self.command} {self.headers.get('X-Original') or self.path} {hashlib.md5(body).hexdigest()}".encode()
        self.send_response(404 if gone else 200)
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(out)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = answer

    def log_message(self, *a):
        pass


def config(d, mode, body):
    return f"""node: {{name: gate-test, data_dir: {d}/data}}
persistence: {{wal_sync_mode: none}}
gate:
  mode: {mode}
  socket: {d}/run/gate.sock
  allowed_users: ["33"]
  body: {{mode: {body}}}
plugins:
- id: detector.path_probe
  config: {{paths: ["/.env"]}}
- id: detector.scanner_fingerprint
- id: detector.sqli
- id: detector.traversal_lfi
- id: scoring.default
- id: enforcer.observe
"""


def run(binary, version, base):
    app_port, port, log = base, base + 1, []
    failed = 0

    def check(name, ok, detail=""):
        nonlocal failed
        failed += not ok
        log.append(f"{'ok  ' if ok else 'FAIL'} [{version}] {name}{'' if ok else '  ' + str(detail)[:300]}")

    def ask(method, path, body=None, headers=None, ip="100.64.1.1"):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
        t = time.monotonic()
        c.request(method, path, body, {"User-Agent": "Mozilla/5.0 Firefox/140.0", "X-Test-IP": ip, **(headers or {})},
                  encode_chunked=(headers or {}).get("Transfer-Encoding") == "chunked")
        r = c.getresponse()
        text = r.read().decode("utf-8", "replace")
        c.close()
        return r.status, text, time.monotonic() - t

    d = pathlib.Path(tempfile.mkdtemp(prefix="hg-gate-test-"))
    d.chmod(0o755)
    name = f"hg-gate-test-{version}-{os.getpid()}"
    daemon = None
    app = http.server.ThreadingHTTPServer(("127.0.0.1", app_port), App)
    threading.Thread(target=app.serve_forever, daemon=True).start()

    def start(mode, body):
        (d / "config.yaml").write_text(config(d, mode, body))
        out = open(d / "daemon.log", "ab")
        p = subprocess.Popen([binary, "-c", d / "config.yaml", "--socket", d / "cli.sock"], stdout=out, stderr=out)
        for _ in range(100):
            if (d / "run/gate.sock").exists() and p.poll() is None:
                time.sleep(0.2)
                return p
            time.sleep(0.05)
        raise RuntimeError("daemon did not start: " + (d / "daemon.log").read_text()[-1500:])

    def stop(p):
        p.send_signal(signal.SIGCONT)
        p.terminate()
        p.wait(15)
        (d / "run/gate.sock").unlink(missing_ok=True)

    try:
        for sub in ("run", "data", "etc", "srv"):
            (d / sub).mkdir()
        (d / "srv/missing.html").write_text("MISSING PAGE")
        (d / "srv/a.css").write_text("css")
        (d / "etc/nginx.conf").write_text((HERE / "nginx.conf").read_text().replace("PORT", str(port)).replace("APP", str(app_port)))
        (d / "etc/hiveguard-gate.conf").write_text(
            (DOCS / "hiveguard-gate.conf.example").read_text().replace("18799", str(base + 2)))
        shutil.copy(DOCS / "hiveguard-gate-server.conf.example", d / "etc/hiveguard-gate-server.conf")
        daemon = start("block", "block")
        mounts = [x for f in ("nginx.conf", "hiveguard-gate.conf", "hiveguard-gate-server.conf")
                  for x in ("-v", f"{d}/etc/{f}:/etc/nginx/{f}:ro")]
        subprocess.run(["docker", "run", "-d", "--rm", "--name", name, "--network", "host", *mounts,
                        "-v", f"{d}/srv:/srv:ro", "-v", f"{d}/run:/run/hiveguard", f"nginx:{version}"],
                       check=True, stdout=subprocess.DEVNULL)
        for _ in range(100):
            try:
                ask("GET", "/a.css")
                break
            except OSError:
                time.sleep(0.1)

        md5 = lambda b: hashlib.md5(b).hexdigest()
        big, huge = os.urandom(900_000).hex().encode()[:900_000], b"z" * 3_000_000
        # Ordinary traffic arrives unchanged.
        for what, args, want in [
            ("GET with a query", ("GET", "/kontakt?a=1&b=%2F"), "GET /kontakt?a=1&b=%2F " + md5(b"")),
            ("static file", ("GET", "/a.css"), "css"),
            ("POST through try_files", ("POST", "/kontakt/%C5%82%20a?z=%26", b"a=b", FORM), "POST /kontakt/%C5%82%20a?z=%26 " + md5(b"a=b")),
            ("POST to a script", ("POST", "/x.php?q=1", b"a=b", FORM), "POST /x.php?q=1 " + md5(b"a=b")),
            ("PUT", ("PUT", "/api/v1/a?x=1", b'{"a":1}', {"Content-Type": "application/json"}), "PUT /api/v1/a?x=1 " + md5(b'{"a":1}')),
            ("empty POST", ("POST", "/api/e", b"", FORM), "POST /api/e " + md5(b"")),
            ("DELETE without a body", ("DELETE", "/api/e"), "DELETE /api/e " + md5(b"")),
            ("900 kB body", ("POST", "/api/big", big, {"Content-Type": "application/octet-stream"}), "POST /api/big " + md5(big)),
            ("3 MB body", ("POST", "/api/huge", huge, {"Content-Type": "application/octet-stream"}), "POST /api/huge " + md5(huge)),
            ("chunked body", ("POST", "/api/ch", iter([b"abc", b"def"]), {"Transfer-Encoding": "chunked", **FORM}), "POST /api/ch " + md5(b"abcdef")),
        ]:
            s, t, _ = ask(*args)
            check(what, s == 200 and t == want, (s, t))
        s, t, _ = ask("POST", "/api/gone", b"a=b", FORM)
        check("the site's own error page still works after a POST", (s, t) == (404, "MISSING PAGE"), (s, t))
        login = [ask("POST", "/login.php", b"a=b", FORM)[0] for _ in range(2)]
        check("limit_req of the real location still counts POSTs", login == [200, 503], login)

        # Attacks do not reach the application.
        for what, args in [
            (".env", ("GET", "/.env")),
            ("SQLi in the query", ("GET", "/?id=1%20UNION%20ALL%20SELECT%201,2,3--")),
            ("scanner User-Agent with a control character", ("GET", "/", None, {"User-Agent": "sqlmap/1.8\x01"})),
            ("attack on a static file", ("GET", "/a.css?f=../../../../etc/passwd")),
            ("SQLi in a form", ("POST", "/x.php", SQLI, FORM)),
            ("SQLi in a chunked body", ("POST", "/x.php", iter([SQLI[:9], SQLI[9:]]), {"Transfer-Encoding": "chunked", **FORM})),
            ("SQLi behind 900 kB of padding", ("POST", "/x.php", b"p=" + b"x" * 900_000 + b"&" + SQLI, FORM)),
            ("SQLi at the end of 15 MB", ("POST", "/x.php", b"p=" + b"x" * 15_000_000 + b"&" + SQLI, FORM)),
            ("SQLi in a GET with a body", ("GET", "/x.php", SQLI, FORM)),
            ("WordPress route in the body", ("POST", "/", b"rest_route=/batch/v1", FORM)),
            ("clean body, attack in the URL", ("POST", "/x.php?f=../../../../etc/passwd", b"a=b", FORM)),
        ]:
            s, t, _ = ask(*args)
            check(what + " is refused", s == 403 and "GET " not in t and "POST " not in t, (s, t))
        check("a rule of the site before the include still holds for POST", ask("POST", "/forbidden-by-the-site", b"a=b", FORM)[0] == 403)
        check("client_max_body_size of the location still holds", ask("POST", "/tiny/x", b"a" * 5000, FORM)[0] == 413)
        for path in ("/_hg_url", "/_hg_body", "/_hg_body_large"):
            check(f"{path} is not reachable from outside", ask("GET", path)[0] == 404)
        check("satisfy any + auth_request off stays closed", ask("GET", "/private/")[0] in (401, 403))
        check("satisfy any without it is open (the documented trap)", ask("GET", "/private-leak/")[0] == 200)
        # Whoever sends much waits; others do not.
        with cf.ThreadPoolExecutor(20) as ex:
            heavy = [ex.submit(ask, "POST", "/x.php", b"p=" + b"ab%27+" * 2_500_000, FORM, "100.64.3.%d" % (i % 3)) for i in range(12)]
            light = []
            while not all(h.done() for h in heavy):
                light.append(ask("POST", "/x.php", b"a=b", FORM))
                time.sleep(0.005)        # stay under the 1000 r/s of the test site itself
            heavy = [h.result()[0] for h in heavy]
        slow = max(w[2] for w in light)
        check("small POSTs do not wait for 12 x 15 MB", heavy == [200] * 12 and all(w[0] == 200 for w in light) and slow < 0.5, (heavy, slow))
        time.sleep(0.5)
        text = (d / "daemon.log").read_text()
        check("a refused body becomes a ban", "Ban issued" in text and "request body, field 'id'" in text, text[-600:])
        check("no payload in the daemon's log", "UNION ALL" not in text.upper().replace("+", " "))

        # Failures let requests through.
        daemon.send_signal(signal.SIGSTOP)
        waits = [ask("GET", f"/kontakt?n={i}") for i in range(40)]
        check("hung daemon: everything passes", all(w[0] == 200 for w in waits), [w[0] for w in waits])
        check("hung daemon: nginx stops waiting for it", sum(w[2] for w in waits) < 3 and max(w[2] for w in waits[10:]) < 0.09,
              [round(w[2], 3) for w in waits])
        s, t, _ = ask("POST", "/x.php", b"a=b", FORM)
        check("hung daemon: POST arrives whole", (s, t) == (200, "POST /x.php " + md5(b"a=b")), (s, t))
        stop(daemon)
        r = [ask("GET", "/kontakt")[0], ask("POST", "/x.php", SQLI, FORM)[0]]
        check("daemon gone: everything passes", r == [200, 200], r)

        daemon = start("observe", "observe")
        time.sleep(12)        # fail_timeout, counted in whole seconds: nginx tries the gate again
        r = [ask("GET", "/.env")[0], ask("POST", "/x.php", SQLI, FORM, ip="100.64.2.2")[0]]
        check("observing refuses nothing", r == [200, 200], r)
        time.sleep(0.3)
        text = (d / "daemon.log").read_text()
        check("observing reports what it would refuse (nginx is back on the gate)", text.count('verdict="would_block"') == 2, text[-600:])
        err = subprocess.run(["docker", "exec", name, "cat", "/tmp/error.log"], capture_output=True, text=True).stdout
        odd = [l for l in err.splitlines() if not any(k in l for k in (
            "buffered to a temporary", "gate.sock", "limiting requests", "access forbidden", "too large body", "temporarily disabled", "rewrite or internal redirection", "no user/password"))]
        check("nginx error log is clean", not odd, odd[:3])
    except Exception as e:  # noqa: BLE001 - report, clean up, go on with the other versions
        check("run", False, repr(e))
    finally:
        subprocess.run(["docker", "stop", "-t", "1", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if daemon and daemon.poll() is None:
            stop(daemon)
        app.shutdown()
        shutil.rmtree(d, ignore_errors=True)
    return failed, log


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    binary = pathlib.Path(sys.argv[1]).resolve()
    versions = sys.argv[2:] or ["1.20", "1.24", "1.30"]
    with cf.ThreadPoolExecutor() as ex:
        results = list(ex.map(lambda iv: run(binary, iv[1], 18810 + 10 * iv[0]), enumerate(versions)))
    for _, log in results:
        print("\n".join(log))
    failed = sum(f for f, _ in results)
    print(f"{sum(len(l) for _, l in results) - failed} passed, {failed} failed")
    sys.exit(bool(failed))


main()
