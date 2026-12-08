"""Per-session lock and idle-session reaping.

Run: .venv/bin/python tests/concurrency_test.py   (local fixture page, no third-party site)
"""

import asyncio
import http.server
import os
import pathlib
import sys
import threading
import time

os.environ["BURROW_BROWSER_SESSION_IDLE"] = "2"  # read at import
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import server  # noqa: E402

SLEEP_1S = "new Promise(r => setTimeout(() => r(1), 1000))"


class Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("content-type", "text/html")
        self.end_headers()
        self.wfile.write(b"<p>hello fixture</p>")

    def log_message(self, *a):
        pass


async def call(name, **args):
    return await server.mcp.call_tool(name, args)


async def timed(*coros):
    t = time.monotonic()
    await asyncio.gather(*coros)
    return time.monotonic() - t


async def main():
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Page)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{httpd.server_port}/"
    try:
        for s in ("a", "b"):
            await call("navigate", url=url, session=s)
        same = await timed(call("evaluate", expression=SLEEP_1S, session="a"), call("evaluate", expression=SLEEP_1S, session="a"))
        apart = await timed(call("evaluate", expression=SLEEP_1S, session="a"), call("evaluate", expression=SLEEP_1S, session="b"))
        assert same >= 1.9, f"same session ran concurrently ({same:.2f}s)"
        assert apart < 1.8, f"different sessions were serialised ({apart:.2f}s)"

        # idle reaping: 'a' sits idle past 2 s and is closed; 'b' keeps being used and survives
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline and "a" in server._sessions and server._sessions["a"]["page"] is not None:
            await call("get_text", session="b")
            await asyncio.sleep(0.5)
        assert server._sessions["a"]["page"] is None, "idle session was not closed"
        assert server._sessions["b"]["page"] is not None, "busy session was closed"
        try:
            await call("get_text", session="a")
            raise AssertionError("reaped session still answered")
        except Exception as e:
            assert "idle minutes" in str(e), e
        await call("navigate", url=url, session="a")  # name is usable again
        assert "hello fixture" in str(await call("get_text", session="a"))
        print("concurrency_test: OK", f"(same {same:.2f}s, apart {apart:.2f}s)")
    finally:
        httpd.shutdown()
        if server._state["cm"] is not None:
            await server._state["cm"].__aexit__(None, None, None)


asyncio.run(main())
