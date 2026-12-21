"""Record the SandSmith demo video: real bash sessions on pseudo-terminals, shown in Chrome, screen-recorded at 1080p.

  demo/video/setup.sh                                         # once: xterm.js + Playwright into output/demo-video
  output/demo-video/venv/bin/python demo/video/record_video.py  # -> output/demo/minihttpd-demo.mp4

Every command in the video is typed into a real bash, one key at a time, and runs for real: the compiler,
the server, curl, sandsmith record/explain/export/run/diff. The terminals on screen are xterm.js views of
those pseudo-terminals. demo/video/stage.html only adds the flow diagram, the current step and captions.
Needs Linux 5.13+ with Landlock, gcc, curl, jq, ffmpeg and Chrome.
"""
import asyncio
import base64
import codecs
import fcntl
import os
import pty
import queue
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time
from pathlib import Path

from playwright.async_api import async_playwright

VIDEO = Path(__file__).resolve().parent
ROOT = VIDEO.parent.parent
DEPS = ROOT / "output" / "demo-video"
OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "output/demo/minihttpd-demo.mp4"
CHROME = os.environ.get("CHROME") or shutil.which("google-chrome") or shutil.which("chromium") or ""
GO = os.environ.get("GO") or shutil.which("go") or str(ROOT / "output" / "_toolchain" / "go" / "bin" / "go")
FPS, COLS, ROWS = 30, 124, 21
PACE = 0.75  # every pause and caption hold is scaled by this: about 3 minutes in all
WORK = Path(tempfile.mkdtemp(prefix="sandsmith-demo-"))
ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07|\x1b[=>]|\r")
PROMPT = re.compile(r"demo:\S*\$ $")

TRAIN = """#!/bin/sh
# Normal traffic only: the pages users really open.
for page in / /index.html /about.html /missing.html; do
  curl -s -o /dev/null -w "%{http_code} $page\\n" "http://127.0.0.1:8080$page"
done
"""


def prepare():
    """Work directory the terminals start in: the server's source and pages, sandsmith on PATH."""
    binary = WORK / "bin" / "sandsmith"
    binary.parent.mkdir()
    subprocess.run([GO, "build", "-o", str(binary), "./cmd/sandsmith"], cwd=ROOT, check=True,
                   env={**os.environ, "CGO_ENABLED": "0"})
    shutil.copy(VIDEO / "minihttpd.c", WORK)
    (WORK / "www").mkdir()
    (WORK / "www" / "index.html").write_text("<h1>Welcome to minihttpd</h1>\n")
    (WORK / "www" / "about.html").write_text("<p>A tiny file server.</p>\n")
    (WORK / "train.sh").write_text(TRAIN)
    (WORK / "train.sh").chmod(0o755)
    (WORK / "output").mkdir()


class Term:
    """A real bash on a pseudo-terminal; its output is mirrored into the stage's xterm.js view number n."""

    def __init__(self, n, page):
        self.n, self.page, self.text = n, page, ""
        self.fd, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
        env = {"PATH": f"{WORK}/bin:/usr/local/bin:/usr/bin:/bin", "HOME": str(WORK), "TERM": "xterm-256color",
               "LANG": "C.UTF-8", "PS1": r"\[\e[1;32m\]demo\[\e[0m\]:\[\e[1;34m\]\w\[\e[0m\]\$ "}
        self.proc = subprocess.Popen(["bash", "--norc", "--noprofile", "-i"], stdin=slave, stdout=slave, stderr=slave,
                                     cwd=WORK, env=env, start_new_session=True,
                                     preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0))
        os.close(slave)
        self.q = asyncio.Queue()
        loop = asyncio.get_running_loop()
        threading.Thread(target=self._read, args=(loop,), daemon=True).start()
        self.pump = asyncio.ensure_future(self._pump())

    def _read(self, loop):
        while True:
            try:
                data = os.read(self.fd, 65536)
            except OSError:
                data = b""
            loop.call_soon_threadsafe(self.q.put_nowait, data)
            if not data:
                return

    async def _pump(self):
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        while data := await self.q.get():
            while not self.q.empty() and (more := self.q.get_nowait()):
                data += more
            s = decoder.decode(data)
            self.text += ANSI.sub("", s)
            await self.page.evaluate("([n, d]) => tw(n, d)", [self.n, s])

    async def wait_for(self, pattern, start=0, timeout=60):
        rx = re.compile(pattern) if isinstance(pattern, str) else pattern
        deadline = time.monotonic() + timeout
        while not (m := rx.search(self.text, start)):
            if time.monotonic() > deadline:
                raise TimeoutError(f"terminal {self.n}: no {rx.pattern!r} in:\n{self.text[-2000:]}")
            await asyncio.sleep(0.05)
        return m

    async def run(self, cmd, wait=True, timeout=60):
        """Type cmd one key at a time and press Enter; wait for the next prompt unless wait is False."""
        if await self.page.evaluate("(n) => hot(n)", self.n):
            await asyncio.sleep(0.6)  # let the highlight land before the first key
        start = len(self.text)
        for ch in cmd:
            os.write(self.fd, ch.encode())
            await asyncio.sleep(0.025)
        await asyncio.sleep(0.3)
        os.write(self.fd, b"\r")
        if wait:
            await self.wait_for(PROMPT, start + len(cmd), timeout)
        return start

    async def key(self, k, wait_prompt=False):
        start = len(self.text)
        os.write(self.fd, k)
        if wait_prompt:
            await self.wait_for(PROMPT, start)
        await asyncio.sleep(0.3)

    async def ctrl_c(self):
        await self.key(b"\x03", wait_prompt=True)

    async def clear(self):
        await self.key(b"\x0c")

    def close(self):
        self.proc.kill()
        os.close(self.fd)


class Recorder:
    """Chrome screencast frames -> constant 30 fps H.264, repeating the last frame while the screen is still."""

    def __init__(self, out):
        self.ff = subprocess.Popen(["ffmpeg", "-y", "-loglevel", "error", "-f", "image2pipe", "-c:v", "mjpeg",
                                    "-framerate", str(FPS), "-i", "-", "-c:v", "libx264", "-preset", "veryfast",
                                    "-crf", "18", "-pix_fmt", "yuv420p", "-movflags", "+faststart", str(out)],
                                   stdin=subprocess.PIPE)
        self.q, self.t0, self.n, self.last = queue.Queue(), None, 0, None
        self.th = threading.Thread(target=self._write)
        self.th.start()

    def frame(self, jpeg):
        self.q.put((jpeg, time.monotonic()))

    def _fill(self, t):
        while self.last is not None and self.n < int((t - self.t0) * FPS):
            self.ff.stdin.write(self.last)
            self.n += 1

    def _write(self):
        while True:
            jpeg, t = self.q.get()
            if jpeg is None:  # stop marker: its time, not the encoder's, ends the video
                self._fill(t)
                break
            self.t0 = self.t0 or t
            self._fill(t)
            self.last = jpeg
        self.ff.stdin.close()

    def close(self):
        self.q.put((None, time.monotonic() + 0.5))
        self.th.join()
        self.ff.wait()


class Stage:
    def __init__(self, page):
        self.p = page

    async def js(self, fn, *args):
        return await self.p.evaluate(f"(a) => {fn}(...a)", list(args))

    async def wait(self, s):
        await asyncio.sleep(s * PACE)

    async def say(self, text, hold=0):
        await self.js("caption", text)
        await self.wait(hold)


async def run(st: Stage, t1: Term, t2: Term):
    await st.wait(6)  # intro card, put up before recording started

    # ── Scenario 1: no protection ─────────────────────────────────────────────
    await st.js("card", "情境一：沒有任何防護", ["一台有兩個漏洞的小網頁伺服器，直接上線"], "#f87171")
    await st.js("scene", {"pill": "情境一：沒有防護", "color": "#f87171", "title": "情境一：沒有防護",
                          "steps": ["編譯並啟動伺服器", "正常請求：網頁正常", "攻擊①：路徑穿越，讀走 /etc/passwd",
                                    "攻擊②：除錯後門，執行任意指令"]})
    await st.js("who", 1, "🖥️ 伺服器的終端機")
    await st.js("who", 2, "👩‍💻 開發者的終端機")
    await st.js("layers", [], False)
    await st.js("hot", 1)  # before the card lifts: the first command is typed in terminal 1
    await st.wait(3)
    await st.js("hideCard")

    await st.js("step", 0); await st.js("focus", ["P"]); await st.js("hot", 1)
    await st.say("示範程式 minihttpd：用 C 寫的小網頁伺服器，故意留了兩個常見漏洞")
    await t1.run("grep -n 'Bug' minihttpd.c")
    await st.wait(3)
    await st.say("編譯後直接啟動，沒有任何防護")
    await t1.run("gcc -g -O0 -fno-omit-frame-pointer -o minihttpd minihttpd.c")
    await t1.run("./minihttpd", wait=False)
    await t1.wait_for("listening")
    await st.js("server", "off")
    await st.wait(1.5)

    await st.js("step", 1); await st.js("focus", ["Dev", "P"]); await st.js("flow", ["eDev"], "info"); await st.js("hot", 2)
    await st.say("開發者送出正常請求：網頁正常回應")
    await t2.run("curl -s http://127.0.0.1:8080/index.html")
    await st.wait(2)

    await st.js("step", 2); await st.js("who", 2, "🕵️ 攻擊者的終端機")
    await st.js("focus", ["A", "P"]); await st.js("flow", ["eAtk"], "bad")
    await st.say("攻擊①：網址裡塞 ../ 跳出網站目錄，去讀系統的帳號檔")
    await t2.run("curl -s --path-as-is http://127.0.0.1:8080/../../../../../../etc/passwd | head -5")
    await st.say("讀到了：/etc/passwd 外洩", 3)

    await st.js("step", 3)
    await st.say("攻擊②：開發時忘了刪的除錯網址，能讓伺服器執行任何指令")
    await t2.run("curl -s 'http://127.0.0.1:8080/debug?cmd=id;uname+-a'")
    await st.say("指令真的執行了：攻擊者等於拿到這台機器的 shell", 4)
    await t1.ctrl_c()
    await st.js("server", None)
    await st.js("step", 4)

    # ── Record, explain, export ───────────────────────────────────────────────
    await st.js("card", "導入 SandSmith", ["不改一行程式碼：錄一次正常工作，自動產生規則"], "#4ade80")
    await st.js("scene", {"pill": "導入 SandSmith", "color": "#4ade80", "title": "導入 SandSmith：錄製 → 歸因 → 匯出",
                          "steps": ["① record：在錄製下啟動伺服器", "另一個終端機跑正常測試", "停止錄製",
                                    "② explain：每個 syscall 對應到原始碼", "③ export：產生兩層規則"]})
    await st.js("who", 1, "👩‍💻 開發者：錄製")
    await st.js("who", 2, "👩‍💻 開發者：跑正常測試")
    await t1.clear(); await t2.clear()
    await st.js("hot", 1)  # before the card lifts: the first command is typed in terminal 1
    await st.wait(3)
    await st.js("hideCard")

    await st.js("step", 0); await st.js("focus", ["R", "P"]); await st.js("flow", ["eRec"], "info"); await st.js("hot", 1)
    await st.say("① 改用 sandsmith record 啟動伺服器：程式發出的每個 syscall 都會被記下來")
    await t1.run("sandsmith record --transition-syscall accept4 --explained-output output/v1.json -- ./minihttpd", wait=False)
    await t1.wait_for("listening")
    await st.say("--transition-syscall accept4：伺服器第一次等待連線，就算進入「服務階段」", 4)

    await st.js("step", 1); await st.js("focus", ["Dev", "P", "R"]); await st.js("flow", ["eDev", "eRec"], "info"); await st.js("hot", 2)
    await st.say("另一個終端機跑平常的測試：只有正常使用，沒有攻擊")
    await t2.run("./train.sh")
    await st.wait(2)

    await st.js("step", 2); await st.js("hot", 1); await st.js("flow", [])
    await st.say("測試跑完，按 Ctrl-C 停止錄製")
    await st.wait(1)
    await t1.ctrl_c()
    total = (await t1.wait_for(r"Recorded (\d+) syscalls")).group(1)
    await st.say(f"整個過程用到 {total} 種 syscall，都記在 trace 裡", 3)

    await st.js("step", 3); await st.js("focus", ["E"]); await st.js("flow", ["eRE"], "info")
    await st.say("② sandsmith explain：把每個 syscall 對應回原始碼的哪一行")
    await t1.clear()
    await t1.run("sandsmith explain")
    await t1.run("sed -n '7,9p;/## runtime/,$p' output/explain_report.md | sed \"s|$PWD/||g; s|<br>|, |g\"")
    every, _, serving = (await t1.wait_for(r"\| (\d+) \| (\d+) \| (\d+) \| [\d.]+% \|")).groups()
    await st.say(f"全部 {every} 種 syscall，服務階段只用了 {serving} 種：例如 openat 來自 serve_file()，看得懂程式為什麼需要它", 5)

    await st.js("step", 4); await st.js("focus", ["X"]); await st.js("flow", ["eEX"], "info")
    await st.say("③ sandsmith export：依階段產生兩層規則")
    await t1.clear()
    await t1.run("sandsmith export --input output/v1.json --runtime-output output/runtime.json")
    await st.js("layers", ["L1"], False)
    await t1.run("jq '[.syscalls[] | select(.action==\"SCMP_ACT_ALLOW\") | .names[]] | length' "
                 "output/seccomp_profile.json output/runtime.json")
    outer, inner = re.findall(r"^(\d+)$", t1.text[-200:], re.M)[-2:]
    await st.say(f"容器層：{outer} 個 syscall，從啟動起就生效，是標準的 Docker / Kubernetes seccomp 檔", 4)
    await st.js("layers", ["L1", "L2"], True)
    await t1.run("jq -c '[.syscalls[] | select(.action==\"SCMP_ACT_ALLOW\") | .names[]] | sort' output/runtime.json")
    await st.say(f"runtime 層：開始服務後只剩 {inner} 個（錄到的加上一組無害的基本呼叫）：沒有 execve，也不准 fork", 5)
    await st.js("step", 5)

    # ── Scenario 2: the same attacks under SandSmith ──────────────────────────
    await st.js("card", "情境二：在 SandSmith 保護下執行", ["同一個伺服器、同樣的漏洞、同樣的攻擊"], "#4ade80")
    await st.js("scene", {"pill": "情境二：SandSmith 保護", "color": "#4ade80", "title": "情境二：SandSmith 保護",
                          "steps": ["④ sandsmith run：啟動時寬鬆、服務後收緊", "正常請求：照常回應",
                                    "攻擊①：讀檔被 Landlock 擋下", "攻擊②：fork 被 kernel 拒絕",
                                    "模擬入侵後的 17 種動作：全部擋下"]})
    await st.js("who", 1, "🖥️ 伺服器的終端機")
    await st.js("who", 2, "👩‍💻 開發者的終端機")
    await t1.clear(); await t2.clear()
    await st.js("hot", 1)  # before the card lifts: the first command is typed in terminal 1
    await st.wait(3)
    await st.js("hideCard")

    await st.js("step", 0); await st.js("focus", ["U", "P"]); await st.js("flow", ["eXU", "eUP"], "good"); await st.js("hot", 1)
    await st.js("layers", ["L1"], False)
    await st.say("程式完全沒改，只是改用 sandsmith run 啟動（另開測試用的攻擊注入，稍後模擬更嚴重的入侵）")
    await t1.run("export SANDSMITH_TEST_ATTACKS=1 SANDSMITH_COLOR=1")
    await t1.run("sandsmith run --runtime-profile output/runtime.json --transition-syscall accept4 -- ./minihttpd",
                 wait=False)
    await t1.wait_for("listening")
    await st.js("server", "on", "SandSmith 保護中")
    await st.js("layers", ["L1", "L2"], True)
    await st.say("伺服器一開始等待連線，runtime 層和 Landlock 就套上去了", 3)

    await st.js("step", 1); await st.js("focus", ["Dev", "P"]); await st.js("flow", ["eDev"], "info"); await st.js("hot", 2)
    await st.say("正常請求：照常回應，功能沒有被誤擋")
    await t2.run("curl -s http://127.0.0.1:8080/index.html")
    await st.wait(2)

    await st.js("step", 2); await st.js("who", 2, "🕵️ 攻擊者的終端機")
    await st.js("focus", ["A", "P"]); await st.js("flow", ["eAtk"], "bad")
    await st.say("同樣的攻擊①：路徑穿越讀 /etc/passwd")
    await t2.run("curl -s --path-as-is http://127.0.0.1:8080/../../../../../../etc/passwd | head -5")
    await st.js("blocked", True)
    await st.say("403：Landlock 只准讀錄製時用過的網站目錄，/etc/passwd 打不開", 4)

    await st.js("step", 3); await st.js("blocked", False)
    await st.say("同樣的攻擊②：除錯後門執行指令")
    await t2.run("curl -s 'http://127.0.0.1:8080/debug?cmd=id;uname+-a'")
    await st.js("blocked", True)
    await st.say("500：執行指令要先 fork 出新程序，服務階段的 fork 被 kernel 直接拒絕", 5)

    await st.js("step", 4); await st.js("blocked", False)
    await st.js("who", 2, "🧪 測試注入：假設攻擊者已控制程式")
    await st.say("更糟的情況：攻擊者已經能在伺服器裡執行任意程式碼")
    await t2.run("kill -USR2 $(pgrep -x sandsmith)")
    await t1.wait_for("ATTACK done")
    await st.js("hot", 1); await st.js("blocked", True)
    await st.say("服務中的執行緒依序嘗試 17 種入侵動作：開 shell、開後門連線、改記憶體權限……全部被擋（綠色）", 6)
    await st.js("hot", 2); await st.js("blocked", False); await st.js("flow", ["eDev"], "info")
    await st.js("who", 2, "👩‍💻 開發者的終端機")
    await st.say("而服務本身完全不受影響")
    await t2.run("curl -s http://127.0.0.1:8080/about.html")
    await st.wait(2.5)
    await st.js("hot", 1)
    await t1.ctrl_c()
    await st.js("server", None)
    await st.js("step", 5)

    # ── Upgrade review: diff ──────────────────────────────────────────────────
    await st.js("card", "升級把關：新版多要了權限嗎？", ["每次升級都錄一次，在 PR 上比較 syscall"], "#fbbf24")
    await st.js("scene", {"pill": "升級把關", "color": "#fbbf24", "title": "升級把關：sandsmith diff",
                          "steps": ["新版 v2：多了「使用統計」功能", "錄製 v2，跑同一套測試",
                                    "⑤ diff：新增的 syscall 連同原始碼行號"]})
    await st.js("who", 1, "👩‍💻 開發者：v2")
    await st.js("who", 2, "👩‍💻 開發者：跑正常測試")
    await st.js("layers", [], False)
    await t1.clear(); await t2.clear()
    await st.js("hot", 1)  # before the card lifts: the first command is typed in terminal 1
    await st.wait(3)
    await st.js("hideCard")

    await st.js("step", 0); await st.js("focus", ["P"]); await st.js("hot", 1)
    await st.say("新版 v2 加了一個功能：每個請求都用 UDP 回報使用統計")
    await t1.run("grep -n -A5 'void report_usage' minihttpd.c")
    await st.wait(2.5)
    await t1.run("gcc -DV2 -g -O0 -fno-omit-frame-pointer -o minihttpd-v2 minihttpd.c")

    await st.js("step", 1); await st.js("focus", ["R", "P", "Dev"]); await st.js("flow", ["eRec", "eDev"], "info")
    await st.say("用同樣的方式錄製 v2，跑同一套測試")
    await t1.clear()
    await t1.run("sandsmith record --transition-syscall accept4 --explained-output output/v2.json -- ./minihttpd-v2",
                 wait=False)
    await t1.wait_for("listening")
    await st.js("hot", 2)
    await t2.run("./train.sh")
    await st.js("hot", 1)
    await t1.ctrl_c()
    await t1.wait_for(r"Recorded \d+ syscalls")

    await st.js("step", 2); await st.js("focus", ["D"]); await st.js("flow", ["eRD"], "warn")
    await st.say("⑤ sandsmith diff：比較兩版在服務階段用到的 syscall")
    await t1.clear()
    await t1.run("sandsmith diff --base output/v1.json --head output/v2.json --phase runtime | sed \"s|$PWD/||g; s|<br>|, |g\"")
    sock = (await t1.wait_for(r"`socket` \| report_usage \(minihttpd\.c:(\d+)\)")).group(1)
    send = (await t1.wait_for(r"`sendto` \| report_usage \(minihttpd\.c:(\d+)\)")).group(1)
    await st.say(f"多了 socket 和 sendto，直接指出是 report_usage() 第 {sock}、{send} 行：審 PR 的人一眼看得到", 5)
    await st.say("包成 GitHub Action：多了 syscall 的 PR 檢查會失敗，reviewer 貼標籤核准才放行", 5)
    await st.js("step", 3)

    await st.js("card", "總結", ["錄一次正常工作 → 自動產生兩層規則，開始服務後收緊",
                               "同樣的攻擊：沒防護全部成功，SandSmith 下全部擋下、服務照常",
                               "升級時 diff 新增的 syscall，指出原始碼行號"], "#60a5fa")
    await st.wait(8)


async def main():
    if not CHROME:
        raise SystemExit("Chrome not found: set CHROME=/path/to/chrome")
    xterm = DEPS / "node_modules" / "@xterm" / "xterm"
    if not xterm.exists():
        raise SystemExit("xterm.js missing: run demo/video/setup.sh first")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    prepare()
    async with async_playwright() as p:
        browser = await p.chromium.launch(executable_path=CHROME, args=["--no-sandbox"])
        page = await browser.new_page(viewport={"width": 1920, "height": 1080})
        await page.set_content((VIDEO / "stage.html").read_text(encoding="utf-8"))
        await page.add_style_tag(path=str(xterm / "css" / "xterm.css"))
        await page.add_script_tag(path=str(xterm / "lib" / "xterm.js"))
        await page.evaluate("document.fonts.ready")
        await page.evaluate(f"initTerms({COLS}, {ROWS})")
        await page.evaluate("card('SandSmith 實機 Demo', ['錄一次正常工作，自動產生最小權限的 syscall 規則', "
                            "'以下是實際操作的螢幕錄影：每個指令都在真的 bash 裡輸入、真的執行', "
                            "'左邊兩個是真的終端機；右邊的流程圖標出現在進行到哪一步'], '#60a5fa')")
        t1, t2 = Term(1, page), Term(2, page)
        await t1.wait_for(PROMPT); await t2.wait_for(PROMPT)
        await page.wait_for_timeout(700)
        rec = Recorder(OUT)
        cdp = await page.context.new_cdp_session(page)

        async def on_frame(f):
            rec.frame(base64.b64decode(f["data"]))
            try:
                await cdp.send("Page.screencastFrameAck", {"sessionId": f["sessionId"]})
            except Exception:
                pass  # recording already stopped

        cdp.on("Page.screencastFrame", lambda f: asyncio.ensure_future(on_frame(f)))
        await cdp.send("Page.startScreencast", {"format": "jpeg", "quality": 90, "maxWidth": 1920, "maxHeight": 1080})
        try:
            await run(Stage(page), t1, t2)
        finally:
            await cdp.send("Page.stopScreencast")
            rec.close()
            t1.close(); t2.close()
            await browser.close()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    finally:
        shutil.rmtree(WORK, ignore_errors=True)
    print(OUT)
