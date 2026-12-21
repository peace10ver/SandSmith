"""Record one part of the demo video: a real bash on a pseudo-terminal, shown by xterm.js in Chrome, screen-recorded at 1080p.

  demo/video/setup.sh                                                      # once: xterm.js + Playwright into output/demo-video
  output/demo-video/venv/bin/python demo/video/record_video.py {1|2|3} OUT.mp4

1: upgrade diff, 2: Apache CVE, 3: k9s. Every command is typed into bash and really runs, with output/sandsmith and
the profiles in demo/profiles. demo/README.md lists what each part needs and how to join them.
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

ROOT = Path(__file__).resolve().parents[2]
DEPS = ROOT / "output" / "demo-video"
CHROME = os.environ.get("CHROME") or shutil.which("google-chrome") or shutil.which("chromium") or ""
if len(sys.argv) != 3 or sys.argv[1] not in ("1", "2", "3"):
    raise SystemExit(__doc__)
SEG, OUT = sys.argv[1], Path(sys.argv[2])
FPS = 30
COLS, ROWS, FONT = (138, 33, 22) if SEG == "3" else (112, 26, 27)
WORK = Path(tempfile.mkdtemp(prefix="sandsmith-demo-"))
ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07|\x1b[=>]|\r")
PROMPT = re.compile(r"demo:\S*\$ $")
PAGE = """<!doctype html><meta charset=utf-8><style>
*{box-sizing:border-box} body{margin:0;width:1920px;height:1080px;overflow:hidden;background:#0f172a;color:#e2e8f0;font-family:"Noto Sans CJK TC",sans-serif}
#top{position:absolute;left:32px;right:32px;top:12px;height:52px;display:flex;align-items:center;gap:18px;font-size:25px;font-weight:700}
#pill{padding:3px 18px;border-radius:99px;background:#1d4ed8;font-size:21px}
#w{position:absolute;left:28px;right:28px;top:72px;height:894px;background:#0b1020;border-radius:14px;padding:12px 16px;border:2px solid #334155}
#cap{position:absolute;left:28px;right:28px;top:978px;height:88px;display:flex;align-items:center;justify-content:center;font-size:31px;font-weight:700;background:#1e293b;border-radius:14px;text-align:center;padding:0 24px}
#card{position:absolute;inset:0;z-index:9;background:#0f172a;display:flex;flex-direction:column;align-items:center;justify-content:center;opacity:0;transition:opacity .4s;text-align:center;pointer-events:none}
#card.show{opacity:1} #card h1{font-size:68px;margin:0 0 28px} #card p{font-size:33px;margin:9px;color:#cbd5e1}
</style><div id=top><span>SandSmith 實機 Demo</span><span id=pill></span></div><div id=w></div><div id=cap></div><div id=card></div>
<script>
let T; function init(c,r,f){T=new Terminal({cols:c,rows:r,fontSize:f,fontFamily:'"DejaVu Sans Mono"',theme:{background:'#0b1020',red:'#ff7b72',green:'#4ade80',brightRed:'#ff7b72',brightGreen:'#4ade80'},cursorBlink:false});T.open(document.getElementById('w'))}
function cap(t){document.getElementById('cap').textContent=t}
function card(h,ps){let c=document.getElementById('card');c.replaceChildren();let e=document.createElement('h1');e.textContent=h;c.append(e);for(const p of ps){let q=document.createElement('p');q.textContent=p;c.append(q)}c.classList.add('show')}
function hide(){document.getElementById('card').classList.remove('show')}
</script>"""


class Term:
    """A real bash on a pseudo-terminal; its output is mirrored into the page's xterm.js."""

    def __init__(self, page):
        self.page, self.text = page, ""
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
            await self.page.evaluate("(d) => T.write(d)", s)

    async def wait_for(self, pattern, start=0, timeout=60):
        rx = re.compile(pattern) if isinstance(pattern, str) else pattern
        deadline = time.monotonic() + timeout
        while not (m := rx.search(self.text, start)):
            if time.monotonic() > deadline:
                raise TimeoutError(f"no {rx.pattern!r} in:\n{self.text[-2000:]}")
            await asyncio.sleep(0.05)
        return m

    async def run(self, cmd, wait=True, timeout=60):
        """Type cmd one key at a time and press Enter; wait for the next prompt unless wait is False."""
        start = len(self.text)
        for ch in cmd:
            os.write(self.fd, ch.encode())
            await asyncio.sleep(0.025)
        await asyncio.sleep(0.3)
        os.write(self.fd, b"\r")
        if wait:
            await self.wait_for(PROMPT, start + len(cmd), timeout)
        return start

    async def clear(self):
        os.write(self.fd, b"\x0c")
        await asyncio.sleep(0.3)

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


async def main():
    (WORK / "bin").mkdir(); (WORK / "output").mkdir(); (WORK / "demo").mkdir()
    shutil.copy(ROOT / "output/sandsmith", WORK / "bin")
    (WORK / "repo").symlink_to(ROOT)
    d = WORK / "demo"
    hidden = "cd ~/demo"
    if SEG == "1":
        shutil.copy(ROOT / "targets/watchdog/watchdog.c", d / "base.c")
        subprocess.run(["patch", "-s", "-o", d / "head.c", d / "base.c", ROOT / "demo/upgrade/udp-heartbeat.patch"], check=True)
    if SEG == "2":
        hidden = "cd ~/repo"
    if SEG == "3":
        (WORK / "bin/kubectl").symlink_to(ROOT / "output/_toolchain/k8s/kubectl")
        hidden = "cd ~/repo && export KUBECONFIG=~/repo/output/_toolchain/k8s/kubeconfig"
    async with async_playwright() as p:
        browser = await p.chromium.launch(executable_path=CHROME, args=["--no-sandbox"])
        page = await browser.new_page(viewport={"width": 1920, "height": 1080})
        await page.set_content(PAGE)
        x = DEPS / "node_modules/@xterm/xterm"
        await page.add_style_tag(path=str(x / "css/xterm.css")); await page.add_script_tag(path=str(x / "lib/xterm.js"))
        await page.evaluate(f"init({COLS},{ROWS},{FONT})")
        t = Term(page)
        await t.wait_for(PROMPT)
        await t.run(hidden + " && clear")
        js = lambda f, *a: page.evaluate(f"(a)=>{f}(...a)", list(a))
        await page.evaluate("(s)=>{document.getElementById('pill').textContent=s}", {"1": "1 · PR 檢查", "2": "2 · 真實 CVE", "3": "3 · Kubernetes"}[SEG])
        intro = {"1": ("1. 升級把關", ["新版程式多要了哪些系統呼叫？", "SandSmith 比較兩個版本，指出是哪個函式、哪一行"]),
                 "2": ("2. 真實 CVE：Apache 2.4.49", ["CVE-2021-41773 路徑穿越", "同一個漏洞、同一個攻擊，比較 Docker 預設和 SandSmith"]),
                 "3": ("3. Kubernetes + k9s", ["兩個一樣的 nginx pod：一個由 SandSmith 保護，一個沒有", "模擬攻擊者已經控制 nginx，在裡面嘗試各種動作"])}[SEG]
        await js("card", *intro); await page.wait_for_timeout(700)
        rec = Recorder(OUT)
        cdp = await page.context.new_cdp_session(page)

        async def on_frame(f):
            rec.frame(base64.b64decode(f["data"]))
            try: await cdp.send("Page.screencastFrameAck", {"sessionId": f["sessionId"]})
            except Exception: pass
        cdp.on("Page.screencastFrame", lambda f: asyncio.ensure_future(on_frame(f)))
        await cdp.send("Page.startScreencast", {"format": "jpeg", "quality": 92, "maxWidth": 1920, "maxHeight": 1080})

        async def say(text, hold=0):
            await js("cap", text); await asyncio.sleep(hold)
        try:
            await asyncio.sleep(4.5); await js("hide")
            await {"1": upgrade, "2": cve, "3": kubernetes}[SEG](t, say, js)
        finally:
            await cdp.send("Page.stopScreencast"); rec.close(); t.close(); await browser.close()


async def upgrade(t, say, js):
    await say("工程師幫 watchdog 加了新功能：用 UDP 回報心跳", 1)
    await t.run("diff --color=always -U1 base.c head.c | tail -n +11")
    await asyncio.sleep(6)
    await t.clear()
    build = "gcc -g -O0 -fno-omit-frame-pointer -o watchdog watchdog.c"
    record = "sandsmith record --transition-func enter_runtime_phase --explained-output {}.json -- ./watchdog"
    await say("先錄舊版：sandsmith record 記下程式用到的每個 syscall")
    await t.run(f"cp base.c watchdog.c && {build}"); await t.run(record.format("base"))
    await asyncio.sleep(1.5)
    await say("再用同樣的方式錄新版")
    await t.run(f"cp head.c watchdog.c && {build}"); await t.run(record.format("head"))
    old, new = map(int, re.findall(r"Recorded (\d+) syscalls", t.text))
    assert new == old + 2, (old, new)
    await say(f"舊版用到 {old} 種 syscall，新版 {new} 種", 3.5)
    await t.clear()
    await say("sandsmith diff：比較兩個版本")
    await t.run('sandsmith diff --base base.json --head head.json | sed "s|$PWD/||g; s|<br>|, |g"')
    await t.wait_for(r"`socket` \| report_heartbeat \(watchdog\.c:31\)")
    await say("多了 socket 和 sendto，來源是 report_heartbeat()，第 31 和 37 行", 6)
    await say("放進 GitHub Actions：PR 多了 syscall，檢查就會失敗，要有人核准才放行", 5)


async def cve(t, say, js):
    await say("同一個有漏洞的 Apache 啟動兩次：一個用 Docker 預設規則，一個用 SandSmith", 0.5)
    await t.run("cat demo/cve/start.sh"); await asyncio.sleep(6)
    await t.run("demo/cve/start.sh"); await asyncio.sleep(3)
    await t.clear()
    ok = "curl -s -o /dev/null -w '%{http_code}\\n' http://127.0.0.1:"
    await say("正常網頁：兩邊都回 200")
    for port in (18091, 18092):
        s = await t.run(f"{ok}{port}/index.html"); await t.wait_for(r"\n200\s", s)
    await asyncio.sleep(2)
    path = "/icons/.%2e/.%2e/.%2e/.%2e/etc/passwd"
    await say("攻擊 Docker 預設的那台：用 .%2e/ 跳出網站目錄，讀 /etc/passwd")
    s = await t.run(f"curl -s --path-as-is http://127.0.0.1:18091{path} | head -4"); await t.wait_for("root:x:0:0", s)
    await say("打穿了：容器裡的帳號檔被讀走", 4)
    await say("同樣的攻擊，換成 SandSmith 保護的那台")
    s = await t.run(f"curl -s --path-as-is http://127.0.0.1:18092{path} | head -4"); await t.wait_for("403 Forbidden", s)
    await say("403：Landlock 只准讀錄製時用過的目錄，kernel 拒絕開這個檔", 5)
    s = await t.run(f"{ok}18092/index.html"); await t.wait_for(r"\n200\s", s)
    await say("攻擊之後，網站仍然正常服務", 3)
    await t.clear()
    await t.run("docker rm -f ss-apache-default ss-apache-sandsmith; clear")
    await say("再把 SPO 和 Kubescape 的規則一起放進來，用五種方法跑同樣的兩個攻擊")
    s = await t.run("python3 -u bench/cve.py --target apache-cve --output ~/c | grep --line-buffered 2.4.49 | cut -c-99", timeout=120)
    await t.wait_for(r"path_traversal_read \| SandSmith \| blocked", s)
    await say("path_traversal_read：只有 SandSmith 擋下。seccomp 看不到檔案路徑，所以其他方法都放行", 7)
    await say("cgi_rce：SPO、Kubescape 和 SandSmith 都擋得住", 4)


async def kubernetes(t, say, js):
    async def key(k, pause):
        os.write(t.fd, k.encode()); await asyncio.sleep(pause)

    async def pick(name):
        await key("\x1b", .6); await key("/", .4)
        for ch in name: await key(ch, .06)
        await key("\r", 1.8)
    await say("三個 pod：受保護的 nginx、沒保護的 nginx，以及每 3 秒送請求的 client", 0.5)
    await t.run("kubectl -n sandsmith-demo get pods"); await asyncio.sleep(3)
    await say("用 k9s 打開")
    await t.run("demo/k8s/k9s.sh", wait=False); await asyncio.sleep(5)
    await say("先看沒保護的 nginx：按 Shift-Z 觸發攻擊模擬")
    await pick("nginx-unprotected"); await key("Z", 3); await key("l", 2)
    await say("紅色＝攻擊成功：能開新連線、取得可執行記憶體、讀 /etc/passwd", 8)
    await say("換成 SandSmith 保護的 nginx，觸發同樣的攻擊")
    await key("\x1b", 1.5)
    await pick("nginx-sandsmith"); await key("Z", 3); await key("l", 2)
    await say("綠色＝被 kernel 拒絕：17 種攻擊動作全部擋下", 8)
    await say("write_existing_socket 是對照：在原本的連線上寫資料是正常行為，不會被擋", 5)
    await say("看 client：攻擊前後，兩個網站都一直回 HTTP 200")
    await key("\x1b", 1.5)
    await pick("client"); await key("l", 7)
    await key("\x1b", 1); await key("\x03", 1.5)
    await js("card", "總結", ["1. 升級多了哪些 syscall，直接指到原始碼行號", "2. 真實 CVE 的檔案外洩，Landlock 擋下",
                              "3. Kubernetes 裡 17 種入侵動作全部擋下，服務照常"])
    await asyncio.sleep(7)

try:
    asyncio.run(main())
finally:
    shutil.rmtree(WORK, ignore_errors=True)
print(OUT)
