"""Record the segments of demo/video/sandsmith-demo.mp4: a (upgrade diff), c (Apache CVE), d (k9s). Reuses record_video.py.

  output/demo-video/venv/bin/python demo/video/record_segments.py {a|c|d} OUT.mp4 SANDSMITH_BINARY
Every command is typed into a real bash and really runs. D expects the pods of demo/k8s to be freshly deployed.
"""
import asyncio, base64, os, shutil, subprocess, sys
from pathlib import Path
from playwright.async_api import async_playwright

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "demo/video"), str(ROOT / "demo/k8s")]
SEG, OUT, BINARY = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]).resolve()
import record_video as rv
import drive

rv.COLS, rv.ROWS = (138, 33) if SEG == "d" else (112, 26)
FONT = 22 if SEG == "d" else 27
W = rv.WORK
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
function tw(n,d){T.write(d)} function hot(n){return false}
function cap(t){document.getElementById('cap').textContent=t}
function card(h,ps){let c=document.getElementById('card');c.replaceChildren();let e=document.createElement('h1');e.textContent=h;c.append(e);for(const p of ps){let q=document.createElement('p');q.textContent=p;c.append(q)}c.classList.add('show')}
function hide(){document.getElementById('card').classList.remove('show')}
</script>"""

START = """#!/bin/sh
# Same vulnerable Apache 2.4.49, started twice.
IMG=sandsmith-bench-apache-cve:2.4.49
SAFE="--cap-drop=ALL --user=65534:65534 --security-opt=no-new-privileges"
HTTPD="/opt/httpd/bin/httpd -DFOREGROUND -f /bench/httpd.conf"

# 1. Docker default seccomp profile
docker run -d --name ss-apache-default -p 127.0.0.1:18091:8080 $SAFE $IMG $HTTPD

# 2. SandSmith: outer seccomp profile + `sandsmith run`
docker run -d --name ss-apache-sandsmith -p 127.0.0.1:18092:8080 $SAFE \\
  --security-opt seccomp=container.json \\
  -v $PWD/sandsmith:/bench/sandsmith:ro -v $PWD/runtime.json:/bench/runtime.json:ro \\
  $IMG /bench/sandsmith run --runtime-profile /bench/runtime.json --transition-syscall accept4 -- $HTTPD
"""


async def main():
    (W / "bin").mkdir(); (W / "output").mkdir(); (W / "demo").mkdir()
    shutil.copy(BINARY, W / "bin/sandsmith")
    (W / "repo").symlink_to(ROOT)
    d = W / "demo"
    hidden = "cd ~/demo"
    if SEG == "a":
        for name, ref in [("base.c", "origin/main"), ("head.c", "origin/demo/watchdog-udp-heartbeat")]:
            (d / name).write_text(subprocess.check_output(["git", "-C", str(ROOT), "show", f"{ref}:targets/watchdog/watchdog.c"], text=True))
    if SEG == "c":
        layers = ROOT / "output/cve-v86/r1/layers/apache-cve/2.4.49"
        for f in ("container.json", "runtime.json"):
            shutil.copy(layers / f, d); (d / f).chmod(0o644)
        shutil.copy(ROOT / "output/sandsmith-v86", d / "sandsmith")
        (d / "start.sh").write_text(START); (d / "start.sh").chmod(0o755)
    if SEG == "d":
        env = drive.environment()
        (W / "bin/kubectl").symlink_to(ROOT / "output/_toolchain/k8s/kubectl")
        env["PATH"] = f"{W}/bin:{env['PATH']}"
        hidden += " && export " + " ".join(f"{k}='{env[k]}'" for k in env if k.startswith("XDG") or k in ("KUBECONFIG", "PATH"))
    async with async_playwright() as p:
        browser = await p.chromium.launch(executable_path=rv.CHROME, args=["--no-sandbox"])
        page = await browser.new_page(viewport={"width": 1920, "height": 1080})
        await page.set_content(PAGE)
        x = rv.DEPS / "node_modules/@xterm/xterm"
        await page.add_style_tag(path=str(x / "css/xterm.css")); await page.add_script_tag(path=str(x / "lib/xterm.js"))
        await page.evaluate(f"init({rv.COLS},{rv.ROWS},{FONT})")
        t = rv.Term(1, page)
        await t.wait_for(rv.PROMPT)
        await t.run(hidden + " && clear")
        js = lambda f, *a: page.evaluate(f"(a)=>{f}(...a)", list(a))
        await page.evaluate("(s)=>{document.getElementById('pill').textContent=s}", {"a": "1 · PR 檢查", "c": "2 · 真實 CVE", "d": "3 · Kubernetes"}[SEG])
        intro = {"a": ("1. 升級把關", ["新版程式多要了哪些系統呼叫？", "SandSmith 比較兩個版本，指出是哪個函式、哪一行"]),
                 "c": ("2. 真實 CVE：Apache 2.4.49", ["CVE-2021-41773 路徑穿越", "同一個漏洞、同一個攻擊，比較 Docker 預設和 SandSmith"]),
                 "d": ("3. Kubernetes + k9s", ["兩個一樣的 nginx pod：一個由 SandSmith 保護，一個沒有", "模擬攻擊者已經控制 nginx，在裡面嘗試各種動作"])}[SEG]
        await js("card", *intro); await page.wait_for_timeout(700)
        rec = rv.Recorder(OUT)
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
            await {"a": seg_a, "c": seg_c, "d": seg_d}[SEG](t, say, js)
        finally:
            await cdp.send("Page.stopScreencast"); rec.close(); t.close(); await browser.close()


async def seg_a(t, say, js):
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
    old, new = map(int, rv.re.findall(r"Recorded (\d+) syscalls", t.text))
    assert new == old + 2, (old, new)
    await say(f"舊版用到 {old} 種 syscall，新版 {new} 種", 3.5)
    await t.clear()
    await say("sandsmith diff：比較兩個版本")
    await t.run('sandsmith diff --base base.json --head head.json | sed "s|$PWD/||g; s|<br>|, |g"')
    await t.wait_for(r"`socket` \| report_heartbeat \(watchdog\.c:31\)")
    await say("多了 socket 和 sendto，來源是 report_heartbeat()，第 31 和 37 行", 6)
    await say("放進 GitHub Actions：PR 多了 syscall，檢查就會失敗，要有人核准才放行", 5)


async def seg_c(t, say, js):
    await say("同一個有漏洞的 Apache 啟動兩次：一個用 Docker 預設規則，一個用 SandSmith", 0.5)
    await t.run("cat start.sh"); await asyncio.sleep(6)
    await t.run("./start.sh"); await asyncio.sleep(3)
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
    await t.run("docker rm -f ss-apache-default ss-apache-sandsmith; cd ~/repo; clear")
    await say("再把 SPO 和 Kubescape 的規則一起放進來，用五種方法跑同樣的兩個攻擊")
    s = await t.run("python3 -u bench/cve.py --target apache-cve \\\r  --layers 'output/cve-v86/r1/layers/{target}/{version}' \\\r"
                    "  --go-recorder output/sandsmith-v86 --output ~/cve | grep --line-buffered 2.4.49 | cut -c1-100", timeout=120)
    await t.wait_for(r"path_traversal_read \| SandSmith \| blocked", s)
    await say("path_traversal_read：只有 SandSmith 擋下。seccomp 看不到檔案路徑，所以其他方法都放行", 7)
    await say("cgi_rce：SPO、Kubescape 和 SandSmith 都擋得住", 4)


async def seg_d(t, say, js):
    async def key(k, pause):
        os.write(t.fd, k.encode()); await asyncio.sleep(pause)

    async def pick(name):
        await key("\x1b", .6); await key("/", .4)
        for ch in name: await key(ch, .06)
        await key("\r", 1.8)
    await say("三個 pod：受保護的 nginx、沒保護的 nginx，以及每 3 秒送請求的 client", 0.5)
    await t.run("kubectl -n sandsmith-demo get pods"); await asyncio.sleep(3)
    await say("用 k9s 打開")
    await t.run("k9s -n sandsmith-demo -c pods", wait=False); await asyncio.sleep(5)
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
    shutil.rmtree(W, ignore_errors=True)
print(OUT)
