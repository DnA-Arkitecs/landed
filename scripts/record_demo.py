"""Record the Landed demo video against the running local server (Muse Spark live).

Steps: narration per scene with edge-tts -> scripted browser run with captions,
each scene held at least as long as its narration -> ffmpeg mux into demo.mp4.
Run: python record_demo.py   (server must be up on http://localhost:3000)
"""
import asyncio
import json
import re
import subprocess
import time
from pathlib import Path

import imageio_ffmpeg
from playwright.sync_api import sync_playwright

OUT = Path(__file__).resolve().parent.parent / "demo-out"
OUT.mkdir(parents=True, exist_ok=True)
URL = "http://localhost:3000/"
VOICE = "en-US-AndrewNeural"
FFMPEG = imageio_ffmpeg.get_ffmpeg_exe()

SCENES = [
    ("hook", "If you sell by cold email, your sending tool says sent. It never tells you the email went to spam. Landed finds out why, and hands back the exact fix.",
     "Your sending tool says \"sent\". It never says \"spam\"."),
    ("sample", "Here is an email that Microsoft junked. Landed hands the case to Muse Spark on the Meta Model API. The model plans the investigation and calls live tools: the headers, SPF, DMARC, DKIM, the mail host, block lists and domain age.",
     "Muse Spark (Meta Model API) plans the checks and calls the tools"),
    ("lead", "Watch it follow a lead. It found the sending IP in the headers, so it checked that IP's reverse DNS and block lists on its own.",
     "It follows leads: the sending IP from the headers, checked on its own"),
    ("report", "Then it writes one verdict in plain words, with the evidence it read, and the fixes in order. Every DNS change comes ready to copy.",
     "One verdict, the evidence it read, the fixes in order, ready to copy"),
    ("live", "This is not a mock-up. Type any real domain and every check runs on live DNS. When a block list refuses to answer, Landed says it could not read it, instead of calling it clean.",
     "Live DNS on any real domain. \"Could not read\" is never shown as clean."),
    ("recheck", "After you change a record, Re-check reads live DNS again and shows what passes now.",
     "Re-check reads live DNS again after you fix it"),
    ("prod", "It is built for production: a JSON API and a command line tool to check before every campaign, a rules-only fallback if the model is down, and a hundred and four tests.",
     "JSON API, CLI, rules-only fallback, 104 tests"),
    ("end", "Landed is open source under the MIT license. Built by Richman Chea, who built and runs an outbound system that has booked two thousand four hundred and forty seven meetings since October 2025.",
     "Open source, MIT"),
]



def duration(path):
    r = subprocess.run([FFMPEG, "-i", str(path)], capture_output=True, text=True)
    m = re.search(r"Duration: (\d+):(\d+):(\d+\.\d+)", r.stderr)
    h, mi, s = m.groups()
    return int(h) * 3600 + int(mi) * 60 + float(s)


CAPTION_JS = """
(text) => {
  let bar = document.getElementById('demo-caption');
  if (!bar) {
    bar = document.createElement('div');
    bar.id = 'demo-caption';
    bar.style.cssText = 'position:fixed;left:50%;bottom:28px;transform:translateX(-50%);z-index:99999;' +
      'background:rgba(10,12,20,.92);color:#fff;font:600 24px/1.4 system-ui,Segoe UI,sans-serif;' +
      'padding:14px 26px;border-radius:14px;max-width:1120px;width:max-content;text-align:center;box-shadow:0 6px 24px rgba(0,0,0,.35)';
    document.body.appendChild(bar);
  }
  bar.textContent = text;
}
"""

CARD_JS = """
([title, lines]) => {
  let card = document.getElementById('demo-card');
  if (!card) {
    card = document.createElement('div');
    card.id = 'demo-card';
    card.style.cssText = 'position:fixed;inset:0;z-index:99998;display:flex;flex-direction:column;align-items:center;' +
      'justify-content:center;gap:18px;background:#0b0d14;color:#e8ebf5;font-family:system-ui,Segoe UI,sans-serif';
    document.body.appendChild(card);
  }
  card.innerHTML = '';
  const add = (text, size, weight, color, family) => {
    const d = document.createElement('div');
    d.textContent = text;
    d.style.setProperty('font-size', size, 'important');
    d.style.setProperty('font-weight', weight, 'important');
    d.style.setProperty('line-height', '1.3', 'important');
    d.style.setProperty('color', color, 'important');
    d.style.setProperty('font-family', family, 'important');
    card.appendChild(d);
  };
  add(title, '72px', '800', '#ffffff', 'system-ui, Segoe UI, sans-serif');
  lines.forEach(l => add(l, '30px', '500', '#a9b3d6', 'Consolas, ui-monospace, monospace'));
}
"""

DONE_JS = ("() => { const b = document.getElementById('go'); const r = document.getElementById('report');"
           " return b && b.textContent.trim() === 'Investigate' && r && r.innerText.length > 80; }")


def main():
    # Captions only: the narration text is shown on screen, held long enough to read.
    durs = {k: max(4.0, len(t.split()) / 2.6 + 1.5) for k, t, _ in [(s[0], s[1], s[2]) for s in SCENES]}
    caps = {k: t for k, t, _ in SCENES}
    starts = {}
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="chrome", headless=True)
        ctx = browser.new_context(viewport={"width": 1280, "height": 720},
                                  record_video_dir=str(OUT), record_video_size={"width": 1280, "height": 720})
        page = ctx.new_page()
        t0 = time.time()
        page.goto(URL)
        page.wait_for_load_state("networkidle")

        def scene(key):
            starts[key] = time.time() - t0
            page.evaluate(CAPTION_JS, caps[key])

        def hold(key, minimum=0.0):
            left = starts[key] + max(durs[key], minimum) + 0.6 - (time.time() - t0)
            if left > 0:
                page.wait_for_timeout(int(left * 1000))

        scene("hook")
        hold("hook")

        scene("sample")
        page.get_by_role("button", name="A Microsoft 365 inbox junked it").click()
        page.wait_for_timeout(1500)
        page.evaluate("document.getElementById('trace').scrollIntoView({behavior:'smooth', block:'start'})")
        hold("sample")

        scene("lead")
        page.wait_for_function(DONE_JS, timeout=150000)
        page.evaluate("""() => { const items = [...document.querySelectorAll('#traceList > *')];
            const hit = items.find(e => /reverse_dns|ip_blocklists/.test(e.innerText)) || items[items.length - 1];
            if (hit) hit.scrollIntoView({behavior:'smooth', block:'center'}); }""")
        hold("lead")

        scene("report")
        page.evaluate("document.getElementById('report').scrollIntoView({behavior:'smooth', block:'start'})")
        page.wait_for_timeout(3500)
        for _ in range(6):
            page.mouse.wheel(0, 260)
            page.wait_for_timeout(900)
        hold("report")

        scene("live")
        page.evaluate("window.scrollTo({top:0, behavior:'smooth'})")
        page.wait_for_timeout(800)
        page.fill("#headers", "")
        page.fill("#bounce", "")
        page.fill("#domain", "")
        page.type("#domain", "github.com", delay=90)
        page.click("#go")
        page.wait_for_timeout(1200)
        page.evaluate("document.getElementById('trace').scrollIntoView({behavior:'smooth', block:'start'})")
        page.wait_for_function(DONE_JS, timeout=150000)
        page.evaluate("document.getElementById('report').scrollIntoView({behavior:'smooth', block:'start'})")
        page.wait_for_timeout(1500)
        page.evaluate("""() => { const el = [...document.querySelectorAll('#report *')]
            .find(e => e.children.length === 0 && /could not be read|could not read/i.test(e.textContent));
            if (el) el.scrollIntoView({behavior:'smooth', block:'center'}); }""")
        hold("live")

        scene("recheck")
        btn = page.get_by_role("button", name=re.compile("Re-check"))
        if btn.count():
            btn.first.scroll_into_view_if_needed()
            btn.first.click()
            page.wait_for_timeout(2500)
        hold("recheck")

        scene("prod")
        health = page.evaluate("fetch('/api/health').then(r => r.json())")
        page.evaluate(CARD_JS, ["Built for production", [
            "POST /api/diagnose?format=json",
            "node cli.js yourdomain.com --json",
            "rules-only fallback when the model is down",
            "104 tests passing",
            "model: " + str(health.get("model")),
        ]])
        hold("prod")

        scene("end")
        page.evaluate(CARD_JS, ["Landed", [
            "github.com/DnA-Arkitecs/landed",
            "Muse Spark on the Meta Model API",
            "Open source, MIT",
            "Built by Richman Chea",
        ]])
        hold("end", 1.0)
        total = time.time() - t0
        video_path = page.video.path()
        ctx.close()
        browser.close()

    (OUT / "timeline.json").write_text(json.dumps({"starts": starts, "durs": durs, "total": total}, indent=1))
    cmd = [FFMPEG, "-y", "-i", str(video_path), "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "20",
           "-preset", "medium", "-movflags", "+faststart", str(OUT / "landed-demo.mp4")]
    r = subprocess.run(cmd, capture_output=True, text=True)
    print("ffmpeg", r.returncode, r.stderr[-400:] if r.returncode else "")
    print("total seconds", round(total, 1), "video", OUT / "landed-demo.mp4")


if __name__ == "__main__":
    main()
