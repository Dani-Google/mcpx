#!/usr/bin/env python3
"""Render docs/images/scan-demo.gif from the real `mcpx scan` output.

Run from the repository root:  python3 docs/images/render-demo.py
Needs: Go, python3 (stdlib only), google-chrome, ffmpeg, gifsicle (optional).
It builds mcpx, runs `mcpx scan examples/scan/mcp.json` (stderr dropped),
draws a dark terminal frame by frame as HTML, screenshots each frame with
headless Chrome and stitches them with ffmpeg.
"""
import html, os, re, shutil, subprocess, sys, tempfile

CMD = "mcpx scan examples/scan/mcp.json"
W, H = 1200, 760
FONT_PX, LINE_PX, PAD = 14, 17, 20
ROWS = (H - 2 * PAD) // LINE_PX
TYPE_STEP = 0.05     # seconds per typed character
LINE_STEP = 0.09     # seconds per output line appearing
HOLD_END = 5.0       # seconds to hold the final frame
OUT = "docs/images/scan-demo.gif"

SEV = {"CRITICAL": "#ff5555", "HIGH": "#ffb86c", "MEDIUM": "#f1fa8c", "INFO": "#8be9fd"}


def run(*a, **kw):
    return subprocess.run(a, check=True, **kw)


def preflight():
    if not os.path.isfile("cmd/mcpx/main.go") or not os.path.isfile("examples/scan/mcp.json"):
        sys.exit("run this from the repository root: python3 docs/images/render-demo.py")
    missing = [t for t in ("go", "google-chrome", "ffmpeg") if not shutil.which(t)]
    if missing:
        sys.exit("missing required tools on PATH: " + ", ".join(missing))


def scan_output(tmp):
    exe = os.path.join(tmp, "mcpx")
    run("go", "build", "-o", exe, "./cmd/mcpx")
    p = subprocess.run([exe, "scan", "examples/scan/mcp.json"], stdout=subprocess.PIPE,
                       stderr=subprocess.DEVNULL, text=True)
    # Exit 1 means findings were reported (expected for the poisoned demo); anything else is a failure.
    if p.returncode != 1:
        sys.exit(f"mcpx scan exited {p.returncode}, expected 1 (findings reported)")
    if "Summary" not in p.stdout:
        sys.exit("mcpx scan output is empty or has no Summary line; not recording it")
    return p.stdout.rstrip("\n").split("\n")


MAXCOL = 136


def style(line):
    if len(line) > MAXCOL:  # keep long quoted lines inside the frame
        line = line[:MAXCOL - 1] + "…"
    s = html.escape(line)
    s = re.sub(r"^(\s+)(CRITICAL|HIGH|MEDIUM|INFO)(\s+)",
               lambda m: f'{m[1]}<b style="color:{SEV[m[2]]}">{m[2]}</b>{m[3]}', s)
    s = re.sub(r"(“.*”)", r'<span style="color:#8a93a6">\1</span>', s)
    if s.startswith("mcpx scan"):
        s = f'<b style="color:#bd93f9">{s}</b>'
    elif s in ("Configs", "Servers") or s.startswith(("Summary", "Next:")):
        s = f'<b style="color:#50fa7b">{s}</b>'
    return s


def page(lines, typed=None, cursor=False):
    rows = [f'<span style="color:#50fa7b">$</span> {html.escape(typed)}' + ('<span class="c"> </span>' if cursor else "")] if typed is not None else []
    rows += [style(l) for l in lines]
    rows = rows[-ROWS:]
    return f"""<!doctype html><meta charset=utf-8><style>
html,body{{margin:0;background:#1e1f29}}
pre{{margin:0;padding:{PAD}px;width:{W-2*PAD}px;height:{H-2*PAD}px;overflow:hidden;box-sizing:content-box;
font:{FONT_PX}px/{LINE_PX}px "DejaVu Sans Mono",monospace;color:#f8f8f2;white-space:pre}}
.c{{background:#f8f8f2}}</style><pre>{chr(10).join(rows)}</pre>"""


def main():
    preflight()
    tmp = tempfile.mkdtemp()
    try:
        render(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def render(tmp):
    out = scan_output(tmp)
    assert len(out) + 1 <= ROWS, f"scan output ({len(out)} lines) does not fit the {ROWS}-row canvas; raise H"
    # states: (lines_shown_before_prompt_row, typed text, cursor, duration)
    states = [([], CMD[:1], True, 0.8)]
    for i in range(2, len(CMD) + 1):
        states.append(([], CMD[:i], True, TYPE_STEP))
    states.append(([], CMD, True, 0.5))
    for n in range(1, len(out) + 1):
        states.append((out[:n], CMD, False, LINE_STEP))
    states.append((out, CMD, False, HOLD_END))
    total = sum(s[3] for s in states)
    assert total < 20, f"recording is {total:.1f}s, must be under 20s"

    concat = []
    for i, (lines, typed, cur, dur) in enumerate(states):
        f = os.path.join(tmp, f"f{i:04d}.html")
        png = os.path.join(tmp, f"f{i:04d}.png")
        with open(f, "w") as fh:
            fh.write(page(lines, typed, cur))
        run("google-chrome", "--headless=new", "--hide-scrollbars", "--disable-gpu", "--no-sandbox",
            f"--window-size={W},{H}", f"--screenshot={png}", "file://" + f,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        concat.append(f"file '{png}'\nduration {dur}")
    concat.append(f"file '{png}'")  # concat demuxer quirk: repeat the last file
    lst = os.path.join(tmp, "list.txt")
    open(lst, "w").write("\n".join(concat) + "\n")
    run("ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", lst,
        "-t", f"{total:.2f}", "-vf", "fps=12,split[a][b];[a]palettegen=max_colors=32[p];[b][p]paletteuse=dither=none",
        OUT)
    if shutil.which("gifsicle"):
        run("gifsicle", "-O3", "--lossy=60", "-o", OUT, OUT)
    keep = os.environ.get("KEEP_FRAMES")
    if keep:
        shutil.copytree(tmp, keep, dirs_exist_ok=True)
    print(f"{OUT}: {os.path.getsize(OUT)/1024:.0f} KiB, {total:.1f}s")


if __name__ == "__main__":
    sys.exit(main())
