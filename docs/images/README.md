# Images

- `social-preview.png`: the 1280×640 GitHub social preview (Settings → Social preview), from `social-preview.html`. Regenerate with `google-chrome --headless=new --hide-scrollbars --window-size=1280,640 --screenshot=social-preview.png social-preview.html`.

## scan-demo.gif

The README hero: a recording of `mcpx scan examples/scan/mcp.json` against the deliberately poisoned demo servers (about 12 s, under 1 MB). Redo it whenever the scan output changes. Run from the repository root:

```bash
python3 docs/images/render-demo.py
```

`render-demo.py` builds mcpx, runs the real scan (stderr dropped), shows the whole output (long quoted lines are cut with `…` to fit) in a dark terminal frame by frame as HTML, screenshots each frame with headless Chrome and stitches them with ffmpeg and gifsicle. It needs Go, python3 (standard library only), `google-chrome`, `ffmpeg` and, optionally, `gifsicle`. It refuses to produce a recording of 20 s or more. Keep the GIF under 1 MB. Set `KEEP_FRAMES=<dir>` to keep the intermediate HTML and PNG frames.

