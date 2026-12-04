# Images

- `mcpx-scan.png`: README hero. An excerpt of real `mcpx scan examples/scan/mcp.json` output, in the order it prints. Omitted findings are marked `… N more findings`; every other line is copied verbatim. Laid out in `mcpx-scan.html`; update it if the scanner's output changes.
- `social-preview.png`: the 1280×640 GitHub social preview (Settings → Social preview), from `social-preview.html`.

Regenerate with headless Chrome:

```bash
google-chrome --headless=new --hide-scrollbars --force-device-scale-factor=2 --window-size=1228,660 --screenshot=mcpx-scan.png mcpx-scan.html
google-chrome --headless=new --hide-scrollbars --window-size=1280,640 --screenshot=social-preview.png social-preview.html
```
