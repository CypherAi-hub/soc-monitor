# Screenshots & Demo GIF Guidance

The README has placeholders for screenshots and a demo GIF. This doc explains
exactly what to capture so the portfolio page tells the same story the live
demo tells.

## Screenshot capture environment

- **Browser:** Chrome / Edge in incognito (no extension bars in the chrome).
- **Window size:** 1440 × 900. The app is designed for 1280–1440 wide; this
  matches an analyst's screen and avoids embarrassing stretched chrome.
- **Display mode:** the app is dark-themed; set OS to dark mode so the screen
  capture chrome (toolbar, scrollbar) matches.
- **Recording tool:** macOS — `Shift+Cmd+5` for stills, or
  [Kap](https://getkap.co/) for GIFs (export as **WebM** or **MP4** then
  convert to GIF with `ffmpeg -i in.mp4 -vf "fps=12,scale=900:-1" out.gif`).

Save everything under `docs/img/`. Reference from README as
`![Dashboard](docs/img/01-dashboard.png)`.

## The six screenshots (in this order)

1. **`01-dashboard.png`** — the landing dashboard.
   - Visible: 12 metric cards (events / alerts / packets / flows row),
     events-over-time chart, alerts-by-severity bar, top suspicious flows
     panel.
   - Crop: include the sidebar + top bar.

2. **`02-packet-explorer.png`** — `/packets`, filter pre-applied to
   `protocol == DNS and risk >= 70`, one suspicious DNS packet selected.
   - Visible: filter bar, packet list (one row highlighted), protocol tree
     with suspicious fields highlighted, hex viewer with the "Simulated
     payload preview" note.
   - This is the marquee screenshot — make sure all three panes are legible.

3. **`03-follow-stream.png`** — `/flows/<some-brute-force-flowId>` with the
   Follow Stream transcript visible.
   - Visible: client→server / server→client message alignment, the
     trailing system message ("Brute force threshold exceeded, alert
     generated").
   - Scroll so the system message and at least 4 prior messages are visible.

4. **`04-mitre-attack.png`** — `/rules` showing MITRE coverage tactics row at
   the top and at least two rule cards with their ATT&CK technique badges
   (T1110, T1071 etc.).

5. **`05-alert-detail.png`** — Alerts page with one alert's detail drawer
   open. Visible: severity badge, evidence list, MITRE ATT&CK section,
   Packet Evidence "View related packets" CTA, and the Analyst Notes panel.

6. **`06-ingest.png`** — `/ingest` with one of the sample buttons loaded
   (Suricata works best — looks the most analyst-like). Show the Parse &
   Import button enabled and the imported-counts status line.

## The demo GIF (`demo.gif`, ~8 seconds, ~6 MB)

A short loop that proves the app is real. Suggested sequence:

1. **0–1 s** — open `/`, dashboard fades in.
2. **1–3 s** — click `Packets` in sidebar; explorer 3-pane opens.
3. **3–4 s** — type `protocol == DNS and risk >= 70` in the filter,
   hit Enter. List narrows.
4. **4–6 s** — click a suspicious DNS packet. Protocol tree expands; hex
   viewer renders. Suspicious field highlights.
5. **6–7 s** — click `Follow Stream →` on the correlation panel. Land on
   the flow detail page with the transcript visible.
6. **7–8 s** — last frame holds on the transcript so the loop's still
   frame is informative.

**Recording tips:**
- Pre-arrange the data with a stable seed (`localStorage` is fine — set the
  seed once, then capture).
- Reset filter and selection before each take so the recording starts on a
  blank slate.
- Move the mouse slowly between actions — fast cursor movement is
  illegible at 12 fps.
- If filesize matters, export as MP4 and let the README's image tag do the
  inline play (GitHub supports `<video>` in some contexts but `<img>`-style
  GIF is the safest cross-platform option).

## Replay-mode GIF (`docs/img/07-replay.gif`, optional)

If you have time, capture the timeline replay so the reviewer sees that
small features exist beyond the marquee ones:

1. Click "⏵ Enter replay mode" in the top bar.
2. Drag the slider from 100% back to 30%. The dashboard cards update live
   (suspicious flows panel shrinks, alert counts drop).
3. Click ▶. Watch the playhead crawl forward at 20x speed.
4. Click "Exit replay".

A 6-second loop showing this is enough — it's a "depth signal" capture, not
a marquee one.

## Annotations

For the dashboard and packet-explorer stills, lightly annotate with arrows
or callouts pointing to the load-bearing UI elements. Tools that work well:

- macOS Preview's annotation toolbar
- Skitch
- Figma — just drop the screenshot into a frame and add red arrows

Keep annotations sparse — 3 per screenshot max. A recruiter is scanning,
not studying.

## After capturing

- Add a `## Screenshots` section to the README between the project title and
  the Features list.
- Order them in the same sequence above. Each gets a 1-sentence caption
  underneath.
- Commit the images. Compress PNGs through TinyPNG or `pngquant` first —
  the repo doesn't need 4 MB stills.
