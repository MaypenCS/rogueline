# RogueLine v0.1.0 — release checklist

Target: Thu Dec 17, 2026. Ship only if every box in "Wednesday" is ticked.

## Wednesday Dec 16 — build day
- [x] Repo MaypenCS/rogueline created (private) with code, tests, README, LICENSE, CHANGELOG
- [x] Both November live-mode bugs fixed (channel hopper crash on Python 3.10/3.12; silent empty dashboard on a bad interface or missing sudo)
- [x] Tests pass locally on Python 3.11, 3.12, 3.13
- [ ] CI green on GitHub (Python 3.10–3.13)
- [ ] Romaine: install on MCSS (Linux Mint) and run `rogueline demo`
- [ ] Optional: live test on MCSS with a monitor-mode adapter (`learn`, then `monitor`)
- [ ] Record the demo GIF/video: `rogueline demo` in a dark terminal, ~100 columns wide; save as `docs/demo.gif` and uncomment the line in README
- [ ] Decide: does RogueLine or the Starter Kit get Thursday?

## Thursday Dec 17 — release
- [ ] Make the repo public (GitHub → Settings → Danger zone → Change visibility)
- [ ] Tag and push: `git tag v0.1.0 && git push origin v0.1.0`
      The Release workflow tests, builds the wheel + source archive, writes SHA256SUMS.txt and opens a **draft** release
- [ ] Check the draft release has 3 files (`.whl`, `.tar.gz`, `SHA256SUMS.txt`), then press Publish
- [ ] Add repo topics: wifi, wids, blue-team, 802-11, intrusion-detection
- [ ] Launch posts scheduled for the next weekday at 10:30 AM (launch post, then Know Your Threats #1–#4, one per day), link in first comment
- [ ] Launch post wording: live monitoring is Linux-only; the demo runs on Windows/Mac/Linux

## After release
- [ ] Add RogueLine to maypencs.net and the Maypen Support knowledge base
- [ ] v0.2 ideas: lower-level alert for floods against networks you don't own; look-alike SSID detection
