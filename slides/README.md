# Slides

English deck for the PPC final project (15 min + Q&A), written for [md2s](https://github.com/torridfish/md2s) (`npm install -g @torridfish/md2s`).

```bash
python3 slides/figures/make_figures.py          # charts -> slides/figures/*.svg (numbers from docs/)
md2s slides/deck.md --pdf --pptx --html         # deck.pdf / deck.pptx / deck.html
```

Every number on the slides comes from `docs/testing.md` or `docs/security-tests.md`; market and survey figures are cited in the slide footnotes. `figures/demo-k9s.jpg` is a frame from `demo/video/sandsmith-demo.mp4` (part 3, protected pod).
