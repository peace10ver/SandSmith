# Slides

English deck for the PPC final project (15 min + Q&A), written for md2s.

```bash
python3 slides/figures/make_figures.py          # charts -> slides/figures/*.svg (numbers from docs/)
md2s slides/deck.md --pdf --pptx --html         # deck.pdf / deck.pptx / deck.html
```

Every number on the slides comes from `docs/testing.md`, `docs/security-tests.md` or `docs/positioning.md`; market and survey figures are cited on the References slides. `figures/demo-protected.jpg` is a frame from `demo/video` (step 3, protected run).
