# Footage credits & licences

The proof plane is footage-agnostic — it replays any folder of frames. Not all
sources carry the same publishing rights, so this matters if you put a film in
a public/marketing post.

## ✅ Publish-safe

- **CARLA (`robotnav-film-carla-*`)** — frames from
  [`yunusskeete/Carla-COCO-Object-Detection-Dataset`](https://huggingface.co/datasets/yunusskeete/Carla-COCO-Object-Detection-Dataset),
  **MIT licence**, rendered in the [CARLA simulator](https://carla.org) (MIT).
  Synthetic scenes → no third-party photo rights, no GDPR. **Commercial use is
  permitted; keep this attribution.**
  Generate your own with `carla_capture.py` (your GPU machine) or fetch this set
  with `fetch_carla_dataset.py`.

## ⚠ Research / non-commercial — NOT shipped in this repo

These are **not** committed here (their licences forbid commercial
redistribution). You can still regenerate them locally to see the mechanism:

- **VisDrone** — `fetch_visdrone.py` — licensed for **non-commercial research
  only**. Run locally; do not publish.
- **COCO** — `fetch_assets.py` — COCO does not own the images; each is a Flickr
  photo under its own (often non-free) licence, and some show identifiable
  people (GDPR). Run locally; do not publish.

**Rule of thumb:** for anything public, use the **CARLA (MIT)** film or your own
footage.

## Truly-free real footage (CC0) — availability note

Genuine **CC0 / public-domain real traffic footage** at film length (~15
consecutive frames with vehicles) is scarce via keyless sources — a Wikimedia
Commons + Openverse sweep surfaced only a handful, and Openverse/Pixabay now
require an API key. Practical publish-safe options, in order:

1. **CARLA (MIT)** — already here; synthetic, industrial look, one-line credit.
2. **Your own footage** — film 15 s from a window / dashcam; you own it outright.
3. **Pixabay / Pexels / Unsplash** — free commercial use, no attribution; grab
   ~15 street images by hand, drop them in a folder, run the pipeline.
4. **Wikimedia CC BY / CC BY-SA** — plentiful real photos, publishable **with a
   credit line** (same burden as the CARLA MIT credit) — not attribution-free,
   but legally clean.

