# The Rise of Synthetic Passwords in Botnets

Materials for my BSides Las Vegas 2025 talk on synthetic passwords — machine- or
algorithmically-generated credentials — and how their statistical fingerprint
differs from human-chosen passwords found in botnet and breach data.

📺 **[Watch the talk on YouTube](https://www.youtube.com/watch?v=TgraR-1Q8Tc)**

## Contents

- `writeup.docx` — the full talk paper / write-up
- `talk_notes.pdf` — speaker notes
- `analysis/` — the Python used to compute the distributions
- `data/` — **aggregate statistics only** (entropy, length, and pattern
  distributions for the real vs. synthetic corpora)

## A note on the data

This repository contains only **aggregate, anonymized statistics** — counts and
distributions. The underlying raw password corpora (real botnet/breach data and
the generated synthetic set) are **not** included and are not redistributable.
The analysis scripts are published so the methodology is reproducible against
your own datasets.

## Reproducing

Point `analysis/main.py` at your own real and synthetic wordlists to regenerate
the length, entropy, and pattern-distribution CSVs in `data/`.

## License

Code is MIT. The write-up and slides are © Travis — all rights reserved.
