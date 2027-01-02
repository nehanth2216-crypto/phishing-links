# Model Card — LinkSentinel AI URL Classifier

## 1. Model Details
- **Active Version:** `v1.1.0-realfeed` (`is_starter: false`, status: `active`)
- **Archived Baseline:** `v1.0.0-starter` (`is_starter: true`, status: `archived`, retained for rollback)
- **Algorithm:** `GradientBoostingClassifier` (`scikit-learn`), `n_estimators=250`, `learning_rate=0.05`, `max_depth=4`, `subsample=0.80`, `min_samples_leaf=8`, `random_state=42`, balanced sample weighting (`compute_sample_weight("balanced")`)
- **Calibration:** Group-aware out-of-fold zero-intercept Platt sigmoid scaling (`coef=1.0`, `intercept=0.0`, `oof_brier=0.1071`)
- **Feature Schema:** `v1` — 39 strictly offline lexical, host, IDN/homoglyph, brand-lookalike, and structural URL features (`backend/app/features.py`)
- **Artifact:** `model_store/versions/v1.1.0-realfeed/model.joblib` (`184,699` bytes, `joblib` `lzma-3` compressed)
- **Artifact SHA-256:** `c3b92c91086d7e05984fd40831bd839b658871adbdc823875e562647452390e8`
- **Training Script:** `scripts/train_realfeed.py`
- **Decision Layer:** Combined with offline multi-signal security rules in `backend/app/detector.py` (thresholds: `0–29` `SAFE`, `30–69` `SUSPICIOUS`, `70–100` `PHISHING`). Exact tree-path additive explanations (Saabas contributions) produce plain-English reasons via `backend/app/explainer.py`.

## 2. Intended Use & Out-of-Scope Uses
- **Intended Use:** Defensive pre-navigation phishing link screening and IT-admin triage inside LinkSentinel AI (decision-support tool, not a security guarantee).
- **Out of Scope:** Unattended security blocking without human review/allowlist overrides, email gateway filtering, live crawling/fetching of submitted URLs, or automated site takedowns.

## 3. Training Data Provenance (2027-01-02)
No live phishing URLs are committed to Git. `v1.1.0-realfeed` was trained locally from three public HTTPS feeds downloaded on `2027-01-02` and cross-filtered to remove overlap:

| Source | Label | Count | SHA-256 | Notes |
| :--- | :---: | ---: | :--- | :--- |
| [OpenPhish Community Feed](https://openphish.com/feed.txt) | `1` (phishing) | 251 | `53eb99622dad56d5f3a512786114bc706f91a17e48cd5bf79151c1f0e1157fd4` | Active full phishing URLs (`66` HTTP, `185` HTTPS; `117` with paths) |
| [Phishing Army blocklist](https://phishing.army/download/phishing_army_blocklist.txt) | `1` (phishing) | 15,749 | `6f09ce7d5b9a5d70e48ffb5224dfaeda06771da7c9cd3bbf42242f6c6d3e648d` | Curated phishing domains (`17` excluded because present in Tranco top 100k) |
| [Tranco Top List (`WNVN9`)](https://tranco-list.eu/list/WNVN9/1000000) | `0` (benign) | 16,000 | `67e82cb933872101247095ea0c0c67bc4449501fca7ae04365f0c212d95c8fa1` | Sampled from ranks 1–100,000, excluding domains in Phishing Army |
| Official brand catalog (`backend/app/data/brand_domains.json`) | `0` (benign) | 321 | — | Root, `www.`, and `accounts.` hosts added **inside train split only** (zero test overlap) |

- **Deduplicated real-feed pool:** `31,990` URLs (`16,000` benign, `15,990` phishing, `0` label conflicts).
- **No synthetic path augmentation** was applied to benign or phishing classes, avoiding `path_len` or `http/https` shortcut leakage.
- **Split Strategy:** `StratifiedGroupKFold(n_splits=4, grouped_by=registrable_domain)` (`train_size=24,314` including 321 train-only brand hosts; `test_size=7,997`; **`domain_overlap_count=0`**).

## 4. Quantitative Evaluation (Real-Feed Holdout, `n = 7,997`, `domain_overlap_count = 0`)

| Metric | Archived `v1.0.0-starter` *(synthetic model on same real holdout)* | Active `v1.1.0-realfeed` *(real-feed model)* | Delta |
| :--- | ---: | ---: | ---: |
| Accuracy | `0.4979` | **`0.8554`** | `+0.3575` |
| Precision | `0.4211` | **`0.8878`** | `+0.4667` |
| Recall | `0.0120` | **`0.8136`** | `+0.8016` |
| **F1 Score** | `0.0234` | **`0.8491`** | `+0.8257` |
| **ROC-AUC** | `0.1955` | **`0.9357`** | `+0.7402` |
| False Positive Rate (FPR) | `0.0165` | `0.1027` | `+0.0862` |
| Brier Score | `0.4945` | **`0.0996`** | `-0.3949` |
| Confusion Matrix `[[TN, FP], [FN, TP]]` | `[[3934, 66], [3949, 48]]` | `[[3589, 411], [745, 3252]]` | — |

### Active Full-URL Slice (`OpenPhish` holdout, `n = 89` unseen full URLs)
- Recall at `0.50` threshold: **`0.9663`** (`86 / 89`)
- Recall at `0.30` warn threshold: **`0.9888`** (`88 / 89`)

### Note on `0.92` F1 Target
- The archived synthetic starter model (`v1.0.0-starter`) achieved `1.0000` F1 on synthetic seed data, which did **not** generalize (`0.0234` F1 on real feeds).
- **`v1.1.0-realfeed` achieves `0.8491` F1 and `0.9357` ROC-AUC on real, unseen domains — `0.0709` below an aspirational `0.92` F1 target.** That gap is reported transparently rather than inflated via path/scheme shortcuts.

## 5. Known Limitations & Failure Modes
1. **Lexical-only blind spots:** Without WHOIS/domain age, DNS/ASN reputation, TLS certificate age, or sandboxed HTML content, newly registered benign domains with long/hyphenated names or uncommon TLDs can trigger false positives (`FPR = 0.1027`).
2. **Short bare phishing domains:** Compromise-based phishing hosted on reputable domains or short non-keyword domains may evade pure lexical scoring.
3. **Host-list dominance:** Most phishing examples (`15,749 / 16,000`) come from domain-only Phishing Army entries rather than full-path URLs (OpenPhish community feed provides `251` active URLs). Adding authenticated PhishTank / URLhaus full-URL dumps would broaden path/query coverage.
4. **Reserved simulation TLDs (`.invalid`, `.test`, `.example`):** Because RFC 2606 reserved TLDs do not appear in real public feeds, `backend/app/detector.py` caps ML-only scores at `20` strictly when `domain_status == "reserved_invalid"` and zero security indicators fire.
5. **Feed snapshot drift:** Phishing tactics rotate rapidly; schedule periodic retraining via `python -m app.cli retrain` and review console false-positive labels before activation.

## 6. How to Reproduce
Download the three public feeds locally (never commit active phishing URLs to Git), then run:

```bash
python scripts/train_realfeed.py \
  --openphish /path/to/openphish.txt \
  --phishing-army /path/to/phishing_army.txt \
  --tranco /path/to/tranco_top1m.csv \
  --tranco-id WNVN9 \
  --version v1.1.0-realfeed \
  --max-per-class 16000 \
  --seed 42
```

Then inspect and explicitly promote (retraining never auto-activates):

```bash
PYTHONPATH=backend python -m app.cli compare v1.1.0-realfeed
PYTHONPATH=backend python -m app.cli activate v1.1.0-realfeed
```

## 7. Path to `≥ 0.92` Real-Feed F1
1. Add full-URL phishing corpora (PhishTank API key, URLhaus Auth-Key CSV dump, ongoing OpenPhish snapshots).
2. Incorporate optional offline/reputable enrichment features (WHOIS/RDAP domain age, certificate transparency age, ASN reputation) behind strict timeouts and privacy controls.
3. Fold verified false-positive/confirmed-phishing labels from the Admin Console DB (`--db-path`) back into domain-grouped retraining.
