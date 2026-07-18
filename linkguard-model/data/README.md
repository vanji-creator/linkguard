# Training data

Small, derived datasets are committed. Large raw sources are not — download them here:

| File (place in this directory) | Source |
|---|---|
| `PhiUSIIL_Phishing_URL_Dataset.csv` (~54 MB) | [UCI ML Repository — PhiUSIIL Phishing URL Dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) |
| `raw/phishing_db_active.txt` | [Phishing.Database — `phishing-links-ACTIVE.txt`](https://github.com/mitchellkrogza/Phishing.Database) |

Both are candidate sources for model v2 and were audited with `audit_new_sources.py`
before acceptance (shape balance + contamination against the v1 dataset). Note: the
PhiUSIIL *legitimate* URL pile is rejected for training — it is ~100% bare
`www.domain.tld` HTTPS URLs, a shortcut bomb that would teach the model
"has a path = phishing".

The v1 model was trained only on the committed files (`dataset_large.csv` and friends),
built from URLhaus, OpenPhish, and ThreatFox plus a curated safe set.
