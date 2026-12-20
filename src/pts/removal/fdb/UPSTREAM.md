# Vendored from f*ck_data_brokers.py

Source: https://github.com/gary23w/f-ck_data_brokers (MIT License, see `LICENSE` in this folder)
Commit: 161f545d535c8c73a67dc94ce67b5e5aa271f461 (2026-12-20)

Files copied unchanged:

| Here | Upstream |
|---|---|
| `brokers.json` | `src/fuck_data_brokers/data/brokers.json`: 1,782 companies from the California, Oregon and Texas data broker registries, international brokers, apps and platforms, and phone companies |
| `learned.json` | `src/fuck_data_brokers/data/learned.json`: reply phrases and what they mean |
| `laws.py` | `src/fuck_data_brokers/laws.py`: request text, deadlines and complaint routes for 55+ jurisdictions |
| `clock.py` | `src/fuck_data_brokers/clock.py`: used by `laws.py` |

`__init__.py` is ours. It adapts this data to the removal catalog and letters, and the
letter wording in it follows upstream's `templates.py`.

Refresh the broker list with `python -m pts.removal.cli update-brokers`. To update the
laws, copy `laws.py` from a newer upstream commit and update the commit above.
