# Contributing to NucLeX

Thank you for your interest in improving NucLeX. Original NucLeX source code and documentation are made available under the MIT License; review `LICENSE` and `THIRD_PARTY_NOTICES.md` before contributing.

## Project boundaries

- NucLeX is a desktop interface and workflow manager for the local Nuclei CLI.
- Nuclei is the only scanning engine in this project. Do not add other scanners or silently invoke external reconnaissance tools.
- Preserve explicit authorization checks, scope validation, command preview, and safe handling of secrets.
- Do not add real credentials, private keys, unapproved QR/payment information, target lists, scan reports, or database files to pull requests. The bundled maintainer-provided QRIS asset is excluded from the MIT license and must remain intentionally public only with the maintainer's approval.

## Development setup

Requirements: Python 3.10+, Tkinter, and a local Nuclei binary for real-engine integration tests. The core application uses Python's standard library; tests can run without a live target.

```bash
sudo apt update
sudo apt install -y python3 python3-tk xvfb
python3 -m py_compile nuclex.py nuclex_analytics.py nuclex_ultimate.py
python3 -m unittest discover -s tests -v
```

Optional GUI smoke test:

```bash
xvfb-run -a python3 scripts/smoke_gui.py
```

## Pull request checklist

- [ ] Keep the change focused and describe user-visible behavior.
- [ ] Add or update unit tests.
- [ ] Run syntax checks and the full test suite.
- [ ] Test the GUI when a display is available.
- [ ] Keep commands as argument arrays (`shell=False`); do not build shell command strings for execution.
- [ ] Redact tokens, cookies, authorization headers, proxy credentials, and secrets-file paths from logs/previews.
- [ ] Update README or `docs/USER_GUIDE.md` if the interface changes.
- [ ] Run `./scripts/prepublish_check.sh`.
- [ ] Review `git diff --cached` and make sure no local scan artifacts or secrets are staged.
- [ ] Update `CHANGELOG.md`, `docs/USER_GUIDE.md`, and release metadata when applicable.

## Style

Prefer small functions, explicit validation, standard-library dependencies, and Indonesian/English UI wording consistent with existing screens. Avoid changing persistent database schemas without a migration and backup strategy.
