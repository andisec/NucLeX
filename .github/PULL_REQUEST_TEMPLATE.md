## Summary

Describe the change and the user-visible behavior.

## Related issue

Closes #

## Validation

- [ ] `python3 -m py_compile nuclex.py nuclex_analytics.py nuclex_ultimate.py scripts/smoke_gui.py`
- [ ] `python3 -m unittest discover -s tests -v`
- [ ] `xvfb-run -a python3 scripts/smoke_gui.py` (when available)
- [ ] `./scripts/prepublish_check.sh`
- [ ] Reviewed `git diff --check` and staged file list.

## Security and privacy

- [ ] No credentials, secrets, private keys, certificates, real target lists, scan output, or customer/client data are included.
- [ ] Commands continue to use argument arrays (`shell=False`).
- [ ] Sensitive values remain redacted from previews/logs.
- [ ] Scope and authorization safeguards are preserved.

## Documentation

- [ ] README or `docs/USER_GUIDE.md` updated when needed.
- [ ] CHANGELOG.md updated.
- [ ] Screenshots updated if the UI changed.
