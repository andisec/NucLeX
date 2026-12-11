# Release Checklist

Gunakan checklist ini sebelum menandai rilis NucLeX.

## Source and documentation

- [ ] APP_VERSION, README, installer, CHANGELOG, and CITATION.cff use the intended version.
- [ ] `python3 scripts/check_release_metadata.py` succeeds.
- [ ] LICENSE is present and copyright holder is correct.
- [ ] THIRD_PARTY_NOTICES lists bundled and external components.
- [ ] User guide matches the actual UI.
- [ ] Screenshots do not expose real targets or secrets.

## Tests

- [ ] Python compilation succeeds.
- [ ] Full unit test suite succeeds.
- [ ] GUI smoke test succeeds where a display/Xvfb is available.
- [ ] Installer and uninstaller are tested in a disposable HOME directory.
- [ ] Nuclei integration is tested against the intended local engine version or explicitly marked untested.

## Security and privacy

- [ ] Pre-publication check succeeds.
- [ ] No local database, scan report, target list, credentials, token, cookie, private key, or certificate is staged.
- [ ] QRIS image is intentionally approved for public display.
- [ ] Command execution uses argument arrays, not shell command strings.
- [ ] Authorization and scope safeguards have not been weakened.

## GitHub

- [ ] `git diff --cached --check` succeeds.
- [ ] Staged file list has been reviewed.
- [ ] CI workflow is green.
- [ ] Security settings are reviewed after repository creation.
- [ ] Release notes and tag match the released version.
