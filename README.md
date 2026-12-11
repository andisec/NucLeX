# NucLeX v0.5.3

[![CI](https://github.com/andisec/NucLeX/actions/workflows/tests.yml/badge.svg)](https://github.com/andisec/NucLeX/actions/workflows/tests.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**NucLeX** is a desktop GUI for operating and organizing the local **Nuclei CLI**. Nuclei remains the only vulnerability-scanning engine used by this project. NucLeX does not bundle Nuclei and does not silently invoke other scanners.

> Use NucLeX only against assets you own or are explicitly authorized to assess. A scope entry is a local guardrail; it is not proof of legal authorization.

## What changed in v0.5.3

- Replaced the crowded top tab strip with a grouped, scrollable left sidebar.
- Grouped the 16 main work areas into Overview, Governance, Scanning, Analysis & Reports, and Monitoring.
- Replaced the six nested Advanced Modules tabs with a second compact sidebar.
- Added a page title and short description to orient users after every navigation change.
- Kept existing page actions and cross-navigation working through a small Notebook-compatible navigation adapter.
- Preserved the centered `DONATE !!!` button and the locally bundled QRIS poster.
- Added an Indonesian user guide, GitHub publication guidance, `.gitignore`, security/contribution policies, GitHub Actions tests, and repository metadata.

## Screenshots

![NucLeX grouped sidebar and Dashboard](docs/screenshots/main-sidebar.png)

The Advanced Modules area also has its own sidebar for Workflow, DAST, Headless, Interactsh, Authentication, and Diagnostics.

## Main navigation

| Sidebar group | Page | Purpose |
|---|---|---|
| Overview | Dashboard | Finding KPIs, severity distribution, current operation, and recent activity. |
| Governance | Scope Registry | Register allowed domains, hostnames, and CIDR ranges; optionally enforce the allowlist. |
| Governance | Asset Inventory | Add ownership, environment, scope classification, and notes to observed hosts. |
| Governance | Scan Plans | Save and reload non-secret scan configurations. Loading a plan does not start a scan. |
| Scanning | Scan Builder | Select target mode, profile, templates, filters, and output. |
| Scanning | Advanced Settings | Configure rate limits, concurrency, timeout, proxy, DNS, HTTP, and optimization options. |
| Scanning | Advanced Modules | Open the nested sidebar for Workflow, DAST, Headless, Interactsh, Authentication, and Diagnostics. |
| Scanning | Custom Flags | Search the local `nuclei -h` flag catalog and add supported options to a preview. |
| Scanning | Template Manager | Check the Nuclei binary, engine/template versions, update, list, display, and validate templates. |
| Scanning | Uncover Search | Build Nuclei Uncover queries with the engines supported by the local binary. |
| Analysis & Reports | Findings Analyzer | Import and filter Nuclei JSONL/JSON/SARIF and best-effort TXT findings; export reports. |
| Analysis & Reports | Compare Scans | Compare a baseline report with a current report for new, resolved, and unchanged findings. |
| Analysis & Reports | Portfolio | View tracked findings, snapshots, trend, backup/restore, and executive HTML report. |
| Analysis & Reports | Finding Triage | Track status, priority, assignee, due date, labels, analyst notes, and remediation. |
| Analysis & Reports | History & Reports | Manage saved profiles, operation history, and report files. |
| Monitoring | Live Console | Inspect the redacted command preview, process output, state, and stop control. |

## Advanced Modules sidebar

| Module | Purpose |
|---|---|
| Workflow Studio | Select a local Nuclei workflow or workflow URL and preview its command. |
| DAST / Fuzzing | Configure Nuclei DAST/fuzz settings and in-scope/out-of-scope URL patterns. DAST is active testing. |
| Headless Browser | Configure browser-based templates, local Chrome, timeout, and optional CDP endpoint. |
| Interactsh / OAST | Configure the Interactsh server, token, cache, polling, cooldown, or disable OAST. |
| Authentication | Select Nuclei secrets files and optional mutual-TLS certificate/key/CA material. |
| Module Diagnostics | Compare requested module features with flags exposed by the selected local Nuclei binary. |

For click-by-click instructions, see **[docs/USER_GUIDE.md](docs/USER_GUIDE.md)**. For GitHub deployment, see **[docs/GITHUB_DEPLOYMENT.md](docs/GITHUB_DEPLOYMENT.md)**. For local data handling, see **[docs/PRIVACY.md](docs/PRIVACY.md)**.

## Requirements

- Kali Linux or another Linux desktop with a working Tk environment.
- Python 3.10 or newer.
- `python3-tk`.
- A separately installed Nuclei CLI binary and the Nuclei templates you intend to use.
- Optional: Chrome/Chromium for Headless templates; network/provider credentials for optional Uncover engines; a configured Interactsh service if using OAST.

NucLeX uses Python's standard library for its desktop GUI, persistence, and report handling. It does not install or update Nuclei automatically during setup.

## Install on Kali Linux

Download or clone this repository, open a terminal in its root folder, then run:

```bash
sudo apt update
sudo apt install -y python3 python3-tk
chmod +x install.sh
./install.sh
```

Open **Applications → NucLeX**.

To run without installing a desktop launcher:

```bash
chmod +x run.sh
./run.sh
```

Check that Nuclei is available:

```bash
command -v nuclei
nuclei -version
nuclei -tv
```

If Nuclei is installed in a non-standard location, use **Template Manager → Choose Binary** to select it.

## First scan: recommended safe workflow

1. Open **Template Manager** and confirm the Nuclei binary is detected. Check the engine and template versions.
2. Open **Scope Registry**. Add the domain, hostname, or CIDR that is explicitly in scope. For a local lab, add the exact loopback host/range you will test.
3. Enable **Require every scan target to match a registered scope entry** only after the registry is complete. When enabled, unmatched single/list/inline targets are blocked; resume-mode scanning is blocked because NucLeX cannot fully re-check the hidden target set inside a resume file.
4. Open **Scan Builder**. Choose a target mode (single URL/host, target list, inline list, or resume file) and provide the target.
5. Choose a scan profile. Start with a limited profile such as **Quick Scan** on a small lab target. Review the template/tag/severity selections rather than assuming that a profile is harmless.
6. Set an output format. JSONL is recommended when you want NucLeX to parse findings into the Analyzer and Portfolio.
7. Configure conservative rate/concurrency/timeouts in **Advanced Settings**. Avoid raising concurrency until you understand the load it creates.
8. Confirm the authorization checkbox in Scan Builder. This is an explicit user confirmation, not a legal verification service.
9. Click **Preview Command**. Inspect the target, templates, severity, flags, headers, proxy, and output path. Sensitive values are redacted in the display preview.
10. Click **MULAI SCAN** and review the final confirmation dialog. The scan only starts after explicit confirmation.
11. Watch **Live Console**. Use **Stop** if the scan needs to be interrupted.
12. After successful parsing, inspect **Findings Analyzer**, **Portfolio**, and **Finding Triage**. Verify findings manually before changing a case to Fixed or False Positive.

## Command and execution safety

- NucLeX builds argument arrays and starts the local Nuclei process without passing a shell command string to a shell.
- Command previews redact secret values such as bearer tokens, Interactsh tokens, proxy credentials, and secrets file paths.
- Scan plans store non-secret settings only; they do not save authorization state, cookies, HTTP headers, tokens, proxy credentials, secrets paths, or private keys.
- Optional scope enforcement is a guardrail against accidental target selection. Confirm written authorization independently.
- DAST/Fuzzing can send active test payloads. Begin with low aggression on a dedicated lab and keep its URL scope narrow.
- Code/file templates, local file access, TLS impersonation, pprof, and other high-impact/experimental flags should remain disabled unless specifically needed and understood.
- Uncover is an asset search feature, not permission to scan search results.
- Reports, secrets files, certificates, and the local portfolio database may contain sensitive information. Keep them out of public repositories.

## Data locations

| Data | Default location |
|---|---|
| Installed application | `~/.local/share/NucLeX/` |
| Desktop launcher | `~/.local/share/applications/NucLeX.desktop` |
| Configuration | `~/.config/nuclex/` |
| Portfolio SQLite DB | `~/.config/nuclex/ultimate.sqlite3` |
| Scope enforcement settings | `~/.config/nuclex/ultimate_settings.json` |
| Saved profiles | `~/.config/nuclex/profiles.json` |
| Operation history | `~/.config/nuclex/history.json` |
| Reports | `~/NucLeX/reports/` |

Use **Portfolio → Backup Database** before restore, system migration, or major data changes. Restore replaces the active portfolio database after validation; create a backup first.

## License

NucLeX original source code and project documentation are licensed under the **MIT License**. Read [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for the exact scope. The bundled QRIS donation image is excluded from the MIT license. Nuclei CLI and nuclei-templates are separate upstream projects and are not bundled or relicensed by NucLeX.

See also [DEPENDENCIES.md](DEPENDENCIES.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), [CONTRIBUTING.md](CONTRIBUTING.md), [SUPPORT.md](SUPPORT.md), and [CITATION.cff](CITATION.cff).

## GitHub publication and repository safety

This source package includes safeguards intended to reduce accidental disclosure. They do not replace reviewing every staged file before publishing.

### Before making the repository public

1. Review `.gitignore`. It excludes Python caches, virtual environments, `.env` files, SQLite databases, logs, scan reports, local target lists, HAR/PCAP files, secrets YAML, private keys, and certificate files.
2. Run the included basic check with `./scripts/prepublish_check.sh`, then run `git status --short` and inspect the complete file list before staging. The script checks sensitive file names and project hygiene; it is not a full secret scanner. Do not upload `~/.config/nuclex`, `~/NucLeX/reports`, `ultimate.sqlite3`, real target lists, scan output, secrets, API tokens, cookies, private keys, or customer/client information.
3. The QRIS poster in `assets/donate_qris.png` is intentionally bundled because the application has a `DONATE !!!` button. A public GitHub repository makes this poster publicly viewable/downloadable. Keep it only if you intentionally want that payment QR to be public; otherwise replace it with a public donation QR or remove the asset and donation feature before publishing.
4. The repository includes an MIT `LICENSE` for original NucLeX source and project documentation. Review `THIRD_PARTY_NOTICES.md`; in particular, the donation QR image is excluded from MIT and is intentionally visible in a public repository only if you approve it.
5. Run the complete tests and inspect `git diff --cached` before committing. Do not stage files blindly.
6. Enable GitHub security features where available: Dependabot alerts, secret scanning, push protection, and code scanning. Consider enabling private vulnerability reporting and keep `SECURITY.md` current.

GitHub's repository guidance recommends a clear README and repository security controls. Its secret-scanning/push-protection features can block supported credentials before they reach a repository; they are an additional safety net, not a substitute for local review. See [GitHub repository best practices](https://docs.github.com/en/repositories/creating-and-managing-repositories/best-practices-for-repositories), [README guidance](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-readmes), [issue forms](https://docs.github.com/en/communities/using-templates-to-encourage-useful-issues-and-pull-requests/syntax-for-issue-forms), and [push protection](https://docs.github.com/en/code-security/concepts/secret-security/push-protection).

### Example GitHub upload workflow

Create an empty repository under your GitHub account first. If you name it `NucLeX`, its URL will be `https://github.com/andisec/NucLeX`.

```bash
cd NucLeX_v0.5.3

./scripts/prepublish_check.sh
git init
git branch -M main
git status --short

# Stage the reviewed repository contents. Inspect the staged diff before commit.
git add -A
git diff --cached --check
git diff --cached --stat
git diff --cached

git commit -m "Release NucLeX v0.5.3"
git remote add origin https://github.com/andisec/NucLeX.git
git push -u origin main
```

If the repository already exists locally, do not repeat `git init` or `git remote add`; inspect `git remote -v` first. Adjust the remote URL if you choose a different repository name.

For a tagged release:

```bash
git tag -a v0.5.3 -m "NucLeX v0.5.3 - Sidebar UI and GitHub-ready docs"
git push origin v0.5.3
```

The GitHub Actions workflow in `.github/workflows/tests.yml` runs compilation, unit tests, shell syntax checks, the pre-publication check, and a GUI smoke test under Xvfb on pushes and pull requests. Dependabot checks the GitHub Actions dependencies weekly.

## Tests

```bash
python3 -m py_compile nuclex.py nuclex_analytics.py nuclex_ultimate.py scripts/smoke_gui.py
python3 -m unittest discover -s tests -v
xvfb-run -a python3 scripts/smoke_gui.py
```

## Project structure

```text
NucLeX/
├── .github/
│   ├── CODEOWNERS
│   ├── dependabot.yml
│   ├── ISSUE_TEMPLATE/
│   ├── PULL_REQUEST_TEMPLATE.md
│   ├── release.yml
│   └── workflows/tests.yml
├── assets/
│   ├── README.md
│   └── donate_qris.png
├── docs/
│   ├── GITHUB_DEPLOYMENT.md
│   ├── PRIVACY.md
│   ├── RELEASE_CHECKLIST.md
│   ├── USER_GUIDE.md
│   ├── nuclei-help-reference.txt
│   └── screenshots/
├── scripts/
│   ├── check_release_metadata.py
│   ├── prepublish_check.py
│   ├── prepublish_check.sh
│   └── smoke_gui.py
├── tests/
├── nuclex.py
├── nuclex_analytics.py
├── nuclex_ultimate.py
├── nuclex.svg
├── install.sh
├── run.sh
├── uninstall.sh
├── README.md
├── LICENSE
├── THIRD_PARTY_NOTICES.md
├── DEPENDENCIES.md
├── SECURITY.md
├── SUPPORT.md
├── CODE_OF_CONDUCT.md
├── CONTRIBUTING.md
├── CITATION.cff
├── CHANGELOG.md
├── .editorconfig
├── .gitattributes
└── .gitignore
```

## Support and privacy

See [SUPPORT.md](SUPPORT.md) for troubleshooting and [docs/PRIVACY.md](docs/PRIVACY.md) for a summary of local data and optional network integrations.

## Uninstall

```bash
chmod +x uninstall.sh
./uninstall.sh
```

The uninstaller removes the installed application, desktop launcher, and icon. User configuration, portfolio database, history, profiles, and reports are intentionally retained.

## Project identity

NucLeX is an independent desktop interface for the Nuclei CLI and is not an official ProjectDiscovery product. Nuclei and its templates are installed and maintained separately according to their own project documentation. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for upstream references and asset exclusions.
