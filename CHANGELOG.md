# Changelog

## v0.5.3 — GitHub publication package

- Added MIT license for original NucLeX source code and documentation, with third-party exclusions documented separately.
- Added third-party notices for Nuclei, nuclei-templates, GitHub Actions, Python/Tk, and the maintainer-provided QRIS asset.
- Added Code of Conduct, Support, Dependencies, Privacy, deployment, release checklist, and citation metadata.
- Added GitHub issue forms, pull request template, CODEOWNERS, and Dependabot configuration.
- Added a pre-publication file/secret hygiene check and expanded CI checks.
- No changes to the NucLeX scanning engine integration or application feature set.

## v0.5.3 — Sidebar UI & GitHub-ready project

- Replaced the crowded main tab strip with a grouped, scrollable left sidebar.
- Organized the 16 main pages into Overview, Governance, Scanning, Analysis & Reports, and Monitoring.
- Replaced the nested Advanced Modules tab strip with a compact secondary sidebar.
- Added page titles and contextual descriptions to improve navigation orientation.
- Preserved the centered DONATE !!! button and locally bundled QRIS modal.
- Added an Indonesian click-by-click guide for every main page and all six Advanced Modules.
- Added `.gitignore` entries for local databases, scan reports, target files, secrets, private keys, certificates, logs, virtual environments, and caches.
- Added SECURITY.md, CONTRIBUTING.md, GitHub Actions CI, and a GUI sidebar smoke test.
- Updated installer to install only runtime files, excluding repository metadata, tests, bytecode caches, and development documents.
- Kept the existing Nuclei-only engine, command builder, portfolio database, scan modules, and persistent user data.

## v0.5.2 — Centered QRIS Donate Button

- Added the centered `DONATE !!!` button in the application header.
- Added a local QRIS donation poster dialog.

## v0.5.1 — Minimal Header Patch

- Removed the tagline and engine/template version block from the top header.
- Kept diagnostic information available outside the header.

## v0.5.0 — Ultimate Nuclei Automation

- Added SQLite portfolio database, findings triage, audit events, asset inventory, authorized scope allowlist, scan plans, trend analytics, executive HTML report, and database backup/restore.

## v0.4.0 — Professional Dashboard

- Added dashboard KPIs, finding analyzer, report exports, compare scans, and live scan monitor.

## v0.3.0 — Advanced Modules

- Added Workflow Studio, DAST/Fuzzing, Headless Browser, Interactsh/OAST, Authentication, and Module Diagnostics.

## v0.2.0 — Advanced Scanner

- Added advanced target modes, template filters, dynamic local flag catalog, template manager, Uncover interface, profiles, and history.

## v0.1.0 — Initial Desktop Foundation

- Added initial Tkinter GUI, scan profiles, command preview, process runner, live console, and report storage.
