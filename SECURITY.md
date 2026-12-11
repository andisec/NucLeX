# Security Policy

## Supported versions

Security fixes are currently intended for the latest published NucLeX release. Older releases may not receive fixes.

## Reporting a vulnerability

Please do not publish exploit details, credentials, private scan reports, or target information in a public issue.

Until GitHub Private Vulnerability Reporting is enabled for this repository, contact the repository maintainer privately through the contact options listed on the maintainer's GitHub profile: <https://github.com/andisec>. Do not publish vulnerability details in a public issue. Include:

- NucLeX version and operating system;
- a concise description and impact;
- safe, minimal reproduction steps using a local test fixture;
- relevant sanitized logs (never include API keys, tokens, cookies, secrets files, private keys, or third-party target data).

Allow reasonable time for investigation and a fix before public disclosure. Do not test vulnerabilities against systems you do not own or have explicit authorization to assess.

## Repository safeguards

The repository includes a pre-publication hygiene check, issue forms, and a CI workflow. These checks are not a guarantee that all secrets or vulnerabilities will be detected. Review staged changes manually and enable GitHub secret scanning and push protection where available.

## Handling scan data

NucLeX stores scan reports, history, credentials paths, and portfolio metadata on the local machine. Treat generated reports and the local SQLite database as sensitive. Never attach real scan output, database backups, target lists, HAR files, or secrets to public issues or commits.
