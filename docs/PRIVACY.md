# Privacy and Local Data

NucLeX is a desktop front end for a separately installed Nuclei CLI. The
application maintains local configuration, scan history, portfolio data, and
reports on the user's machine. See the data-location table in `README.md`.

## Data handled by NucLeX

Depending on features used, local data may include target names, scope entries,
asset metadata, finding details, scan history, command output, report files,
scan profiles, and references to credential files. Treat the local SQLite
database and reports as potentially sensitive.

## Network activity

NucLeX launches the local Nuclei binary. Nuclei may connect to selected targets,
DNS resolvers, Interactsh services, Uncover providers, or ProjectDiscovery Cloud
when the corresponding features are enabled. The destination and data sent
depend on the selected template, flags, target, and provider configuration.
Review the command preview and the relevant upstream documentation before
using remote integrations.

## Credentials

Do not commit tokens, cookies, authorization headers, secrets files, private
keys, certificates, or proxy credentials. NucLeX attempts to redact sensitive
values from command previews and logs, but users should still review exported
files before sharing them.

## Donation QR image

The bundled donation QR image is publicly visible when the repository is
public. It is used by the in-app donation dialog. See `THIRD_PARTY_NOTICES.md`.

## User responsibility

Back up important local data. Share only sanitized logs and reports. Do not
upload third-party target details or client data without permission.
