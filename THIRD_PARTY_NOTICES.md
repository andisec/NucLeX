# Third-Party Notices

This file identifies notable third-party components and assets referenced by
NucLeX. It is not a substitute for the license shipped by each upstream
project.

## Nuclei CLI

NucLeX is a desktop interface for the separately installed Nuclei command-line
application. Nuclei is developed by ProjectDiscovery and is **not bundled** in
this repository or installed automatically by NucLeX. Nuclei is distributed
by its upstream project under the MIT License. See:

- <https://github.com/projectdiscovery/nuclei>
- <https://github.com/projectdiscovery/nuclei/blob/dev/LICENSE.md>

Users must install Nuclei separately and comply with the current upstream terms.

## Nuclei templates

Nuclei templates are maintained separately by ProjectDiscovery and the
community. They are **not bundled** as a template collection by NucLeX. The
upstream nuclei-templates repository publishes its own MIT license and notices:

- <https://github.com/projectdiscovery/nuclei-templates>
- <https://github.com/projectdiscovery/nuclei-templates/blob/main/LICENSE.md>

A template may contact or test a target in ways that depend on its contents.
Review templates and obtain authorization before running them.

## Nuclei help reference snapshot

`docs/nuclei-help-reference.txt` is a text snapshot of the output from the
Nuclei CLI `-h` command supplied for compatibility-reference purposes. It is
not the Nuclei executable or the template collection. Its options may differ
from later Nuclei releases; consult the installed binary and upstream
documentation for current behavior. Nuclei is an upstream ProjectDiscovery
project; see its license link above.

## QRIS donation image

`assets/donate_qris.png` is a payment QR image supplied by the project
maintainer for the in-app **DONATE !!!** dialog. It is **not covered by the
NucLeX MIT License**. It is included in this repository only for the donation
feature. The maintainer is responsible for ensuring that the image and payment
information may be publicly displayed and redistributed. Remove or replace
this image if that permission changes.

## GitHub Actions

The CI workflow references the following GitHub-maintained actions. They run
in GitHub-hosted CI and are not bundled into the desktop application:

- `actions/checkout` — <https://github.com/actions/checkout>
- `actions/setup-python` — <https://github.com/actions/setup-python>

Review each upstream repository for its license and current terms.

## Python and Tkinter

NucLeX uses Python's standard library, including Tkinter. Python and the
underlying Tcl/Tk distribution retain their own licenses and notices. They
are provided by the operating system/Python distribution and are not
relicensed by NucLeX.

## NucLeX license scope

The MIT License in `LICENSE` applies to the original NucLeX source code,
tests, application icon, and project documentation authored for this
repository, except for assets explicitly identified above or otherwise
identified as third-party material. The name and trademarks of ProjectDiscovery,
Nuclei, GitHub, and other third parties are not claimed by this project.
