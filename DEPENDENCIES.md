# Dependencies

## Runtime requirements

- Linux desktop environment (Kali Linux is the primary documented platform).
- Python 3.10 or newer.
- Tkinter (`python3-tk` on Debian/Kali-based systems).
- A separately installed Nuclei CLI binary.
- Nuclei templates installed and managed separately from NucLeX.

## Optional integrations

- Chrome or Chromium for Nuclei headless templates.
- Provider credentials for any Uncover search engine that requires them.
- An Interactsh service and token when using OAST features.

## Python packages

The NucLeX application uses Python's standard library. There are no third-party
Python packages to install for the core application at this release.

The test workflow uses system packages `python3-tk` and `xvfb` for GUI smoke
tests in a headless CI environment. These are development/CI system packages,
not pip dependencies.

## External tools

NucLeX does not bundle Nuclei, Nuclei templates, or any other vulnerability
scanner. Nuclei is the only scanning engine integrated by this project and
must be installed separately. See the official Nuclei installation guide:
<https://docs.projectdiscovery.io/tools/nuclei/install>.
