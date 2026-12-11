# Support

Thanks for using NucLeX.

## Before asking for help

1. Read `README.md` for requirements and installation.
2. Follow `docs/USER_GUIDE.md` for the relevant screen and workflow.
3. Run `nuclei -version` and `nuclei -tv` to record the local engine/template versions.
4. Run the NucLeX tests if you are working from a source checkout:

   ```bash
   python3 -m unittest discover -s tests -v
   ```

5. Reproduce the issue with a local lab target when possible.

## Bug reports and feature requests

Use the GitHub issue forms in the repository. Include the NucLeX version,
operating system, Python version, Nuclei version, a concise description, and
sanitized reproduction steps.

Do not attach real target lists, customer/client data, scan reports, SQLite
databases, secrets, cookies, bearer tokens, private keys, certificates, or
unredacted debug logs to a public issue.

## Security issues

Do not report security vulnerabilities in a public issue. Follow
[`SECURITY.md`](SECURITY.md) and contact the maintainer privately through the
contact options available on the GitHub profile:
<https://github.com/andisec>.

## Project support boundaries

NucLeX is an independent desktop interface for the Nuclei CLI. For problems
specific to Nuclei engine behavior, template content, or provider APIs, also
consult the relevant upstream project documentation. See
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
