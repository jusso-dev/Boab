## Code signing policy

Free code signing provided by SignPath.io, certificate by SignPath Foundation.

**Status: this section applies only once the SignPath Foundation application is approved.** Until then, no
Boab file is signed with the SignPath Foundation certificate. Check the release notes and run
`gh attestation verify` to see whether a given file is signed.

- What is signed: Boab's own Windows executables (the Rust `boab.exe` and the .NET single-file
  `boab.exe`), built from this repository in GitHub Actions.
- Team roles: committers, reviewers and approvers are Justin Middler
  ([@jusso-dev](https://github.com/jusso-dev)), the only maintainer. Some commits are co-authored with
  AI coding assistants, and Justin reviews and merges every change. Every signing request is approved
  manually. All team members use multi-factor authentication on GitHub and SignPath.
- Privacy policy: this program will not transfer any information to other networked systems unless
  specifically requested by the user or the person installing or operating it. See
  [PRIVACY.md](https://github.com/jusso-dev/Boab/blob/main/PRIVACY.md).
