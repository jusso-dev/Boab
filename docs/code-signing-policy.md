# Code signing policy

Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org).

!!! note "Pending approval"
    This policy applies only once the SignPath Foundation application for Boab is approved. Until then,
    no Boab file is signed with the SignPath Foundation certificate. This page is updated when the first
    signed release is published.

## What is signed

Boab's own Windows executables: the Rust `boab.exe` and the .NET single-file `boab.exe` (x64 and ARM64),
built from [the repository](https://github.com/jusso-dev/Boab) in GitHub Actions on GitHub-hosted runners.
Archives for Linux and macOS and the PowerShell module are not signed by SignPath. Every release file
also has a [build provenance attestation](https://docs.github.com/actions/security-for-github-actions/using-artifact-attestations/using-artifact-attestations-to-establish-provenance-for-builds)
that you can check with `gh attestation verify <file> --repo jusso-dev/Boab`.

## Team roles

| Role | Who |
|---|---|
| Committers and reviewers | [Justin Middler](https://github.com/jusso-dev) |
| Approvers | [Justin Middler](https://github.com/jusso-dev) |

Boab has one maintainer. Some commits are co-authored with AI coding assistants, credited in
`Co-authored-by` trailers, and Dependabot opens pull requests too. None of them holds a signing role, and
Justin Middler reviews and merges every change. Every signing request is approved manually. All team
members use multi-factor authentication on GitHub and SignPath.

## Privacy policy

This program will not transfer any information to other networked systems unless specifically requested
by the user or the person installing or operating it. See the full [privacy policy](https://github.com/jusso-dev/Boab/blob/main/PRIVACY.md).

## System changes

Boab does not change system configuration, install services or write outside its `.boab/` workspace and the
report paths you give it. It has no installer: delete the executable to remove it.
