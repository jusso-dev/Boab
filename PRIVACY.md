# Privacy policy

Boab is an open source, air-gapped-by-default command-line tool. This page says what data it
handles and where it can go.

This program will not transfer any information to other networked systems unless specifically
requested by the user or the person installing or operating it.

- Boab has no telemetry, analytics, crash reporting or update check. The Boab project runs no
  service that receives data from Boab.
- Scans read files and certificate stores on the machine, and results stay in the local `.boab/`
  workspace and in the reports you write.
- The only network connections Boab makes are the ones you ask for: TLS handshakes against the
  endpoints you pass to `boab scan tls`, and, only if you configure a URL, `boab push` of a CBOM
  to that URL. The operator who chooses the destination controls and is responsible for that data.
- The PowerShell module and the .NET single-file edition behave the same way.

Downloads are served by GitHub, and GitHub's privacy statement applies to them. Report a privacy
or security problem privately, as described in [SECURITY.md](SECURITY.md).
