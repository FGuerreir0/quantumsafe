# Security policy

## Supported versions

| Version | Security fixes |
|---|---|
| Latest 1.x | Yes |
| Older versions | No |

## Reporting a vulnerability

Please report it privately. Do not open a public issue or pull request.

1. Open the [repository on GitHub](https://github.com/FGuerreir0/quantumsafe).
2. Go to the **Security** tab.
3. Click **Report a vulnerability**.

Include the quantumsafe version, how you run it (CLI, Claude Code hook, MCP server, GitHub
Action or library), the steps to reproduce it, and what an attacker could do with it.

## In scope

Vulnerabilities in quantumsafe itself: the CLI, the library, the Claude Code hook, the MCP
server and the GitHub Action. For example:

- reading or writing files outside what you asked it to (path traversal);
- running code because of a crafted `quantumsafe.json`, baseline, file name or scanned file;
- command injection in the GitHub Action's shell script;
- a small crafted file that makes a scan hang.

## Not a vulnerability

A missed detection or a false positive is a normal bug. Open a
[public issue](https://github.com/FGuerreir0/quantumsafe/issues/new/choose) for it.

The same goes for weak cryptography that quantumsafe finds in your own or someone else's
code. Report that to the owners of that code.
