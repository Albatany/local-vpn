# Security Policy

## Reporting a vulnerability

Please report vulnerabilities **privately** through GitHub:
**Security → Report a vulnerability** on this repository. Do not open a
public issue for security problems.

Include the version (`georotate version`), your OS, steps to reproduce, and
the impact you expect. You should get a first answer within 7 days.

## Supported versions

Only the latest release receives security fixes while the project is in 0.x.

## Threat model (summary)

georotate protects the **network path**: it moves your traffic and DNS into
an encrypted WireGuard tunnel to a Mullvad relay, and its kill switch keeps
traffic from leaving outside that tunnel.

Out of scope:
- malware on your device, phishing, and browser fingerprinting;
- tracking through accounts you sign in to;
- a compromised or malicious VPN provider;
- attackers with administrator/root access on your machine.

## Design decisions that matter for security

- **No custom cryptography or protocol.** All tunneling is done by the
  official WireGuard implementations (WireGuard for Windows, wireguard-tools).
- **Least privilege.** Read-only commands (`status`, `verify`, `nodes`,
  `doctor`) run unprivileged. Commands that change the network validate all
  input first, then require elevation.
- **Secrets.** The WireGuard private key is stored only in a directory
  readable by SYSTEM/Administrators (Windows) or root (Linux, mode 0600). It
  is redacted from all output and dry-runs. georotate never handles your
  Mullvad account number.
- **Imported configs cannot execute code.** `PostUp`/`PreUp`/`PostDown`/
  `PreDown` and other unknown directives are discarded on import.
- **Untrusted input is validated.** Relay data from the API (keys, IPs,
  hostnames, coordinates) is validated before it is written into a config.
  Text from remote services is stripped of control characters before it is
  printed.
- **No shell.** External commands are run with argument lists, never through
  a shell string.

## Installation guidance

Install the binary in a location that only administrators can write to:
`C:\Program Files\georotate\` on Windows, `/usr/local/bin` on Linux. The
auto-rotation watcher runs elevated and re-executes the same binary, so a
user-writable binary path would let a non-admin user gain elevated code
execution.

Verify downloads against `SHA256SUMS` from the release page.
