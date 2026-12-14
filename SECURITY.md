# Security and privacy

CloudCode requires a trusted local account, a trusted SSH host and a trusted remote administrator. The portable bridge does not enforce a network route, contain a compromised host, or provide a full OS sandbox.

- The working tree stays on the client. Granted contents, relative paths, tool results, images and history can travel through the remote host and to the chosen service. Secret detection is a best-effort filter. Keep credentials and private files outside any grant.
- Only run builds, tests, external MCP servers or native tools for projects you trust. They can execute code with your local privileges. Review generated changes before running them.
- The local encrypted store and its private key are both under the user's application data. This protects neither a compromised account nor a backup containing both files. Use disk encryption and protect backups.
- SSH host verification is mandatory. The portable history scope uses the canonical connection name and project directory. Host aliases create distinct histories. A reused name is not a cryptographic machine identity.
- A session stops when synchronization fails. Only acknowledged history is recoverable. Normal shutdown drains child processes on Linux. A killed supervisor, kernel failure or power loss can prevent cleanup. For stronger isolation use dedicated service cgroups, a private runtime and external supervision.
- The managed layer is deployment source. It does not include working credentials, browser data, re-usable site pins, host inventories or keyrings. Do not point its sample scripts at production.
- Keep pairing links, QR codes, private keys, OAuth URLs, browser profiles, session transcripts, diagnostic dumps and generated configuration outside Git. Never attach them to public issues.

## Reporting

Use the repository's private vulnerability reporting option when enabled. Otherwise open an issue requesting a private contact channel without exploit details, project data or identifiers. Include only the affected version and component. If a credential has been exposed, revoke it at its issuer before sharing any further details.
