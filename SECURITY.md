# Security policy

## Scope

This service is intended for defensive threat intelligence and incident-response research. All tools are read-only. It does not provide exploit execution, credential harvesting, access to stolen records, extortion support, or unauthorized access to private systems.

## Operational controls

- Keep `CTI_MCP_API_KEYS` and upstream API keys in the hosting provider's secret manager. Never commit real credentials.
- Use HTTPS/TLS at the deployment edge. Do not expose the service over plain public HTTP.
- Use a unique, high-entropy bearer key per client and rotate keys after suspected exposure.
- Restrict inbound network access where possible. Keep the HTTP endpoint private until an approved client connection is ready.
- Do not log Authorization headers, API keys, raw victim datasets, or sensitive incident details.
- Treat ransomware victim claims and actor attribution as unverified third-party reporting.
- Do not retrieve or redistribute stolen files, leaked credentials, negotiation chats, or ransom-note bodies.
- Review upstream source terms, retention requirements, rate limits, and licensing before operational use.
- Do not connect a database or external notification workflow without explicit approval.

## Reporting

Report security issues privately to the repository maintainer. Include a concise description, reproduction steps, impact, and suggested remediation. Do not include live secrets or personal data in an issue.
