# Security And Redaction

Do not commit:

- Apps Script deployment IDs or full `/exec` URLs.
- Worker auth values.
- Tunnel keys.
- VLESS/VMess/Trojan UUIDs.
- Live relay, panel, or tunnel domains.
- Apple Developer team IDs, provisioning profiles, App Store Connect data, or TestFlight archives.
- Generated files under `Provisioning/generated/`.
- Cloudflare Wrangler account cache.
- Raw CDN/SNI/IP scanner output.

Use placeholders in code and docs. Put real values in local environment variables, local generated files, Xcode scheme environment values, or a secrets manager.

Before pushing, run:

```bash
rg -n "script\\.google\\.com|macros/s/|AKfy|ghp_|github_pat_|AIza|ya29\\.|[0-9a-fA-F]{32,}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|<private-domain>" .
```

Expected matches should be placeholders, documentation warnings, or code that parses user-supplied values.
