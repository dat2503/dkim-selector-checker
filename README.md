# Free DKIM Selector Checker

A static, dependency-free browser tool for checking one explicit DKIM selector in public DNS. Enter the domain from a message's `d=` tag and selector from its `s=` tag. The tool queries `<selector>._domainkey.<domain>` for TXT, follows a bounded CNAME chain, and explains key, revoked, malformed, missing, and DNS error outcomes.

Live site: https://dat2503.github.io/dkim-selector-checker/

## Run

Serve this directory with any static HTTP server, such as `python -m http.server 8000`, then open the local URL. ES modules require HTTP rather than a `file:` URL. There are no runtime dependencies, API keys, paid services, or setup scripts.

Run `npm test` to check input, TXT, CNAME, and DNS boundaries. The tests use Node's built-in runner and need no install step.

The browser requests DNS JSON from Google Public DNS. Google receives queried names under its own privacy terms. The app itself sends no analytics and stores no input. Results reflect a public recursive resolver and can differ from an authoritative server during propagation or temporary failure.

This checker does **not** verify any email signature, message body hash, sending configuration, or DMARC alignment, and it cannot discover all selectors. It uses basic tag and base64 validation rather than cryptographic public-key verification. ASCII DNS names are required; use Punycode for internationalized domains.

## Sources

- [RFC 6376, sections 3.1, 3.6.1 and 3.6.2](https://datatracker.ietf.org/doc/html/rfc6376)
- [Google Public DNS JSON API](https://developers.google.com/speed/public-dns/docs/doh/json)

Search intent research: existing tools such as [MXToolbox](https://mxtoolbox.com/dkim.aspx) ask for domain plus selector, while users also need help interpreting aliases, revoked keys, and absent records. This tool keeps that workflow explicit and limits its claim to DNS publication.

MIT licensed.
