# Keyhound Secret Scan — GitHub Action

Block hardcoded secrets, weak JWT secrets, private keys and unsafe TLS from ever reaching your
default branch. Same rule engine as the [Keyhound](https://marketplace.visualstudio.com/) VS Code
extension — now on every pull request and push.

- ⚡ **Zero dependencies**, pure Node 20 — runs in seconds.
- 🔎 Detects: AWS / Google / GitHub / Slack / Stripe / npm / OpenAI keys, private-key blocks,
  weak or empty secrets, `process.env.X || "literal"` fallbacks, hardcoded `jwt.sign()` secrets,
  and disabled TLS verification (Node & Python).
- 🧾 Inline PR annotations + a job summary.

## Usage

```yaml
# .github/workflows/keyhound.yml
name: Keyhound
on: [push, pull_request]
jobs:
  secret-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: keyhound/keyhound-action@v1
        with:
          fail-on: error          # error | warning | none
          min-secret-length: "16"
```

## Inputs

| Input | Default | Description |
|-------|---------|-------------|
| `fail-on` | `error` | Minimum severity that fails the build. |
| `min-secret-length` | `16` | Secrets shorter than this are flagged as weak. |
| `paths` | (whole repo) | Reserved for future glob filtering. |

## How it fails

Exits non-zero when a finding at or above `fail-on` is present, so the check blocks the merge.
Set `fail-on: warning` to be strict, or `none` to only annotate.

Free and open. Part of the Keyhound developer-security toolkit.
