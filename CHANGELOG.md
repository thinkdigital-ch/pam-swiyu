# Changelog

## 0.4.0

**Every account enrolled with 0.3 must be enrolled again.** After the upgrade, a 0.3 binding value (`swiyu1.…`) is refused. The login is denied and the log says "the account binding is from pam-swiyu 0.3: enroll the account again". Run `swiyu-enroll --write <user>` for each account, or store the new value in your directory.

### Changed

- The account binding covers exactly the claims the query file requests, instead of a fixed given name, family name and birth date. You can bind, for example, a document number or a nested field such as `["address", "locality"]`.
- New binding format `swiyu2.<key id>.<hash>`. The hash is HMAC-SHA256 over `pam-swiyu binding v2`, the username and the sorted `[path, value]` pairs of the requested claims. See [Account binding](README.md#account-binding).
- The order of the claims in the query does not matter. Text claims are normalized as names were. Numbers are bound exactly, and true/false values as presented.
- The credential in the verifier's answer must have the id the query requests.
- The birth date is no longer checked to be a valid calendar date. The issuer signs it.

### Configuration

- The query file must request exactly one credential with an `id`, without `credential_sets` or `claim_sets`, and at least one claim. Each claim path is a list of field names, with no index or wildcard, and no path may appear twice. Any other query denies every login with a configuration error that names the rule. The shipped `query.example.json` is valid.
- **Changing the requested claims** changes every hash. Each account must then be enrolled again; until then its login is denied as a mismatch.

### Logging

- A new error-level denial for a 0.3 binding value.
- Unusable claims (missing, empty, a list or an object) are reported with the claim path, such as `claim address.locality is missing`. Claim values are never logged.
