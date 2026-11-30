# TEST-ONLY certificates

These files exist only for the integration tests in `tests/`. They secure the stand-in verifier
that the tests run on `127.0.0.1`. They are not secret, and nothing outside `tests/` may trust them.
`tests/test_only_guard.rs` fails if the shipped configuration references them.

- `ca.pem`: test CA that signed `server.pem` (the trust anchor the tests configure)
- `server.p12`: key and certificate for `localhost` / `127.0.0.1`, password `test-only`
- `rogue-ca.pem`, `rogue-server.p12`: an unrelated CA and its server, for the untrusted-certificate test
- `server.pem`, `server.key`, `rogue-server.pem`, `rogue-server.key`: the same material in PEM form

The CA keys were deleted after signing. Regenerate everything with `./make.sh`.
