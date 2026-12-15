# Test PKI

Test-only certificates and private keys for `idmefv2client_test.py`. Never use them outside tests: the private keys are public.

`make_test_pki.sh` regenerates every file with `openssl`. `client.encrypted.key` is `client.key` encrypted with the password `test-only`. The `wildcard` certificate names `*.lo.localhost`, the `cnonly` certificate has no subject alternative name, and `other-server` is issued by `other-ca`.
