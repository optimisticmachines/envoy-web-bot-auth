# Verification vectors

## Ed25519

`ed25519.json` reproduces the signed request in
[draft -01 Appendix E.2.1](https://datatracker.ietf.org/doc/html/draft-ietf-webbotauth-httpsig-protocol-01#appendix-E.2.1)
using the published RFC 9421 test key. The harness verifies it offline.

`editor-ed25519.json` uses the [editor’s draft](https://github.com/webbotauth/draft-ietf-webbotauth-httpsig-protocol/blob/main/draft-ietf-webbotauth-httpsig-protocol.md)
retrieved on 2026-12-13. It signs the same full directory URL as the
provisional ML-DSA-44 example, so the cache test can alternate keys.

## ML-DSA-44

`ietf-ml-dsa-44.json` uses the single signature request and public key from
[working group PR #166 at d1244e7](https://github.com/webbotauth/draft-ietf-webbotauth-httpsig-protocol/pull/166).
The key comes from RFC 9881 Appendix C.1.1. The vector is provisional.

The local fixture `ml-dsa-44.json` signs the minimum covered components for the direct JWK Set profile.
The key uses a public test seed of 32 bytes each equal to 0x03. RustCrypto ml-dsa
0.1.3 signed the following UTF-8 bytes with LF separators and no final newline.

```text
"@authority": example.com
"signature-agent";key="sig": "https://signature-agent.test/.well-known/http-message-signatures-directory"
"@signature-params": ("@authority" "signature-agent";key="sig");created=1735689600;keyid="WgrJwmEEBt10jxJoaK-kys5EEuKYY1LJpdci01GQZTg";alg="ml-dsa-44";expires=4889289600;nonce="vector";tag="web-bot-auth"
```

The .pub file contains the unpadded base64url public key. The long lifetime is for cryptographic tests only. Production freshness checks still apply.
