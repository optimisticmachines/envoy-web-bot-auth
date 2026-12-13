# ML-DSA-44 verification vector

This local fixture signs the minimum covered components for the direct JWK Set profile.
The key uses a public test seed of 32 bytes each equal to 0x03. RustCrypto ml-dsa
0.1.3 signed the following UTF-8 bytes with LF separators and no final newline.

```text
"@authority": example.com
"signature-agent";key="sig": "https://signature-agent.test/.well-known/http-message-signatures-directory"
"@signature-params": ("@authority" "signature-agent";key="sig");created=1735689600;keyid="WgrJwmEEBt10jxJoaK-kys5EEuKYY1LJpdci01GQZTg";alg="ml-dsa-44";expires=4889289600;nonce="vector";tag="web-bot-auth"
```

The .pub file contains the unpadded base64url public key. The long lifetime is for cryptographic tests only. Production freshness checks still apply.
