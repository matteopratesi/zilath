# The example of Appendix F of the AltID guide

`vp-token.txt` is the `vp_token` printed in "Technical Integration: AltID", version 1.0.2
(08/06/2026), Appendix F, 10.2, "Authorization Response": a DeviceResponse of 1673 bytes in
base64url. The line breaks of the document are removed, and nothing else is changed.

2232 bytes, SHA-256 `7d1a6dd08081d2796f0b2a845337ffa205bded43d6be215d22939b002ee397c4`.

**It does not verify against the request printed next to it**, in 10.1. The issuer signature, the
digests and the validity are good; the device signature is not one over that request. The two
probably come from different sessions, which this repository has no way to tell. The tests hold
the verifier to exactly that: every check up to the device signature passes, and that one fails.

Validity of the document: 2026-04-07T00:00:00Z to 2026-05-07T00:00:00Z. Its issuer is not the one
of `trust/altid-test-issuer.pem`: the tests take the certificate in the response as the anchor.
Tests that use it fix the clock at 2026-04-20T10:00:00Z.
