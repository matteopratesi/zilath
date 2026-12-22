# A response of the AltID app, as received on 2026-12-18

`response.txt` is an answer of the Danish AltID wallet, in its test environment, to a request for
a Proof of Age: the app "AltID StableTest", build 1.3.0, presented it over OpenID4VP on
2026-12-18. The server that received it wrote down what it had asked and what came back, one
`name=value` per line.

| Line | What it is |
|---|---|
| `clientId`, `nonce`, `responseUri` | of the request; the device signed over them, so none can be changed |
| `state` | of the request, returned as it was |
| `vp_token` | the form parameter as it was posted: JSON, with a DeviceResponse of 1649 bytes in base64url |

2587 bytes, SHA-256 `bf4f2752d6572a78163515f636faefbbc8e176f5e33239b5553e7f65a0346a77`. Not a
byte was changed: a different one breaks a signature. The host in the request was a temporary
tunnel to the server.

What the DeviceResponse holds:

- one element, `age_over_18`, with the value true;
- the salted digests of nine elements, `age_over_18` among them, which do not tell the values of
  the others;
- the device's public key, and its signature;
- the issuer's certificate, the one in `trust/altid-test-issuer.pem`;
- a validity of 30 days, from 2026-12-18T00:00:00Z to 2027-01-17T00:00:00Z.

It is an attestation of a test identity, not of a person. The guide, "Technical Integration:
AltID", version 1.0.2, says two things of these attestations in 2.2.2. Each is for one
presentation, and is deleted after it. And each expires after 30 days or on the holder's
birthday, whichever comes first, with the issuance date always set 30 days before: so the end of
the validity can be a birthday, here the one of the test identity, and nothing in the document
tells whether it is.

Tests that use it fix the clock at 2026-12-18T12:00:00Z: on a live clock they would fail from
2027-01-17. Why it is here: every other response in these tests is built by the same hands, and
mostly with the same library, as the code that verifies it.
