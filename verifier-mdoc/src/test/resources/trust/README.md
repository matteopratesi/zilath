# Test trust list material

`altid-test-issuer.pem` is the certificate listed in Table 13, "Trust list certificates for
AltID attestations", of the AltID guide "Technical Integration: AltID", version 1.0.2
(08/06/2026), Appendix G, 11.2 and 11.3.2, row "Test and development".

- Subject and issuer: `CN=DKTB Credential Issuer, O=Digitaliseringsstyrelsen, OU=KEA, C=DK, L=København`
  (self-signed).
- Validity: 8 June 2026 13:27:49 GMT to 8 June 2029 13:37:49 GMT.
- Key: EC P-256.

It is copied from the guide unchanged and is used only by the tests. It is the certificate of a
test environment: Zilath ships no trust list and no default one, and this file is not part of any
published artifact.
