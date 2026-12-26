# Test checklist

Use only disposable test certificates and non-confidential sample PDFs.

## 1. Browser workflow

1. Create a Root CA with pathLenConstraint 1.
2. Explicitly download its public certificate and encrypted private-key backup.
3. Create one Intermediate CA signed by the Root.
4. Create one Signer Certificate signed by that Intermediate.
5. Import the Root certificate into the Local Trust Store separately.
6. Open Chain Validator, choose the signer, intermediate, root and trusted root.
7. Confirm the local path check result. Do not use this as the sole production validation.

## 2. P12/PFX

1. Select the Signer private key and matching Signer certificate.
2. Add the Intermediate CA certificate to Chain Certificates.
3. Leave Include Root CA off for a normal signing bundle.
4. Set a strong password and choose AES-256.
5. Create the P12 and inspect it again in the Extract / Inspect panel.
6. Verify the private key matches the signer certificate.

## 3. OpenSSL external verification

```bash
bash scripts/verify-chain.sh ROOT.crt INTERMEDIATE.crt SIGNER.crt
```

Expected OpenSSL outcome for a correctly issued chain:

```text
SIGNER.crt: OK
```

## 4. PDF signing

1. Build and start the local signing service.
2. Check `/api/health` from the local app.
3. Sign a disposable PDF with the generated P12.
4. Open the result in a separate PDF reader.
5. Inspect Signature Properties, Certificate Details and Certification Path.
6. In GAMAV PDF Sign & Verify, select the signed PDF and the local Root CA in the Trust Store; run Verify PDF Signature.
7. Confirm CMS signature integrity is reported separately from Root trust.
8. Repeat without selecting a Root CA; expect a valid signature with trust not established (when the CMS integrity check passes).
9. Open the result in an independent PDF reader and inspect Signature Properties / Certification Path.
10. Test a modified copy and confirm the cryptographic signature no longer verifies.

The application does not mark a PDF Verified merely because a certificate chain is present.

## 5. Revocation evidence (test PKI only)

1. Select an issuing CA and certificates directly issued by that CA in Revocation & OCSP / CRL.
2. Create and download the CA-signed test CRL (DER and PEM).
3. Use the correct direct issuer to create a nonce-bearing OCSP request. The request is exported; no responder is contacted.
4. Import authentic CRL / Basic OCSP response evidence in the Revocation screen to check parsing.
5. Supply the evidence files in Chain Validator. Confirm the PKIjs path-engine result; do not treat successful parsing alone as successful revocation validation.
6. Test with both a valid certificate and a revoked certificate. Preserve a validation report.

Do not publish a test CRL as an official CA CRL. CRL distribution, OCSP responder operation, and status freshness policies require issuer/provider configuration.

## 6. Timestamp request (TSA test)

1. Select a disposable PDF or sample file in Revocation & OCSP / CRL.
2. Create the RFC 3161 request. The `.tsq` contains the SHA-256 message imprint and nonce, not the source file.
3. Keep the JSON metadata file together with the request for later request/response correlation.
4. Submit only to an authorized TSA using an approved client.
5. Do not claim a trusted timestamp until the TSA response token signature, policy, nonce and certificate path are independently validated.
