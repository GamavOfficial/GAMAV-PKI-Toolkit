# Feature matrix — release 1.0.0

| Area | Feature | Release status | Boundary |
|---|---|---|---|
| Key management | RSA 2048/3072/4096 generation | Implemented | RSA only; browser memory session |
| Key management | Encrypted PEM export | Implemented | User must protect exported file/password |
| CA | Self-signed Root CA | Implemented | Private test CA only |
| CA | Intermediate CA issue | Implemented | Issuer private key required |
| CA | Signer / end-entity issue | Implemented | RSA signer certificate |
| Enrollment | PKCS#10 CSR generation | Implemented | RSA CSR |
| Enrollment | CSR signature validation and issue | Implemented | Basic profile controls |
| X.509 | PEM import and details | Implemented | PEM certificates |
| PKCS#12 | P12/PFX package/extract | Implemented | RSA key bags; AES-256 / 3DES modes |
| Chain | PKIjs certificate path validation | Implemented | Core X.509 path checks; custom policy and some name-constraint handling still need review |
| Trust | Local trusted Root list | Implemented | Local browser profile only |
| Revocation | Local test revocation register | Implemented | Browser-local demonstration only |
| OCSP | OCSP request generation with nonce | Implemented | Request file is created; no responder is contacted |
| OCSP | Basic OCSP response parse and path-engine evidence input | Implemented | Requires authentic response from issuer/responder; no automatic freshness policy |
| CRL | CA-signed test CRL generation | Implemented | RSA CA private key and directly issued certificates; no distribution publication |
| CRL | CRL import and path-engine evidence input | Implemented | Supplied evidence is evaluated by PKIjs path engine |
| CRL | Automatic CRL distribution fetch/publication | Not connected | Requires CA distribution endpoint / policy |
| Timestamp | RFC 3161 request generation (.tsq) | Implemented | SHA-256 file hash + nonce; request only, no TSA contact |
| Timestamp | TSA response signature/trust validation and PAdES-LT/LTA embedding | Not connected | Needs an authorized TSA endpoint and token validation workflow |
| PDF | CMS detached PDF signature | Implemented through local service | No TSA or revocation evidence embedding |
| PDF | PAdES-B-T / LT / LTA | Not implemented | Requires RFC 3161 timestamp and/or revocation evidence workflow |
| PDF | Detached CMS signature verification (ByteRange + Contents) | Implemented | Common detached signatures; not a full PDF parser |
| PDF | Certificate path trust against local roots | Implemented | PKIjs path validation; no online revocation evidence |
| PDF | Full forensic / DocMDP verification | Not implemented | Requires PDF structure and permission analysis |
| Hardware | USB DSC / PKCS#11 | Not connected | Requires vendor middleware / native bridge |
| Hardware | HSM / CSC remote signing | Not connected | Requires provider integration and authorization |
| Audit | Local audit / JSON export | Implemented | Not tamper-proof or centrally managed |
| Operations | Production CA / RA | Not implemented | Requires governance, identity proofing and secure operations |
