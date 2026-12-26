# Build and verification status

This source package has been syntax-checked with Node's parser for the application modules and local server.

- `node --check src/main.js` — passed
- `node --check src/pki.js` — passed
- `node --check src/pdf-verify.js` — passed
- `node --check src/revocation.js` — passed
- `node --check server/index.mjs` — passed

A full dependency installation was attempted but timed out before `node_modules` was created. Therefore the Vite production build could not be run in this environment. Run `npm install`, `npm run check`, and `npm run build` on the target machine before use. End-to-end cryptographic testing with disposable Root / Intermediate / Signer certificates, signed CRLs, OCSP response samples and PDFs is still required.

This is a personal test PKI toolkit, not a licensed CA, official Indian DSC issuer, or production trust service. It is not security-audited.
