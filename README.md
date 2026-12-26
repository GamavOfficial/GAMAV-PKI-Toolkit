# GAMAV PKI Toolkit

A local-first personal PKI lab for creating test RSA keys, self-signed Root CAs, Intermediate CAs, signer certificates, CSRs, PKCS#12/PFX containers, local trust anchors, certificate-path reports and PDF CMS/PAdES-style signatures.

> **Scope:** This is a personal/test PKI toolkit. It is not a licensed Certifying Authority, an Indian Class 3 DSC issuer, an Aadhaar eSign service, an Adobe AATL member, or a global trust provider. Self-generated certificates are trusted only by verifiers where the Root CA is explicitly installed.

## Features in this release

### Implemented in the browser

- RSA 2048 / 3072 / 4096 key generation.
- Encrypted PEM private-key export.
- Self-signed Root CA creation with `CA:TRUE`, `keyCertSign`, `cRLSign` and path length.
- Intermediate CA issuance from an in-session CA key.
- End-entity signer certificate issuance.
- PKCS#10 CSR creation and CSR signature verification before issuance.
- X.509 certificate import, details and SHA-256 fingerprint.
- P12/PFX packaging with signer private key, signer certificate and multiple chain certificates.
- Optional Root CA inclusion in P12/PFX (not recommended for routine signing bundles).
- AES-256 or legacy 3DES PKCS#12 packaging mode.
- P12/PFX extraction, key/certificate match check and PEM export.
- Certificate path validation through PKIjs `CertificateChainValidationEngine`, with the selected Root CA evaluated separately against the local trust store.
- CA-signed X.509 CRL generation (RSA CA key, direct-issuer checks, reason codes and bounded validity) for test PKI use.
- OCSP request generation with a nonce, plus CRL / Basic OCSP response parsing and optional evidence input to PKIjs chain validation. No responder is contacted automatically.
- RFC 3161 timestamp request generation (`.tsq`) for a local file hash. The source file is not put into the request; an authorized TSA must issue the signed response.
- Browser-side verification of common PDF detached CMS signatures using PDF `/ByteRange` and embedded `/Contents`, including a separate certificate-chain trust result.
- Local Root trust store, local test revocation register, audit log and JSON inventory export.
- PEM to DER Base64 conversion.

### Local PDF signing service

- PDF signing through `@signpdf/signpdf`, `@signpdf/signer-p12`, `pdf-lib` and `@signpdf/placeholder-pdf-lib`.
- Detached CMS signature in a PDF signature dictionary, with `ETSI.CAdES.detached` subfilter.
- PDF and P12/PFX uploads are kept in memory by the local service and are not written to disk.
- Service binds to `127.0.0.1` by default.

### Not implemented / requires a provider or further engineering

- Application-specific RFC 5280 certificate-policy processing, custom critical-extension policy and all name-constraint forms.
- Live OCSP responder network calls, automatic OCSP freshness/nonce policy, CA CRL retrieval and publication. The toolkit creates requests and signed test CRLs and passes imported evidence to the PKIjs path engine; online status is not queried automatically.
- RFC 3161 TSA network integration, timestamp response signature/trust validation and PAdES B-T / B-LT / B-LTA evidence embedding. A timestamp request generator is included, but no TSA response is issued by this toolkit.
- Full forensic PDF parsing, DocMDP/permission analysis and complete PAdES-LT/LTA long-term validation (LTV).
- USB DSC token, PKCS#11, HSM, CSC remote-signing and Android vendor middleware integration.
- ECC key generation and non-RSA PKCS#12 interoperability.
- Production CA issuance workflow, identity proofing, subscriber registration, policy enforcement, secure audit server and key ceremony.

The Revocation screen supports a local test register, CA-signed test CRL generation, OCSP request generation, and parsing of imported CRL / Basic OCSP response evidence. The Chain Validator can pass imported evidence to the PKIjs path engine. It does not contact live responders, automatically fetch distribution points, or implement a complete online revocation policy. The Timestamp screen creates RFC 3161 requests but does not contact a TSA or validate a returned timestamp token. Application-specific certificate policies and unsupported critical name forms still require dedicated review.

## Requirements

- Node.js 20.19+ or 22.12+ recommended (PKIjs / ASN1js v4 compatibility).
- npm.
- A modern browser with Web Crypto support.

## Install and run locally

```bash
npm install
```

Open two terminals in the project folder.

Terminal 1 — local signing service:

```bash
npm run server
```

Terminal 2 — frontend:

```bash
npm run dev
```

Open `http://127.0.0.1:5173`.

The Vite development server proxies `/api` to `http://127.0.0.1:8787`. Keep the local signing service bound to loopback. Do not expose port 8787 to a public network.

## Production frontend build

```bash
npm run build
npm run preview
```

The static frontend output is in `dist/`.

For a single local process that serves both `dist/` and the signing API, run:

```bash
npm run build
npm run server
```

Then open `http://127.0.0.1:8787`.

## GitHub Pages deployment

GitHub Pages can host the **static front-end** from the Vite build. It cannot run the included Node signing service. Therefore:

- CA / CSR / certificate / P12-PFX browser modules can run in the static frontend after building.
- The PDF signing screen requires the local Node service; `/api/pdf/sign` will not work on GitHub Pages by itself.
- For a fully private workflow, run the app and signing service locally instead of sending private files to a hosted backend.

The repository includes `.github/workflows/pages.yml`. Set the repository's Pages source to **GitHub Actions**. The workflow runs `npm install`, builds the frontend and deploys `dist/`. Since the app uses Vite's `base: './'`, it is suitable for a project subpath. The PDF signing endpoint is not deployed by GitHub Pages.

## Termux (Android) local use

This project includes a Node service. On a compatible Android/Termux environment:

```bash
pkg update
pkg install nodejs-lts
```

Copy or clone the project, then:

```bash
npm install
npm run server
```

For a single-process local run after installing dependencies:

```bash
npm run build
npm run server
```

Open `http://127.0.0.1:8787` in the same phone browser. For development, use two Termux sessions as described in the desktop instructions. Some Android environments may have memory, package or runtime compatibility limits. This project is designed for Node.js but has not been device-tested on every Android build.

## Security guidance

1. Never place `.key`, `.p12`, `.pfx`, passwords, token PINs or Root CA private-key backups in a public GitHub repository.
2. Keep a Root CA private key offline and use an Intermediate CA for routine issuance.
3. The web UI keeps imported/generated certificates and private-key objects in the current JavaScript session memory; reloading clears the in-session certificate inventory and keys. Local Root trust entries, audit metadata and local test revocation entries are stored in this browser profile’s LocalStorage.
4. A P12/PFX file contains a private key. Protect it with a strong unique password and keep it out of cloud sync folders.
5. `Include Root CA in P12/PFX` is optional. Including a root certificate does not install it as trusted.
6. Test with disposable keys and PDFs before relying on the tool.
7. The `3DES` option exists only for older importers; use AES-256 unless interoperability testing shows a specific compatibility problem.
8. Browser local processing is not a substitute for auditing the downloaded JavaScript and dependencies. A public site can be changed by its maintainer.

## Build validation

Run:

```bash
npm run check
npm run build
```

The project should also be functionally tested with disposable certificates using OpenSSL and a PDF reader that can inspect detached CMS signatures. This source package has not been certified or security-audited. Syntax checks are provided, but the project still requires `npm install`, a successful Vite build and end-to-end test with disposable certificates and PDFs before operational use.

## Main libraries

- node-forge — RSA, X.509 and PKCS#12 browser operations.
- PKIjs and ASN1js — CMS/PDF detached-signature verification and certificate path validation.
- pdf-lib — PDF loading and signature-placeholder preparation.
- @signpdf packages — detached PDF signature construction.
- Express and Multer — local-only PDF signing endpoint.
- Vite — frontend build and development server.

See `THIRD_PARTY_NOTICES.md` for third-party notices.
