# GAMAV PKI TOOLKIT — தமிழ் வழிகாட்டி

இது தனிப்பட்ட PKI Lab / Testing பயன்பாட்டிற்கான Website Source.

## இதில் செயல்படும் அம்சங்கள்

- RSA 2048 / 3072 / 4096 Key Pair உருவாக்குதல்.
- Password பாதுகாப்புடன் Encrypted Private Key Export.
- Root CA உருவாக்குதல்.
- Intermediate CA உருவாக்கி Root மூலம் Sign செய்தல்.
- Signer Certificate உருவாக்கி Intermediate மூலம் Sign செய்தல்.
- CSR உருவாக்குதல் மற்றும் CSR Signature Check.
- X.509 Certificate Import / Details / Fingerprint.
- பல Intermediate Chain Certificate-களுடன் P12/PFX உருவாக்குதல்.
- P12/PFX Extract மற்றும் Key / Certificate Match Check.
- Local Root Trust Store.
- PKIjs Certificate Chain Validation Engine மூலம் X.509 Certificate Path Validation.
- Local Test Revocation Register.
- Issuer CA Private Key மூலம் CA-signed Test CRL உருவாக்குதல் (direct issuer check, reason code, validity period).
- Nonce உடைய OCSP Request உருவாக்குதல்.
- CA வழங்கிய CRL / Basic OCSP Response Import மற்றும் PKIjs Chain Validator-க்கு evidence ஆக வழங்குதல். இது தானாக OCSP server-ஐத் தொடர்புகொள்ளாது.
- RFC 3161 Timestamp Request (`.tsq`) உருவாக்குதல்; PDF/கோப்பின் SHA-256 Hash மட்டும் request-ல் சேர்க்கப்படும். TSA-க்கு request அனுப்புவது தனி படி.
- Audit Log மற்றும் Inventory JSON Export.
- Local Node Service மூலம் PDF CMS Signature உருவாக்குதல்.
- PDF ByteRange + CMS detached signature verification (PKIjs).
- Cryptographic signature validity மற்றும் local Root trust ஆகியவற்றைத் தனித்தனியாகக் காட்டுதல்.

## Install செய்வது

Node.js 20.19+ அல்லது 22.12+ பரிந்துரைக்கப்படுகிறது (PKIjs / ASN1js v4 compatibility).

```bash
npm install
```

இரண்டு Terminal / Termux Session திறக்கவும்.

முதல் Session:

```bash
npm run server
```

இரண்டாவது Session:

```bash
npm run dev
```

Vite Server Localhost-ல் மட்டும் இயங்கும். Browser-ல் இதைத் திறக்கவும்:

```text
http://127.0.0.1:5173
```

## GitHub Pages

GitHub Pages Static Website மட்டும் Host செய்யும். அதனால் CA, CSR, Certificate மற்றும் P12/PFX browser-side Modules வேலை செய்யும். உண்மையான PDF Signing-க்கு Local Node Service தேவை. GitHub Pages மட்டும் வைத்து அந்த API இயங்காது. இந்த Repository-ல் `.github/workflows/pages.yml` workflow உள்ளது; GitHub Settings → Pages-ல் Source-ஐ GitHub Actions என்று அமைக்கவும்.

## Termux

```bash
pkg update
pkg install nodejs-lts
```

Project Folder-ல்:

```bash
npm install
npm run server
```

இரண்டாவது Termux Session-ல்:

```bash
npm run dev -- --host 127.0.0.1
```

Phone ஒரே Local Service-ல் இயக்க:

```bash
npm run build
npm run server
```

Phone Browser-ல் `http://127.0.0.1:8787` திறக்கவும். எல்லா Android / Termux Version-களிலும் சோதிக்கப்பட்டதாகக் கருத வேண்டாம்.

## இன்னும் சேர்க்கப்படாத Advanced Features

- எல்லா Application-specific RFC 5280 Certificate Policy மற்றும் Name Constraint வடிவங்களும்.
- Live OCSP Responder-ஐத் தொடர்புகொண்டு status பெறுதல் / automatic nonce freshness policy.
- Live TSA Endpoint, RFC 3161 Timestamp Response Signature / Trust Validation மற்றும் PAdES B-T / B-LT / B-LTA Evidence Embedding. Timestamp Request Generator மட்டும் உள்ளது.
- CRL Distribution Point-ல் இருந்து தானாக CRL Fetch / Publish செய்தல்.
- RFC 3161 Timestamp.
- PAdES B-T / B-LT / B-LTA மற்றும் முழுமையான LTV.
- முழுமையான PDF Forensic Parser, DocMDP Permission Analysis மற்றும் PAdES-LT/LTA.
- USB DSC Token / PKCS#11 / HSM / CSC integration.
- ECC Key Generation.
- Production CA Policy, Identity Proofing மற்றும் Secure Key Ceremony.

Revocation Screen-ல் Local Test Register, CA-signed Test CRL உருவாக்குதல், Nonce உடைய OCSP Request உருவாக்குதல், மற்றும் இறக்குமதி செய்யப்பட்ட CRL / Basic OCSP Response-ஐ parse செய்து Chain Validator-க்கு வழங்குதல் ஆகியவை உள்ளன. இது நேரடியாக OCSP Responder-ஐ தொடர்புகொண்டு status பெறாது; CRL-ஐ தானாக fetch/publish செய்யாது. RFC 3161 Timestamp Request உருவாக்கலாம்; ஆனால் TSA response பெறுதல் / token verify செய்தல் இன்னும் இணைக்கப்படவில்லை. PDF Verifier பொதுவான detached CMS signatures-க்கு ByteRange/CMS சரிபார்ப்பைச் செய்கிறது; இது முழுமையான PDF parser அல்லது LTV validator அல்ல. Chain Validator PKIjs Path Validation Engine பயன்படுத்துகிறது. Application-specific Certificate Policy மற்றும் சில Name Constraint வடிவங்கள் இன்னும் தனியாக review செய்யப்பட வேண்டும்.

## PDF Signature Verification

1. PDF Sign & Verify திரையில் signed PDF தேர்வு செய்யவும்.
2. Local Trust Store-ல் முன்கூட்டியே சேர்த்த Root CA-களைத் தேர்வு செய்யவும்.
3. Verify PDF Signature அழுத்தவும்.
4. CMS Signature Valid மற்றும் Trust Unknown ஆகியவை வேறு முடிவுகள் என்பதை கவனிக்கவும்.
5. பிறகு Adobe அல்லது மற்றொரு independent PDF reader-ல் Signature Properties / Certification Path சரிபார்க்கவும்.

## Browser Storage

Certificate inventory மற்றும் Private Key objects தற்போதைய Browser Session memory-ல் மட்டுமே இருக்கும்; Page Reload செய்தால் அவை அழியும். Trust Store, Audit metadata மற்றும் Local Test Revocation entries மட்டும் அந்த Browser Profile LocalStorage-ல் சேமிக்கப்படும்.

## பாதுகாப்பு

- `.key`, `.p12`, `.pfx`, Password, Token PIN ஆகியவற்றை GitHub-ல் Upload செய்யாதீர்கள்.
- Root CA Private Key-ஐ Offline-ல் பாதுகாக்கவும்.
- P12/PFX-க்குள் Private Key இருக்கும். Strong Password பயன்படுத்தவும்.
- Root Certificate-ஐ P12-ல் சேர்த்தால் மட்டும் அது Trusted ஆகிவிடாது.
- முதலில் Disposable Test Certificates மட்டும் பயன்படுத்தவும்.
- Production பயன்பாட்டிற்கு முன் OpenSSL மற்றும் PDF Reader மூலம் தனியாகச் சோதிக்கவும்.
