import forge from 'node-forge';

const O = forge.pki.oids;
const KEY_SIZES = [2048, 3072, 4096];

export function generateRsaKeyPair(bits = 2048) {
  if (!KEY_SIZES.includes(Number(bits))) throw new Error('Choose RSA 2048, 3072 or 4096 bits.');
  return new Promise((resolve, reject) => {
    forge.pki.rsa.generateKeyPair({ bits: Number(bits), e: 0x10001, workers: -1 }, (err, pair) => {
      if (err) reject(err); else resolve(pair);
    });
  });
}

export function privateKeyToPem(key, password = '') {
  if (!key) throw new Error('Private key is missing.');
  return password
    ? forge.pki.encryptRsaPrivateKey(key, password, { algorithm: 'aes256' })
    : forge.pki.privateKeyToPem(key);
}

export function parsePrivateKey(pem, password = '') {
  const text = String(pem || '').trim();
  if (!text) throw new Error('Private key PEM is empty.');
  let key;
  try { key = forge.pki.privateKeyFromPem(text); } catch (firstError) {
    try { key = forge.pki.decryptRsaPrivateKey(text, password || ''); } catch { key = null; }
  }
  if (!key) throw new Error('Could not read this RSA private key. Check PEM format and private-key password.');
  return key;
}

export function parseCertificate(pem) {
  const text = String(pem || '').trim();
  if (!text) throw new Error('Certificate PEM is empty.');
  try { return forge.pki.certificateFromPem(text); }
  catch (err) { throw new Error(`Could not parse X.509 certificate: ${err.message}`); }
}

export function certificateToPem(cert) { return forge.pki.certificateToPem(cert); }
export function publicKeyToPem(key) { return forge.pki.publicKeyToPem(key); }

function randomSerial() {
  let value = forge.util.bytesToHex(forge.random.getBytesSync(16)).replace(/^0+/, '');
  if (!value) value = '01';
  if (parseInt(value[0], 16) >= 8) value = `0${value}`;
  return value;
}

export function makeSubject({ cn, organization = 'GAMAV TEST LAB', unit = '', country = 'IN', state = '', locality = '', email = '' }) {
  const attrs = [];
  if (cn) attrs.push({ name: 'commonName', value: cn });
  if (organization) attrs.push({ name: 'organizationName', value: organization });
  if (unit) attrs.push({ name: 'organizationalUnitName', value: unit });
  if (locality) attrs.push({ name: 'localityName', value: locality });
  if (state) attrs.push({ name: 'stateOrProvinceName', value: state });
  if (country) attrs.push({ name: 'countryName', value: country });
  if (email) attrs.push({ name: 'emailAddress', value: email });
  return attrs;
}

function extension(cert, name) { return (cert.extensions || []).find((e) => e.name === name); }

function issueX509({ publicKey, subject, issuerCert, signerPrivateKey, kind, days = 365, pathLen = 0, email = '' }) {
  const cert = forge.pki.createCertificate();
  cert.publicKey = publicKey;
  cert.serialNumber = randomSerial();
  cert.validity.notBefore = new Date(Date.now() - 5 * 60 * 1000);
  cert.validity.notAfter = new Date(Date.now() + Number(days) * 24 * 60 * 60 * 1000);
  cert.setSubject(subject);
  cert.setIssuer(issuerCert ? issuerCert.subject.attributes : subject);

  const isCA = kind === 'root' || kind === 'intermediate';
  const extensions = [
    { name: 'basicConstraints', critical: true, cA: isCA, ...(isCA ? { pathLenConstraint: pathLen } : {}) },
    { name: 'keyUsage', critical: true, ...(isCA ? { keyCertSign: true, cRLSign: true } : { digitalSignature: true, nonRepudiation: true }) },
    { name: 'subjectKeyIdentifier' },
    { name: 'authorityKeyIdentifier', keyIdentifier: (issuerCert || cert).generateSubjectKeyIdentifier().getBytes() }
  ];
  if (!isCA && email) {
    extensions.push({ name: 'subjectAltName', altNames: [{ type: 1, value: email }] });
  }
  cert.setExtensions(extensions);
  cert.sign(signerPrivateKey, forge.md.sha256.create());
  return cert;
}

export async function createRootCA(options) {
  const pair = await generateRsaKeyPair(options.bits || 3072);
  const subject = makeSubject({ ...options, unit: options.unit || 'ROOT CERTIFICATE AUTHORITY' });
  const cert = issueX509({ publicKey: pair.publicKey, subject, signerPrivateKey: pair.privateKey, kind: 'root', days: options.days || 3650, pathLen: Number(options.pathLen ?? 1) });
  return { cert, key: pair.privateKey, keyPem: forge.pki.privateKeyToPem(pair.privateKey), certPem: certificateToPem(cert), type: 'Root CA' };
}

export async function createIntermediateCA(options, issuerCert, issuerKey) {
  if (!isCA(issuerCert)) throw new Error('Selected issuer certificate is not marked CA:TRUE with keyCertSign.');
  if (!matchKeyToCertificate(issuerKey, issuerCert)) throw new Error('Issuer private key does not match the selected CA certificate.');
  const now = new Date();
  if (now < issuerCert.validity.notBefore || now > issuerCert.validity.notAfter) throw new Error('Selected issuer CA certificate is outside its validity period.');
  const issuerConstraints = extension(issuerCert, 'basicConstraints');
  if (typeof issuerConstraints?.pathLenConstraint === 'number' && issuerConstraints.pathLenConstraint < 1) {
    throw new Error('The selected CA pathLenConstraint does not permit another subordinate CA.');
  }
  const pair = await generateRsaKeyPair(options.bits || 3072);
  const subject = makeSubject({ ...options, unit: options.unit || 'INTERMEDIATE CERTIFICATE AUTHORITY' });
  const cert = issueX509({ publicKey: pair.publicKey, subject, issuerCert, signerPrivateKey: issuerKey, kind: 'intermediate', days: options.days || 1825, pathLen: Number(options.pathLen ?? 0) });
  return { cert, key: pair.privateKey, keyPem: forge.pki.privateKeyToPem(pair.privateKey), certPem: certificateToPem(cert), type: 'Intermediate CA' };
}

export async function createSignerCertificate(options, issuerCert, issuerKey) {
  if (!isCA(issuerCert)) throw new Error('Selected issuing certificate is not marked CA:TRUE with keyCertSign.');
  if (!matchKeyToCertificate(issuerKey, issuerCert)) throw new Error('Issuer private key does not match the selected CA certificate.');
  const now = new Date();
  if (now < issuerCert.validity.notBefore || now > issuerCert.validity.notAfter) throw new Error('Selected issuing CA certificate is outside its validity period.');
  const pair = await generateRsaKeyPair(options.bits || 2048);
  const subject = makeSubject({ ...options, unit: options.unit || 'DIGITAL SIGNATURE' });
  const cert = issueX509({ publicKey: pair.publicKey, subject, issuerCert, signerPrivateKey: issuerKey, kind: 'signer', days: options.days || 825, email: options.email || '' });
  return { cert, key: pair.privateKey, keyPem: forge.pki.privateKeyToPem(pair.privateKey), certPem: certificateToPem(cert), type: 'Signer' };
}

export async function createCsr(options) {
  const pair = await generateRsaKeyPair(options.bits || 2048);
  const csr = forge.pki.createCertificationRequest();
  csr.publicKey = pair.publicKey;
  csr.setSubject(makeSubject(options));
  csr.sign(pair.privateKey, forge.md.sha256.create());
  return { csrPem: forge.pki.certificationRequestToPem(csr), keyPem: forge.pki.privateKeyToPem(pair.privateKey), publicKeyPem: forge.pki.publicKeyToPem(pair.publicKey) };
}

export function issueFromCsr(csrPem, issuerCert, issuerKey, options = {}) {
  if (!isCA(issuerCert)) throw new Error('Issuer is not marked CA:TRUE with keyCertSign.');
  if (!matchKeyToCertificate(issuerKey, issuerCert)) throw new Error('Issuer private key does not match the selected CA certificate.');
  const now = new Date();
  if (now < issuerCert.validity.notBefore || now > issuerCert.validity.notAfter) throw new Error('Issuer CA certificate is outside its validity period.');
  const kind = options.kind === 'intermediate' ? 'intermediate' : 'signer';
  if (kind === 'intermediate') {
    const constraints = extension(issuerCert, 'basicConstraints');
    if (typeof constraints?.pathLenConstraint === 'number' && constraints.pathLenConstraint < 1) {
      throw new Error('The selected CA pathLenConstraint does not permit another subordinate CA.');
    }
  }
  const csr = forge.pki.certificationRequestFromPem(csrPem);
  if (!csr.verify()) throw new Error('CSR signature is invalid. Do not issue this request.');
  return issueX509({
    publicKey: csr.publicKey,
    subject: csr.subject.attributes,
    issuerCert,
    signerPrivateKey: issuerKey,
    kind,
    days: options.days || (kind === 'intermediate' ? 1825 : 825),
    pathLen: Number(options.pathLen || 0)
  });
}

export function isCA(cert) {
  const bc = extension(cert, 'basicConstraints');
  const ku = extension(cert, 'keyUsage');
  return Boolean(bc?.cA && ku?.keyCertSign);
}

export function dnKey(dn) {
  return (dn?.attributes || []).map((a) => `${a.type}=${String(a.value).trim().toLowerCase()}`).sort().join('|');
}

export function fingerprint(cert) {
  const der = forge.asn1.toDer(forge.pki.certificateToAsn1(cert)).getBytes();
  const md = forge.md.sha256.create();
  md.update(der);
  return md.digest().toHex().toUpperCase().match(/.{2}/g).join(':');
}

export function certCommonName(cert) {
  const attr = cert.subject.attributes.find((a) => a.name === 'commonName' || a.type === '2.5.4.3');
  return attr?.value || 'Unnamed certificate';
}

export function certSummary(cert) {
  const byName = (dn, name, oid) => dn.attributes.find((a) => a.name === name || a.type === oid)?.value || '';
  const bc = extension(cert, 'basicConstraints');
  const ku = extension(cert, 'keyUsage') || {};
  return {
    commonName: certCommonName(cert),
    subject: cert.subject.attributes.map((a) => `${a.shortName || a.name || a.type}=${a.value}`).join(', '),
    issuer: cert.issuer.attributes.map((a) => `${a.shortName || a.name || a.type}=${a.value}`).join(', '),
    organization: byName(cert.subject, 'organizationName', '2.5.4.10'),
    serial: cert.serialNumber,
    notBefore: cert.validity.notBefore,
    notAfter: cert.validity.notAfter,
    isCA: Boolean(bc?.cA),
    pathLen: bc?.pathLenConstraint ?? null,
    keyUsage: Object.entries(ku).filter(([k, v]) => v === true && k !== 'name' && k !== 'id' && k !== 'critical' && k !== 'value').map(([k]) => k).join(', ') || 'Not specified',
    keyAlgorithm: cert.publicKey?.n ? 'RSA' : 'Unknown',
    keyBits: cert.publicKey?.n ? cert.publicKey.n.bitLength() : null,
    signatureOid: cert.signatureOid || '',
    fingerprint: fingerprint(cert),
    validNow: new Date() >= cert.validity.notBefore && new Date() <= cert.validity.notAfter
  };
}

export function publicCertDer(cert) {
  return forge.asn1.toDer(forge.pki.certificateToAsn1(cert)).getBytes();
}

export function certPemToDer(pem) {
  const cert = parseCertificate(pem);
  return forge.util.encode64(publicCertDer(cert));
}

export function derBase64ToCertPem(base64) {
  const bytes = forge.util.decode64(String(base64).replace(/\s/g, ''));
  const asn1 = forge.asn1.fromDer(bytes);
  return forge.pki.certificateToPem(forge.pki.certificateFromAsn1(asn1));
}

export function matchKeyToCertificate(key, cert) {
  return Boolean(key?.n && cert?.publicKey?.n && key.n.compareTo(cert.publicKey.n) === 0 && key.e.compareTo(cert.publicKey.e) === 0);
}

function orderIssuerChain(leaf, candidates) {
  const remaining = [...candidates];
  const ordered = [];
  let child = leaf;
  for (let depth = 0; depth < 12; depth += 1) {
    const index = remaining.findIndex((candidate) => dnKey(child.issuer) === dnKey(candidate.subject));
    if (index < 0) break;
    const parent = remaining.splice(index, 1)[0];
    try { if (!child.verify(parent.publicKey)) break; } catch { break; }
    ordered.push(parent);
    child = parent;
    if (dnKey(parent.issuer) === dnKey(parent.subject)) break;
  }
  return [...ordered, ...remaining];
}

export function packagePkcs12({ privateKeyPem, privateKeyPassword = '', signerPem, chainPems = [], rootPem = '', includeRoot = false, password, friendlyName = 'GAMAV Signer', legacy = false }) {
  if (!password || password.length < 8) throw new Error('P12/PFX password must contain at least 8 characters.');
  const key = parsePrivateKey(privateKeyPem, privateKeyPassword);
  const signer = parseCertificate(signerPem);
  if (!matchKeyToCertificate(key, signer)) throw new Error('Private key does not match the signer certificate.');
  const chainCandidates = chainPems.filter(Boolean).map(parseCertificate);
  const certs = [signer, ...orderIssuerChain(signer, chainCandidates)];
  if (includeRoot && rootPem.trim()) certs.push(parseCertificate(rootPem));
  const seen = new Set();
  const unique = certs.filter((c) => { const fp = fingerprint(c); if (seen.has(fp)) return false; seen.add(fp); return true; });
  const p12Asn1 = forge.pkcs12.toPkcs12Asn1(key, unique, password, {
    algorithm: legacy ? '3des' : 'aes256',
    count: 20000,
    saltSize: 16,
    useMac: true,
    generateLocalKeyId: true
  });
  const binary = forge.asn1.toDer(p12Asn1).getBytes();
  return { bytes: Uint8Array.from(binary, (c) => c.charCodeAt(0)), certificates: unique.map(certSummary), keyMatch: true };
}

export function extractPkcs12(arrayBuffer, password) {
  const bytes = new Uint8Array(arrayBuffer);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) binary += String.fromCharCode(bytes[i]);
  const asn1 = forge.asn1.fromDer(binary);
  const p12 = forge.pkcs12.pkcs12FromAsn1(asn1, false, password);
  const certBags = p12.getBags({ bagType: O.certBag })[O.certBag] || [];
  const certs = certBags.filter((b) => b.cert).map((b) => b.cert);
  const keyBagTypes = [O.pkcs8ShroudedKeyBag, O.keyBag];
  let key = null;
  for (const bagType of keyBagTypes) {
    const bags = p12.getBags({ bagType })[bagType] || [];
    if (bags.find((b) => b.key)) { key = bags.find((b) => b.key).key; break; }
  }
  if (!key) throw new Error('No supported RSA private key was found in this P12/PFX file.');
  const signer = certs.find((c) => matchKeyToCertificate(key, c));
  if (!signer) throw new Error('A matching signer certificate was not found in this P12/PFX.');
  const rest = certs.filter((c) => c !== signer);
  return {
    privateKeyPem: forge.pki.privateKeyToPem(key),
    signerPem: forge.pki.certificateToPem(signer),
    chainPems: rest.map(forge.pki.certificateToPem),
    certificates: certs.map(certSummary),
    keyMatch: true
  };
}

export function validateCertificatePath({ signerPem, intermediatePems = [], rootPems = [], trustedRootPems = [] }) {
  const signer = parseCertificate(signerPem);
  const intermediates = intermediatePems.filter(Boolean).map(parseCertificate);
  const roots = rootPems.filter(Boolean).map(parseCertificate);
  const trusted = trustedRootPems.filter(Boolean).map(parseCertificate);
  const all = [...intermediates, ...roots];
  const report = [];
  const now = new Date();
  let current = signer;
  const chain = [signer];
  let error = '';
  const seen = new Set([fingerprint(signer)]);

  if (now < signer.validity.notBefore || now > signer.validity.notAfter) error = 'Signer certificate is outside its validity period.';
  const signerBc = extension(signer, 'basicConstraints');
  if (signerBc?.cA) error = error || 'Signer certificate is marked CA:TRUE; expected an end-entity certificate.';
  const signerKu = extension(signer, 'keyUsage');
  if (signerKu && !signerKu.digitalSignature && !signerKu.nonRepudiation) error = error || 'Signer certificate does not allow digital signatures.';
  report.push({ label: 'Signer certificate profile', ok: !error, detail: error || 'End-entity profile and validity checks passed.' });

  for (let depth = 0; depth < 8; depth += 1) {
    const parent = all.find((candidate) => dnKey(current.issuer) === dnKey(candidate.subject) && !seen.has(fingerprint(candidate)));
    if (!parent) break;
    const parentBc = extension(parent, 'basicConstraints');
    const parentKu = extension(parent, 'keyUsage');
    let ok = Boolean(parentBc?.cA && parentKu?.keyCertSign);
    let detail = ok ? 'Issuer is marked CA:TRUE and permits keyCertSign.' : 'Issuer certificate lacks CA:TRUE or keyCertSign.';
    try { if (!current.verify(parent.publicKey)) { ok = false; detail = 'Certificate signature does not verify with this issuer public key.'; } }
    catch { ok = false; detail = 'Certificate signature verification failed.'; }
    if (now < parent.validity.notBefore || now > parent.validity.notAfter) { ok = false; detail = 'Issuer certificate is outside its validity period.'; }
    report.push({ label: `${certCommonName(current)} ← ${certCommonName(parent)}`, ok, detail });
    if (!ok) error = error || detail;
    current = parent;
    chain.push(parent);
    seen.add(fingerprint(parent));
    if (dnKey(parent.issuer) === dnKey(parent.subject)) break;
  }

  let pathLengthOk = true;
  for (let i = 1; i < chain.length; i += 1) {
    const ca = chain[i];
    const bc = extension(ca, 'basicConstraints');
    if (typeof bc?.pathLenConstraint === 'number') {
      const subordinateCaCount = chain.slice(1, i).filter((c) => extension(c, 'basicConstraints')?.cA).length;
      if (subordinateCaCount > bc.pathLenConstraint) pathLengthOk = false;
    }
  }
  report.push({ label: 'CA path length constraints', ok: pathLengthOk, detail: pathLengthOk ? 'The chain respects the pathLenConstraint values found in CA certificates.' : 'A CA pathLenConstraint is exceeded.' });
  if (!pathLengthOk) error = error || 'CA path length constraint exceeded.';

  const top = chain[chain.length - 1];
  const selfSigned = dnKey(top.issuer) === dnKey(top.subject);
  let rootSelfOk = false;
  if (selfSigned) { try { rootSelfOk = top.verify(top.publicKey); } catch { rootSelfOk = false; } }
  report.push({ label: 'Root self-signature', ok: selfSigned && rootSelfOk, detail: selfSigned && rootSelfOk ? 'Top certificate is self-signed and its signature verifies.' : 'A self-signed root was not found or did not verify.' });
  if (!selfSigned || !rootSelfOk) error = error || 'Could not build the path to a self-signed root certificate.';

  const topFp = fingerprint(top);
  const isTrusted = trusted.some((c) => fingerprint(c) === topFp);
  report.push({ label: 'Trust anchor', ok: isTrusted, detail: isTrusted ? 'Root certificate is present in this browser’s local trust list.' : 'Root certificate is not in the local trust list. Signature integrity and trust are different checks.' });
  return { chain: chain.map(certSummary), report, pathBuilt: selfSigned && rootSelfOk && !error, trusted: isTrusted, status: error ? 'invalid' : (isTrusted ? 'trusted' : 'unknown'), error };
}

export function generateLocalTestRevocationEntry(certPem, reason = 'keyCompromise') {
  const cert = parseCertificate(certPem);
  return { serial: cert.serialNumber, subject: certCommonName(cert), reason, revokedAt: new Date().toISOString(), fingerprint: fingerprint(cert), status: 'LOCAL TEST REGISTER ONLY' };
}

export function pemToDerBase64(pem) { return certPemToDer(pem); }

export function safeName(value) {
  return String(value || 'certificate').normalize('NFKD').replace(/[^a-zA-Z0-9._-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 64) || 'certificate';
}
