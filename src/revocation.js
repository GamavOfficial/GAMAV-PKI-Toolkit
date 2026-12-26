import forge from 'node-forge';
import * as pkijs from 'pkijs';
import * as asn1js from 'asn1js';

function toArrayBuffer(bytes) {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
}

function encodeBase64(bytes) {
  let binary = '';
  const chunkSize = 0x8000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(offset, Math.min(offset + chunkSize, bytes.length)));
  }
  return btoa(binary);
}

function decodeBase64(value) {
  const binary = atob(value.replace(/\s+/g, ''));
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

async function readDer(file, pemLabels = []) {
  if (!file) throw new Error('Select an evidence file.');
  const bytes = new Uint8Array(await file.arrayBuffer());
  const text = new TextDecoder().decode(bytes);
  if (text.includes('-----BEGIN')) {
    const match = text.match(/-----BEGIN ([^-]+)-----([\s\S]*?)-----END \1-----/);
    if (!match || (pemLabels.length && !pemLabels.includes(match[1].trim()))) {
      throw new Error(`${file.name}: unsupported PEM label.`);
    }
    return decodeBase64(match[2]);
  }
  return bytes;
}

export async function createOcspRequest({ signerPem, issuerPem, includeNonce = true }) {
  if (!signerPem || !issuerPem) throw new Error('Select a Signer Certificate and its direct Issuer CA.');
  const signerAsn1 = asn1js.fromBER(decodeBase64(signerPem.replace(/-----[^-]+-----/g, '')));
  const issuerAsn1 = asn1js.fromBER(decodeBase64(issuerPem.replace(/-----[^-]+-----/g, '')));
  if (signerAsn1.offset === -1 || issuerAsn1.offset === -1) throw new Error('Could not parse the selected PEM certificates.');
  const signer = new pkijs.Certificate({ schema: signerAsn1.result });
  const issuer = new pkijs.Certificate({ schema: issuerAsn1.result });
  if (!(await signer.verify(issuer))) throw new Error('The selected Issuer CA did not verify the Signer Certificate.');

  const request = new pkijs.OCSPRequest();
  await request.createForCertificate(signer, { hashAlgorithm: 'SHA-256', issuerCertificate: issuer });
  if (includeNonce) {
    const nonce = crypto.getRandomValues(new Uint8Array(16));
    request.tbsRequest.requestExtensions = [new pkijs.Extension({
      extnID: '1.3.6.1.5.5.7.48.1.2',
      extnValue: new asn1js.OctetString({ valueHex: toArrayBuffer(nonce) }).toBER()
    })];
  }
  const der = new Uint8Array(request.toSchema(true).toBER());
  const base64 = encodeBase64(der).match(/.{1,64}/g).join('\n');
  const pem = `-----BEGIN OCSP REQUEST-----\n${base64}\n-----END OCSP REQUEST-----\n`;
  return { der, pem, signerName: signer.subject.typesAndValues.map((a) => a.value.valueBlock.value).join(', ') };
}

export async function parseRevocationEvidence({ crlFiles = [], ocspFiles = [] }) {
  const crls = [];
  const ocsps = [];
  for (const file of crlFiles) {
    const der = await readDer(file, ['X509 CRL', 'CRL']);
    const crl = pkijs.CertificateRevocationList.fromBER(toArrayBuffer(der));
    crls.push(crl);
  }
  for (const file of ocspFiles) {
    const der = await readDer(file, ['OCSP RESPONSE']);
    const response = pkijs.OCSPResponse.fromBER(toArrayBuffer(der));
    const status = response.responseStatus?.valueBlock?.valueDec;
    if (status !== 0) throw new Error(`${file.name}: OCSP responder returned status ${status ?? 'unknown'}.`);
    if (!response.responseBytes || response.responseBytes.responseType !== pkijs.id_PKIX_OCSP_Basic) {
      throw new Error(`${file.name}: response does not contain a supported BasicOCSPResponse.`);
    }
    const basic = pkijs.BasicOCSPResponse.fromBER(response.responseBytes.response.getValue());
    ocsps.push(basic);
  }
  return { crls, ocsps, crlCount: crls.length, ocspCount: ocsps.length };
}

function pemToPrivateKeyInfoDer(pem) {
  const key = forge.pki.privateKeyFromPem(pem);
  const rsaPrivateKey = forge.pki.privateKeyToAsn1(key);
  const privateKeyInfo = forge.pki.wrapRsaPrivateKey(rsaPrivateKey);
  const binary = forge.asn1.toDer(privateKeyInfo).getBytes();
  return { key, der: Uint8Array.from(binary, (character) => character.charCodeAt(0)) };
}

/** Create a CA-signed X.509 CRL for certificates directly issued by the selected CA. */
export async function createSignedCrl({ issuerPem, issuerPrivateKeyPem, revokedCertificatePems = [], validityDays = 7 }) {
  if (!issuerPem || !issuerPrivateKeyPem) throw new Error('Select the issuing CA certificate and its private key.');
  if (!revokedCertificatePems.length) throw new Error('Select at least one certificate to include in the CRL.');
  if (!Number.isInteger(Number(validityDays)) || Number(validityDays) < 1 || Number(validityDays) > 30) {
    throw new Error('CRL validity must be between 1 and 30 days for this test tool.');
  }

  const issuerAsn1 = asn1js.fromBER(decodeBase64(issuerPem.replace(/-----[^-]+-----/g, '')));
  if (issuerAsn1.offset === -1) throw new Error('Could not parse the issuer CA certificate.');
  const issuer = new pkijs.Certificate({ schema: issuerAsn1.result });
  const basicConstraints = issuer.extensions?.find((extension) => extension.extnID === pkijs.id_BasicConstraints)?.parsedValue;
  const keyUsage = issuer.extensions?.find((extension) => extension.extnID === pkijs.id_KeyUsage)?.parsedValue;
  if (!basicConstraints?.cA || !keyUsage?.keyCertSign || !keyUsage?.cRLSign) throw new Error('The selected issuer certificate must be CA:TRUE with keyCertSign and cRLSign usage.');

  const imported = pemToPrivateKeyInfoDer(issuerPrivateKeyPem);
  const issuerForge = forge.pki.certificateFromPem(issuerPem);
  if (forge.pki.publicKeyToPem(imported.key.publicKey) !== forge.pki.publicKeyToPem(issuerForge.publicKey)) {
    throw new Error('The supplied issuer private key does not match the CA certificate.');
  }
  if (new Date() < issuerForge.validity.notBefore || new Date() > issuerForge.validity.notAfter) {
    throw new Error('The selected issuing CA certificate is outside its validity period.');
  }
  const signingKey = await crypto.subtle.importKey(
    'pkcs8',
    toArrayBuffer(imported.der),
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['sign']
  );

  const revokedCertificates = [];
  const reasonCodes = {
    unspecified: 0,
    keyCompromise: 1,
    cACompromise: 2,
    affiliationChanged: 3,
    superseded: 4,
    cessationOfOperation: 5,
    certificateHold: 6,
    privilegeWithdrawn: 9,
    aACompromise: 10
  };

  for (const item of revokedCertificatePems) {
    const parsed = asn1js.fromBER(decodeBase64(item.pem.replace(/-----[^-]+-----/g, '')));
    if (parsed.offset === -1) throw new Error(`Could not parse revoked certificate: ${item.name || 'unknown'}`);
    const cert = new pkijs.Certificate({ schema: parsed.result });
    if (!(await cert.verify(issuer))) {
      throw new Error(`${item.name || 'Selected certificate'} was not issued directly by the chosen CA. Select its direct Issuer CA.`);
    }
    const reason = reasonCodes[item.reason || 'keyCompromise'] ?? 0;
    revokedCertificates.push(new pkijs.RevokedCertificate({
      userCertificate: cert.serialNumber,
      revocationDate: new pkijs.Time({ type: 0, value: new Date() }),
      crlEntryExtensions: new pkijs.Extensions({
        extensions: [new pkijs.Extension({
          extnID: '2.5.29.21',
          critical: false,
          extnValue: new asn1js.Enumerated({ value: reason }).toBER()
        })]
      })
    }));
  }

  const crl = new pkijs.CertificateRevocationList();
  crl.version = 1;
  crl.issuer = issuer.subject;
  crl.thisUpdate = new pkijs.Time({ type: 0, value: new Date() });
  crl.nextUpdate = new pkijs.Time({ type: 0, value: new Date(Date.now() + Number(validityDays) * 24 * 60 * 60 * 1000) });
  crl.revokedCertificates = revokedCertificates;
  crl.crlExtensions = new pkijs.Extensions({ extensions: [new pkijs.Extension({
    extnID: pkijs.id_CRLNumber,
    critical: false,
    extnValue: new asn1js.Integer({ value: Math.floor(Date.now() / 1000) }).toBER()
  })] });
  await crl.sign(signingKey, 'SHA-256');

  const der = new Uint8Array(crl.toSchema(true).toBER(false));
  const b64 = encodeBase64(der).match(/.{1,64}/g).join('\n');
  const pem = `-----BEGIN X509 CRL-----\n${b64}\n-----END X509 CRL-----\n`;
  return { der, pem, revokedCount: revokedCertificates.length, issuerName: issuer.subject.typesAndValues.map((a) => a.value.valueBlock.value).join(', ') };
}

/** Create an RFC 3161 TimeStampReq for a local file. Only the file hash is placed in the request. */
export async function createTimestampRequest(file, policyOid = '') {
  if (!file) throw new Error('Choose a file to timestamp.');
  const data = new Uint8Array(await file.arrayBuffer());
  if (!data.length) throw new Error('The selected file is empty.');
  if (policyOid && !/^(?:[0-2])(?:\.(?:0|[1-9][0-9]*))+$/u.test(policyOid.trim())) {
    throw new Error('Timestamp policy must be a valid numeric OID.');
  }
  const nonceBytes = crypto.getRandomValues(new Uint8Array(16));
  nonceBytes[0] &= 0x7f;
  const nonce = new asn1js.Integer({ valueHex: toArrayBuffer(nonceBytes) });
  const messageImprint = await pkijs.MessageImprint.create('SHA-256', data);
  const request = new pkijs.TimeStampReq({
    version: 1,
    messageImprint,
    nonce,
    certReq: true,
    ...(policyOid.trim() ? { reqPolicy: policyOid.trim() } : {})
  });
  const der = new Uint8Array(request.toSchema().toBER());
  const digest = messageImprint.hashedMessage.valueBlock.valueHexView;
  const digestHex = [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, '0')).join('').toUpperCase();
  const nonceHex = [...nonceBytes].map((byte) => byte.toString(16).padStart(2, '0')).join('').toUpperCase();
  return { der, digestHex, nonceHex, fileName: file.name, fileSize: data.length, policyOid: policyOid.trim() || null };
}
