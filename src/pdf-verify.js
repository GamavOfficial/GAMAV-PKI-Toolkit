import { parseRevocationEvidence } from './revocation.js';
import * as pkijs from 'pkijs';
import * as asn1js from 'asn1js';

function bytesToArrayBuffer(bytes) {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
}

function decodeBase64(value) {
  const binary = atob(value.replace(/\s+/g, ''));
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

function pemBlocks(text) {
  const matches = String(text || '').match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) || [];
  if (matches.length) return matches;
  const trimmed = String(text || '').trim();
  if (trimmed && !trimmed.includes('-----BEGIN')) return [trimmed];
  return [];
}

export function parseTrustedCertificates(pemText) {
  const blocks = pemBlocks(pemText);
  if (!blocks.length) throw new Error('The trusted Root CA file contains no PEM certificate.');
  return blocks.map((pem) => {
    const bytes = decodeBase64(pem.replace(/-----[^-]+-----/g, ''));
    const parsed = asn1js.fromBER(bytesToArrayBuffer(bytes));
    if (parsed.offset === -1) throw new Error('A Root CA certificate could not be parsed.');
    return new pkijs.Certificate({ schema: parsed.result });
  });
}

function findCmsHex(pdfText, byteRangeMatch) {
  const [, a, b, c, d] = byteRangeMatch;
  const start1 = Number(a);
  const length1 = Number(b);
  const start2 = Number(c);
  const gapStart = start1 + length1;
  const gapEnd = start2;
  if (gapStart >= gapEnd || gapStart < 0 || gapEnd > pdfText.length) {
    throw new Error('Invalid PDF ByteRange offsets.');
  }
  const gap = pdfText.slice(gapStart, gapEnd);
  const open = gap.indexOf('<');
  const close = gap.lastIndexOf('>');
  if (open < 0 || close <= open) throw new Error('Could not locate the PDF signature Contents field.');
  const hex = gap.slice(open + 1, close).replace(/\s+/g, '');
  if (!hex || hex.length % 2) throw new Error('The PDF signature Contents field is malformed.');
  return { hex, start1, length1, start2, length2: Number(d), gapStart, gapEnd };
}

function subjectText(certificate) {
  return (certificate?.subject?.typesAndValues || []).map((attribute) => {
    const oid = attribute.type;
    const value = attribute.value?.valueBlock?.value ?? '';
    return `${oid}=${value}`;
  }).join(', ') || 'Signer identity unavailable';
}

export async function verifySignedPdf(pdfFile, trustedRootPemBlocks = []) {
  if (!pdfFile) throw new Error('Choose a signed PDF first.');
  const pdf = new Uint8Array(await pdfFile.arrayBuffer());
  const pdfText = new TextDecoder('latin1').decode(pdf);
  const ranges = [...pdfText.matchAll(/\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/g)];
  if (!ranges.length) throw new Error('No PDF digital signature ByteRange was found. This PDF may be unsigned or use an unsupported signature structure.');

  const trustedCerts = trustedRootPemBlocks.flatMap((pem) => parseTrustedCertificates(pem));
  const signatures = [];

  for (let index = 0; index < ranges.length; index += 1) {
    const rangeMatch = ranges[index];
    const extracted = findCmsHex(pdfText, rangeMatch);
    const { start1, length1, start2, length2, hex } = extracted;
    if (![start1, length1, start2, length2].every(Number.isSafeInteger) || start1 + length1 > pdf.length || start2 + length2 > pdf.length) {
      throw new Error(`Signature ${index + 1} has ByteRange values outside the PDF. Nothing was marked valid.`);
    }
    const signedBytes = new Uint8Array(length1 + length2);
    signedBytes.set(pdf.subarray(start1, start1 + length1));
    signedBytes.set(pdf.subarray(start2, start2 + length2), length1);

    const signatureBytes = Uint8Array.from(hex.match(/.{2}/g) || [], (byte) => Number.parseInt(byte, 16));
    const contentInfo = pkijs.ContentInfo.fromBER(signatureBytes);
    if (!contentInfo?.content) throw new Error(`Signature ${index + 1} does not contain a readable CMS SignedData object.`);
    const signedData = new pkijs.SignedData({ schema: contentInfo.content });
    const signerCount = signedData.signerInfos?.length || 0;
    if (!signerCount) throw new Error(`Signature ${index + 1} contains no CMS signer information.`);

    const cmsResults = [];
    for (let signerIndex = 0; signerIndex < signerCount; signerIndex += 1) {
      const verification = await signedData.verify({
        signer: signerIndex,
        data: bytesToArrayBuffer(signedBytes),
        extendedMode: true
      });
      const signerCertificate = verification.signerCertificate || null;
      let chainResult = { result: false, resultMessage: 'No local trusted Root CA is configured.' };
      if (trustedCerts.length && signerCertificate) {
        const embedded = (signedData.certificates || []).filter((item) => item instanceof pkijs.Certificate);
        const engine = new pkijs.CertificateChainValidationEngine({
          trustedCerts,
          certs: [signerCertificate, ...embedded]
        });
        try { chainResult = await engine.verify(); }
        catch (error) { chainResult = { result: false, resultMessage: error?.message || 'Certificate path validation failed.' }; }
      }
      cmsResults.push({
        signerIndex: signerIndex + 1,
        signatureValid: verification.signatureVerified === true,
        signer: signerCertificate ? subjectText(signerCertificate) : 'Signer certificate not found in CMS data',
        trustValid: chainResult.result === true,
        trustMessage: chainResult.resultMessage || (chainResult.result ? 'Path validated to a locally trusted root.' : 'Path did not validate to a locally trusted root.'),
        embeddedCertificateCount: (signedData.certificates || []).filter((item) => item instanceof pkijs.Certificate).length
      });
    }

    const coversWholeFile = start2 + length2 === pdf.length;
    signatures.push({
      index: index + 1,
      signatureCount: signerCount,
      coversWholeFile,
      byteRange: [start1, length1, start2, length2],
      signers: cmsResults,
      cryptographicValid: cmsResults.every((result) => result.signatureValid),
      trusted: cmsResults.length > 0 && cmsResults.every((result) => result.trustValid)
    });
  }

  return {
    fileName: pdfFile.name,
    fileSize: pdf.length,
    signatures,
    trustedRootCount: trustedCerts.length,
    note: 'This checks common detached CMS PDF signatures and certificate paths. It is not a complete PDF parser, full PAdES-LT/LTA validator, OCSP/CRL checker or timestamp validator.'
  };
}

async function certificateFingerprint(cert) {
  const der = cert.toSchema().toBER(false);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', der));
  return [...digest].map((byte) => byte.toString(16).padStart(2, '0')).join('').toUpperCase();
}

export async function validatePkijsCertificatePath({ signerPem, intermediatePems = [], rootPem, trustedRootPems = [], crlFiles = [], ocspFiles = [] }) {
  if (!signerPem || !rootPem) throw new Error('Choose a Signer Certificate and a Root CA certificate.');
  const signer = parseTrustedCertificates(signerPem)[0];
  const intermediates = intermediatePems.filter(Boolean).flatMap((pem) => parseTrustedCertificates(pem));
  const root = parseTrustedCertificates(rootPem)[0];
  const trusted = trustedRootPems.filter(Boolean).flatMap((pem) => parseTrustedCertificates(pem));
  const revocationEvidence = await parseRevocationEvidence({ crlFiles, ocspFiles });

  const engine = new pkijs.CertificateChainValidationEngine({
    trustedCerts: [root],
    certs: [signer, ...intermediates],
    crls: revocationEvidence.crls,
    ocsps: revocationEvidence.ocsps
  });
  const result = await engine.verify();
  const rootFingerprint = await certificateFingerprint(root);
  const trustedFingerprints = await Promise.all(trusted.map(certificateFingerprint));
  const rootIsTrusted = trustedFingerprints.includes(rootFingerprint);
  const path = (result.certificatePath || []).map((certificate) => ({
    subject: subjectText(certificate),
    issuer: (certificate.issuer?.typesAndValues || []).map((attribute) => `${attribute.type}=${attribute.value?.valueBlock?.value ?? ''}`).join(', '),
    isCA: Boolean(certificate.extensions?.find((extension) => extension.extnID === pkijs.id_BasicConstraints)?.parsedValue?.cA)
  }));

  const status = !result.result ? 'invalid' : (rootIsTrusted ? 'trusted' : 'unknown');
  return {
    status,
    pathBuilt: result.result === true,
    trusted: rootIsTrusted,
    resultMessage: result.resultMessage || (result.result ? 'Certificate path validated.' : 'Certificate path validation failed.'),
    resultCode: result.resultCode,
    path,
    revocationEvidence: { crlCount: revocationEvidence.crlCount, ocspCount: revocationEvidence.ocspCount },
    report: [
      { label: 'RFC 5280 certificate path validation', ok: result.result === true, detail: result.resultMessage || (result.result ? 'Path validation passed.' : 'Path validation failed.') },
      { label: 'Root CA trust', ok: rootIsTrusted, detail: rootIsTrusted ? 'The selected Root CA matches a Root CA in the local Trust Store.' : 'The selected Root CA is not in the local Trust Store. A valid path to an untrusted root is not globally trusted.' },
      { label: 'Revocation evidence supplied', ok: revocationEvidence.crlCount + revocationEvidence.ocspCount > 0, skipped: revocationEvidence.crlCount + revocationEvidence.ocspCount === 0, detail: revocationEvidence.crlCount + revocationEvidence.ocspCount > 0 ? `${revocationEvidence.crlCount} CRL file(s) and ${revocationEvidence.ocspCount} Basic OCSP response(s) were supplied to the PKIjs path engine.` : 'No CA-signed CRL or Basic OCSP response file was supplied. Online revocation is not established.' },
      { label: 'Timestamp / long-term evidence', ok: false, skipped: true, detail: 'Not checked. No trusted RFC 3161 timestamp or PAdES-LT/LTA evidence was supplied.' }
    ]
  };
}
