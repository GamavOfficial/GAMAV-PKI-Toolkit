import './styles.css';
import forge from 'node-forge';
import { verifySignedPdf, validatePkijsCertificatePath } from './pdf-verify.js';
import { createOcspRequest, createSignedCrl, parseRevocationEvidence, createTimestampRequest } from './revocation.js';
import {
  generateRsaKeyPair, privateKeyToPem, parsePrivateKey, parseCertificate,
  certificateToPem, publicKeyToPem, createRootCA, createIntermediateCA,
  createSignerCertificate, createCsr, issueFromCsr, certSummary, certCommonName,
  fingerprint, matchKeyToCertificate, packagePkcs12, extractPkcs12,
  generateLocalTestRevocationEntry, derBase64ToCertPem,
  pemToDerBase64, safeName
} from './pki.js';

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
const store = {
  certs: [],
  keys: new Map(),
  trusts: JSON.parse(localStorage.getItem('gamav-pki-trusts') || '[]'),
  audit: JSON.parse(localStorage.getItem('gamav-pki-audit') || '[]'),
  revoked: JSON.parse(localStorage.getItem('gamav-pki-local-revocations') || '[]'),
  view: 'dashboard',
  lastP12: null
};

const nav = [
  { label: 'Workspace', items: [
    ['dashboard', '◫', 'Dashboard'], ['keys', '⌘', 'Key Manager'], ['hierarchy', '⬡', 'CA Hierarchy'], ['csr', '▤', 'CSR Studio']
  ]},
  { label: 'Certificates', items: [
    ['certificates', '▧', 'Certificate Manager'], ['p12', '▣', 'P12 / PFX Studio'], ['validator', '♧', 'Chain Validator'], ['trust', '◈', 'Trust Store']
  ]},
  { label: 'Advanced', items: [
    ['revocation', '⊘', 'Revocation & OCSP'], ['pdf', '▤', 'PDF Sign & Verify'], ['hardware', '▣', 'USB Token / HSM'], ['audit', '≋', 'Audit & Reports']
  ]},
  { label: 'System', items: [['settings', '⚙', 'Settings & Safety']] }
];

const titles = {
  dashboard: ['Overview', 'GAMAV PKI Workspace', 'Manage your local test PKI environment, certificates, trust anchors and signing tools.'],
  keys: ['Cryptography', 'Key Manager', 'Generate RSA key pairs, inspect public keys and export protected private-key files.'],
  hierarchy: ['Certificate Authority', 'CA Hierarchy Studio', 'Create a self-signed Root CA, issue Intermediate CAs and create end-entity signer certificates.'],
  csr: ['Enrollment', 'CSR Studio', 'Generate PKCS#10 requests and issue certificates from verified requests.'],
  certificates: ['Inventory', 'Certificate Manager', 'Inspect, import, export and track X.509 certificates.'],
  p12: ['Identity Containers', 'P12 / PFX Studio', 'Package a matching private key, signer certificate and optional chain into a password-protected PKCS#12 file.'],
  validator: ['Validation', 'Certificate Chain Validator', 'Build a path to a self-signed root, check signatures and distinguish cryptographic validity from local trust.'],
  trust: ['Trust Configuration', 'Local Trust Store', 'Manage the public Root CA certificates trusted by this browser profile.'],
  revocation: ['Certificate Lifecycle', 'Revocation & OCSP / CRL', 'Create OCSP requests, issue test CA-signed CRLs, inspect revocation evidence and validate certificate paths.'],
  pdf: ['Document Signing', 'PDF Sign & Verify', 'Create a detached PDF signature using a P12/PFX signer through the local signing service.'],
  hardware: ['Hardware Security', 'USB Token / HSM', 'Review integration requirements for hardware-backed private keys and signing providers.'],
  audit: ['Governance', 'Audit & Reports', 'Review local actions and export a test PKI inventory report.'],
  settings: ['Configuration', 'Settings & Safety', 'Review storage, local processing, security boundaries and test-lab limitations.']
};

function audit(action, detail = '') {
  store.audit.unshift({ at: new Date().toISOString(), action, detail });
  store.audit = store.audit.slice(0, 250);
  localStorage.setItem('gamav-pki-audit', JSON.stringify(store.audit));
}
function toast(message, type = 'success') {
  const wrap = $('#toastWrap');
  const item = document.createElement('div');
  item.className = `toast ${type}`;
  item.textContent = message;
  wrap.append(item);
  setTimeout(() => item.remove(), 4200);
}
function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a'); a.href = url; a.download = filename; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}
function downloadText(text, filename, type = 'text/plain;charset=utf-8') { downloadBlob(new Blob([text], { type }), filename); }
function bytesToBlob(bytes, type) { return new Blob([bytes], { type }); }
async function readText(file) { if (!file) throw new Error('Choose a file first.'); return file.text(); }
async function readBytes(file) { if (!file) throw new Error('Choose a file first.'); return new Uint8Array(await file.arrayBuffer()); }
function esc(value = '') { return String(value).replace(/[&<>"']/g, (c) => ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[c])); }
function fmtDate(v) { const d = v instanceof Date ? v : new Date(v); return Number.isNaN(d.getTime()) ? '—' : d.toLocaleString(); }
function certOptions(type = '') {
  return store.certs.filter((c) => !type || c.type === type || (type === 'CA' && (c.type === 'Root CA' || c.type === 'Intermediate CA')))
    .map((c) => `<option value="${esc(c.id)}">${esc(c.name)} · ${esc(c.type)}</option>`).join('');
}
function addCertRecord(result, label, options = {}) {
  const id = crypto.randomUUID();
  const rec = { id, name: label || certCommonName(result.cert), type: result.type || 'Certificate', pem: result.certPem || certificateToPem(result.cert), createdAt: new Date().toISOString(), fingerprint: fingerprint(result.cert), ...options };
  store.certs.unshift(rec);
  if (result.key) store.keys.set(id, result.key);
  audit('Certificate created', `${rec.type}: ${rec.name}`);
  return rec;
}
function addImportedCert(pem, type = '') {
  const cert = parseCertificate(pem);
  const fp = fingerprint(cert);
  if (store.certs.some((c) => c.fingerprint === fp)) throw new Error('This certificate is already in the inventory.');
  const summary = certSummary(cert);
  const inferredType = type || (summary.isCA ? (summary.subject === summary.issuer ? 'Root CA' : 'Intermediate CA') : 'Signer');
  const rec = { id: crypto.randomUUID(), name: certCommonName(cert), type: inferredType, pem: certificateToPem(cert), createdAt: new Date().toISOString(), fingerprint: fp };
  store.certs.unshift(rec); audit('Certificate imported', rec.name); return rec;
}
function saveTrusts() { localStorage.setItem('gamav-pki-trusts', JSON.stringify(store.trusts)); }
function saveRevocations() { localStorage.setItem('gamav-pki-local-revocations', JSON.stringify(store.revoked)); }
function getRecord(id) { return store.certs.find((c) => c.id === id); }
function getKey(id) { return store.keys.get(id); }
function keyForIssuer(id, uploadedPem, password) {
  if (uploadedPem) return parsePrivateKey(uploadedPem, password);
  const key = getKey(id);
  if (!key) throw new Error('Issuer private key is not available in this browser session. Import the key file or recreate the CA in this session.');
  return key;
}
function formCard(title, subtitle, body, footer = '') {
  return `<section class="card"><div class="card-head"><div><h2>${title}</h2><p>${subtitle}</p></div></div><div class="card-body">${body}${footer}</div></section>`;
}
function field(label, input, hint = '', full = false) { return `<div class="field ${full ? 'full' : ''}"><label>${label}</label>${input}${hint ? `<div class="hint">${hint}</div>` : ''}</div>`; }
function selectField(label, id, options, hint = '', full = false, placeholder = 'Choose…') { return field(label, `<select id="${id}"><option value="">${placeholder}</option>${options}</select>`, hint, full); }
function textInput(id, label, value = '', placeholder = '', hint = '', required = false, full = false, type = 'text') { return field(`${label}${required ? ' *' : ''}`, `<input id="${id}" type="${type}" value="${esc(value)}" placeholder="${esc(placeholder)}" ${required ? 'required' : ''}>`, hint, full); }
function fileInput(id, label, accept = '.pem,.crt,.cer,.key,.der', hint = '', multiple = false, full = false) { return field(label, `<input id="${id}" type="file" accept="${accept}" ${multiple ? 'multiple' : ''}>`, hint, full); }
function actionButton(id, label, primary = true, disabled = false) { return `<button class="btn ${primary ? 'primary' : ''}" id="${id}" ${disabled ? 'disabled' : ''}>${label}</button>`; }
function infoBox(message, kind = '') { return `<div class="notice ${kind}">${message}</div>`; }

function shell() {
  const menu = nav.map(group => `<div><div class="nav-label">${group.label}</div><div class="nav-group">${group.items.map(([id, icon, label]) => `<button class="nav-btn ${store.view === id ? 'active' : ''}" data-view="${id}"><span class="ico">${icon}</span>${label}${id === 'certificates' && store.certs.length ? `<span class="count">${store.certs.length}</span>` : ''}</button>`).join('')}</div></div>`).join('');
  const title = titles[store.view];
  return `<div class="shell">
    <aside class="sidebar" id="sidebar">
      <div class="brand"><div class="brand-mark small">G</div><div><strong>GAMAV PKI</strong><span>TOOLKIT · PERSONAL LAB</span></div></div>
      ${menu}
      <div class="side-bottom"><div><i class="secure-dot"></i> Local-first workspace</div><div style="margin-top:6px">Private keys stay in memory unless you explicitly export them. Public certificates and audit settings may be stored locally.</div></div>
    </aside>
    <div class="mobile-scrim" id="scrim"></div>
    <main class="main">
      <header class="topbar"><div style="display:flex;align-items:center;gap:12px"><button class="icon-btn mobile-menu" id="menuToggle">☰</button><div class="crumb">GAMAV / <b>${title[1]}</b></div></div><div class="top-actions"><span class="pill online"><i class="secure-dot"></i> LOCAL MODE</span><span class="pill">v1.0.0 · Test Lab</span></div></header>
      <div class="content"><div class="page-head"><div><div class="eyebrow">${title[0]}</div><h1>${title[1]}</h1><p>${title[2]}</p></div><div class="page-actions"><button class="btn" id="quickAudit">＋ Audit note</button></div></div><div id="viewContent">${renderView()}</div><div class="footer-note">GAMAV PKI TOOLKIT · Personal test lab only · Not a licensed Certifying Authority · Never use test certificates to represent an official DSC.</div></div>
    </main>
  </div><div class="toast-wrap" id="toastWrap"></div>`;
}

function dashboardView() {
  const roots = store.certs.filter(c => c.type === 'Root CA').length;
  const cas = store.certs.filter(c => c.type === 'Intermediate CA').length;
  const signers = store.certs.filter(c => c.type === 'Signer').length;
  const expiring = store.certs.filter(c => { try { return new Date(certSummary(parseCertificate(c.pem)).notAfter).getTime() < Date.now() + 30*86400000; } catch { return false; } }).length;
  return `<div class="grid stats">
    <div class="stat"><div class="stat-top">Certificates <span class="stat-icon">▧</span></div><strong>${store.certs.length}</strong><small>Public certificates in this session</small></div>
    <div class="stat"><div class="stat-top">Root CAs <span class="stat-icon">◈</span></div><strong>${roots}</strong><small>Trust-anchor candidates</small></div>
    <div class="stat"><div class="stat-top">Intermediate CAs <span class="stat-icon">⬡</span></div><strong>${cas}</strong><small>Issuing authorities</small></div>
    <div class="stat"><div class="stat-top">Signer Certificates <span class="stat-icon">✍</span></div><strong>${signers}</strong><small>${expiring} expiring within 30 days</small></div>
  </div>
  <div class="grid columns">
    ${formCard('Quick actions', 'Start a common PKI workflow.', `<div class="grid quick-grid">
      <button class="quick" data-goto="hierarchy"><div class="qicon">⬡</div><b>Create Root CA</b><span>Generate the top trust certificate.</span></button>
      <button class="quick" data-goto="csr"><div class="qicon">▤</div><b>Generate CSR</b><span>Create a PKCS#10 request.</span></button>
      <button class="quick" data-goto="p12"><div class="qicon">▣</div><b>Package P12/PFX</b><span>Bundle a key and certificate chain.</span></button>
      <button class="quick" data-goto="validator"><div class="qicon">♧</div><b>Validate Chain</b><span>Check issuers, signatures and trust.</span></button>
      <button class="quick" data-goto="pdf"><div class="qicon">✍</div><b>Sign PDF</b><span>Use the optional local signing service.</span></button>
      <button class="quick" data-goto="certificates"><div class="qicon">▧</div><b>Inspect Certificate</b><span>Read X.509 fields and fingerprints.</span></button>
    </div>`)}
    <div class="card"><div class="card-head"><div><h2>PKI hierarchy</h2><p>Recommended test trust structure</p></div><span class="tag">3 levels</span></div><div class="card-body"><div class="chain"><div class="chain-node"><span class="node-icon">◈</span><div><b>Root CA</b><small>Self-signed · CA:TRUE · keyCertSign</small></div></div><div class="chain-arrow">↓</div><div class="chain-node"><span class="node-icon">⬡</span><div><b>Intermediate CA</b><small>Issued by Root · CA:TRUE</small></div></div><div class="chain-arrow">↓</div><div class="chain-node"><span class="node-icon">✍</span><div><b>Signer Certificate</b><small>Issued by Intermediate · CA:FALSE</small></div></div></div></div></div>
  </div>
  <div class="grid columns" style="margin-top:16px">
    <div class="card"><div class="card-head"><div><h2>Recent certificates</h2><p>Generated or imported during this session</p></div><button class="btn small" data-goto="certificates">View all →</button></div>${certificateTable(store.certs.slice(0,5))}</div>
    <div class="card"><div class="card-head"><div><h2>Security reminders</h2><p>Before using this toolkit</p></div></div><div class="card-body">${infoBox('Root CA private keys should be kept offline and never uploaded to GitHub.','warn')}<div style="height:10px"></div>${infoBox('Certificate path validity and Root trust are separate results. An unknown Root does not automatically mean the signature math is invalid.','')}<div style="height:10px"></div>${infoBox('A self-generated test CA is not an official Indian Class 3 DSC or an Adobe AATL trust anchor.','danger')}</div></div>
  </div>`;
}

function certificateTable(records) {
  if (!records.length) return `<div class="empty"><div class="empty-icon">▧</div>No certificates yet. Create a Root CA or import a certificate to get started.</div>`;
  return `<div class="table-wrap"><table><thead><tr><th>Certificate</th><th>Type</th><th>Created</th><th>Action</th></tr></thead><tbody>${records.map(r => `<tr><td><b>${esc(r.name)}</b><div class="muted small mono">${esc((r.fingerprint || '').slice(0,29))}…</div></td><td><span class="tag">${esc(r.type)}</span></td><td>${fmtDate(r.createdAt)}</td><td><button class="btn small" data-cert-view="${r.id}">Details</button></td></tr>`).join('')}</tbody></table></div>`;
}

function keysView() {
  return `<div class="module-layout">${formCard('Generate RSA key pair', 'Generate a fresh key pair for a test identity. The private key remains in memory until you export it.', `<div class="form-grid">${selectField('Key size','keyBits','<option value="2048">RSA 2048</option><option value="3072" selected>RSA 3072</option><option value="4096">RSA 4096</option>','Larger keys take longer, especially on mobile.')}${textInput('keyName','Friendly name','','e.g. GAMAV Signer Key')}${textInput('keyProtect','Export password','','Minimum 12 characters','Required only when exporting an encrypted private key.',false,false,'password')}</div><div class="form-actions">${actionButton('generateKey','Generate key pair')}${actionButton('exportKey','Export encrypted private key',false,true)}</div><div id="keyResult" style="margin-top:14px"></div>`)}
  <aside class="side-note"><h4>Key safety</h4>Private keys are kept in memory by this page and are not saved to LocalStorage. Export an encrypted PEM or a password-protected P12/PFX. Do not upload key files to a public GitHub repository.<hr style="border:0;border-top:1px solid #e0e8f5;margin:13px 0"><h4>Algorithm support</h4>This build creates RSA key pairs (2048 / 3072 / 4096). ECC key generation and hardware-backed non-exportable key operations require an additional provider integration.</aside></div>`;
}

function hierarchyView() {
  const caOpts = certOptions('CA');
  return `<div class="grid section-grid">
    ${formCard('01 · Create Root CA', 'Create a self-signed Root CA for your private test PKI.', `<div class="form-grid">
      ${textInput('rootCN','Common Name','GAMAV TEST ROOT CA','GAMAV TEST ROOT CA', '',true)}
      ${textInput('rootOrg','Organization','GAMAV TEST LAB','Organization name', '',true)}
      ${textInput('rootOU','Organizational Unit','ROOT CERTIFICATE AUTHORITY','ROOT CERTIFICATE AUTHORITY')}
      ${textInput('rootCountry','Country','IN','2-letter country code', '',true)}
      ${selectField('RSA key size','rootBits','<option value="2048">2048</option><option value="3072" selected>3072</option><option value="4096">4096</option>')}
      ${textInput('rootDays','Validity (days)','3650','Maximum 10 years for this demo', '',true,false,'number')}
      ${textInput('rootPath','Path length constraint','1','Allows one subordinate CA level', '',true,false,'number')}
      ${textInput('rootPass','Encrypted key export password','','Use at least 12 characters', '',true,false,'password')}
    </div><div class="form-actions">${actionButton('createRoot','Generate Root CA')}</div><div id="rootResult"></div>`)}
    ${formCard('02 · Create Intermediate CA', 'Issue an intermediate certificate from an existing Root CA.', `<div class="form-grid">
      ${selectField('Issuing Root CA','interIssuer',caOpts,'Root CA private key must be available in this session or supplied below.',true,'Select Root CA')}
      ${textInput('interCN','Common Name','GAMAV TEST INTERMEDIATE CA','Intermediate CA name', '',true)}
      ${textInput('interOrg','Organization','GAMAV TEST LAB','Organization', '',true)}
      ${textInput('interOU','Organizational Unit','INTERMEDIATE CERTIFICATE AUTHORITY','Unit')}
      ${textInput('interCountry','Country','IN','2-letter code', '',true)}
      ${selectField('RSA key size','interBits','<option value="2048">2048</option><option value="3072" selected>3072</option><option value="4096">4096</option>')}
      ${textInput('interDays','Validity (days)','1825','5 years default', '',true,false,'number')}
      ${textInput('interPath','Path length constraint','0','0 means no further intermediate CA below this CA', '',true,false,'number')}
      ${fileInput('interIssuerKey','Optional issuer private key file','.pem,.key','Use only if the issuer CA was not created in this session.',false,true)}
      ${textInput('interIssuerKeyPass','Issuer key password','','If the key is encrypted','',false,true,'password')}
      ${textInput('interProtect','Encrypted new key export password','','Minimum 12 characters','',true,true,'password')}
    </div><div class="form-actions">${actionButton('createIntermediate','Issue Intermediate CA')}</div><div id="interResult"></div>`)}
    ${formCard('03 · Create Signer Certificate', 'Issue a non-CA end-entity certificate for PDF signing or test signing.', `<div class="form-grid">
      ${selectField('Issuing Intermediate CA','signIssuer',certOptions('Intermediate CA'),'Select the intermediate CA that will sign this certificate.',true,'Select Intermediate CA')}
      ${textInput('signCN','Common Name','GAMAV TEST PDF SIGNER','Signer common name', '',true)}
      ${textInput('signOrg','Organization','GAMAV TEST LAB','Organization', '',true)}
      ${textInput('signOU','Organizational Unit','PDF DIGITAL SIGNATURE','Unit')}
      ${textInput('signEmail','Email address','','Optional email')}
      ${textInput('signCountry','Country','IN','2-letter country code', '',true)}
      ${selectField('RSA key size','signBits','<option value="2048" selected>2048</option><option value="3072">3072</option><option value="4096">4096</option>')}
      ${textInput('signDays','Validity (days)','825','About 27 months', '',true,false,'number')}
      ${fileInput('signIssuerKey','Optional issuer private key file','.pem,.key','Use only if issuer key is not available in this session.',false,true)}
      ${textInput('signIssuerKeyPass','Issuer key password','','If encrypted','',false,true,'password')}
      ${textInput('signProtect','Encrypted signer key export password','','Minimum 12 characters','',true,true,'password')}
    </div><div class="form-actions">${actionButton('createSigner','Issue Signer Certificate')}</div><div id="signResult"></div>`)}
    ${formCard('04 · Import existing certificate', 'Add public certificate PEM to the current inventory.', `${fileInput('importCertFile','Certificate file','.pem,.crt,.cer', 'Only public certificate files. Do not import a private key here.',false,true)}<div class="form-actions">${actionButton('importCert','Import certificate',false)}</div><div id="importCertResult"></div>`)}
  </div>`;
}

function csrView() {
  return `<div class="grid columns">${formCard('Generate PKCS#10 CSR', 'Create a new RSA key pair and a signed Certificate Signing Request.', `<div class="form-grid">
    ${textInput('csrCN','Common Name','','e.g. GAMAV TEST PDF SIGNER','',true)}
    ${textInput('csrOrg','Organization','GAMAV TEST LAB','', '',true)}
    ${textInput('csrOU','Organizational Unit','','PDF DIGITAL SIGNATURE')}
    ${textInput('csrCountry','Country','IN','2-letter country code','',true)}
    ${textInput('csrEmail','Email','','Optional email')}
    ${selectField('RSA key size','csrBits','<option value="2048" selected>2048</option><option value="3072">3072</option><option value="4096">4096</option>')}
    ${textInput('csrPassword','Private key export password','','Minimum 12 characters','Used to encrypt the exported private key.',true,true,'password')}
  </div><div class="form-actions">${actionButton('makeCsr','Generate CSR + encrypted key')}</div><div id="csrResult"></div>`)}
    <div class="card"><div class="card-head"><div><h2>Issue a certificate from a CSR</h2><p>Verify the request signature before issuing.</p></div></div><div class="card-body"><div class="form-grid">
      ${fileInput('externalCsr','PKCS#10 CSR file','.pem,.csr,.txt','CSR must be PEM encoded.',false,true)}
      ${selectField('Issuing CA','csrIssuer',certOptions('CA'),'Issuer private key must be available in this session.',true,'Select CA')}
      ${selectField('Certificate type','csrType','<option value="signer">End-entity / Signer</option><option value="intermediate">Intermediate CA</option>')}
      ${textInput('csrIssueDays','Validity (days)','825','', '',true)}
    </div><div class="form-actions">${actionButton('issueCsr','Verify CSR and issue certificate')}</div><div id="issueCsrResult"></div></div></div>
  </div>`;
}

function certificatesView() {
  return `<div class="grid" style="gap:16px">${formCard('Import and inspect certificate', 'Read an X.509 certificate and add it to your local inventory.', `${fileInput('inspectCertFile','PEM / CRT / CER file','.pem,.crt,.cer,.txt','RSA X.509 PEM certificates are supported.',false,true)}<div class="form-actions">${actionButton('inspectCert','Inspect & import')}</div><div id="certDetailResult"></div>`)}<div class="card"><div class="card-head"><div><h2>Certificate inventory</h2><p>Public certificates only. Private keys are not persisted in this inventory.</p></div><span class="tag">${store.certs.length} records</span></div>${certificateTable(store.certs)}</div></div>`;
}

function p12View() {
  return `<div class="grid columns">
    ${formCard('01 · Package P12 / PFX', 'Bundle a matching signer key and certificate with optional issuer-chain certificates.', `<div class="form-grid">
      ${fileInput('p12PrivateKey','Signer private key PEM','.pem,.key','RSA PKCS#1 / PKCS#8 PEM. Encrypted PEM is supported.',false,true)}
      ${textInput('p12KeyPass','Private-key password','','Only if the PEM key is encrypted','',false,false,'password')}
      ${fileInput('p12SignerCert','Signer / end-entity certificate','.pem,.crt,.cer','The certificate must match the private key.',false,true)}
      ${fileInput('p12ChainFiles','Intermediate / root certificates','.pem,.crt,.cer','Select multiple files. Add intermediate issuer certificates. Root is normally trusted separately.',true,true)}
      ${field('Include Root CA in P12/PFX', `<label class="switch"><input id="p12IncludeRoot" type="checkbox"> Include Root CA certificate</label>`, 'Optional. Including a root does not make a PDF reader trust it.')}
      ${fileInput('p12RootFile','Optional Root CA certificate','.pem,.crt,.cer','Only required when Include Root CA is enabled.',false,true)}
      ${textInput('p12Friendly','Friendly name','GAMAV TEST PDF SIGNER','')}
      ${selectField('Output format','p12Format','<option value="p12">.p12</option><option value="pfx">.pfx</option>')}
      ${textInput('p12Password','Container password','','Minimum 8 characters','',true,false,'password')}
      ${textInput('p12Confirm','Confirm container password','','Must match', '',true,false,'password')}
      ${selectField('Encryption preset','p12Preset','<option value="modern" selected>Modern · AES-256</option><option value="legacy">Compatibility · 3DES</option>','Use Modern unless an older importer specifically requires Legacy.',true)}
    </div><div class="form-actions">${actionButton('checkP12Inputs','Check inputs',false)}${actionButton('createP12','Create P12 / PFX')}</div><div id="p12Result"></div>`)}
    <div class="grid" style="gap:16px">
      ${formCard('02 · Extract / Inspect', 'Open an existing P12/PFX using its password.', `${fileInput('extractP12File','P12 / PFX file','.p12,.pfx,.pfx')}${textInput('extractP12Pass','Container password','','', '',true,false,'password')}<div class="form-actions">${actionButton('extractP12','Extract & inspect')}</div><div id="extractResult"></div>`)}
      ${formCard('03 · Convert PEM / DER', 'Convert a public X.509 certificate between PEM and DER Base64.', `${fileInput('convertCertFile','Certificate PEM','.pem,.crt,.cer','PEM input only for this converter.',false,true)}<div class="form-actions">${actionButton('convertDer','Export DER Base64',false)}</div><div id="convertResult"></div>`)}
    </div>
  </div>`;
}

function validatorView() {
  return `<div class="grid columns">${formCard('Validate certificate path', 'Validate a certificate path using PKIjs. Core X.509 path rules are checked; live OCSP/CRL and timestamp evidence are reported separately.', `<div class="form-grid">
    ${selectField('Signer certificate','valSigner',certOptions('Signer'),'End-entity certificate to validate.',true,'Select signer')}
    ${field('Intermediate CA certificate(s)', `<select id="valInter" multiple size=4>${store.certs.filter(c=>c.type==='Intermediate CA').map(c=>`<option value="${c.id}">${esc(c.name)}</option>`).join('')}</select>`, 'Use Ctrl / multi-select (or tap multiple options on mobile) to include all intermediate levels.', true)}
    ${selectField('Root CA certificate','valRoot',certOptions('Root CA'),'Top-level self-signed Root CA.',true,'Select root')}
    ${selectField('Local trusted Root CA','valTrustedRoot',store.trusts.map((t,i)=>`<option value="${i}">${esc(t.name)}</option>`).join(''),'Only roots in this browser trust list count as trusted.',true,'Select trust anchor')}
    ${fileInput('valCrlFiles','CA-signed CRL file(s)','.crl,.pem,.der','Optional CRL evidence issued by the relevant CA.',true,true)}
    ${fileInput('valOcspFiles','Basic OCSP response file(s)','.ocsp,.der,.pem','Optional DER or PEM OCSP response evidence from a responder.',true,true)}
  </div><div class="form-actions">${actionButton('validateChain','Build and validate chain')}</div><div id="chainResult"></div>`)}
    <aside class="side-note"><h4>Validation layers</h4><p><b>1. Path built?</b> PKIjs checks X.509 issuer chaining, signatures, dates and CA constraints.</p><p><b>2. Revocation evidence?</b> Supplied CA-signed CRLs / Basic OCSP responses are passed to the path engine.</p><p><b>3. Trusted?</b> The Root must match a certificate explicitly added to this local trust list.</p>${infoBox('No online responder is contacted automatically. Supply authentic evidence files from the issuing CA. A supplied file is not proof by itself; the path engine must accept it.','warn')}</aside>
  </div>`;
}

function trustView() {
  return `<div class="grid columns">${formCard('Add a trusted Root CA', 'Add a public self-signed Root certificate to this browser profile’s local trust list.', `${fileInput('trustRootFile','Root certificate PEM / CRT','.pem,.crt,.cer','Public certificate only. Never select a .key file.',false,true)}<div class="form-actions">${actionButton('addTrust','Add local trust anchor')}</div><div id="trustResult"></div>`)}
  <div class="card"><div class="card-head"><div><h2>Local trusted roots</h2><p>Trust entries are stored in LocalStorage on this device and browser profile.</p></div><span class="tag">${store.trusts.length} trusted roots</span></div><div class="card-body">${store.trusts.length ? store.trusts.map((t,i)=>`<div class="file-chip"><div><b>${esc(t.name)}</b><div class="muted small mono">${esc(t.fingerprint)}</div></div><button data-remove-trust="${i}">Remove</button></div>`).join('') : `<div class="empty">No Root CA has been trusted in this browser profile.</div>`}</div></div></div>`;
}

function revocationView() {
  return `<div class="grid columns">${formCard('Create a CA-signed CRL', 'Create an X.509 CRL signed by the selected issuing CA. Every selected certificate must have been issued directly by that CA.', `<div class="form-grid">
    ${selectField('Issuing CA certificate','crlIssuer',certOptions('CA'),'Select the CA that directly issued the certificates being revoked.',true,'Select issuer CA')}
    ${field('Certificates to revoke', `<select id="crlRevokedCerts" multiple size="5">${store.certs.map(c=>`<option value="${esc(c.id)}">${esc(c.name)} · ${esc(c.type)}</option>`).join('')}</select>`, 'Select one or more certificates. Use the CA that directly issued each selected certificate.', true)}
    ${selectField('Revocation reason','crlReason','<option value="keyCompromise">Key compromise</option><option value="cACompromise">CA compromise</option><option value="affiliationChanged">Affiliation changed</option><option value="superseded">Superseded</option><option value="cessationOfOperation">Cessation of operation</option><option value="certificateHold">Certificate hold</option><option value="privilegeWithdrawn">Privilege withdrawn</option>')}
    ${textInput('crlValidityDays','CRL validity (days)','7','1–30 days')}
    ${fileInput('crlIssuerKey','Optional issuer CA private key','.pem,.key','Use only when the issuer key is not available in this browser session.',false,true)}
    ${textInput('crlIssuerKeyPass','Issuer private-key password','','Only if the uploaded key is encrypted.','',false,false,'password')}
  </div><div class="form-actions">${actionButton('createSignedCrl','Create and download signed CRL')}</div><div id="createCrlResult"></div>`)}
  ${formCard('Create an OCSP request', 'Build a standards-based OCSP request for a signer certificate and its direct issuer. This does not contact the responder or create a response.', `<div class="form-grid">
    ${selectField('Signer certificate','ocspSigner',certOptions('Signer'),'Choose the end-entity certificate to check.',true,'Select signer')}
    ${selectField('Direct Issuer CA','ocspIssuer',certOptions('CA'),'Choose the CA that directly issued the selected signer certificate.',true,'Select issuer CA')}
  </div><div class="form-actions">${actionButton('createOcspRequest','Create OCSP request',false)}</div><div id="ocspRequestResult"></div>`)}
  ${formCard('Import and inspect revocation evidence', 'Use authentic CRL / Basic OCSP response files supplied by the issuing CA. Validate them in Chain Validator.', `${fileInput('evidenceCrlFiles','CRL file(s)','.crl,.pem,.der','X.509 CRL in DER or PEM format.',true,true)}${fileInput('evidenceOcspFiles','OCSP response file(s)','.ocsp,.pem,.der','BasicOCSPResponse inside OCSPResponse, DER or PEM.',true,true)}<div class="form-actions">${actionButton('inspectRevocationEvidence','Inspect evidence',false)}</div><div id="revocationEvidenceResult"></div>`)}
  ${formCard('Create an RFC 3161 timestamp request', 'Hash a local file with SHA-256 and create a .tsq request. Only the digest, not the source PDF, is included in the request. An authorized TSA response is required to obtain a timestamp.', `${fileInput('tsaFile','File to timestamp','.pdf,.txt,.bin,.doc,.docx','Choose a file; its SHA-256 digest is placed in the request.',false,true)}${textInput('tsaPolicyOid','Optional TSA policy OID','','e.g. 1.2.3.4.5.6') }<div class="form-actions">${actionButton('createTsaRequest','Create RFC 3161 request',false)}</div><div id="tsaRequestResult"></div>`)}
  ${formCard('Local test revocation register', 'Mark a certificate as revoked in this browser only. This is not an issuer-signed, publishable CRL.', `<div class="form-grid">
    ${selectField('Certificate','revokeCert',store.certs.map(c=>`<option value="${c.id}">${esc(c.name)} · ${esc(c.type)}</option>`).join(''),'Choose a certificate to mark locally revoked.',true,'Select certificate')}
    ${selectField('Reason','revokeReason','<option value="keyCompromise">Key compromise</option><option value="cessationOfOperation">Cessation of operation</option><option value="superseded">Superseded</option><option value="privilegeWithdrawn">Privilege withdrawn</option>')}
  </div><div class="form-actions">${actionButton('addRevocation','Add local revocation entry',false)}</div><div id="revokeResult"></div>`)}
  <div class="card"><div class="card-head"><div><h2>External OCSP / CRL / Timestamp endpoints</h2><p>Provider integration settings and status.</p></div><span class="tag amber">Manual integration</span></div><div class="card-body">${infoBox('OCSP requests can be generated here, but no live responder is contacted. CRL evidence can be imported and supplied to the path engine. CA-signed CRL issuance/publication and RFC 3161 TSA integration require an authorized CA/TSA endpoint and are not simulated.','warn')}<div style="height:14px"></div>${textInput('ocspUrl','OCSP responder URL','','https://ca.example/ocsp','Configuration note only; no network request is sent.')}${textInput('crlUrl','CRL distribution point URL','','https://ca.example/root.crl','Configuration note only; import authentic CRL files above.')}${textInput('tsaUrl','RFC 3161 TSA URL','','https://tsa.example/timestamp','Configuration note only; timestamping is not connected.')}</div></div>
  <div class="card"><div class="card-head"><div><h2>Local revocation entries</h2><p>Only this local test register is checked here.</p></div></div><div class="card-body">${store.revoked.length ? store.revoked.map(r=>`<div class="file-chip"><div><b>${esc(r.subject)}</b><div class="muted small">${esc(r.serial)} · ${esc(r.reason)} · ${fmtDate(r.revokedAt)}</div></div><span class="tag amber">Local only</span></div>`).join('') : `<div class="empty">No local revocation entries.</div>`}</div></div></div>`;
}

function pdfView() {
  const rootOptions = store.trusts.map((t, i) => `<option value="${i}" selected>${esc(t.name)} · ${esc(t.fingerprint.slice(0, 24))}…</option>`).join('');
  return `<div class="grid columns">${formCard('Sign a PDF using P12 / PFX', 'Create a detached CMS signature through the local Node signing service. PDF and P12/PFX bytes are sent only to your local loopback service.', `<div class="form-grid">
    ${fileInput('pdfFile','PDF document','.pdf','Select a PDF to sign.',false,true)}
    ${fileInput('pdfP12','Signer P12 / PFX','.p12,.pfx','Signer certificate and private key container.',false,true)}
    ${textInput('pdfPass','P12 / PFX password','','', '',true,false,'password')}
    ${textInput('pdfReason','Reason','Document approval','')}
    ${textInput('pdfLocation','Location','India','')}
    ${textInput('pdfContact','Contact information','','Optional contact information')}
    ${textInput('pdfSignerName','Signer display name','','Optional visible signer name')}
  </div><div class="form-actions">${actionButton('checkPdfService','Check local signing service',false)}${actionButton('signPdf','Sign PDF')}</div><div id="pdfResult"></div>`)}
  <aside class="side-note"><h4>Local signing service</h4><div id="pdfServiceStatus">Check the local service before signing.</div><hr style="border:0;border-top:1px solid #e0e8f5;margin:12px 0"><h4>Deployment boundary</h4>GitHub Pages hosts the static workspace only. PDF signing requires the included Node service running locally on this device. The service binds to 127.0.0.1 and processes uploads in memory.</aside>
  </div>
  <div class="grid columns" style="margin-top:16px">
    ${formCard('Verify an existing signed PDF', 'Verify the PDF ByteRange and detached CMS signature in this browser. Select the Root CA certificates you explicitly trust in the Local Trust Store.', `<div class="form-grid">
      ${fileInput('verifyPdfFile','Signed PDF','.pdf','Choose a PDF containing one or more digital signatures.',false,true)}
      ${field('Trusted Root CA certificates', `<select id="verifyPdfRoots" multiple size="5">${rootOptions}</select>`, 'All local trusted roots are selected by default. Clear the selection to check cryptographic integrity without establishing trust.', false)}
    </div><div class="form-actions">${actionButton('verifyPdf','Verify PDF signature',false)}</div><div id="verifyPdfResult"></div>`)}
    <aside class="side-note"><h4>Two separate results</h4><p><b>Signature integrity:</b> does the CMS signature match the bytes covered by the PDF ByteRange?</p><p><b>Certificate trust:</b> does the signer chain validate to a Root CA selected from this browser profile?</p>${infoBox('A valid cryptographic signature can still have unknown trust. “ByteRange does not cover the latest file revision” may indicate later incremental updates; it is not automatically proof of tampering.','warn')}</aside>
  </div>
  <div class="card" style="margin-top:16px"><div class="card-head"><div><h2>Validation boundaries</h2><p>Do not treat this as a complete forensic PDF or long-term validation engine.</p></div></div><div class="card-body">${infoBox('This verifier handles common adbe.pkcs7.detached and ETSI.CAdES.detached signatures using PDF ByteRange and CMS. It does not yet perform OCSP/CRL live checks, RFC 3161 timestamp verification, PAdES-LT/LTA evidence validation or full PDF permission/DocMDP analysis. Use an independent PDF reader for important documents.','warn')}</div></div>`;
}

function hardwareView() {
  return `<div class="grid section-grid">
    ${formCard('USB DSC Token', 'Hardware token integration requirements.', `${infoBox('A generic browser website cannot directly use every USB DSC token. A vendor middleware / PKCS#11 provider or a supported local bridge is required.','warn')}<div style="height:12px"></div><div class="status-row"><span class="status-dot"></span><div><b>Token detection</b><div class="muted">Not connected through a vendor middleware in this build.</div></div></div><div class="status-row"><span class="status-dot"></span><div><b>PIN operation</b><div class="muted">Must be handled by the token vendor's secure middleware.</div></div></div><div class="status-row"><span class="status-dot"></span><div><b>Non-exportable key signing</b><div class="muted">Requires PKCS#11 / vendor SDK integration.</div></div></div>`)}
    ${formCard('HSM / Remote Signing', 'Prepare a provider integration without exporting private keys.', `${textInput('pkcs11Path','PKCS#11 library path','','Configured on the local signing host')}${textInput('hsmSlot','HSM slot / token label','','Provider specific')}${textInput('cscEndpoint','CSC / remote signing endpoint','','Only configure a trusted provider')}${infoBox('PKCS#11 and CSC signing are integration interfaces, not active providers here. Do not enter real credentials in this static page.','warn')}`)}
    ${formCard('Supported local signing service', 'Local P12/PFX signer.', `${infoBox('The included local PDF service uses a P12/PFX file signer. It does not yet connect to a USB token or HSM.','')}`)}
    ${formCard('Integration checklist', 'What a production integration needs.', `<ol class="small" style="color:#5b6b82;line-height:1.9;padding-left:18px"><li>Vendor-approved middleware / PKCS#11 module.</li><li>Supported token firmware and security validation.</li><li>PIN entry through secure vendor prompt.</li><li>Signing interface that returns a raw signature or CMS object.</li><li>Certificate chain and trust validation.</li><li>Audit logging without storing PIN or private key material.</li></ol>`)}
  </div>`;
}

function auditView() {
  return `<div class="grid columns"><div class="card"><div class="card-head"><div><h2>Recent audit events</h2><p>Stored locally on this browser profile. Secret values are not written.</p></div><button class="btn small" id="exportAudit">Export JSON</button></div><div class="card-body">${store.audit.length ? `<div class="table-wrap"><table><thead><tr><th>Time</th><th>Action</th><th>Detail</th></tr></thead><tbody>${store.audit.map(a=>`<tr><td>${fmtDate(a.at)}</td><td><b>${esc(a.action)}</b></td><td class="wrap">${esc(a.detail)}</td></tr>`).join('')}</tbody></table></div>` : `<div class="empty">No audit events yet.</div>`}</div></div><div class="card"><div class="card-head"><div><h2>Export PKI inventory</h2><p>Public certificate metadata only.</p></div></div><div class="card-body">${infoBox('Inventory export omits private keys, passwords and P12/PFX files.','good')}<div class="form-actions"><button class="btn primary" id="exportInventory">Download inventory JSON</button></div><div class="form-actions"><button class="btn danger" id="clearAudit">Clear audit history</button></div></div></div></div>`;
}

function settingsView() {
  return `<div class="grid section-grid">
    ${formCard('Local storage policy', 'Where data is kept in this browser profile.', `<div class="status-row"><span class="status-dot ok"></span><div><b>Private keys</b><div class="muted">Kept in JavaScript memory only. Reloading the page clears the session keys.</div></div></div><div class="status-row"><span class="status-dot ok"></span><div><b>Trust anchors</b><div class="muted">Public Root certificates saved to LocalStorage.</div></div></div><div class="status-row"><span class="status-dot ok"></span><div><b>Audit log</b><div class="muted">Local actions and public metadata only.</div></div></div><div class="status-row"><span class="status-dot"></span><div><b>Backups</b><div class="muted">No automatic private-key backup is created.</div></div></div>`)}
    ${formCard('Security boundary', 'This is a personal test PKI, not a public CA.', `${infoBox('Do not issue certificates to people or systems unless you are authorized to identify them. A self-generated Root CA is trusted only where a verifier explicitly installs it.','danger')}<p class="small muted" style="line-height:1.7">The toolkit does not provide identity proofing, CA accreditation, government DSC status, eSign services or global browser trust. Publicly hosted GitHub Pages code can be changed by repository maintainers, so avoid loading important private keys from a build you have not audited.</p>`)}
    ${formCard('Session tools', 'Clear sensitive in-memory session data.', `<div class="danger-zone"><b>Clear session keys</b><p class="muted small">Removes private keys held in memory. Export encrypted backups first if needed.</p><button class="btn danger" id="clearKeys">Clear in-memory keys</button></div><div class="form-actions"><button class="btn danger" id="resetLocal">Clear local trust, revocation and audit records</button></div>`)}
    ${formCard('Build information', 'Dependencies used in this project.', `<ul class="small muted" style="line-height:1.9;padding-left:18px"><li>node-forge — RSA, X.509 and PKCS#12 operations.</li><li>pdf-lib — PDF placeholder preparation.</li><li>@signpdf — detached CMS/PDF signing workflow.</li><li>Express + Multer — local signing service.</li><li>Vite — static frontend build.</li></ul>`)}
  </div>`;
}

function renderView() {
  const fn = { dashboard: dashboardView, keys: keysView, hierarchy: hierarchyView, csr: csrView, certificates: certificatesView, p12: p12View, validator: validatorView, trust: trustView, revocation: revocationView, pdf: pdfView, hardware: hardwareView, audit: auditView, settings: settingsView }[store.view];
  return fn ? fn() : dashboardView();
}

function render() { $('#app').innerHTML = shell(); bindCommon(); bindView(); }
function goto(view) { store.view = view; render(); window.scrollTo({ top: 0, behavior: 'smooth' }); }
function bindCommon() {
  $$('[data-view]').forEach(b => b.addEventListener('click', () => { $('#sidebar').classList.remove('open'); $('#scrim').classList.remove('show'); goto(b.dataset.view); }));
  $$('[data-goto]').forEach(b => b.addEventListener('click', () => goto(b.dataset.goto)));
  $('#menuToggle')?.addEventListener('click', () => { $('#sidebar').classList.toggle('open'); $('#scrim').classList.toggle('show'); });
  $('#scrim')?.addEventListener('click', () => { $('#sidebar').classList.remove('open'); $('#scrim').classList.remove('show'); });
  $('#quickAudit')?.addEventListener('click', () => { audit('Manual audit note', 'User added a workspace audit marker.'); toast('Audit note added.'); if (store.view === 'audit') render(); });
  $$('[data-cert-view]').forEach(b => b.addEventListener('click', () => showCertificateDetail(b.dataset.certView)));
  $$('[data-remove-trust]').forEach(b => b.addEventListener('click', () => { store.trusts.splice(Number(b.dataset.removeTrust),1); saveTrusts(); audit('Trust anchor removed'); render(); toast('Trust anchor removed.'); }));
}

function requireFormValue(id) { const v = $(`#${id}`)?.value?.trim(); if (!v) throw new Error(`Please complete ${id}.`); return v; }
function currentEntityBySelect(id) { const rec = getRecord(requireFormValue(id)); if (!rec) throw new Error('Selected certificate was not found.'); return rec; }
function exportEntity(rec, encryptedKey, password) {
  downloadText(rec.pem, `${safeName(rec.name)}.crt`, 'application/x-pem-file');
  if (encryptedKey && password) downloadText(privateKeyToPem(encryptedKey, password), `${safeName(rec.name)}-PRIVATE-KEY-ENCRYPTED.pem`, 'application/x-pem-file');
}
function renderCreatedResult(target, rec, exportPassword = '') {
  $(target).innerHTML = `<div class="notice good" style="margin-top:14px"><b>${esc(rec.type)} created successfully.</b><div>${esc(rec.name)}</div><div class="small mono" style="margin-top:5px">SHA-256: ${esc(rec.fingerprint)}</div><div class="form-actions"><button class="btn small" data-download-cert="${rec.id}">Download certificate</button><button class="btn small" data-export-key="${rec.id}">Export encrypted private key</button></div></div>`;
  $$('[data-download-cert]').forEach(b => b.addEventListener('click', () => { const r=getRecord(b.dataset.downloadCert); downloadText(r.pem, `${safeName(r.name)}.crt`, 'application/x-pem-file'); }));
  $$('[data-export-key]').forEach(b => b.addEventListener('click', () => { const r=getRecord(b.dataset.exportKey); const k=getKey(r.id); const pass=exportPassword || prompt('Enter a strong export password (12+ characters). This password will not be stored in the page:'); if (!pass || pass.length < 12) return toast('Use at least 12 characters for encrypted key export.','error'); downloadText(privateKeyToPem(k,pass), `${safeName(r.name)}-PRIVATE-KEY-ENCRYPTED.pem`, 'application/x-pem-file'); audit('Encrypted private key exported', r.name); }));
}

function bindView() {
  if (store.view === 'keys') bindKeys();
  if (store.view === 'hierarchy') bindHierarchy();
  if (store.view === 'csr') bindCsr();
  if (store.view === 'certificates') bindCertificates();
  if (store.view === 'p12') bindP12();
  if (store.view === 'validator') bindValidator();
  if (store.view === 'trust') bindTrust();
  if (store.view === 'revocation') bindRevocation();
  if (store.view === 'pdf') bindPdf();
  if (store.view === 'audit') bindAudit();
  if (store.view === 'settings') bindSettings();
}

function bindKeys() {
  let last = null;
  $('#generateKey')?.addEventListener('click', async () => {
    try { const bits = Number($('#keyBits').value); toast(`Generating RSA ${bits} key pair…`,'success'); last = await generateRsaKeyPair(bits); $('#exportKey').disabled = false; $('#keyResult').innerHTML = infoBox(`RSA ${bits}-bit key pair generated in memory. Export only an encrypted private-key file. Public Key is available below.`, 'good') + `<div class="form-actions"><button class="btn small" id="downloadPublicKey">Download public key PEM</button></div>`; $('#downloadPublicKey').onclick=()=>downloadText(publicKeyToPem(last.publicKey),'GAMAV-PUBLIC-KEY.pem'); audit('RSA key pair generated',`${bits} bits`); toast('Key pair generated.'); }
    catch(e){toast(e.message,'error');}
  });
  $('#exportKey')?.addEventListener('click', () => { try { if(!last) throw new Error('Generate a key pair first.'); const pass=requireFormValue('keyProtect'); if(pass.length<12) throw new Error('Use at least 12 characters.'); downloadText(privateKeyToPem(last.privateKey,pass),`${safeName($('#keyName').value || 'GAMAV-KEY')}-ENCRYPTED.pem`,'application/x-pem-file'); audit('Encrypted private key exported'); toast('Encrypted private key downloaded.'); } catch(e){toast(e.message,'error');} });
}

function bindHierarchy() {
  $('#createRoot')?.addEventListener('click', async () => {
    try {
      const pass=requireFormValue('rootPass'); if(pass.length<12) throw new Error('Use at least 12 characters for private-key export.');
      const res=await createRootCA({cn:requireFormValue('rootCN'),organization:requireFormValue('rootOrg'),unit:$('#rootOU').value,country:requireFormValue('rootCountry'),bits:Number($('#rootBits').value),days:Number(requireFormValue('rootDays')),pathLen:Number(requireFormValue('rootPath'))});
      const rec=addCertRecord(res,certCommonName(res.cert));
      renderCreatedResult('#rootResult',rec,pass); toast('Root CA created. Add its public certificate to Trust Store explicitly when ready.');
    } catch(e){toast(e.message,'error');}
  });
  $('#createIntermediate')?.addEventListener('click', async () => {
    try {
      const issuer=currentEntityBySelect('interIssuer'); const uploaded=$('#interIssuerKey').files[0]; const key=keyForIssuer(issuer.id,uploaded?await readText(uploaded):'', $('#interIssuerKeyPass').value);
      const pass=requireFormValue('interProtect'); if(pass.length<12) throw new Error('Use at least 12 characters for encrypted key export.');
      const res=await createIntermediateCA({cn:requireFormValue('interCN'),organization:requireFormValue('interOrg'),unit:$('#interOU').value,country:requireFormValue('interCountry'),bits:Number($('#interBits').value),days:Number(requireFormValue('interDays')),pathLen:Number(requireFormValue('interPath'))},parseCertificate(issuer.pem),key);
      const rec=addCertRecord(res,certCommonName(res.cert)); renderCreatedResult('#interResult',rec,pass); toast('Intermediate CA issued.');
    } catch(e){toast(e.message,'error');}
  });
  $('#createSigner')?.addEventListener('click', async () => {
    try {
      const issuer=currentEntityBySelect('signIssuer'); const uploaded=$('#signIssuerKey').files[0]; const key=keyForIssuer(issuer.id,uploaded?await readText(uploaded):'', $('#signIssuerKeyPass').value);
      const pass=requireFormValue('signProtect'); if(pass.length<12) throw new Error('Use at least 12 characters for encrypted key export.');
      const res=await createSignerCertificate({cn:requireFormValue('signCN'),organization:requireFormValue('signOrg'),unit:$('#signOU').value,country:requireFormValue('signCountry'),email:$('#signEmail').value,bits:Number($('#signBits').value),days:Number(requireFormValue('signDays'))},parseCertificate(issuer.pem),key);
      const rec=addCertRecord(res,certCommonName(res.cert)); renderCreatedResult('#signResult',rec,pass); toast('Signer Certificate issued.');
    } catch(e){toast(e.message,'error');}
  });
  $('#importCert')?.addEventListener('click', async () => { try { const pem=await readText($('#importCertFile').files[0]); const rec=addImportedCert(pem); $('#importCertResult').innerHTML=infoBox(`Imported ${esc(rec.name)} successfully.`, 'good'); toast('Certificate imported.'); } catch(e){toast(e.message,'error');} });
}

function bindCsr() {
  $('#makeCsr')?.addEventListener('click', async () => { try { const pass=requireFormValue('csrPassword'); if(pass.length<12) throw new Error('Use at least 12 characters.'); const result=await createCsr({cn:requireFormValue('csrCN'),organization:requireFormValue('csrOrg'),unit:$('#csrOU').value,country:requireFormValue('csrCountry'),email:$('#csrEmail').value,bits:Number($('#csrBits').value)}); downloadText(result.csrPem,`${safeName($('#csrCN').value)}.csr`); downloadText(privateKeyToPem(parsePrivateKey(result.keyPem),pass),`${safeName($('#csrCN').value)}-PRIVATE-KEY-ENCRYPTED.pem`); $('#csrResult').innerHTML=infoBox('CSR created and its matching encrypted private key downloaded. Store both safely. The CSR alone does not contain the private key.','good'); audit('CSR generated',$('#csrCN').value); toast('CSR and encrypted key downloaded.'); } catch(e){toast(e.message,'error');} });
  $('#issueCsr')?.addEventListener('click', async () => { try { const csrPem=await readText($('#externalCsr').files[0]); const issuer=currentEntityBySelect('csrIssuer'); const key=getKey(issuer.id); if(!key) throw new Error('Issuer private key is not available in this session.'); const cert=issueFromCsr(csrPem,parseCertificate(issuer.pem),key,{kind:$('#csrType').value,days:Number(requireFormValue('csrIssueDays'))}); const rec=addCertRecord({cert,certPem:certificateToPem(cert),type:$('#csrType').value==='intermediate'?'Intermediate CA':'Signer'},certCommonName(cert)); $('#issueCsrResult').innerHTML=infoBox(`CSR signature verified. Certificate issued: ${esc(rec.name)}.`, 'good'); downloadText(rec.pem,`${safeName(rec.name)}.crt`); toast('CSR verified and certificate issued.'); } catch(e){toast(e.message,'error');} });
}

function showCertificateDetail(id) {
  const rec=getRecord(id); if(!rec) return;
  const s=certSummary(parseCertificate(rec.pem));
  const html=`<div class="card" style="margin-top:14px"><div class="card-head"><div><h2>${esc(s.commonName)}</h2><p>${esc(rec.type)} · SHA-256 fingerprint</p></div><button class="btn small" id="closeCertDetail">Close</button></div><div class="card-body"><div class="form-grid">${Object.entries({Subject:s.subject,Issuer:s.issuer,Serial:s.serial,'Valid from':fmtDate(s.notBefore),'Valid to':fmtDate(s.notAfter),'CA certificate':s.isCA?'Yes':'No','Path length':s.pathLen ?? '—','Key usage':s.keyUsage,'Public key':`${s.keyAlgorithm} ${s.keyBits || ''}`,'Signature OID':s.signatureOid,Fingerprint:s.fingerprint}).map(([k,v])=>`<div class="field"><label>${esc(k)}</label><div class="mono small">${esc(String(v))}</div></div>`).join('')}</div><div class="form-actions"><button class="btn small" id="detailDownload">Download PEM</button><button class="btn small" id="detailTrust">Add to trust (only if Root)</button><button class="btn small danger" id="detailDelete">Remove from inventory</button></div></div></div>`;
  const existing=$('#detailPanel'); existing?.remove(); $('#viewContent').insertAdjacentHTML('beforeend',`<div id="detailPanel">${html}</div>`);
  $('#closeCertDetail').onclick=()=>$('#detailPanel').remove();
  $('#detailDownload').onclick=()=>downloadText(rec.pem,`${safeName(rec.name)}.crt`);
  $('#detailTrust').onclick=()=>{if(!s.isCA || s.issuer!==s.subject){toast('Only a self-signed Root CA should be added as a trust anchor.','error');return;} if(!store.trusts.some(t=>t.fingerprint===rec.fingerprint)){store.trusts.push({name:rec.name,pem:rec.pem,fingerprint:rec.fingerprint,addedAt:new Date().toISOString()});saveTrusts();audit('Trust anchor added',rec.name);toast('Root CA added to local trust store.');}else toast('Already trusted.');};
  $('#detailDelete').onclick=()=>{store.certs=store.certs.filter(c=>c.id!==id);store.keys.delete(id);audit('Certificate removed',rec.name);render();toast('Certificate removed from session.');};
}
function bindCertificates() {
  $('#inspectCert')?.addEventListener('click', async () => { try { const pem=await readText($('#inspectCertFile').files[0]); const rec=addImportedCert(pem); const s=certSummary(parseCertificate(rec.pem)); $('#certDetailResult').innerHTML=`<div class="notice good" style="margin-top:12px">Certificate imported. <b>${esc(s.commonName)}</b><div class="small mono">${esc(s.fingerprint)}</div></div>`; render(); showCertificateDetail(rec.id); toast('Certificate inspected and imported.'); } catch(e){toast(e.message,'error');} });
}

function bindP12() {
  $('#checkP12Inputs')?.addEventListener('click', async () => { try { const keyPem=await readText($('#p12PrivateKey').files[0]); const certPem=await readText($('#p12SignerCert').files[0]); const key=parsePrivateKey(keyPem,$('#p12KeyPass').value); const cert=parseCertificate(certPem); if(!matchKeyToCertificate(key,cert)) throw new Error('Private Key does not match Signer Certificate.'); $('#p12Result').innerHTML=infoBox('Private key and signer certificate match. Inputs are ready for packaging.','good'); toast('Key pair match passed.'); } catch(e){toast(e.message,'error');} });
  $('#createP12')?.addEventListener('click', async () => { try {
    const pass=requireFormValue('p12Password'); if(pass!==requireFormValue('p12Confirm')) throw new Error('Container passwords do not match.');
    const keyFile=$('#p12PrivateKey').files[0], certFile=$('#p12SignerCert').files[0];
    const chainFiles=[...$('#p12ChainFiles').files];
    if(!keyFile || !certFile) throw new Error('Choose the signer private key and signer certificate.');
    const chainPems=await Promise.all(chainFiles.map(readText));
    const includeRoot=$('#p12IncludeRoot').checked;
    const rootFile=$('#p12RootFile').files[0];
    const rootPem=rootFile?await readText(rootFile):'';
    if(includeRoot && !rootPem) throw new Error('Choose the Root CA public certificate file or turn off Include Root CA.');
    const result=packagePkcs12({privateKeyPem:await readText(keyFile),privateKeyPassword:$('#p12KeyPass').value,signerPem:await readText(certFile),chainPems,rootPem,includeRoot,password:pass,friendlyName:$('#p12Friendly').value,legacy:$('#p12Preset').value==='legacy'});
    const ext=$('#p12Format').value; downloadBlob(bytesToBlob(result.bytes,'application/x-pkcs12'),`${safeName($('#p12Friendly').value || 'GAMAV-SIGNER')}.${ext}`);
    $('#p12Result').innerHTML=infoBox(`P12/PFX created. Key match verified. ${result.certificates.length} certificate(s) included. Root trust remains a separate verifier setting.`, 'good') + `<div class="small muted" style="margin-top:8px">${result.certificates.map(c=>`<div>• ${esc(c.commonName)} · ${esc(c.isCA?'CA':'End entity')}</div>`).join('')}</div>`;
    audit('P12/PFX packaged',`${result.certificates.length} certificates; ${ext}; ${$('#p12Preset').value}`); toast('P12/PFX package downloaded.');
  } catch(e){toast(e.message,'error');} });
  $('#extractP12')?.addEventListener('click', async () => { try { const file=$('#extractP12File').files[0]; const result=extractPkcs12(await file.arrayBuffer(),requireFormValue('extractP12Pass')); $('#extractResult').innerHTML=infoBox(`P12 opened. Matching private key and signer certificate found. ${result.certificates.length} certificates extracted.`, 'good') + `<div class="form-actions"><button class="btn small" id="exportExtractedKey">Download encrypted private key</button><button class="btn small" id="exportExtractedSigner">Download signer certificate</button><button class="btn small" id="exportExtractedChain">Download chain PEM</button></div><div class="small muted" style="margin-top:10px">${result.certificates.map(c=>`<div>• ${esc(c.commonName)} — ${esc(c.isCA?'CA certificate':'End-entity')}</div>`).join('')}</div>`;
      $('#exportExtractedKey').onclick=()=>{const p=prompt('Set a new encryption password (12+ characters):');if(!p||p.length<12){toast('Password must be at least 12 characters.','error');return;} downloadText(privateKeyToPem(parsePrivateKey(result.privateKeyPem),p),'GAMAV-EXTRACTED-KEY-ENCRYPTED.pem');};
      $('#exportExtractedSigner').onclick=()=>downloadText(result.signerPem,'GAMAV-EXTRACTED-SIGNER.crt');
      $('#exportExtractedChain').onclick=()=>downloadText(result.chainPems.join('\n'),'GAMAV-EXTRACTED-CHAIN.pem');
      audit('P12/PFX extracted',`${result.certificates.length} certificates`); toast('P12/PFX inspected.');
    } catch(e){toast(e.message,'error');} });
  $('#convertDer')?.addEventListener('click', async () => { try { const pem=await readText($('#convertCertFile').files[0]); const der=pemToDerBase64(pem); downloadText(der,'GAMAV-CERTIFICATE-DER-BASE64.txt'); $('#convertResult').innerHTML=infoBox('DER Base64 export created.','good'); } catch(e){toast(e.message,'error');} });
}

function bindValidator() {
  $('#validateChain')?.addEventListener('click', async () => { try {
    const signer=currentEntityBySelect('valSigner');
    const intermediateIds=[...$('#valInter').selectedOptions].map(o=>o.value);
    const intermediates=intermediateIds.map(id=>getRecord(id)).filter(Boolean);
    const root=currentEntityBySelect('valRoot');
    const trustedIndex=$('#valTrustedRoot').value;
    const trusted=trustedIndex===''?[]:[store.trusts[Number(trustedIndex)].pem];
    const crlFiles=[...($('#valCrlFiles')?.files || [])];
    const ocspFiles=[...($('#valOcspFiles')?.files || [])];
    const result=await validatePkijsCertificatePath({signerPem:signer.pem,intermediatePems:intermediates.map(c=>c.pem),rootPem:root.pem,trustedRootPems:trusted,crlFiles,ocspFiles});
    const status=result.status==='trusted'?['VALID · TRUSTED','good']:result.status==='unknown'?['PATH VALID · TRUST UNKNOWN','warn']:['INVALID / INCOMPLETE PATH','danger'];
    const chainMarkup=result.path.length?result.path.map((c,i)=>`<div class="chain-node"><span class="node-icon">${i===0?'✍':i===result.path.length-1?'◈':'⬡'}</span><div><b>${esc(c.subject)}</b><small>Issuer: ${esc(c.issuer)}</small></div><span class="tag">${c.isCA?'CA':'Signer'}</span></div>${i<result.path.length-1?'<div class="chain-arrow">↑ issued by</div>':''}`).join(''):'<div class="empty">The validator did not return a certificate path.</div>';
    $('#chainResult').innerHTML=`<div class="notice ${status[1]}" style="margin-top:14px"><b>${status[0]}</b><div>${esc(result.resultMessage)}</div></div><div class="chain" style="margin-top:14px">${chainMarkup}</div><div class="card" style="margin-top:14px"><div class="card-head"><h3>Validation checks</h3></div><div class="card-body">${result.report.map(r=>`<div class="status-row"><span class="status-dot ${r.skipped?'':r.ok?'ok':'bad'}"></span><div><b>${esc(r.label)}</b><div class="muted">${esc(r.detail)}</div></div><span class="tag ${r.skipped?'amber':r.ok?'green':'red'}">${r.skipped?'NOT CHECKED':r.ok?'PASS':'FAIL'}</span></div>`).join('')}</div></div>`;
    audit('Certificate path validated',result.status);
    toast(`Chain result: ${result.status.toUpperCase()}`,result.status==='invalid'?'error':'success');
  } catch(e){toast(e.message,'error');} });
}

function bindTrust() {
  $('#addTrust')?.addEventListener('click', async () => { try { const pem=await readText($('#trustRootFile').files[0]); const cert=parseCertificate(pem); const summary=certSummary(cert); if(!summary.isCA || summary.subject!==summary.issuer) throw new Error('Trust anchor must be a self-issued CA certificate (CA:TRUE).'); try { if(!cert.verify(cert.publicKey)) throw new Error('Root self-signature is invalid.'); } catch { throw new Error('Root self-signature verification failed.'); } if(store.trusts.some(t=>t.fingerprint===summary.fingerprint)) throw new Error('This Root CA is already trusted.'); store.trusts.push({name:summary.commonName,pem:certificateToPem(cert),fingerprint:summary.fingerprint,addedAt:new Date().toISOString()}); saveTrusts(); audit('Trust anchor added',summary.commonName); render(); toast('Root CA added to local trust store.'); } catch(e){toast(e.message,'error');} });
}

function bindRevocation() {
  $('#addRevocation')?.addEventListener('click', () => { try { const rec=currentEntityBySelect('revokeCert'); const entry=generateLocalTestRevocationEntry(rec.pem,$('#revokeReason').value); if(store.revoked.some(r=>r.fingerprint===entry.fingerprint)) throw new Error('This certificate is already in the local revocation register.'); store.revoked.push(entry); saveRevocations(); audit('Local test revocation entry added',entry.subject); $('#revokeResult').innerHTML=infoBox('Local revocation entry added. This is not a CA-signed CRL and is not published to relying applications.','warn'); toast('Local revocation entry added.'); } catch(e){toast(e.message,'error');} });
  $('#createSignedCrl')?.addEventListener('click', async () => { try {
    const issuer=currentEntityBySelect('crlIssuer');
    const ids=[...$('#crlRevokedCerts').selectedOptions].map(option=>option.value);
    if(!ids.length) throw new Error('Select at least one certificate to revoke.');
    const keyFile=$('#crlIssuerKey').files[0];
    const keyPem=keyFile?await readText(keyFile):'';
    const issuerKey=keyForIssuer(issuer.id,keyPem,$('#crlIssuerKeyPass').value);
    if(!matchKeyToCertificate(issuerKey,parseCertificate(issuer.pem))) throw new Error('The CA private key does not match the selected issuer certificate.');
    const revokedCertificatePems=ids.map(id=>{const item=getRecord(id);return {name:item.name,pem:item.pem,reason:$('#crlReason').value};});
    const result=await createSignedCrl({issuerPem:issuer.pem,issuerPrivateKeyPem:privateKeyToPem(issuerKey),revokedCertificatePems,validityDays:Number($('#crlValidityDays').value||7)});
    downloadBlob(bytesToBlob(result.der,'application/pkix-crl'),'GAMAV-TEST-CA-SIGNED.crl');
    downloadText(result.pem,'GAMAV-TEST-CA-SIGNED-CRL.pem');
    $('#createCrlResult').innerHTML=infoBox(`CA-signed test CRL created by ${esc(issuer.name)}. It contains ${result.revokedCount} revoked certificate(s). Import it in Chain Validator to test revocation handling.`, 'good');
    audit('CA-signed test CRL created',`${result.revokedCount} entries; issuer ${issuer.name}`); toast('Signed CRL downloaded.');
  } catch(e){$('#createCrlResult').innerHTML=infoBox(esc(e.message),'warn');toast(e.message,'error');} });
  $('#createOcspRequest')?.addEventListener('click', async () => { try {
    const signer=currentEntityBySelect('ocspSigner'); const issuer=currentEntityBySelect('ocspIssuer');
    const result=await createOcspRequest({signerPem:signer.pem,issuerPem:issuer.pem,includeNonce:true});
    downloadBlob(bytesToBlob(result.der,'application/ocsp-request'),'GAMAV-OCSP-REQUEST.der');
    downloadText(result.pem,'GAMAV-OCSP-REQUEST.pem');
    $('#ocspRequestResult').innerHTML=infoBox(`OCSP request created for ${esc(signer.name)}. The selected issuer verified the signer certificate. No responder was contacted; send this request to your CA's authorized OCSP endpoint using an approved client.`, 'good');
    audit('OCSP request created',signer.name); toast('OCSP request files downloaded.');
  } catch(e){toast(e.message,'error');} });
  $('#createTsaRequest')?.addEventListener('click', async () => { try {
    const file=$('#tsaFile').files[0];
    const result=await createTimestampRequest(file,$('#tsaPolicyOid').value);
    downloadBlob(bytesToBlob(result.der,'application/timestamp-query'),`${safeName(file.name)}.tsq`);
    downloadText(JSON.stringify({protocol:'RFC3161',fileName:result.fileName,fileSize:result.fileSize,hashAlgorithm:'SHA-256',messageImprint:result.digestHex,nonce:result.nonceHex,policyOid:result.policyOid,createdAt:new Date().toISOString(),note:'This request does not include the source file. Submit the .tsq to an authorized TSA and verify the signed response separately.'},null,2),`${safeName(file.name)}-timestamp-request.json`,'application/json');
    $('#tsaRequestResult').innerHTML=infoBox(`RFC 3161 request created. SHA-256: ${esc(result.digestHex)}. Only the hash and nonce are included in the .tsq file. No TSA was contacted and no trusted timestamp has been issued yet.`, 'good');
    audit('RFC 3161 timestamp request created',file.name); toast('Timestamp request downloaded.');
  } catch(e){$('#tsaRequestResult').innerHTML=infoBox(esc(e.message),'warn');toast(e.message,'error');} });
  $('#inspectRevocationEvidence')?.addEventListener('click', async () => { try {
    const result=await parseRevocationEvidence({crlFiles:[...$('#evidenceCrlFiles').files],ocspFiles:[...$('#evidenceOcspFiles').files]});
    $('#revocationEvidenceResult').innerHTML=infoBox(`Parsed ${result.crlCount} CRL file(s) and ${result.ocspCount} Basic OCSP response(s). Parsing alone does not establish authenticity or freshness; select the files in Chain Validator to pass them to the PKIjs path engine.`, 'good');
    audit('Revocation evidence parsed',`${result.crlCount} CRLs, ${result.ocspCount} OCSP responses`); toast('Revocation evidence parsed.');
  } catch(e){$('#revocationEvidenceResult').innerHTML=infoBox(esc(e.message),'warn');toast(e.message,'error');} });
}

async function checkPdfService() {
  const res=await fetch('/api/health'); if(!res.ok) throw new Error('Local signing service returned an error.'); return res.json();
}
function bindPdf() {
  $('#checkPdfService')?.addEventListener('click', async () => { try { const data=await checkPdfService(); $('#pdfServiceStatus').innerHTML=`<span class="tag green">ONLINE</span><div class="small muted" style="margin-top:7px">${esc(data.name)} · ${esc(data.version)}</div>`; toast('Local PDF signing service is online.'); } catch(e){ $('#pdfServiceStatus').innerHTML='<span class="tag red">OFFLINE</span><div class="small muted" style="margin-top:7px">Start the local Node service using the README instructions.</div>'; toast('Local signing service is not available.','error'); } });
  $('#signPdf')?.addEventListener('click', async () => { try { const pdf=$('#pdfFile').files[0], p12=$('#pdfP12').files[0]; if(!pdf || !p12) throw new Error('Choose a PDF and a P12/PFX file.'); const body=new FormData(); body.append('pdf',pdf); body.append('p12',p12); body.append('password',requireFormValue('pdfPass')); body.append('reason',$('#pdfReason').value); body.append('location',$('#pdfLocation').value); body.append('contactInfo',$('#pdfContact').value); body.append('name',$('#pdfSignerName').value); const result=await fetch('/api/pdf/sign',{method:'POST',body}); if(!result.ok){const err=await result.json().catch(()=>({error:'Signing failed.'})); throw new Error(err.error || 'PDF signing failed.');} const blob=await result.blob(); downloadBlob(blob,`${pdf.name.replace(/\.pdf$/i,'')}-GAMAV-SIGNED.pdf`); $('#pdfResult').innerHTML=infoBox('Signed PDF generated by the local signing service. Open it in a PDF signature-aware reader and independently validate its cryptographic signature and certificate path.','good'); audit('PDF signed via local service',pdf.name); toast('Signed PDF downloaded.'); } catch(e){toast(e.message,'error');} });
  $('#verifyPdf')?.addEventListener('click', async () => { try {
    const file = $('#verifyPdfFile').files[0];
    if (!file) throw new Error('Choose a signed PDF first.');
    const selected = [...$('#verifyPdfRoots').selectedOptions].map((option) => store.trusts[Number(option.value)]).filter(Boolean);
    const result = await verifySignedPdf(file, selected.map((root) => root.pem));
    const signatureCards = result.signatures.map((sig) => {
      const status = sig.cryptographicValid ? (sig.trusted ? ['SIGNATURE VALID · TRUSTED', 'good'] : ['SIGNATURE VALID · TRUST UNKNOWN', 'warn']) : ['SIGNATURE INVALID', 'danger'];
      const signerRows = sig.signers.map((signer) => `<div class="status-row"><span class="status-dot ${signer.signatureValid ? 'ok' : 'bad'}"></span><div><b>Signer ${signer.signerIndex}: ${signer.signatureValid ? 'CMS signature valid' : 'CMS signature invalid'}</b><div class="muted small wrap">${esc(signer.signer)}</div><div class="muted small">Certificate path: ${esc(signer.trustMessage)}</div></div><span class="tag ${signer.trustValid ? 'green' : 'amber'}">${signer.trustValid ? 'TRUSTED' : 'NOT ESTABLISHED'}</span></div>`).join('');
      return `<div class="card" style="margin-top:12px"><div class="card-head"><div><h3>Signature ${sig.index}</h3><p>${sig.signatureCount} CMS signer(s) · ${sig.embeddedCertificateCount} embedded certificate(s)</p></div><span class="tag ${status[1]}">${status[0]}</span></div><div class="card-body">${signerRows}<div class="status-row"><span class="status-dot ${sig.coversWholeFile ? 'ok' : 'amber'}"></span><div><b>ByteRange reaches end of file</b><div class="muted small">${sig.coversWholeFile ? 'Yes — this signature covers the current file length.' : 'No — later incremental updates or additional revisions may exist. Review the PDF history in a dedicated viewer.'}</div></div></div></div></div>`;
    }).join('');
    const hasInvalid = result.signatures.some((sig) => !sig.cryptographicValid);
    const allTrusted = result.signatures.every((sig) => sig.trusted);
    const overall = hasInvalid ? ['ONE OR MORE SIGNATURES INVALID', 'danger'] : allTrusted ? ['SIGNATURES VALID · TRUSTED ROOT PATH', 'good'] : ['SIGNATURE INTEGRITY VALID · TRUST NOT ESTABLISHED', 'warn'];
    $('#verifyPdfResult').innerHTML = `<div class="notice ${overall[1]}" style="margin-top:14px"><b>${overall[0]}</b><div>${result.signatures.length} signature(s) detected · ${result.trustedRootCount} trusted Root CA(s) selected · ${(result.fileSize / 1024).toFixed(1)} KB</div></div>${signatureCards}<p class="muted small" style="margin-top:10px">${esc(result.note)}</p>`;
    audit('PDF signature verification', `${file.name}: ${overall[0]}`);
    toast('PDF signature analysis completed.', hasInvalid ? 'error' : 'success');
  } catch (e) { $('#verifyPdfResult').innerHTML = infoBox(e.message, 'warn'); toast(e.message, 'error'); } });
}
function bindAudit() {
  $('#exportAudit')?.addEventListener('click',()=>downloadText(JSON.stringify(store.audit,null,2),'GAMAV-AUDIT-LOG.json','application/json'));
  $('#exportInventory')?.addEventListener('click',()=>downloadText(JSON.stringify(store.certs.map(c=>({name:c.name,type:c.type,createdAt:c.createdAt,fingerprint:c.fingerprint,summary:certSummary(parseCertificate(c.pem))})),null,2),'GAMAV-PKI-INVENTORY.json','application/json'));
  $('#clearAudit')?.addEventListener('click',()=>{if(confirm('Clear local audit history?')){store.audit=[];localStorage.setItem('gamav-pki-audit','[]');render();toast('Audit history cleared.');}});
}
function bindSettings() {
  $('#clearKeys')?.addEventListener('click',()=>{store.keys.clear();audit('In-memory private keys cleared');toast('In-memory keys cleared.');});
  $('#resetLocal')?.addEventListener('click',()=>{if(confirm('Remove local Root trust entries, local revocations and audit history?')){store.trusts=[];store.revoked=[];store.audit=[];saveTrusts();saveRevocations();localStorage.setItem('gamav-pki-audit','[]');render();toast('Local records cleared.');}});
}

render();
