import express from 'express';
import multer from 'multer';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { PDFDocument, StandardFonts, rgb } from 'pdf-lib';
import { pdflibAddPlaceholder } from '@signpdf/placeholder-pdf-lib';
import { P12Signer } from '@signpdf/signer-p12';
import signpdf from '@signpdf/signpdf';
import { SUBFILTER_ETSI_CADES_DETACHED } from '@signpdf/utils';

const app = express();
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 25 * 1024 * 1024, files: 2 }
});
const PORT = Number(process.env.GAMAV_PKI_PORT || 8787);
const HOST = process.env.GAMAV_PKI_HOST || '127.0.0.1';

app.disable('x-powered-by');
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
  next();
});

app.get('/api/health', (_req, res) => {
  res.json({ status: 'ok', name: 'GAMAV Local PDF Signing Service', version: '1.0.0', bind: HOST });
});

app.post('/api/pdf/sign', upload.fields([{ name: 'pdf', maxCount: 1 }, { name: 'p12', maxCount: 1 }]), async (req, res) => {
  try {
    const pdfFile = req.files?.pdf?.[0];
    const p12File = req.files?.p12?.[0];
    const password = String(req.body?.password ?? '');
    if (!pdfFile || !p12File) return res.status(400).json({ error: 'Choose both a PDF and a P12/PFX certificate file.' });
    if (!password) return res.status(400).json({ error: 'P12/PFX password is required.' });
    if (pdfFile.buffer.subarray(0, 5).toString('ascii') !== '%PDF-') return res.status(400).json({ error: 'The selected document does not appear to be a PDF.' });
    if (p12File.buffer.length < 64) return res.status(400).json({ error: 'P12/PFX file is too small or invalid.' });

    const pdfDoc = await PDFDocument.load(pdfFile.buffer, { ignoreEncryption: false });
    const pages = pdfDoc.getPages();
    if (!pages.length) throw new Error('The PDF has no pages.');
    const page = pages[0];
    const { width, height } = page.getSize();
    const signerName = String(req.body?.name || 'GAMAV PDF Signer').slice(0, 120);
    const signingDate = new Date().toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, ' UTC');
    const font = await pdfDoc.embedFont(StandardFonts.Helvetica);
    const boxWidth = Math.min(330, Math.max(220, width - 72));
    const boxHeight = 58;
    const boxX = 36;
    const boxY = 34;
    page.drawRectangle({ x: boxX, y: boxY, width: boxWidth, height: boxHeight, color: rgb(0.965, 0.975, 0.995), borderColor: rgb(0.72, 0.78, 0.88), borderWidth: 0.8 });
    page.drawText('DIGITAL SIGNATURE APPLIED', { x: boxX + 10, y: boxY + 40, size: 8, font, color: rgb(0.16, 0.31, 0.55) });
    page.drawText(`Signed by: ${signerName}`, { x: boxX + 10, y: boxY + 26, size: 9, font, color: rgb(0.12, 0.16, 0.23), maxWidth: boxWidth - 20 });
    page.drawText(`Date: ${signingDate}`, { x: boxX + 10, y: boxY + 11, size: 7, font, color: rgb(0.35, 0.40, 0.49), maxWidth: boxWidth - 20 });
    pdflibAddPlaceholder({
      pdfDoc,
      pdfPage: page,
      widgetRect: [boxX, boxY, boxX + boxWidth, boxY + boxHeight],
      reason: String(req.body?.reason || 'Document approval').slice(0, 200),
      contactInfo: String(req.body?.contactInfo || '').slice(0, 200),
      name: signerName,
      location: String(req.body?.location || 'India').slice(0, 120),
      signingTime: new Date(),
      signatureLength: 16384,
      subFilter: SUBFILTER_ETSI_CADES_DETACHED
    });

    const preparedPdf = await pdfDoc.save({ useObjectStreams: false });
    const signer = new P12Signer(p12File.buffer, { passphrase: password });
    const signedPdf = await signpdf.sign(Buffer.from(preparedPdf), signer);
    const outputName = `${(pdfFile.originalname || 'document').replace(/\.pdf$/i, '').replace(/[^a-zA-Z0-9._-]/g, '-')}-GAMAV-SIGNED.pdf`;

    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `attachment; filename="${outputName}"`);
    res.setHeader('X-GAMAV-Signature-Format', 'CMS-detached; SubFilter=ETSI.CAdES.detached');
    res.status(200).send(signedPdf);
  } catch (error) {
    const message = error?.message || 'PDF signing failed.';
    const status = /password|mac|decrypt|pkcs.?12|p12/i.test(message) ? 422 : 500;
    res.status(status).json({ error: status === 422 ? 'P12/PFX could not be opened. Check the password and certificate format.' : `PDF signing failed: ${message}` });
  }
});

const distDirectory = resolve(process.cwd(), 'dist');
if (existsSync(distDirectory)) {
  app.use(express.static(distDirectory, { fallthrough: true, index: 'index.html' }));
  app.get('*', (_req, res) => res.sendFile(resolve(distDirectory, 'index.html')));
}

app.use((err, _req, res, _next) => {
  const status = err?.code === 'LIMIT_FILE_SIZE' ? 413 : 400;
  res.status(status).json({ error: err?.code === 'LIMIT_FILE_SIZE' ? 'Upload limit is 25 MB per file.' : 'Invalid request.' });
});

app.listen(PORT, HOST, () => {
  console.log(`GAMAV local signing service: http://${HOST}:${PORT}`);
  console.log('The server binds to loopback only. Uploaded PDF and P12/PFX bytes are processed in memory and are not written to disk.');
});
