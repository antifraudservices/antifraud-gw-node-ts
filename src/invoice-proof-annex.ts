import {createHash} from 'node:crypto'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {encodePostQuantumDetachedProofQr} from 'antifraud-data-utils-ts/cryptography'
import {PDFDocument, PageSizes, StandardFonts, rectangle, fill, type PDFPage} from 'pdf-lib'
import {create as createQr, type QRCode} from 'qrcode'

type InvoiceProofAnnex = Readonly<{
  manifest: string
  proof: string
  fulfillment?: {proofs: readonly {contentId: string; proof: string}[]}
}>

function qrMatrix(value: string): QRCode['modules'] {
  const parts = /^(pqc:\/[12]\/2\/)(\d+)$/u.exec(value)
  if (!parts) throw new Error('Invalid printable invoice QR payload.')
  const segments = [{mode: 'byte' as const, data: Buffer.from(parts[1])}, {mode: 'numeric' as const, data: parts[2]}]
  try {
    return createQr(segments, {version: 33, errorCorrectionLevel: 'L'}).modules
  } catch {
    return createQr(segments, {errorCorrectionLevel: 'L'}).modules
  }
}

/** Draw dark runs as vectors and leave four quiet modules on every side. */
function drawQr(page: PDFPage, value: string, x: number, y: number) {
  const {data, size} = qrMatrix(value)
  const step = 250 / (size + 8)
  const runs: ReturnType<typeof rectangle>[] = []
  for (let row = 0; row < size; row++) {
    let start = -1
    for (let column = 0; column <= size; column++) {
      if (column < size && data[row * size + column]) {
        if (start < 0) start = column
      } else if (start >= 0) {
        runs.push(rectangle(x + (start + 4) * step, y + (size - row + 3) * step, (column - start) * step, step))
        start = -1
      }
    }
  }
  page.pushOperators(...runs, fill())
}

/** Render only the detached proof pairs from an already verified and authorized invoice package. */
export async function renderInvoiceProofAnnex(bundle: InvoiceProofAnnex): Promise<Uint8Array> {
  const version = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(Buffer.from(bundle.manifest, 'base64')).digest())
  const pdf = await PDFDocument.create()
  pdf.setTitle('Invoice signature annex')
  const regular = await pdf.embedFont(StandardFonts.Helvetica)
  const bold = await pdf.embedFont(StandardFonts.HelveticaBold)
  const entries = [
    {label: 'Invoice issuer signature', proof: bundle.proof},
    ...(bundle.fulfillment?.proofs ?? []).map(({contentId, proof}, index) => ({
      label: 'Recipient acceptance ' + (index + 1), proof, contentId,
    })),
  ]
  for (const entry of entries) {
    const [first, second] = encodePostQuantumDetachedProofQr(entry.proof)
    const page = pdf.addPage(PageSizes.A4)
    page.drawText('Invoice signature annex', {font: bold, size: 26, x: 36, y: 780})
    page.drawText(entry.label, {font: bold, size: 16, x: 36, y: 744})
    page.drawText('Open the saved invoice package in Antifraud and scan both codes for this signature.',
      {font: regular, size: 11, x: 36, y: 720})
    drawQr(page, first, 36, 440)
    drawQr(page, second, 309, 440)
    page.drawText('Code 1 of 2', {font: bold, size: 12, x: 36, y: 422})
    page.drawText('Code 2 of 2', {font: bold, size: 12, x: 309, y: 422})
    page.drawText('Invoice version ' + version, {font: regular, size: 9, x: 36, y: 384})
    if ('contentId' in entry) {
      page.drawText('Acceptance document ' + entry.contentId, {font: regular, size: 9, x: 36, y: 368})
    }
  }
  return pdf.save()
}
