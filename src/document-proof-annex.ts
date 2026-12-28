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
  if (!parts) throw new Error('Invalid printable proof QR payload.')
  const segments = [{mode: 'byte' as const, data: Buffer.from(parts[1])}, {mode: 'numeric' as const, data: parts[2]}]
  try {
    return createQr(segments, {version: 33, errorCorrectionLevel: 'L'}).modules
  } catch {
    return createQr(segments, {errorCorrectionLevel: 'L'}).modules
  }
}

/** Draw dark runs as vectors and leave four quiet modules on every side. */
function drawQr(page: PDFPage, value: string, x: number, y: number, extent: number) {
  const {data, size} = qrMatrix(value)
  const step = extent / (size + 8)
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

type ProofEntry = Readonly<{label: string; qrSet: readonly string[]; detail?: string}>

async function renderProofAnnex(title: string, item: string, versionLabel: string, entries: readonly ProofEntry[]) {
  const pdf = await PDFDocument.create()
  pdf.setTitle(title)
  const regular = await pdf.embedFont(StandardFonts.Helvetica)
  const bold = await pdf.embedFont(StandardFonts.HelveticaBold)
  for (const entry of entries) {
    const [first, second] = entry.qrSet
    if (!first || !second || entry.qrSet.length !== 2) throw new Error('A printable proof requires exactly two QR codes.')
    const [width, height] = PageSizes.A4
    const page = pdf.addPage([height, width])
    const margin = 36
    const codeExtent = 344
    const left = (page.getWidth() / 2 - codeExtent) / 2
    const right = left + page.getWidth() / 2
    const baseline = 105
    page.drawText(title, {font: bold, size: 26, x: margin, y: 546})
    page.drawText(entry.label, {font: bold, size: 16, x: margin, y: 514})
    page.drawText('Before going offline, save the ' + item + ' verification file from Antifraud.',
      {font: regular, size: 11, x: margin, y: 489})
    page.drawText('Open the saved file in Antifraud, then scan both codes on this page.',
      {font: regular, size: 11, x: margin, y: 473})
    drawQr(page, first, left, baseline, codeExtent)
    drawQr(page, second, right, baseline, codeExtent)
    page.drawText('Code 1 of 2', {font: bold, size: 12, x: left, y: 89})
    page.drawText('Code 2 of 2', {font: bold, size: 12, x: right, y: 89})
    page.drawText('Print at actual size. Keep both codes clear and uncut.', {font: regular, size: 11, x: margin, y: 66})
    page.drawText(versionLabel, {font: regular, size: 9, x: margin, y: 48})
    if (entry.detail) page.drawText(entry.detail, {font: regular, size: 9, x: margin, y: 33})
  }
  return pdf.save()
}

/** Render the detached proofs from an already verified and authorized invoice package. */
export async function renderInvoiceProofAnnex(bundle: InvoiceProofAnnex): Promise<Uint8Array> {
  const version = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(Buffer.from(bundle.manifest, 'base64')).digest())
  return renderProofAnnex('Invoice signature annex', 'invoice', 'Invoice version ' + version, [
      {label: 'Invoice issuer signature', qrSet: encodePostQuantumDetachedProofQr(bundle.proof)},
      ...(bundle.fulfillment?.proofs ?? []).map(({contentId, proof}, index) => ({
        label: 'Recipient acceptance ' + (index + 1), qrSet: encodePostQuantumDetachedProofQr(proof),
        detail: 'Acceptance document ' + contentId,
      })),
    ])
}

/** Render only the proofs already authorized for export by the agreement manager. */
export async function renderAgreementProofAnnex(
  version: string,
  signing: 'ordered' | 'independent',
  qrSets: readonly (readonly string[])[],
): Promise<Uint8Array> {
  return renderProofAnnex('Agreement signature annex', 'agreement', 'Agreement version ' + version,
    qrSets.map((qrSet, index) => ({
      label: (signing === 'ordered' && index > 0 ? 'Countersignature ' : 'Signature ') + (index + 1) + ' of ' + qrSets.length,
      qrSet,
    })))
}

/** Render one proof pair per selected credential after booklet verification. */
export async function renderEducationBookletAnnex(
  bookletVersion: string,
  credentials: readonly {credentialVersion: string; qrParts: readonly string[]}[],
): Promise<Uint8Array> {
  return renderProofAnnex('Education booklet signature annex', 'education booklet', 'Booklet version ' + bookletVersion,
    credentials.map(({credentialVersion, qrParts}, index) => ({
      label: 'Credential signature ' + (index + 1) + ' of ' + credentials.length,
      detail: 'Credential version ' + credentialVersion,
      qrSet: qrParts,
    })))
}
