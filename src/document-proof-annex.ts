import {createHash} from 'node:crypto'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {encodePostQuantumDetachedProofQr} from 'antifraud-data-utils-ts/cryptography'
import {PDFDocument, PageSizes, StandardFonts, rectangle, fill, rgb, type PDFPage} from 'pdf-lib'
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

export type ProofAnnexPaper = 'a4' | 'letter'

async function renderProofAnnex(
  title: string, item: string, versionLabel: string, entries: readonly ProofEntry[], paper: ProofAnnexPaper,
) {
  const pdf = await PDFDocument.create({updateMetadata: false})
  pdf.setTitle(title)
  const regular = await pdf.embedFont(StandardFonts.Helvetica)
  const bold = await pdf.embedFont(StandardFonts.HelveticaBold)
  // 149 modules at 0.5 mm plus a four-module quiet zone on each edge.
  const codeExtent = 78.5 * 72 / 25.4
  for (const entry of entries) {
    const [first, second] = entry.qrSet
    if (!first || !second || entry.qrSet.length !== 2) throw new Error('A printable proof requires exactly two QR codes.')
    const page = pdf.addPage(paper === 'letter' ? PageSizes.Letter : PageSizes.A4)
    const {width, height} = page.getSize()
    const fold = width / 2
    const centerY = height / 2
    const margin = 32

    const drawFace = (code: string, number: number, centerX: number) => {
      const center = (value: string, size: number, y: number, font = regular) =>
        page.drawText(value, {font, size, x: centerX - font.widthOfTextAtSize(value, size) / 2, y})
      const codeTop = centerY + codeExtent / 2
      const codeBottom = centerY - codeExtent / 2
      center(title, 15, codeTop + 72, bold)
      center(entry.label, 11, codeTop + 50)
      center('Code ' + number + ' of 2', 18, codeTop + 16, bold)
      drawQr(page, code, centerX - codeExtent / 2, codeBottom, codeExtent)
      center('Print at actual size (100%).', 10, codeBottom - 23, bold)
      center('Save the ' + item + ' verification file before going offline.', 9, codeBottom - 42)
      center('Open it in Antifraud and scan both codes.', 9, codeBottom - 57)
      center(number === 1 ? 'Fold the right half behind the left.' : 'Turn the folded sheet over for code 1.',
        9, codeBottom - 78)
      const drawReference = (value: string, y: number) => {
        const split = value.lastIndexOf(' ')
        center(value.slice(0, split), 8, y, bold)
        center(value.slice(split + 1), 7, y - 11)
      }
      drawReference(versionLabel, codeBottom - 104)
      if (entry.detail) drawReference(entry.detail, codeBottom - 133)
    }

    drawFace(first, 1, fold / 2)
    drawFace(second, 2, fold * 1.5)
    page.drawLine({start: {x: fold, y: margin}, end: {x: fold, y: height - margin},
      color: rgb(.52, .52, .52), thickness: .5, dashArray: [3, 4]})
    page.drawText('Fold here', {font: regular, size: 7, x: fold + 5, y: margin})
  }
  return pdf.save()
}

/** Render the detached proofs from an already verified and authorized invoice package. */
export async function renderInvoiceProofAnnex(bundle: InvoiceProofAnnex, paper: ProofAnnexPaper = 'a4'): Promise<Uint8Array> {
  const version = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(Buffer.from(bundle.manifest, 'base64')).digest())
  return renderProofAnnex('Invoice signature annex', 'invoice', 'Invoice version ' + version, [
      {label: 'Invoice issuer signature', qrSet: encodePostQuantumDetachedProofQr(bundle.proof)},
      ...(bundle.fulfillment?.proofs ?? []).map(({contentId, proof}, index) => ({
        label: 'Recipient acceptance ' + (index + 1), qrSet: encodePostQuantumDetachedProofQr(proof),
        detail: 'Acceptance document ' + contentId,
      })),
    ], paper)
}

/** Render only the proofs already authorized for export by the agreement manager. */
export async function renderAgreementProofAnnex(
  version: string,
  signing: 'ordered' | 'independent',
  qrSets: readonly (readonly string[])[],
  paper: ProofAnnexPaper = 'a4',
): Promise<Uint8Array> {
  return renderProofAnnex('Agreement signature annex', 'agreement', 'Agreement version ' + version,
    qrSets.map((qrSet, index) => ({
      label: (signing === 'ordered' && index > 0 ? 'Countersignature ' : 'Signature ') + (index + 1) + ' of ' + qrSets.length,
      qrSet,
    })), paper)
}

/** Render one proof pair per selected credential after booklet verification. */
export async function renderEducationBookletAnnex(
  bookletVersion: string,
  credentials: readonly {credentialVersion: string; qrParts: readonly string[]}[],
  paper: ProofAnnexPaper = 'a4',
): Promise<Uint8Array> {
  return renderProofAnnex('Education booklet signature annex', 'education booklet', 'Booklet version ' + bookletVersion,
    credentials.map(({credentialVersion, qrParts}, index) => ({
      label: 'Credential signature ' + (index + 1) + ' of ' + credentials.length,
      detail: 'Credential version ' + credentialVersion,
      qrSet: qrParts,
    })), paper)
}

/** Render the already authorized proof pair of a single employment attestation. */
export function renderEmploymentProofAnnex(version: string, qrParts: readonly string[], paper: ProofAnnexPaper = 'a4') {
  return renderProofAnnex('Employment signature annex', 'employment', 'Employment attestation ' + version,
    [{label: 'Employer signature', qrSet: qrParts}], paper)
}
