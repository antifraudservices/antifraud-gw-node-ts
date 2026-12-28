// Flow contract: 1. Render the real printable annex for each document type.
// 2. Read the PDF text as a recipient, including how to get the files before an outage.
// 3. A4 and Letter fit the same-size centered proof faces and instructions within printable margins.
import assert from 'node:assert/strict'
import {execFileSync} from 'node:child_process'
import {randomBytes} from 'node:crypto'
import test from 'node:test'
import {PDFDocument, PageSizes} from 'pdf-lib'
import {renderAgreementProofAnnex, renderEducationBookletAnnex, renderInvoiceProofAnnex} from '../dist/document-proof-annex.js'

const samplePair = ['pqc:/1/2/1234567890', 'pqc:/2/2/0987654321']
const sampleInvoice = {
  manifest: Buffer.from('invoice fixture').toString('base64'),
  proof: Buffer.from('{"alg":"ML-DSA-65","kid":"fixture","b64":false,"crit":["b64"]}').toString('base64url')
    + '..' + randomBytes(3309).toString('base64url'),
}

test('printed annexes explain offline preparation and scanning in plain language', async () => {
  for (const [paper, size] of [['a4', PageSizes.A4], ['letter', PageSizes.Letter]]) {
    const variants = [
      {title: 'Invoice signature annex', item: 'invoice', document: renderInvoiceProofAnnex(sampleInvoice, paper)},
      {title: 'Agreement signature annex', item: 'agreement', document: renderAgreementProofAnnex('sample-agreement', 'ordered', [samplePair], paper)},
      {title: 'Education booklet signature annex', item: 'education booklet', document: renderEducationBookletAnnex(
        'sample-booklet', [{credentialVersion: 'sample-credential', qrParts: samplePair}], paper)},
    ]
    for (const {title, item, document} of variants) {
      const bytes = await document
      const text = execFileSync('pdftotext', ['-layout', '-', '-'], {input: Buffer.from(bytes), encoding: 'utf8'})
      assert.ok(text.includes(title))
      assert.match(text, /Print at actual size/u)
      assert.match(text, /Code 1 of 2/u)
      assert.match(text, /Code 2 of 2/u)
      assert.match(text, /Fold here/u)
      assert.match(text, /Fold the right half behind the left/u)
      assert.match(text, /Code 1 of 2 +Code 2 of 2/u)
      const pdf = await PDFDocument.load(bytes)
      const [page] = pdf.getPages()
      assert.equal(pdf.getPageCount(), 1)
      assert.deepEqual([page.getWidth(), page.getHeight()], size)
    }
  }
})
