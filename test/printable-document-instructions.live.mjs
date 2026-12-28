// Flow contract: 1. Render the real printable annex for each document type.
// 2. Read the PDF text as a recipient, including how to get the files before an outage.
// 3. The landscape page fits both large codes and instructions within the printable margins.
import assert from 'node:assert/strict'
import {execFileSync} from 'node:child_process'
import {randomBytes} from 'node:crypto'
import test from 'node:test'
import {renderAgreementProofAnnex, renderEducationBookletAnnex, renderInvoiceProofAnnex} from '../dist/document-proof-annex.js'

const samplePair = ['pqc:/1/2/1234567890', 'pqc:/2/2/0987654321']
const sampleInvoice = {
  manifest: Buffer.from('invoice fixture').toString('base64'),
  proof: Buffer.from('{"alg":"ML-DSA-65","kid":"fixture","b64":false,"crit":["b64"]}').toString('base64url')
    + '..' + randomBytes(3309).toString('base64url'),
}

test('printed annexes explain offline preparation and scanning in plain language', async () => {
  const variants = [
    {title: 'Invoice signature annex', item: 'invoice', document: renderInvoiceProofAnnex(sampleInvoice)},
    {title: 'Agreement signature annex', item: 'agreement', document: renderAgreementProofAnnex('sample-agreement', 'ordered', [samplePair])},
    {title: 'Education booklet signature annex', item: 'education booklet', document: renderEducationBookletAnnex(
      'sample-booklet', [{credentialVersion: 'sample-credential', qrParts: samplePair}])},
  ]
  for (const {title, item, document} of variants) {
    const bytes = await document
    const text = execFileSync('pdftotext', ['-layout', '-', '-'], {input: Buffer.from(bytes), encoding: 'utf8'})
    assert.ok(text.includes(title))
    assert.ok(text.includes('Before going offline, save the ' + item + ' verification file from Antifraud.'))
    assert.ok(text.includes('Open the saved file in Antifraud, then scan both codes on this page.'))
    assert.ok(text.includes('Print at actual size. Keep both codes clear and uncut.'))
    assert.ok(text.includes('Code 1 of 2') && text.includes('Code 2 of 2'))
    const boxes = execFileSync('pdftotext', ['-bbox', '-', '-'], {input: Buffer.from(bytes), encoding: 'utf8'})
    const page = /<page width="([\d.]+)" height="([\d.]+)">/u.exec(boxes)
    assert.ok(page)
    assert.ok(Number(page[1]) > Number(page[2]), "Proof annexes use landscape pages to leave room for both codes.")
    for (const bounds of boxes.matchAll(/<word xMin="([\d.]+)" yMin="([\d.]+)" xMax="([\d.]+)" yMax="([\d.]+)">/gu)) {
      const [left, top, right, bottom] = bounds.slice(1).map(Number)
      assert.ok(left >= 35 && top >= 25 && right <= Number(page[1]) - 35 && bottom <= Number(page[2]) - 25)
    }
  }
})
