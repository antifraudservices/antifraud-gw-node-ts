// Flow contract:
// 1. An enrolled publisher addresses the approved agreement from the real Documents workspace.
// 2. Two separate browser sessions open the addressed original. An ordered countersigner cannot sign first.
// 3. Each actual wallet signs only after its holder explicitly confirms the exact original.
// 4. The completed agreement exports its exact package and A4 and Letter annexes over encrypted POST.
// 5. Withdrawal closes the download for that actor. The calling integration verifies the retained proofs after Gateway restart.
import assert from 'node:assert/strict'
import {PDFDocument, PageSizes} from 'pdf-lib'
import {withRegisteredDocumentPortal} from './registered-document-portal-browser.mjs'

export async function verifyAgreementPortal(root, fixture) {
  await withRegisteredDocumentPortal(root, fixture, '/api/documents/agreements', async ({open, act, download, signed}) => {
    const publisher = await open('publisher')
    await act(publisher, 'Find my agreements', 'GET', 200)
    await publisher.getByLabel('Agreement version').fill(fixture.version)
    assert.deepEqual(await act(publisher, 'Send signing invitations', 'POST', 200),
      {manifestVersion: fixture.version, status: 'published'})
    await publisher.getByText('Signing invitations published.', {exact: true}).waitFor()

    const first = await open('first')
    const second = await open('second')
    if (fixture.signing === 'ordered') {
      await second.getByLabel('Agreement version').fill(fixture.version)
      await act(second, 'Review agreement', 'GET', 409)
      await second.getByText('This signing step is not available yet.', {exact: true}).waitFor()
      assert.equal(signed(), 0)
    }

    const signers = fixture.signing === 'ordered' ? [first, second] : [second, first]
    for (const [index, page] of signers.entries()) {
      const inbox = await act(page, 'Find my agreements', 'GET', 200)
      assert.equal(inbox.entries.find(entry => entry.manifestVersion === fixture.version)?.status, 'ready')
      const review = await act(page, 'Review ' + fixture.reference, 'GET', 200)
      assert.equal(review.manifestVersion, fixture.version)
      assert.equal(review.signing, fixture.signing)
      assert.deepEqual(await download(page, page.getByRole('link', {name: 'Download exact original'})), fixture.original)
      assert.equal(signed(), index)
      await page.getByRole('checkbox', {name: 'I reviewed this version and approve signing it.'}).check()
      const receipt = await act(page, 'Approve with wallet', 'POST', 200)
      assert.deepEqual(receipt, {manifestVersion: fixture.version,
        status: index ? 'complete' : 'awaiting-signatures', signedCount: index + 1, requiredCount: 2})
    }
    assert.equal(signed(), 2)

    const holder = signers[1]
    const inbox = await act(holder, 'Find my agreements', 'GET', 200)
    const completed = inbox.entries.find(entry => entry.manifestVersion === fixture.version)
    assert.equal(completed?.status, 'complete')
    assert.equal(completed?.canExportOffline, true)
    const row = holder.getByRole('listitem').filter({hasText: fixture.reference})
    const file = row.getByRole('link', {name: 'Download signed agreement for offline verification'})
    const packageUrl = await file.getAttribute('href')
    assert.ok(packageUrl)
    await fixture.verifyOffline(await download(holder, file))
    for (const [label, dimensions] of [['A4 PDF', PageSizes.A4], ['US Letter PDF', PageSizes.Letter]]) {
      const annex = await download(holder, row.getByRole('link', {name: 'Download printable signature annex (' + label + ')'}))
      const [page] = (await PDFDocument.load(annex)).getPages()
      assert.deepEqual([page.getWidth(), page.getHeight()], dimensions)
    }
    await fixture.withdraw(async () => {
      assert.equal(await holder.evaluate(async href => (await fetch(href, {cache: 'no-store'})).status, packageUrl), 404)
    })
  })
}
