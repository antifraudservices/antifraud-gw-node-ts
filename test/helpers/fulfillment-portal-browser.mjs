// Flow contract:
// 1. The enrolled supplier opens the real Documents workspace and issues an addressed request from the approved order.
// 2. The independently enrolled receiver lists and reviews that request, then downloads the exact source bytes.
// 3. The receiver explicitly authorizes a detached signature. The BFF alone opens custody and the Gateway commits and reads the receipt.
// 4. The supplier cannot open the recipient's original. The Gateway boundary accepts only sealed POST submissions and result reads.
// 5. The calling integration restarts the Gateway and reads the exact persisted acceptance through the invoice policy.
import assert from 'node:assert/strict'
import {withRegisteredDocumentPortal} from './registered-document-portal-browser.mjs'

export async function verifyFulfillmentPortal(root, fixture) {
  const actors = {...fixture.actors, receiver: {...fixture.actors.receiver,
    signingOperation: 'signReviewedFulfillment', sign: fixture.sign}}
  await withRegisteredDocumentPortal(root, {...fixture, actors}, '/api/documents/fulfillment', async ({open, act, download, signed}) => {
    const supplier = await open('supplier')
    await supplier.getByLabel('Order reference', {exact: true}).fill(fixture.orderReference)
    const issued = await act(supplier, 'Request recipient acceptance', 'POST', 201)
    assert.equal(issued.documentReference, fixture.documentReference)
    await supplier.getByLabel('Fulfillment request reference').fill(issued.requestId)
    await act(supplier, 'Open acceptance request', 'GET', 404)

    const receiver = await open('receiver')
    await act(receiver, 'Find my acceptance requests', 'GET', 200)
    const review = await act(receiver, 'Review ' + fixture.documentReference, 'GET', 200)
    assert.equal(review.contentId, fixture.contentId)
    assert.deepEqual(await download(receiver, receiver.getByRole('link', {name: 'Download service original'})), fixture.original)
    assert.equal(signed(), 0)
    await receiver.getByRole('checkbox', {name: 'I reviewed the original and accept it.'}).check()
    const accepted = await act(receiver, 'Sign recipient acceptance', 'POST', 200)
    assert.deepEqual(accepted, {status: 'registered', contentId: fixture.contentId, documentReference: fixture.documentReference})
    await receiver.getByText('Recipient acceptance registered.', {exact: true}).waitFor()
    assert.equal(signed(), 1)
  })
}
