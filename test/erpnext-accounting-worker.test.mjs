// Flow contract:
// 1. Start the document worker with an already-authorized invoice pair and a dedicated ERPNext accounting installation.
// 2. Confirm the same source through the Gateway adapter immediately before writing the draft, PDF and UBL.
// 3. Withdraw the source grant after the draft write. No attachment may be sent until the same pair is authorized again.
// 4. Retry the existing draft and independently read back both private originals. A different version cannot replace the draft.
// 5. Discover invoice pairs for the configured source, continue after a withdrawn pair, and leave other sources untouched.
import assert from 'node:assert/strict'
import {once} from 'node:events'
import {createServer} from 'node:http'
import test from 'node:test'

test('gates each ERPNext write on current authority and resumes the exact draft', async t => {
  const {importAuthorizedInvoice, importDisclosedInvoices} = await import('../examples/erpnext/gudi_erpnext_worker.mjs')
  let draft
  const attachments = new Map()
  const privateFiles = new Map()
  const writes = []
  let active = true
  const pdf = Buffer.from('%PDF-1.4 exact original')
  const ubl = Buffer.from('<?xml version="1.0"?><Invoice/>')
  const source = {manifestVersion: 'manifest:exact', sourceOrganizationReference: 'org:buyer',
    invoice: {invoiceId: 'invoice:one', issueDate: '2026-12-28', supplierId: 'supplier:one', currency: 'CAD',
      lines: [{itemId: 'product', unit: 'C62', quantity: '1', unitPrice: '19.00'}], payableAmount: '19.00'},
    pdf: {bytes: pdf}, ubl: {bytes: ubl}}
  const server = createServer(async (request, response) => {
    assert.equal(request.headers.authorization, 'token worker:key')
    const url = new URL(request.url, 'http://127.0.0.1')
    if (url.pathname.startsWith('/private/files/')) return response.end(privateFiles.get(url.pathname))
    const respond = (data, code = 200) => response.writeHead(code, {'content-type': 'application/json'}).end(JSON.stringify({data}))
    const draftResource = url.pathname === '/api/resource/Purchase%20Invoice'
    if (request.method === 'GET') {
      if (url.pathname === '/api/resource/Purchase%20Invoice/PI-1') return respond(draft)
      if (draftResource) return respond(draft ? [draft] : [])
      const key = JSON.parse(url.searchParams.get('filters')).custom_gudi_attachment_key
      return respond(attachments.has(key) ? [attachments.get(key)] : [])
    }
    const payload = JSON.parse(await new Promise(resolve => {
      let buffer = ''
      request.setEncoding('utf8').on('data', chunk => { buffer += chunk }).on('end', () => resolve(buffer))
    }))
    if (draftResource) {
      writes.push('draft')
      draft = {...payload, name: 'PI-1', grand_total: '19.00'}
      active = false
      return respond(draft, 201)
    }
    const path = '/private/files/' + payload.file_name
    const row = {...payload, name: payload.file_name, file_url: path}
    delete row.content
    delete row.decode
    attachments.set(row.custom_gudi_attachment_key, row)
    privateFiles.set(path, Buffer.from(payload.content, 'base64'))
    writes.push(path.endsWith('.pdf') ? 'PDF' : 'UBL')
    return respond(row, 201)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.close())

  const profile = {source_organization_reference: 'org:buyer', company: 'Buyer',
    payable_accounts: {CAD: 'Payables'},
    suppliers: [{scheme: null, id: 'supplier:one', supplier: 'Supplier',
      items: [{id: 'product', unit: 'C62', item_code: 'SKU'}]}]}
  const read = async () => {
    if (!active) throw new Error('The accounting disclosure was withdrawn.')
    return source
  }
  const destination = {profile, credential: 'worker:key',
    erpnextOrigin: 'http://127.0.0.1:' + server.address().port, allowLoopbackTest: true}
  const run = () => importAuthorizedInvoice({...destination, read})
  await assert.rejects(run(), /disclosure was withdrawn/u)
  assert.deepEqual(writes, ['draft'])
  active = true
  const completed = await run()
  assert.equal(completed.draftReference, 'PI-1')
  assert.deepEqual(writes, ['draft', 'PDF', 'UBL'])
  assert.deepEqual([...privateFiles.values()], [pdf, ubl])
  assert.deepEqual(await run(), completed)
  const checked = []
  const pair = {sourceOrganizationReference: 'org:buyer', manifestVersion: 'manifest:exact'}
  const unrelated = {...pair, sourceOrganizationReference: 'org:another'}
  const withdrawn = {...pair, manifestVersion: 'manifest:withdrawn'}
  const result = await importDisclosedInvoices({
    ...destination,
    discover: async () => [unrelated, withdrawn, pair],
    readInvoice: async candidate => {
      checked.push(candidate)
      if (candidate === withdrawn) throw new Error('Both originals require a current authorized disclosure.')
      assert.equal(candidate, pair)
      return read()
    },
  })
  assert.deepEqual(result, {confirmed: 1, unconfirmed: 1})
  assert.equal(checked[0], withdrawn)
  assert.ok(checked.slice(1).every(candidate => candidate === pair))
  const retired = await importDisclosedInvoices({
    ...destination, discover: async () => [unrelated],
    readInvoice: async () => assert.fail('An unrelated source must never be read.'),
  })
  assert.deepEqual(retired, {confirmed: 0, unconfirmed: 0})
  const selected = await importDisclosedInvoices({
    ...destination, discover: async () => [unrelated, pair], readInvoice: read,
    manifestVersion: 'manifest:exact',
  })
  assert.deepEqual(selected, completed)
  source.manifestVersion = 'manifest:other'
  await assert.rejects(run(), /could not confirm the draft/u)
  assert.deepEqual(writes, ['draft', 'PDF', 'UBL'])
})
