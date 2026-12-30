// Flow contract:
// 1. Start the document worker with an already-authorized invoice pair and a dedicated ERPNext accounting installation.
// 2. Confirm the same source through the Gateway adapter immediately before writing the draft, PDF and UBL.
// 3. Withdraw the source grant after the draft write. No attachment may be sent until the same pair is authorized again.
// 4. Retry the existing draft and independently read back both private originals. A different version cannot replace the draft.
// 5. Discover invoice pairs for the configured source, continue after a withdrawn pair, and leave other sources untouched.
// 6. Preserve the exact private checkout receipt when the installation requires it.
// 7. A fully written draft is confirmed only while the source remains authorized through final readback.
// 8. Withdraw the grant during the final ERPNext draft check and withhold the receipt write.
// 9. Run the worker through a symlinked installation and reject missing configuration with a failing exit status.
// 10. Require registered custody before any Gateway or ERP request. Deny a readback that differs from the source or proof selected for import.
import assert from 'node:assert/strict'
import {execFile, spawnSync} from 'node:child_process'
import {once} from 'node:events'
import {mkdtemp, rm, rmdir, symlink, unlink, writeFile} from 'node:fs/promises'
import {createServer} from 'node:http'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import test from 'node:test'
import {fileURLToPath} from 'node:url'
import {promisify} from 'node:util'

test('starts the CLI through a symlinked installation and rejects missing configuration', async t => {
  const temporary = await mkdtemp(join(tmpdir(), 'erpnext-cli-'))
  const installation = join(temporary, 'installation')
  await symlink(fileURLToPath(new URL('../examples/erpnext/', import.meta.url)), installation, 'dir')
  t.after(async () => {
    await unlink(installation)
    await rmdir(temporary)
  })

  const worker = join(installation, 'gudi_erpnext_worker.mjs')
  const response = spawnSync(process.execPath, [worker], {encoding: 'utf8', timeout: 10_000})
  assert.ifError(response.error)
  assert.equal(response.status, 1)
  assert.equal(response.stdout, '')
  assert.match(response.stderr, /The ERPNext invoice import could not be completed/u)
})

test('rejects an unregistered CLI before making any Gateway or ERPNext request', async t => {
  const temporary = await mkdtemp(join(tmpdir(), 'erpnext-custody-'))
  t.after(() => rm(temporary, {recursive: true, force: true}))
  let requests = 0
  const server = createServer((_request, response) => {
    requests++
    response.writeHead(418).end()
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise(resolve => server.close(resolve)))
  const origin = 'http://127.0.0.1:' + server.address().port
  const configuration = join(temporary, 'installation.json')
  await writeFile(configuration, JSON.stringify({
    gatewayOrigin: origin, erpnextOrigin: origin, allowLoopbackTest: true,
    profile: {source_organization_reference: 'org:buyer'},
  }))
  const worker = fileURLToPath(new URL('../examples/erpnext/gudi_erpnext_worker.mjs', import.meta.url))
  await assert.rejects(promisify(execFile)(process.execPath, [worker, configuration], {
    timeout: 10_000, env: {PATH: process.env.PATH, NODE_ENV: 'test',
      ANTIFRAUD_ACCOUNTING_BEARER: 'synthetic-bearer', ERPNEXT_ACCOUNTING_CREDENTIAL: 'worker:key'},
  }), {code: 1})
  assert.equal(requests, 0)
})

test('gates each ERPNext write on current authority and resumes the exact draft', async t => {
  const {importAuthorizedInvoice, importDisclosedInvoices} = await import('../examples/erpnext/gudi_erpnext_worker.mjs')
  let draft
  const attachments = new Map()
  const privateFiles = new Map()
  const writes = []
  let active = true
  let withdrawDuringCheckoutReadback = false
  let draftReadsBeforeWithdrawal = 0
  const pdf = Buffer.from('%PDF-1.4 exact original')
  const ubl = Buffer.from('<?xml version="1.0"?><Invoice/>')
  const source = {manifestVersion: 'manifest:exact', sourceOrganizationReference: 'org:buyer',
    invoice: {invoiceId: 'invoice:one', issueDate: '2026-12-28', supplierId: 'supplier:one', currency: 'CAD',
      lines: [{itemId: 'product', unit: 'C62', quantity: '1', unitPrice: '19.00'}], payableAmount: '19.00'},
    pdf: {bytes: pdf}, ubl: {bytes: ubl}}
  const server = createServer(async (request, response) => {
    assert.equal(request.headers.authorization, 'token worker:key')
    const url = new URL(request.url, 'http://127.0.0.1')
    if (url.pathname.startsWith('/private/files/')) {
      if (withdrawDuringCheckoutReadback && url.pathname.endsWith('.json')) active = false
      return response.end(privateFiles.get(url.pathname))
    }
    const respond = (data, code = 200) => response.writeHead(code, {'content-type': 'application/json'}).end(JSON.stringify({data}))
    const draftResource = url.pathname === '/api/resource/Purchase%20Invoice'
    if (request.method === 'GET') {
      if (url.pathname === '/api/resource/Purchase%20Invoice/PI-1') {
        if (draftReadsBeforeWithdrawal > 0 && --draftReadsBeforeWithdrawal === 0) active = false
        return respond(draft)
      }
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
    writes.push(path.endsWith('.pdf') ? 'PDF' : path.endsWith('.json') ? 'checkout receipt' : 'UBL')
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
  const pair = {sourceOrganizationReference: source.sourceOrganizationReference, manifestVersion: source.manifestVersion}
  for (const replacement of [
    {...source, manifestVersion: 'manifest:substitution'},
    {...source, sourceOrganizationReference: 'org:another'},
  ]) {
    await assert.rejects(importDisclosedInvoices({
      ...destination, discover: async () => [pair],
      readInvoice: async () => replacement, manifestVersion: pair.manifestVersion,
    }), /does not match the selected source and version/u)
    assert.deepEqual(writes, [])
  }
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
  const checkout = Buffer.from(JSON.stringify({
    invoiceReference: source.invoice.invoiceId, receiptReference: source.invoice.invoiceId + '-payment-receipt',
    environment: 'sandbox', verifiedAt: '2026-12-29T10:00:00Z', paymentStatus: 'paid', amountTotalMinor: 1900, currency: 'CAD',
  }) + '\n')
  const checkoutRun = () => importAuthorizedInvoice({...destination,
    profile: {...profile, require_checkout_receipt: true}, read})
  await assert.rejects(checkoutRun(), /checkout receipt is required/u)
  source.checkoutReceipt = {bytes: checkout}
  draftReadsBeforeWithdrawal = 2
  await assert.rejects(checkoutRun(), /disclosure was withdrawn/u)
  assert.deepEqual(writes, ['draft', 'PDF', 'UBL'])
  assert.deepEqual([...privateFiles.values()], [pdf, ubl])
  active = true
  assert.deepEqual(await checkoutRun(), completed)
  assert.deepEqual(await checkoutRun(), completed)
  assert.deepEqual([...privateFiles.values()], [pdf, ubl, checkout])
  withdrawDuringCheckoutReadback = true
  await assert.rejects(checkoutRun(), /disclosure was withdrawn/u)
  assert.deepEqual(writes, ['draft', 'PDF', 'UBL', 'checkout receipt'])
  withdrawDuringCheckoutReadback = false
  active = true
  assert.deepEqual(await checkoutRun(), completed)
  source.manifestVersion = 'manifest:other'
  await assert.rejects(run(), /could not confirm the draft/u)
  assert.deepEqual(writes, ['draft', 'PDF', 'UBL', 'checkout receipt'])
})
