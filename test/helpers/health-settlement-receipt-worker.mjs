// Flow contract: the actual Professional receipt executable receives only one opaque job reference.
// It records the authorized transfer through the configured HTTPS Gateway and registered encrypted POST.
// Two fresh worker processes recover one committed receipt. A withdrawn job never reaches the Gateway.
import assert from 'node:assert/strict'
import {execFile, execFileSync} from 'node:child_process'
import {randomUUID} from 'node:crypto'
import {once} from 'node:events'
import {mkdtemp, readFile, rm, writeFile} from 'node:fs/promises'
import {createServer} from 'node:http'
import {createServer as createHttpsServer} from 'node:https'
import {isAbsolute, join} from 'node:path'
import {promisify} from 'node:util'

const execute = promisify(execFile)

export async function verifyHealthSettlementReceiptWorker(t, {
  fixtureRoot, gatewayHandler, selection, receiptReference, credential, transport, readSettlement,
}) {
  const root = process.env.ANTIFRAUD_TEST_PROFESSIONAL_PORTAL_ROOT
  assert.ok(root && isAbsolute(root))
  const directory = await mkdtemp(join(fixtureRoot, 'receipt-worker-'))
  t.after(() => rm(directory, {recursive: true, force: true}))
  const key = join(directory, 'loopback.key')
  const certificate = join(directory, 'loopback.pem')
  const authority = join(directory, 'authority.cjs')
  const withdrawn = join(directory, 'withdrawn')
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
    '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', key, '-out', certificate], {stdio: 'ignore'})
  const requests = []
  const gateway = createHttpsServer({key: await readFile(key), cert: await readFile(certificate)}, (request, response) => {
    requests.push([request.method, request.url])
    gatewayHandler(request, response)
  })
  const custodyCredential = randomUUID()
  const actions = {'/seal': transport.seal, '/open': transport.openVerifiedReply}
  const custody = createServer(async (request, response) => {
    if (request.method !== 'POST' || request.headers.authorization !== 'Bearer ' + custodyCredential
      || !Object.hasOwn(actions, request.url)) return response.writeHead(404).end()
    try {
      const chunks = []
      for await (const chunk of request) chunks.push(chunk)
      const result = await actions[request.url](JSON.parse(Buffer.concat(chunks).toString()))
      response.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify(result))
    } catch {
      response.writeHead(400).end()
    }
  })
  t.after(async () => {
    for (const server of [gateway, custody]) {
      server.closeAllConnections()
      await new Promise(resolve => server.close(resolve))
    }
  })
  for (const server of [gateway, custody]) {
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
  }
  const workReference = 'approved-receipt-job'
  await writeFile(authority, `
    const {existsSync} = require('node:fs')
    const custodyOrigin = 'http://127.0.0.1:${custody.address().port}'
    async function send(path, value) {
      const response = await fetch(custodyOrigin + path, {
        method: 'POST', headers: {authorization: 'Bearer ' + process.env.RECEIPT_TEST_CUSTODY},
        body: JSON.stringify(value),
      })
      if (!response.ok) throw new Error('The test custody rejected the request.')
      return response.json()
    }
    exports.loadApprovedSettlementReceipt = async workReference => {
      if (workReference !== ${JSON.stringify(workReference)}) return
      return {workReference, selection: ${JSON.stringify(selection)}, receiptReference: ${JSON.stringify(receiptReference)},
        gatewayOrigin: 'https://127.0.0.1:${gateway.address().port}',
        isCurrent: async () => !existsSync(${JSON.stringify(withdrawn)}),
        readCredential: async () => process.env.RECEIPT_TEST_TOKEN,
        communication: {seal: message => send('/seal', message), openVerifiedReply: value => send('/open', value)},
      }
    }
  `, {mode: 0o600})
  const invoke = reference => execute(process.execPath, [join(root, 'scripts/professional-settlement-receipt.cjs'), reference], {
    timeout: 12_000, env: {...process.env, NODE_EXTRA_CA_CERTS: certificate,
      PROFESSIONAL_SETTLEMENT_RECEIPT_AUTHORITY_MODULE: authority, RECEIPT_TEST_TOKEN: credential,
      RECEIPT_TEST_CUSTODY: custodyCredential},
  })
  const denied = {code: 1, stdout: '', stderr: 'clinic_settlement_receipt_unavailable\n'}
  await assert.rejects(invoke('unapproved-job'), denied)
  assert.deepEqual(requests, [])
  for (let run = 0; run < 2; run++) {
    const {stdout, stderr} = await invoke(workReference)
    assert.equal(stderr, '')
    assert.deepEqual(JSON.parse(stdout), {status: 'recorded', workReference})
    const current = await readSettlement(selection.invoiceReference)
    assert.deepEqual(current.receipts.map(receipt => receipt.receiptReference), [receiptReference])
  }
  await writeFile(withdrawn, '', {mode: 0o600})
  await assert.rejects(invoke(workReference), denied)
  const submit = '/v1/didcomm/communications'
  const retrieve = '/v1/didcomm/communications/_result'
  assert.deepEqual(requests, [submit, retrieve, submit, retrieve].map(url => ['POST', url]))
  return readSettlement(selection.invoiceReference)
}
