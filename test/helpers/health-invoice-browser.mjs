// Flow contract:
// 1. Open the real Personal index in Chromium and follow the authorized signed invoice to its detail. The index withholds unsigned and out-of-scope entries.
// 2. Read the committed reimbursement through the Personal BFF and download the original PDF plus both linked FHIR projections.
// 3. During a synthetic payer outage the payment status becomes unavailable and the original PDF still downloads unchanged.
// 4. A second browser session and the original session after withdrawal cannot list, download or obtain payment data.
// 5. Open the Professional invoice review page and download the exact PDF and both FHIR views with a separately delegated installation.
// 6. Withdraw the indexed holder's grant. The live Professional session loses access to each document and retains its independently authorized settlement summary.
// 7. Withdraw the Professional session and withhold both the documents and settlement from that browser.
// Authorization: the browser holds only a fixture session cookie. The server-side authority resolves the version and holds the Gateway token.
// Persistence: the browser uses the existing adjudication, payment receipts and invoice evidence in the configured Gateway.
// For a registered settlement profile all BFF traffic for balances and invoice evidence uses only encrypted POST.
import assert from 'node:assert/strict'
import {execFileSync, spawn} from 'node:child_process'
import {randomUUID} from 'node:crypto'
import {once} from 'node:events'
import {mkdir, readFile, rm, symlink, writeFile} from 'node:fs/promises'
import {createServer} from 'node:http'
import {createServer as createHttpsServer} from 'node:https'
import {connect} from 'node:net'
import {join} from 'node:path'
import {setTimeout as delay} from 'node:timers/promises'

export async function verifyHealthInvoiceBrowser({
  root, directory, selection, settlementSelection, gatewayHandler, transport, pdf, setPayerAvailable, withdrawDisclosure, settlementTransport,
  browserDriver: {chromium, expect},
}) {
  const kind = selection.pdf.kind
  const authorityVariable = kind === 'indexed' ? 'PERSONAL_INVOICE_DOCUMENT_AUTHORITY_MODULE'
    : 'PROFESSIONAL_INVOICE_DOCUMENT_AUTHORITY_MODULE'
  const clientKey = randomUUID()
  const withdrawal = join(directory, kind + '-browser-session-withdrawn')
  const key = join(directory, 'browser.key')
  const cert = join(directory, 'browser.pem')
  const authority = join(directory, kind + '-browser.cjs')
  const checkout = join(directory, kind + '-portal-source')
  const archive = join(directory, kind + '-portal-source.tar')
  assert.equal(execFileSync('git', ['status', '--porcelain', '--untracked-files=no'], {cwd: root, encoding: 'utf8'}), '',
    'The browser portal checkout must match its committed source.')
  await mkdir(checkout)
  execFileSync('git', ['archive', '--output', archive, 'HEAD'], {cwd: root})
  execFileSync('tar', ['-xf', archive, '-C', checkout])
  await rm(archive)
  await symlink(join(root, 'node_modules'), join(checkout, 'node_modules'), 'dir')
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=127.0.0.1',
    '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1', '-keyout', key, '-out', cert], {stdio: 'ignore'})
  const requests = []
  const gateway = createHttpsServer({key: await readFile(key), cert: await readFile(cert)}, (request, reply) => {
    requests.push([request.method, request.url])
    gatewayHandler(request, reply)
  })
  const custodyActions = {'/seal': transport.seal, '/open': transport.openVerifiedReply,
    ...(settlementTransport && {'/settlement/seal': settlementTransport.seal, '/settlement/open': settlementTransport.openVerifiedReply})}
  const custody = createServer(async (request, reply) => {
    if (request.method !== 'POST' || request.headers.authorization !== 'Bearer ' + clientKey
      || !Object.hasOwn(custodyActions, request.url)) return reply.writeHead(404).end()
    try {
      const chunks = []
      for await (const chunk of request) chunks.push(chunk)
      const input = JSON.parse(Buffer.concat(chunks).toString())
      const result = await custodyActions[request.url](input)
      reply.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify(result))
    } catch {
      reply.writeHead(400).end()
    }
  })
  let next, browser
  try {
    const [gatewayPort, custodyPort] = await Promise.all([listen(gateway), listen(custody)])
    const reservation = createServer()
    const port = await listen(reservation)
    await close(reservation)
    const origin = 'https://localhost:' + port
    const {invoiceReference, manifestVersion} = selection.pdf
    await writeFile(authority, `
      const {existsSync} = require('node:fs')
      const active = cookie => typeof cookie === 'string'
        && cookie.split(';').map(part => part.trim()).filter(part => part.startsWith('session=')).join() === 'session=synthetic-active'
        && !existsSync(${JSON.stringify(withdrawal)})
      const allowed = (cookie, reference, version) => active(cookie)
        && reference === ${JSON.stringify(invoiceReference)} && version === ${JSON.stringify(manifestVersion)}
      const documentCommunication = () => ({seal: message => send('/seal', message), openVerifiedReply: reply => send('/open', reply)})
      async function send(path, value) {
        const result = await fetch('http://127.0.0.1:${custodyPort}' + path, {
          method: 'POST', headers: {authorization: 'Bearer ' + process.env.TEST_INVOICE_CUSTODY}, body: JSON.stringify(value),
        })
        if (!result.ok) throw new Error('The browser fixture custody rejected the request.')
        return result.json()
      }
      module.exports = {
        accessKind: ${JSON.stringify(kind)}, portalOrigin: ${JSON.stringify(origin)}, gatewayEndpoint: 'https://127.0.0.1:${gatewayPort}',
        exporterReference: 'Organization/exporter',
        resolveDocument: async (...args) => allowed(...args) ? ${JSON.stringify(selection)} : undefined,
        resolveInvoiceIndexSession: async cookie => active(cookie) ? ${JSON.stringify(selection.pdf.gatewayAccessToken)} : undefined,
        resolveInvoiceIndexCommunication: async cookie => active(cookie) ? documentCommunication() : undefined,
        resolveInvoiceCommunication: async (cookie, selected) => allowed(cookie, selected.invoiceReference,
          selected.manifestVersion) ? documentCommunication() : undefined,
        resolveSettlementSelection: async (...args) => allowed(...args) ? ${JSON.stringify(settlementSelection)} : undefined,
        ${settlementTransport ? `resolveSettlementCommunication: async (cookie, selected) => allowed(cookie, selected.invoiceReference,
          selected.invoiceVersion) ? {seal: message => send('/settlement/seal', message),
            openVerifiedReply: reply => send('/settlement/open', reply)} : undefined,` : ''}
      }
    `, {mode: 0o600})
    next = spawn(process.execPath, ['node_modules/next/dist/bin/next', 'dev',
      ...(kind === 'disclosed' ? ['--webpack'] : []), '--hostname', 'localhost',
      '--port', String(port), '--experimental-https', '--experimental-https-key', key, '--experimental-https-cert', cert, '--experimental-https-ca', cert], {
      cwd: checkout, stdio: 'inherit', env: {...process.env, NODE_ENV: 'development', NODE_EXTRA_CA_CERTS: cert,
        NEXT_DIST_DIR: '.next', NEXT_TELEMETRY_DISABLED: '1', PORTAL_DEV_DISK_CACHE: 'false',
        [authorityVariable]: authority, TEST_INVOICE_CUSTODY: clientKey},
    })
    setPayerAvailable(true)
    const query = new URLSearchParams({invoice: invoiceReference, version: manifestVersion})
    const pagePath = (kind === 'indexed' ? '/en/home/invoice?' : '/en/invoices/review?') + query
    await awaitPortal(port, next)
    browser = await chromium.launch()
    const open = async cookie => {
      const context = await browser.newContext({acceptDownloads: true, ignoreHTTPSErrors: true})
      await context.addCookies([{url: origin, name: 'session', value: cookie, httpOnly: true, secure: true}])
      const page = await context.newPage()
      if (kind === 'disclosed') {
        assert.equal((await page.goto(origin + pagePath, {timeout: 90_000})).status(), 200)
        return page
      }
      const balance = page.waitForResponse(response => new URL(response.url()).pathname === '/api/invoices/settlement',
        {timeout: 90_000})
      if (cookie === 'synthetic-active') {
        const indexResponse = page.waitForResponse(response => new URL(response.url()).pathname === '/api/invoices',
          {timeout: 90_000})
        assert.equal((await page.goto(origin + '/en/home/invoices', {timeout: 90_000})).status(), 200)
        const response = await indexResponse
        assert.equal(response.status(), 200)
        const {entries} = await response.json()
        assert.deepEqual(entries.map(({invoiceReference, invoiceVersion}) => ({invoiceReference, invoiceVersion})),
          [{invoiceReference, invoiceVersion: manifestVersion}])
        await page.locator(`a[href="${pagePath}"]`).click()
      } else {
        assert.equal((await page.goto(origin + pagePath, {timeout: 90_000})).status(), 200)
      }
      assert.equal((await balance).status(), cookie === 'synthetic-active' ? 200 : 404)
      return page
    }
    const owner = await open('synthetic-active')
    const session = {owner, open, origin, query, pdf, selection, withdrawal}
    if (kind === 'indexed') await verifyPersonalBrowser({...session, expect, setPayerAvailable})
    else await verifyProfessionalBrowser({...session, expect, withdrawDisclosure})
    const invoiceRequests = settlementTransport ? requests
      : requests.filter(([, url]) => !url.startsWith('/v1/document-index/invoice-settlements/'))
    assert.ok(invoiceRequests.length >= 8)
    assert.deepEqual(new Set(invoiceRequests.map(parts => parts.join(' '))),
      new Set(['POST /v1/didcomm/communications', 'POST /v1/didcomm/communications/_result']))
  } finally {
    if (browser) await browser.close()
    if (next && next.exitCode === null && next.signalCode === null) {
      const exited = once(next, 'exit')
      next.kill('SIGTERM')
      await exited
    }
    await Promise.all([close(gateway), close(custody)])
  }
}

async function verifyPersonalBrowser({owner, open, origin, query, pdf, selection, withdrawal, expect, setPayerAvailable}) {
  await expect(owner.getByRole('heading', {name: 'Clinic invoice'})).toBeVisible()
  const payments = owner.getByRole('group', {name: 'Payments and reimbursement'})
  await expect(payments.getByText('Insurer reimbursed you', {exact: true})).toBeVisible({timeout: 45_000})
  await expect(payments.getByText(/USD\s+80\.00/u)).toBeVisible()

  const pdfLink = owner.getByRole('link', {name: 'Download original PDF'})
  const pdfPath = await pdfLink.getAttribute('href')
  assert.ok(pdfPath)
  assert.deepEqual(await download(owner, pdfLink, 'invoice.pdf'), pdf)
  await owner.getByText('Downloads for health software', {exact: true}).click()
  for (const version of ['4', '5']) {
    const link = owner.getByRole('link', {name: 'Download FHIR R' + version})
    const bundle = JSON.parse((await download(owner, link)).toString())
    checkProjection(bundle, version, selection, origin + pdfPath)
  }

  try {
    setPayerAvailable(false)
    await owner.getByRole('button', {name: 'Refresh payment status'}).click()
    await expect(owner.getByText('Payment status is unavailable for this invoice.')).toBeVisible()
    assert.deepEqual(await download(owner, pdfLink, 'invoice.pdf'), pdf)
  } finally {
    setPayerAvailable(true)
  }
  const deniedIndex = page => page.evaluate(async () => (await fetch('/api/invoices', {cache: 'no-store'})).status)
  const other = await open('synthetic-other')
  await deny(other, pdfPath, query)
  assert.equal(await deniedIndex(other), 404)
  await writeFile(withdrawal, '', {mode: 0o600})
  await deny(owner, pdfPath, query)
  assert.equal(await deniedIndex(owner), 404)
}

async function verifyProfessionalBrowser({owner, open, origin, query, pdf, selection, withdrawal, expect, withdrawDisclosure}) {
  const pdfPath = '/api/invoices/pdf?' + query
  const settlementPath = '/api/invoices/settlement?' + query
  const fhirPath = version => '/api/invoices/fhir?' + query + '&fhirVersion=' + version + '.0'
  const read = (page, path) => page.evaluate(async url => {
    const response = await fetch(url, {cache: 'no-store'})
    return {status: response.status, type: response.headers.get('content-type'),
      private: response.headers.get('cache-control'), bytes: Array.from(new Uint8Array(await response.arrayBuffer()))}
  }, path)

  await expect(owner.getByRole('heading', {name: 'Clinic invoice documents'})).toBeVisible()
  const pdfLink = owner.getByRole('link', {name: 'Download original PDF'})
  assert.equal(await pdfLink.getAttribute('href'), pdfPath)
  assert.deepEqual(await download(owner, pdfLink, 'invoice.pdf'), pdf)
  const original = await read(owner, pdfPath)
  assert.equal(original.status, 200)
  assert.equal(original.type, 'application/pdf')
  assert.equal(original.private, 'private, no-store')
  await owner.getByText('Downloads for health software', {exact: true}).click()
  for (const version of ['4', '5']) {
    const link = owner.getByRole('link', {name: 'Download FHIR R' + version})
    assert.equal(await link.getAttribute('href'), fhirPath(version))
    const projected = await read(owner, fhirPath(version))
    assert.equal(projected.status, 200)
    assert.equal(projected.type, 'application/fhir+json; fhirVersion=' + version + '.0')
    const bytes = await download(owner, link)
    assert.deepEqual(bytes, Buffer.from(projected.bytes))
    checkProjection(JSON.parse(bytes.toString()), version, selection, origin + pdfPath)
  }
  const checkBalance = async () => {
    const settlement = await read(owner, settlementPath)
    assert.equal(settlement.status, 200)
    const balance = JSON.parse(Buffer.from(settlement.bytes).toString())
    assert.equal(balance.ownerReimbursedMinor, 8000)
    assert.equal(balance.invoiceBalanceMinor, 0)
    assert.equal(balance.ownerReimbursementBalanceMinor, 0)
  }
  await checkBalance()
  await deny(await open('synthetic-other'), pdfPath, query)
  await withdrawDisclosure()
  for (const path of [pdfPath, fhirPath('4'), fhirPath('5')]) assert.equal((await read(owner, path)).status, 404)
  await checkBalance()
  await writeFile(withdrawal, '', {mode: 0o600})
  await deny(owner, pdfPath, query)
}

function checkProjection(bundle, version, selection, pdfUrl) {
  assert.equal(bundle.signature, undefined)
  const [invoice, evidence, provenance] = bundle.entry.map(entry => entry.resource)
  assert.equal(invoice.resourceType, 'Invoice')
  assert.equal(invoice[version === '4' ? 'date' : 'creation'], selection.projection.recorded)
  assert.equal(evidence.content[0].attachment.url, pdfUrl)
  assert.equal(provenance.signature, undefined)
}

async function listen(server) {
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  return server.address().port
}

async function close(server) {
  if (!server.listening) return
  server.closeAllConnections()
  await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()))
}

async function awaitPortal(port, child) {
  const deadline = Date.now() + 45_000
  while (child.exitCode === null && Date.now() < deadline) {
    const socket = connect(port, 'localhost')
    try {
      await once(socket, 'connect', {signal: AbortSignal.timeout(1000)})
      return
    } catch {
      await delay(250)
    } finally {
      socket.destroy()
    }
  }
  throw new Error('The Next.js portal did not become ready.')
}

async function download(page, link, fileName) {
  const [result] = await Promise.all([page.waitForEvent('download', {timeout: 45_000}), link.click()])
  if (fileName) assert.equal(result.suggestedFilename(), fileName)
  return readFile(await result.path())
}

async function deny(page, pdfPath, query) {
  const results = await page.evaluate(async paths => Promise.all(paths.map(async path => {
    const response = await fetch(path, {cache: 'no-store'})
    return [response.status, response.headers.get('content-disposition')]
  })), [pdfPath, '/api/invoices/settlement?' + query])
  assert.deepEqual(results, [[404, null], [404, null]])
}
