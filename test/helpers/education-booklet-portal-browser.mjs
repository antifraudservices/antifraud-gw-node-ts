// Flow contract: open the real Documents workspace with a mounted session and custody authority, download the selected booklet and both PDFs, then deny a foreign session and a withdrawn holder. Government and issuer data in this acceptance fixture are synthetic.
import assert from 'node:assert/strict'
import {spawn} from 'node:child_process'
import {randomUUID} from 'node:crypto'
import {once} from 'node:events'
import {mkdtemp, readFile, rm, writeFile} from 'node:fs/promises'
import {createServer} from 'node:http'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {setTimeout as delay} from 'node:timers/promises'
import {pathToFileURL} from 'node:url'
import {PDFDocument, PageSizes} from 'pdf-lib'

export async function verifyEducationBookletPortal(root, fixture) {
  const {chromium} = await import(pathToFileURL(fixture.playwrightModule).href)
  const runtime = await mkdtemp(join(tmpdir(), 'af-education-browser-'))
  const authority = join(runtime, 'source.cjs')
  const key = randomUUID()
  let browser, next, bridge, output = ''
  try {
    bridge = createServer(async (req, res) => {
      if (req.method !== 'POST' || req.headers.authorization !== 'Bearer ' + key
        || (req.url !== '/seal' && req.url !== '/open')) return res.writeHead(404).end()
      try {
        const chunks = []
        let size = 0
        for await (const chunk of req) {
          size += chunk.length
          if (size > 1024 * 1024) return res.writeHead(413).end()
          chunks.push(chunk)
        }
        const input = JSON.parse(Buffer.concat(chunks).toString())
        const result = await (req.url === '/seal' ? fixture.transport.seal(input) : fixture.transport.openVerifiedReply(input))
        res.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify(result))
      } catch {res.writeHead(400).end()}
    }).listen(0, '127.0.0.1')
    await once(bridge, 'listening')
    await writeFile(authority, `
      exports.resolveDocumentSession = async cookie => {
        if (cookie === 'booklet=holder') return {gatewayAccessToken: process.env.EDUCATION_HOLDER}
        if (cookie === 'booklet=foreign') return {gatewayAccessToken: process.env.EDUCATION_FOREIGN}
      }
      const invoke = async (action, input) => {
        const response = await fetch(process.env.EDUCATION_BRIDGE + '/' + action, {method: 'POST',
          headers: {authorization: 'Bearer ' + process.env.EDUCATION_BRIDGE_KEY},
          body: JSON.stringify(input)})
        if (!response.ok) throw new Error('Education custody unavailable.')
        return response.json()
      }
      exports.resolveInvoiceCommunication = async () => ({
        seal: input => invoke('seal', input), openVerifiedReply: input => invoke('open', input),
      })
    `, {mode: 0o600})
    const probe = createServer().listen(0, '127.0.0.1')
    await once(probe, 'listening')
    const port = probe.address().port
    await new Promise((resolve, reject) => probe.close(error => error ? reject(error) : resolve()))
    const origin = 'http://127.0.0.1:' + port
    next = spawn(process.execPath, ['node_modules/next/dist/bin/next', 'dev', '--webpack', '--hostname', '127.0.0.1', '--port', String(port)], {
      cwd: root, detached: true, stdio: ['ignore', 'pipe', 'pipe'],
      env: {...process.env, NODE_ENV: 'development', NEXT_TELEMETRY_DISABLED: '1', NODE_EXTRA_CA_CERTS: fixture.certificate,
        ANTIFRAUD_DOCUMENT_PORTAL_ORIGIN: origin, ANTIFRAUD_DOCUMENT_GATEWAY_ORIGIN: fixture.gateway,
        ANTIFRAUD_DOCUMENT_LOOPBACK_TEST: 'true', ANTIFRAUD_DOCUMENT_REGISTERED_EDUCATION_BOOKLETS: 'true',
        ANTIFRAUD_DOCUMENT_SESSION_MODULE: authority, EDUCATION_HOLDER: fixture.holder, EDUCATION_FOREIGN: fixture.foreign,
        EDUCATION_BRIDGE_KEY: key, EDUCATION_BRIDGE: 'http://127.0.0.1:' + bridge.address().port},
    })
    for (const stream of [next.stdout, next.stderr]) stream.on('data', chunk => {output = (output + chunk).slice(-4500)})
    const opened = await waitForPage(origin, next)
    await opened.body?.cancel()
    browser = await chromium.launch()
    const open = async subject => {
      const context = await browser.newContext({acceptDownloads: true})
      await context.addCookies([{url: origin, name: 'booklet', value: subject, httpOnly: true}])
      const page = await context.newPage()
      await page.goto(origin)
      await page.getByRole('button', {name: 'Documents', exact: true}).click()
      return page
    }
    const openList = async page => {
      const reply = page.waitForResponse(response => new URL(response.url()).pathname === '/api/documents/education-booklets'
        && response.request().method() === 'GET')
      await page.getByRole('button', {name: 'Find my credentials'}).click()
      return (await reply).status()
    }
    const holder = await open('holder')
    assert.equal(await openList(holder), 200)
    await holder.getByRole('checkbox', {name: fixture.label}).check()
    const download = async name => {
      const [file] = await Promise.all([holder.waitForEvent('download'), holder.getByRole('button', {name}).click()])
      return readFile(await file.path())
    }
    const booklet = JSON.parse(await download('Download selected credentials'))
    assert.deepEqual(Buffer.from(booklet.credentials[0].originals[0].bytes, 'base64'), fixture.original)
    for (const [label, size] of [['A4 PDF', PageSizes.A4], ['US Letter PDF', PageSizes.Letter]]) {
      const pdf = await download('Download printable signature annex (' + label + ')')
      const [page] = (await PDFDocument.load(pdf)).getPages()
      assert.deepEqual([page.getWidth(), page.getHeight()], size)
    }
    assert.equal(await openList(await open('foreign')), 404)
    fixture.withdraw()
    const denied = await holder.evaluate(async credentialVersion => {
      const reply = await fetch('/api/documents/education-booklets', {method: 'POST',
        headers: {'content-type': 'application/json'}, body: JSON.stringify({credentialVersions: [credentialVersion]})})
      return {status: reply.status, attachment: reply.headers.has('content-disposition')}
    }, fixture.credentialVersion)
    assert.deepEqual(denied, {status: 404, attachment: false})
  } catch (error) {
    throw new Error('The education booklet browser journey failed.\n' + output, {cause: error})
  } finally {
    await browser?.close()
    if (next && next.exitCode === null && next.signalCode === null) {
      const exited = once(next, 'exit')
      try {process.kill(-next.pid, 'SIGTERM')} catch {}
      await exited
    }
    if (bridge?.listening) {
      const closed = once(bridge, 'close')
      bridge.close()
      bridge.closeAllConnections()
      await closed
    }
    await rm(runtime, {recursive: true, force: true})
  }
}

async function waitForPage(origin, child) {
  for (let attempt = 0; attempt < 60; attempt++) {
    if (child.exitCode !== null || child.signalCode !== null) break
    try {
      const response = await fetch(origin, {signal: AbortSignal.timeout(4000)})
      if (response.ok) return response
      await response.body?.cancel()
    } catch {}
    await delay(500)
  }
  throw new Error('The isolated portal did not become ready.')
}
