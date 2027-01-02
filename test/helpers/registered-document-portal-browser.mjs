// Flow contract:
// 1. Open the actual portal using isolated sessions for the enrolled actors.
// 2. The configured BFF obtains the exact actor's signing and Communication custody. Browser input cannot select another binding.
// 3. The Gateway proxy accepts only encrypted POST and the supplied journey verifies the outcome from authoritative storage.
import assert from 'node:assert/strict'
import {execFileSync, spawn} from 'node:child_process'
import {randomUUID} from 'node:crypto'
import {once} from 'node:events'
import {mkdtemp, readFile, rm, writeFile} from 'node:fs/promises'
import {createServer, request} from 'node:http'
import {createServer as createHttpsServer} from 'node:https'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {setTimeout as delay} from 'node:timers/promises'
import {pathToFileURL} from 'node:url'

export async function withRegisteredDocumentPortal(root, fixture, endpoint, run) {
  const {chromium, expect} = await import(pathToFileURL(fixture.playwrightModule).href)
  const directory = await mkdtemp(join(tmpdir(), 'af-registered-documents-'))
  const authority = join(directory, 'authority.cjs')
  const certificate = join(directory, 'certificate.pem')
  const privateKey = join(directory, 'key.pem')
  const key = randomUUID()
  const calls = []
  const boundary = []
  let next, browser, bridge, output = '', signatures = 0, step = 'open portal'
  try {
    execFileSync('openssl', ['req', '-x509', '-nodes', '-newkey', 'rsa:2048', '-days', '1', '-subj', '/CN=127.0.0.1',
      '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', privateKey, '-out', certificate], {stdio: 'ignore'})
    bridge = createHttpsServer({cert: await readFile(certificate), key: await readFile(privateKey)}, async (incoming, outgoing) => {
      if (incoming.url.startsWith('/v1/')) {
        calls.push([incoming.method, incoming.url])
        if (incoming.method !== 'POST' || !/^\/v1\/didcomm\/communications(?:\/_result)?$/u.test(incoming.url)) {
          return outgoing.writeHead(404).end()
        }
        const forwarded = request(fixture.gateway + incoming.url, {method: 'POST', headers: incoming.headers}, reply => {
          boundary.push([incoming.url, reply.statusCode])
          outgoing.writeHead(reply.statusCode, reply.headers)
          reply.pipe(outgoing)
        })
        forwarded.on('error', () => outgoing.destroy())
        incoming.pipe(forwarded)
        return
      }
      if (incoming.method !== 'POST' || incoming.headers.authorization !== 'Bearer ' + key) return outgoing.writeHead(404).end()
      try {
        const [_, name, action] = incoming.url.split('/')
        const actor = Object.hasOwn(fixture.actors, name) && fixture.actors[name]
        if (!actor) return outgoing.writeHead(404).end()
        const chunks = []
        let received = 0
        for await (const chunk of incoming) {
          received += chunk.length
          if (received > 1024 * 1024) return outgoing.writeHead(413).end()
          chunks.push(chunk)
        }
        const input = JSON.parse(Buffer.concat(chunks))
        let result
        if (action === 'seal') result = await actor.custody.transport.seal(input)
        else if (action === 'open') result = await actor.custody.transport.openVerifiedReply(input)
        else if (action === 'sign' && actor.sign) {
          signatures++
          result = await actor.sign(input)
        } else return outgoing.writeHead(404).end()
        outgoing.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify(result))
      } catch (error) {
        boundary.push([incoming.url, error instanceof Error ? error.name : 'error'])
        outgoing.writeHead(400).end()
      }
    }).listen(0, '127.0.0.1')
    await once(bridge, 'listening')
    await writeFile(authority, `
      const actors = JSON.parse(process.env.TEST_DOCUMENT_ACTORS)
      const nameFor = cookie => {
        const name = cookie.match(/^registered-document=([a-z]+)$/u)?.[1]
        return name && Object.hasOwn(actors, name) ? name : undefined
      }
      const invoke = async (name, action, input) => {
        const response = await fetch(process.env.ANTIFRAUD_DOCUMENT_GATEWAY_ORIGIN + '/' + name + '/' + action, {
          method: 'POST', headers: {authorization: 'Bearer ' + process.env.TEST_CUSTODY_KEY},
          body: JSON.stringify(input),
        })
        if (!response.ok) throw new Error('Test custody unavailable.')
        return response.json()
      }
      const communication = name => ({
        seal: input => invoke(name, 'seal', input), openVerifiedReply: input => invoke(name, 'open', input),
      })
      exports.resolveDocumentSession = async cookie => {
        const name = nameFor(cookie)
        if (!name) return
        const {token, signingOperation, documentRecipients} = actors[name]
        return {gatewayAccessToken: token, documentRecipients, agreementCommunication: communication(name), ...(signingOperation && {
          [signingOperation]: intent => invoke(name, 'sign', {...intent, payload: Buffer.from(intent.payload).toString('base64')}),
        })}
      }
      exports.resolveInvoiceCommunication = async (cookie, token) => {
        const name = nameFor(cookie)
        if (!name || token !== actors[name].token) return
        return communication(name)
      }
    `, {mode: 0o600})
    const probe = createServer().listen(0, '127.0.0.1')
    await once(probe, 'listening')
    const port = probe.address().port
    await new Promise((resolve, reject) => probe.close(error => error ? reject(error) : resolve()))
    const portal = 'http://127.0.0.1:' + port
    next = spawn(fixture.node ?? process.execPath, ['node_modules/next/dist/bin/next', 'dev', '--webpack',
      '--hostname', '127.0.0.1', '--port', String(port)], {
      cwd: root, detached: true, stdio: ['ignore', 'pipe', 'pipe'],
      env: {...process.env, NODE_ENV: 'development', NEXT_TELEMETRY_DISABLED: '1', NODE_EXTRA_CA_CERTS: certificate,
        ANTIFRAUD_DOCUMENT_PORTAL_ORIGIN: portal, ANTIFRAUD_DOCUMENT_LOOPBACK_TEST: 'true',
        ANTIFRAUD_DOCUMENT_GATEWAY_ORIGIN: 'https://127.0.0.1:' + bridge.address().port,
        ANTIFRAUD_DOCUMENT_SESSION_MODULE: authority, TEST_CUSTODY_KEY: key,
        TEST_DOCUMENT_ACTORS: JSON.stringify(Object.fromEntries(Object.entries(fixture.actors).map(([name, actor]) =>
          [name, {token: actor.credential(), signingOperation: actor.signingOperation, documentRecipients: actor.documentRecipients}])))},
    })
    for (const stream of [next.stdout, next.stderr]) stream.on('data', chunk => {output = (output + chunk).slice(-5000)})
    await waitForPortal(portal, next)
    browser = await chromium.launch()
    async function open(name) {
      const context = await browser.newContext({acceptDownloads: true})
      await context.addCookies([{url: portal, name: 'registered-document', value: name, httpOnly: true}])
      const page = await context.newPage()
      page.setDefaultTimeout(15_000)
      await page.goto(portal)
      await expect(async () => {
        const workspace = page.getByRole('heading', {name: 'Documents', exact: true})
        if (!await workspace.isVisible()) await page.getByRole('button', {name: 'Documents', exact: true}).click()
        await expect(workspace).toBeVisible({timeout: 750})
      }).toPass({timeout: 15_000})
      return page
    }
    async function act(page, label, method, status) {
      step = label
      const response = page.waitForResponse(reply => new URL(reply.url()).pathname === endpoint
        && reply.request().method() === method)
      await page.getByRole('button', {name: label, exact: true}).click()
      const result = await response
      assert.equal(result.status(), status, label + ' response, boundary ' + JSON.stringify(boundary))
      return result.ok() ? result.json() : undefined
    }
    async function download(page, locator) {
      step = 'download exact original or proof'
      const [file] = await Promise.all([page.waitForEvent('download', {timeout: 15_000}), locator.click()])
      return readFile(await file.path())
    }
    await run({open, act, download, signed: () => signatures})
    assert.ok(calls.length && calls.every(([method, path]) => method === 'POST'
      && /^\/v1\/didcomm\/communications(?:\/_result)?$/u.test(path)))
  } catch (error) {
    throw new Error('The registered document browser journey failed at ' + step + '.\n' + output, {cause: error})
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
    await rm(directory, {recursive: true, force: true})
  }
}

async function waitForPortal(origin, child) {
  for (let attempt = 0; attempt < 60; attempt++) {
    if (child.exitCode !== null || child.signalCode !== null) break
    try {
      const response = await fetch(origin, {signal: AbortSignal.timeout(4000)})
      await response.body?.cancel()
      if (response.ok) return
    } catch {}
    await delay(500)
  }
  throw new Error('The isolated portal did not become ready.')
}
