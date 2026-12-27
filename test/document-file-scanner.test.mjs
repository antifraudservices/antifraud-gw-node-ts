// Flow contract: the configured Gateway admits the same bounded original inspected by the local scanner. A known blocked file or unavailable scanner prevents retaining an upload, indexing a linked document and delivering any retained bytes.
import assert from 'node:assert/strict'
import {mkdtemp, rm} from 'node:fs/promises'
import {createServer} from 'node:net'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {once} from 'node:events'
import test from 'node:test'
import * as gateway from '../dist/index.js'

const clean = Buffer.from('%PDF-1.4\nExample clean fixture\n%%EOF')
const blocked = Buffer.from('%PDF-1.4\nSynthetic blocked fixture\n%%EOF')

test('streams exact bytes, accepts only the clean reply and treats scanner failures as unavailable', {timeout: 10000}, async t => {
  const work = await mkdtemp(join(tmpdir(), 'gudi-scan-'))
  const path = join(work, 'scan.sock')
  const received = []
  let reply = 'stream: OK\0'
  const service = createServer(socket => {
    let payload = Buffer.alloc(0)
    socket.on('error', () => undefined)
    socket.on('data', data => {
      payload = Buffer.concat([payload, data])
      if (payload.length < 14 || payload.readUInt32BE(10) + 18 > payload.length) return
      assert.equal(payload.subarray(0, 10).toString(), 'zINSTREAM\0')
      assert.equal(payload.subarray(-4).readUInt32BE(), 0)
      received.push(payload.subarray(14, -4))
      if (reply !== undefined) socket.end(reply)
    })
  })
  service.listen(path)
  await once(service, 'listening')
  t.after(async () => {
    if (service.listening) await new Promise(resolve => service.close(resolve))
    await rm(work, {recursive: true, force: true})
  })
  const scan = gateway.createClamdDocumentScanner({socketPath: path, timeoutMs: 300})
  assert.equal(await scan(clean), 'clean')
  reply = 'stream: Synthetic.QA FOUND\0'
  assert.equal(await scan(blocked), 'infected')
  for (const failed of ['stream: Limits exceeded ERROR\0', 'stream: OK', 'stream: unknown\0', Buffer.from('stream: OË\0', 'latin1'), undefined]) {
    reply = failed
    await assert.rejects(scan(clean), {code: 'unavailable'})
  }
  assert.deepEqual(received, [clean, blocked, clean, clean, clean, clean, clean])
  await new Promise(resolve => service.close(resolve))
  await assert.rejects(scan(clean), {code: 'unavailable'})
})

test('scans uploads, retained downloads and linked originals before publication', async () => {
  const saved = new Map()
  let answer = 'clean'
  let mutate = () => undefined
  const scan = async () => {
    mutate()
    return answer
  }
  const artifacts = gateway.withDocumentFileScan({
    async put(input) {
      saved.set(input.artifactId, input)
      return {artifactId: input.artifactId, objectName: 'fixture', byteCount: input.bytes.byteLength}
    },
    async get(id) { return saved.get(id) },
  }, scan)
  const organizationReference = 'org:holder'
  const original = {artifactId: 'fixture', organizationReference, bytes: clean, mediaType: 'application/pdf', fileName: 'test.pdf'}
  const actor = {tenantId: 'tenant:holder', organizationReference, active: true, groupReferences: ['group:holder'],
    capabilities: ['linked-document:register']}
  const repository = new gateway.InMemoryLinkedDocumentRepository()
  const linked = new gateway.LinkedDocumentManager({
    repository, scan, async resolveProvider() { return {async read() { return original }} },
  })
  const reference = {providerReference: 'erp:fixture', documentReference: 'invoice:fixture'}
  answer = 'infected'
  await assert.rejects(artifacts.put(original), {code: 'rejected'})
  assert.equal(saved.size, 0)
  await assert.rejects(linked.registerFromProvider(actor, reference), {code: 'unavailable'})
  answer = 'clean'
  const registered = await linked.registerFromProvider(actor, reference)
  assert.deepEqual(Buffer.from((await linked.read(actor, registered.artifactId)).bytes), clean)
  const mutable = {...original, bytes: Buffer.from(clean)}
  mutate = () => mutable.bytes.fill(0)
  await artifacts.put(mutable)
  assert.deepEqual(Buffer.from((await artifacts.get(original.artifactId, organizationReference)).bytes), clean)
  answer = 'unknown'
  await assert.rejects(artifacts.get(original.artifactId, organizationReference), {code: 'unavailable'})
  await assert.rejects(linked.read(actor, registered.artifactId), {code: 'unavailable'})
})
