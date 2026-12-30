// Flow contract:
// 1. Render each saved proof package as the actual portrait annex, in A4 and Letter.
// 2. Read the two faces of each page independently with network access denied.
// 3. Verify the exact original under independently supplied trust and reject a missing,
//    repeated or mismatched face without using any proof saved in the package.
// 4. Measure both rasterized symbols at actual size, including the four-module quiet margin,
//    independently of the paper size and of whether the symbols decode.
import assert from 'node:assert/strict'
import {execFileSync, spawnSync} from 'node:child_process'
import {mkdtemp, readFile, rm, writeFile} from 'node:fs/promises'
import {connect} from 'node:net'
import {tmpdir} from 'node:os'
import {isAbsolute, join} from 'node:path'
import {fileURLToPath} from 'node:url'
import test from 'node:test'
import {PageSizes} from 'pdf-lib'
import {renderAgreementProofAnnex, renderEducationBookletAnnex, renderInvoiceProofAnnex} from '../dist/document-proof-annex.js'

const sampleLabels = ['personal-invoice', 'ordered-agreement', 'personal-education']

function assertPhysicalQrSize(path, page, centerX, centerY, dpi) {
  const pixelsPerMillimetre = dpi / 25.4
  const expectedDarkWidth = 74.5 * pixelsPerMillimetre
  const cropRadius = Math.ceil(40 * pixelsPerMillimetre)
  const left = Math.round(centerX) - cropRadius
  const top = Math.round(centerY) - cropRadius
  const cropSize = 2 * cropRadius
  const bitmap = execFileSync('pdftoppm', ['-mono', '-r', String(dpi), '-f', String(page), '-l', String(page),
    '-x', String(left), '-y', String(top), '-W', String(cropSize), '-H', String(cropSize), path])
  const header = /^P4\n(\d+) (\d+)\n/u.exec(bitmap.toString('latin1', 0, 64))
  assert.ok(header, 'Poppler must return a binary PBM raster')
  const [width, height] = header.slice(1).map(Number)
  assert.equal(width, cropSize)
  assert.equal(height, cropSize)
  const stride = Math.ceil(width / 8)
  assert.equal(bitmap.length, header[0].length + stride * height)
  let firstX = width, lastX = -1, firstY = height, lastY = -1
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const byte = bitmap[header[0].length + y * stride + (x >> 3)]
      if (!(byte & (0x80 >> (x % 8)))) continue
      firstX = Math.min(firstX, x)
      lastX = Math.max(lastX, x)
      firstY = Math.min(firstY, y)
      lastY = Math.max(lastY, y)
    }
  }
  const margins = [firstX, firstY, width - 1 - lastX, height - 1 - lastY]
  for (const margin of margins) {
    // The 40 mm crop radius leaves 2.75 mm beyond the expected dark edge,
    // which includes the 2 mm quiet zone and 0.75 mm outside the symbol.
    assert.ok(Math.abs(margin - (cropRadius - expectedDarkWidth / 2)) <= 2,
      `QR dark edge must leave the physical quiet margin at ${dpi} dpi, got ${margin} pixels`)
  }
}

function annex(kind, bundle, policy, paper) {
  if (kind === 'invoice') return renderInvoiceProofAnnex(bundle, paper)
  if (kind === 'agreement') return renderAgreementProofAnnex(policy.manifestVersion, policy.signing, bundle.qrSets, paper)
  return renderEducationBookletAnnex(policy.bookletVersion,
    bundle.credentials.map(({qrParts}) => ({qrParts, credentialVersion: 'fixture'})), paper)
}

test('verifies the actual annex images off network without falling back to saved proofs', {timeout: 120_000}, async t => {
  const root = process.env.ANTIFRAUD_PHOTO_TEST_FIXTURES
  assert.ok(root && isAbsolute(root), 'Provide the absolute fixture root containing a4 and letter.')
  await assert.rejects(new Promise((accept, reject) => {
    const socket = connect({host: '127.0.0.1', port: 18084})
    socket.once('error', reject)
    socket.once('connect', () => {socket.destroy(); accept()})
  }), {code: 'EPERM'})
  const dpi = Number(process.env.ANTIFRAUD_PHOTO_TEST_DPI ?? 300)
  assert.ok([203, 300].includes(dpi), 'Use 203 or 300 dpi for the annex raster test.')
  const cli = fileURLToPath(new URL('../examples/offline/verify.mjs', import.meta.url))
  const directory = await mkdtemp(join(tmpdir(), 'printed-faces-'))
  t.after(() => rm(directory, {recursive: true, force: true}))
  for (const paper of ['a4', 'letter']) {
    const source = join(root, paper)
    const cases = JSON.parse(await readFile(join(source, 'cases.json'), 'utf8'))
    const samples = new Map()
    const [width, height] = paper === 'a4' ? PageSizes.A4 : PageSizes.Letter
    const half = Math.floor(width * dpi / 144)
    const rows = Math.ceil(height * dpi / 72)
    for (const label of sampleLabels) {
      const entry = cases.find(candidate => candidate.label === label)
      assert.ok(entry, label)
      const bundle = JSON.parse(await readFile(join(source, entry.package), 'utf8'))
      const policy = JSON.parse(await readFile(join(source, entry.policy), 'utf8'))
      const pages = entry.kind === 'invoice' ? 1 + (bundle.fulfillment?.proofs.length ?? 0)
        : entry.kind === 'agreement' ? bundle.qrSets.length : bundle.credentials.length
      const pdfPath = join(directory, paper + '-' + label + '.pdf')
      await writeFile(pdfPath, await annex(entry.kind, bundle, policy, paper), {mode: 0o600})
      const faces = []
      for (let page = 1; page <= pages; page++) {
        for (const fraction of [0.25, 0.75]) {
          assertPhysicalQrSize(pdfPath, page, width * fraction * dpi / 72, height * dpi / 144, dpi)
        }
        for (const x of [0, half]) {
          const path = join(directory, paper + '-' + label + '-' + page + '-' + x)
          execFileSync('pdftoppm', ['-r', String(dpi), '-f', String(page), '-l', String(page), '-singlefile',
            '-x', String(x), '-y', '0', '-W', String(half), '-H', String(rows), '-png', pdfPath, path])
          faces.push(path + '.png')
        }
      }
      samples.set(entry.kind, {entry, faces})
    }

    for (const {entry, faces} of samples.values()) {
      const verify = images => spawnSync(process.execPath, ['--import', 'data:text/javascript,Date.now=()=>'+Number(entry.at),
        cli, entry.kind, join(source, entry.policy), join(source, entry.package), '--faces', ...images], {encoding: 'utf8'})
      const verified = verify(faces)
      assert.equal(verified.status, 0, paper + ' ' + entry.kind + ': ' + verified.stdout + verified.stderr)
      assert.equal(JSON.parse(verified.stdout).status, entry.expected)
      const other = samples.get(entry.kind === 'invoice' ? 'agreement' : 'invoice').faces
      for (const rejected of [faces.slice(0, -1), [faces[0], faces[0], ...faces.slice(2)],
        [faces[0], other[1], ...faces.slice(2)]]) {
        const result = verify(rejected)
        assert.equal(result.status, 1, paper + ' ' + entry.kind + ': ' + result.stderr)
        assert.ok(!['verified', 'verified-complete'].includes(JSON.parse(result.stdout).status))
        assert.equal(result.stderr, '')
      }
      t.diagnostic(paper + ' ' + entry.kind + ' at ' + dpi + ' dpi measured and verified from annex images and denied incomplete or mismatched faces.')
    }
  }
})
