import {spawnSync} from 'node:child_process'
import {constants} from 'node:fs'
import {fileURLToPath} from 'node:url'
import {open} from 'node:fs/promises'
import * as data from 'antifraud-data-utils-ts'

const maximumInputBytes = 45 * 1024 * 1024
const maximumSettingsBytes = 1024 * 1024

async function readLocalFile(path, maximumBytes) {
  const file = await open(path, constants.O_RDONLY | constants.O_NONBLOCK)
  try {
    const {size, mode} = await file.stat()
    if ((mode & constants.S_IFMT) !== constants.S_IFREG || !size || size > maximumBytes) {
      throw new Error('Invalid local file.')
    }
    const output = Buffer.alloc(size + 1)
    let length = 0
    while (length < output.length) {
      const {bytesRead} = await file.read(output, length, output.length - length, null)
      if (!bytesRead) break
      length += bytesRead
    }
    if (length !== size) throw new Error('The local file changed during reading.')
    return output.subarray(0, length)
  } finally {
    await file.close()
  }
}

async function readSettings(path) {
  return JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(await readLocalFile(path, maximumSettingsBytes)))
}

function checkedPair(values) {
  if (!Array.isArray(values) || values.length !== 2
    || values.some(value => typeof value !== 'string' || !value || value.length > 16384)) {
    throw new Error('A complete printed proof requires two QR values.')
  }
  return values
}

function checkedPairs(values, count) {
  if (!Array.isArray(values) || values.length !== count) throw new Error('Supply one QR pair per proof.')
  return values.map(checkedPair)
}

function readFaces(paths, pairCount) {
  if (!pairCount || paths.length !== pairCount * 2) throw new Error('Supply two images for each printed proof.')
  const reader = fileURLToPath(new URL('./read-qr-faces.swift', import.meta.url))
  // Keep the decoder result separate from system framework diagnostics.
  const decoder = spawnSync('/usr/bin/swift', [reader, ...paths], {
    encoding: 'utf8', stdio: ['ignore', 'ignore', 'ignore', 'pipe'], maxBuffer: maximumSettingsBytes, timeout: 60_000,
  })
  if (decoder.status !== 0) throw new Error('Could not decode a printed proof image.')
  const decoded = JSON.parse(decoder.output[3])
  if (!Array.isArray(decoded) || decoded.length !== paths.length
    || decoded.some((value, index) => typeof value !== 'string' || value.length > 16384
      || /^pqc:\/([12])\/2\/[0-9]+$/u.exec(value)?.[1] !== String(index % 2 + 1))) {
    throw new Error('Supply code 1 and code 2 from each printed proof in order.')
  }
  return Array.from({length: pairCount}, (_, index) => decoded.slice(index * 2, index * 2 + 2))
}

function invoiceInput(pkg, scans) {
  if (scans === undefined) return pkg
  const qrParts = checkedPair(scans.issuer)
  const proofs = pkg.fulfillment?.proofs ?? []
  const acceptances = checkedPairs(scans.acceptances, proofs.length)
  return {...pkg, qrParts, ...(pkg.fulfillment && {fulfillment: {
    ...pkg.fulfillment,
    proofs: proofs.map(({contentId}, index) => ({contentId, qrParts: acceptances[index]})),
  }})}
}

function educationInput(pkg, scans) {
  if (scans === undefined) return pkg
  const pairs = checkedPairs(scans, pkg.credentials.length)
  return {...pkg, credentials: pkg.credentials.map((entry, index) => ({...entry, qrParts: pairs[index]}))}
}

const profiles = {
  invoice: {
    available: () => data.decodeOfflineInvoicePackage && data.verifyOfflineInvoiceProof,
    complete: 'verified-complete',
    decode: bytes => data.decodeOfflineInvoicePackage(bytes),
    scansFromFaces: (pkg, faces) => {
      const [issuer, ...acceptances] = readFaces(faces, 1 + (pkg.fulfillment?.proofs.length ?? 0))
      return {issuer, acceptances}
    },
    verify: (pkg, trust, scans, cryptography, now) => data.verifyOfflineInvoiceProof(
      invoiceInput(pkg, scans), {...trust, now}, cryptography,
    ),
  },
  agreement: {
    available: () => data.decodeOfflineAgreementPackage && data.verifyOfflineAgreementProof,
    complete: 'verified',
    decode: bytes => data.decodeOfflineAgreementPackage(bytes),
    scansFromFaces: (pkg, faces) => readFaces(faces, pkg.qrSets.length),
    verify(pkg, trust, scans, cryptography, now) {
      const input = scans === undefined ? pkg : {...pkg, qrSets: checkedPairs(scans, pkg.qrSets.length)}
      return data.verifyOfflineAgreementProof(input, {...trust, now}, cryptography)
    },
  },
  education: {
    available: () => data.decodeEducationBookletPackage && data.verifyEducationBooklet,
    complete: 'verified',
    decode: bytes => data.decodeEducationBookletPackage(bytes),
    scansFromFaces: (pkg, faces) => readFaces(faces, pkg.credentials.length),
    verify(pkg, trust, scans, cryptography, now) {
      return data.verifyEducationBooklet(educationInput(pkg, scans), {
        subjectReference: trust.subjectReference,
        bookletVersion: trust.bookletVersion,
        async resolveTrust(issuer) {
          return Object.hasOwn(trust.issuers, issuer) ? {...trust.issuers[issuer], now} : undefined
        },
      }, cryptography)
    },
  },
}

const [kind, trustPath, packagePath, scanPath, ...extra] = process.argv.slice(2)
const profile = Object.hasOwn(profiles, kind) ? profiles[kind] : undefined
const useFaces = scanPath === '--faces'
if (!profile || !trustPath || !packagePath || (!useFaces && extra.length)) {
  console.error('Usage: node examples/offline/verify.mjs <invoice|agreement|education> <trust.json> <package.json> [printed-qr.json | --faces image ...]')
  process.exitCode = 2
} else if (useFaces && process.platform !== 'darwin') {
  console.error('Image decoding requires macOS. Use decoded QR text on other systems.')
  process.exitCode = 2
} else if (!profile.available()) {
  console.error('Install the approved Antifraud data package containing this offline verifier.')
  process.exitCode = 2
} else {
  try {
    const trust = await readSettings(trustPath)
    const pkg = profile.decode(await readLocalFile(packagePath, maximumInputBytes))
    const scans = useFaces ? profile.scansFromFaces(pkg, extra) : scanPath === undefined ? undefined : await readSettings(scanPath)
    const unavailable = () => { throw new Error('The offline verifier has no signing capability.') }
    const cryptography = new data.CryptographyService({
      getRandomBytes: unavailable, digestString: unavailable, randomUUID: unavailable,
    })
    const {status, trustAsOf, verifiedOriginals, expectedOriginals} = await profile.verify(pkg, trust, scans, cryptography, Date.now())
    console.log(JSON.stringify({status, trustAsOf, verifiedOriginals, expectedOriginals}))
    if (status !== profile.complete) process.exitCode = 1
  } catch {
    console.log(JSON.stringify({status: 'invalid-input'}))
    process.exitCode = 1
  }
}
