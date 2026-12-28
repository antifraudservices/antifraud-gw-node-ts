import {constants} from 'node:fs'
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
    verify: (bytes, trust, scans, cryptography, now) => data.verifyOfflineInvoiceProof(
      invoiceInput(data.decodeOfflineInvoicePackage(bytes), scans), {...trust, now}, cryptography,
    ),
  },
  agreement: {
    available: () => data.decodeOfflineAgreementPackage && data.verifyOfflineAgreementProof,
    complete: 'verified',
    verify(bytes, trust, scans, cryptography, now) {
      const pkg = data.decodeOfflineAgreementPackage(bytes)
      const input = scans === undefined ? pkg : {...pkg, qrSets: checkedPairs(scans, pkg.qrSets.length)}
      return data.verifyOfflineAgreementProof(input, {...trust, now}, cryptography)
    },
  },
  education: {
    available: () => data.decodeEducationBookletPackage && data.verifyEducationBooklet,
    complete: 'verified',
    verify(bytes, trust, scans, cryptography, now) {
      const pkg = data.decodeEducationBookletPackage(bytes)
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
if (!profile || !trustPath || !packagePath || extra.length) {
  console.error('Usage: node examples/offline/verify.mjs <invoice|agreement|education> <trust.json> <package.json> [printed-qr.json]')
  process.exitCode = 2
} else if (!profile.available()) {
  console.error('Install the approved Antifraud data package containing this offline verifier.')
  process.exitCode = 2
} else {
  try {
    const trust = await readSettings(trustPath)
    const bytes = await readLocalFile(packagePath, maximumInputBytes)
    const scans = scanPath === undefined ? undefined : await readSettings(scanPath)
    const unavailable = () => { throw new Error('The offline verifier has no signing capability.') }
    const cryptography = new data.CryptographyService({
      getRandomBytes: unavailable, digestString: unavailable, randomUUID: unavailable,
    })
    const {status, trustAsOf, verifiedOriginals, expectedOriginals} = await profile.verify(bytes, trust, scans, cryptography, Date.now())
    console.log(JSON.stringify({status, trustAsOf, verifiedOriginals, expectedOriginals}))
    if (status !== profile.complete) process.exitCode = 1
  } catch {
    console.log(JSON.stringify({status: 'invalid-input'}))
    process.exitCode = 1
  }
}
