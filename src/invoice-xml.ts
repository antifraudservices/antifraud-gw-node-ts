import {SaxesParser, type SaxesTagNS} from 'saxes'

const invoice = 'urn:oasis:names:specification:ubl:schema:xsd:Invoice-2'
const basic = 'urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2'
const aggregate = 'urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2'
const settlementCurrencies = new Set(Intl.supportedValuesOf('currency'))

export function parseInvoiceXml(bytes: Uint8Array, handlers?: {
  open(tag: SaxesTagNS, depth: number): void
  close(depth: number): void
  text(value: string): void
}) {
  const parser = new SaxesParser({xmlns: true})
  let depth = 0
  const invalid = () => { throw new Error('Invalid invoice XML.') }
  parser.on('doctype', invalid)
  parser.on('xmldecl', declaration => {
    if (declaration.version !== '1.0' || (declaration.encoding && declaration.encoding.toUpperCase() !== 'UTF-8')) invalid()
  })
  parser.on('opentag', tag => {
    if (++depth > 48) invalid()
    handlers?.open(tag, depth)
  })
  parser.on('closetag', () => {
    handlers?.close(depth)
    depth--
  })
  if (handlers) {
    parser.on('text', handlers.text)
    parser.on('cdata', handlers.text)
  }
  parser.write(new TextDecoder('utf-8', {fatal: true}).decode(bytes)).close()
}

/** Read the declared payable money of an already verified UBL invoice in its currency's minor units. */
export function readUblSettlementPayable(bytes: Uint8Array) {
  let totals = 0
  let inTotals = false
  let currency: string | undefined
  let payable: {currency: string | undefined; amount: string} | undefined
  let scalar: {depth: number; save(value: string): void} | undefined
  let text = ''
  const invalid = () => new Error('Invalid signed UBL settlement amount.')
  parseInvoiceXml(bytes, {
    open(tag, depth) {
      if (scalar) throw invalid()
      if (depth === 1 && (tag.uri !== invoice || tag.local !== 'Invoice')) throw invalid()
      if (depth === 2 && tag.uri === basic && tag.local === 'DocumentCurrencyCode') {
        if (currency !== undefined) throw invalid()
        scalar = {depth, save(value) { currency = value }}
      }
      if (depth === 2 && tag.uri === aggregate && tag.local === 'LegalMonetaryTotal') {
        if (++totals !== 1) throw invalid()
        inTotals = true
      }
      if (depth === 3 && inTotals && tag.uri === basic && tag.local === 'PayableAmount') {
        if (payable) throw invalid()
        const attribute = tag.attributes.currencyID
        scalar = {depth, save(value) {
          payable = {currency: attribute?.uri === '' ? attribute.value : undefined, amount: value}
        }}
      }
    },
    close(depth) {
      if (scalar?.depth === depth) {
        scalar.save(text.trim())
        scalar = undefined
        text = ''
      }
      if (depth === 2) inTotals = false
    },
    text(value) {
      if (scalar) {
        if (text.length + value.length > 64) throw invalid()
        text += value
      }
    },
  })
  if (!currency || !settlementCurrencies.has(currency) || payable?.currency !== currency) throw invalid()
  const digits = Intl.NumberFormat('en', {style: 'currency', currency}).resolvedOptions().maximumFractionDigits ?? 0
  const decimal = /^\+?(\d*)(?:\.(\d*))?$/u.exec(payable.amount)
  if (!decimal) throw invalid()
  const [, whole, fraction = ''] = decimal
  if ((!whole && !fraction) || /[1-9]/u.test(fraction.slice(digits))) throw invalid()
  const amountMinor = Number((whole || '0') + fraction.slice(0, digits).padEnd(digits, '0'))
  if (!Number.isSafeInteger(amountMinor)) throw invalid()
  return {currency, amountMinor}
}
