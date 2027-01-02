// Flow contract: extract an exact, nonnegative payable amount from the signed
// UBL version using its declared currency units. Reject ambiguous totals,
// mismatched currencies, unsupported precision, DTDs and nested scalar values.
import assert from 'node:assert/strict'
import test from 'node:test'
import {parseInvoiceXml, readUblSettlementPayable} from '../dist/invoice-xml.js'

function invoice(currency, amount, {payableCurrency = currency, additionalTotal = ''} = {}) {
  return Buffer.from(`<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"
    xmlns:b="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2"
    xmlns:a="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2">
    <b:DocumentCurrencyCode>${currency}</b:DocumentCurrencyCode>
    <a:LegalMonetaryTotal><b:PayableAmount currencyID="${payableCurrency}">${amount}</b:PayableAmount>
    ${additionalTotal}</a:LegalMonetaryTotal>
  </Invoice>`)
}

test('converts the declared payable exactly in the declared currency', () => {
  for (const [currency, amount, amountMinor] of [
    ['USD', '100.00', 10000], ['CAD', '0', 0], ['EUR', '0.10', 10],
    ['JPY', '100.00', 100], ['KWD', '12.345', 12345],
  ]) assert.deepEqual(readUblSettlementPayable(invoice(currency, amount)), {currency, amountMinor})
})

test('rejects inconsistent, ambiguous or non-exact payable amounts', () => {
  const valid = invoice('USD', '100.00')
  for (const xml of [
    invoice('USD', '100.00', {payableCurrency: 'CAD'}),
    invoice('USD', '100.00', {additionalTotal: '<b:PayableAmount currencyID="USD">100.00</b:PayableAmount>'}),
    invoice('USD', '0.001'), invoice('JPY', '100.01'), invoice('ZZZ', '100.00'),
    invoice('USD', '-10.00'), invoice('USD', '90071992547410.00'),
    invoice('USD', '<b:ID>100.00</b:ID>'),
    Buffer.concat([Buffer.from('<!DOCTYPE Invoice>'), valid]),
    Buffer.from(valid.toString().replace('Invoice-2', 'CreditNote-2')),
  ]) assert.throws(() => readUblSettlementPayable(xml), /invalid/i)
})

test('counts depth independently of the number of elements when validating XML without a projection', () => {
  assert.doesNotThrow(() => parseInvoiceXml(Buffer.from('<Invoice>' + '<ID>1</ID>'.repeat(60) + '</Invoice>')))
  assert.throws(() => parseInvoiceXml(Buffer.from('<Element>'.repeat(49) + '</Element>'.repeat(49))), /invalid/i)
})
