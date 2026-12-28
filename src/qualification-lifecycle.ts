import type {QualificationAnchor} from './index.js'

export function assertQualificationDecision(
  current: QualificationAnchor['status'],
  next: QualificationAnchor['status'],
): void {
  const initialDecision = (current === 'pending-issuer-confirmation' || current === 'awaiting-issuer-onboarding')
    && (next === 'confirmed' || next === 'rejected' || next === 'revoked')
  const confirmedRevocation = current === 'confirmed' && next === 'revoked'
  if (!initialDecision && !confirmedRevocation) {
    throw new Error(`Unsupported qualification evidence transition ${current} -> ${next}.`)
  }
}
