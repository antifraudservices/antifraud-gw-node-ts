import {
  BookingCapacityEffects, BookingSlotStatuses, getBookingDecisionPolicy, matchesBookingHold, planBookingDecision,
  type BookingActor, type BookingDecision, type BookingSlotStatus, type BookingStatus,
} from 'antifraud-data-utils-ts/booking-transitions'

export type BookingDecisionCommand = Readonly<{
  bookingReference: string
  slotReference: string
  expectedRevision: number
  action: BookingDecision
}>

export type BookingDecisionAuthority = Readonly<{
  organizationReference: string
  actorReference: string
  party: BookingActor
}>

export type ResolveBookingDecisionAuthority = (command: BookingDecisionCommand) => Promise<BookingDecisionAuthority | undefined>

type BookingDecisionReceipt = Readonly<{
  bookingReference: string
  slotReference: string
  revision: number
  status: BookingStatus
}>

type BookingDecisionRecord = BookingDecisionAuthority & Pick<BookingDecisionCommand, 'action' | 'expectedRevision'>

export type StoredBooking = Readonly<{
  reference: string
  organizationReference: string
  recipientReference: string
  slotReference: string
  status: BookingStatus
  revision: number
  lastDecision?: BookingDecisionRecord
}>

export type StoredSlot = Readonly<{
  reference: string
  organizationReference: string
  bookingReference?: string
  startsAt: number
  status?: BookingSlotStatus
}>

export interface BookingTransaction {
  readBooking(reference: string): Promise<StoredBooking | undefined>
  readSlot(reference: string): Promise<StoredSlot | undefined>
  commit(booking: StoredBooking, changedSlot?: StoredSlot): Promise<void>
}

export interface BookingDecisionRepository {
  /** The trusted organization scopes all reads. Commit both records atomically against those reads. */
  transact<T>(organizationReference: string, operation: (transaction: BookingTransaction) => Promise<T>): Promise<T>
}

export class BookingDecisionError extends Error {
  constructor(readonly code: 'forbidden' | 'conflict' | 'invalid') {
    super({
      forbidden: 'The booking decision is not authorized.',
      conflict: 'The booking or slot has changed.',
      invalid: 'The booking decision is invalid.',
    }[code])
  }
}

export function createBookingDecisionManager(deps: Readonly<{
  repository: BookingDecisionRepository
  /** The host verifies the authenticated actor and current capability for this exact command. */
  authorize: ResolveBookingDecisionAuthority
  now?: () => number
}>): (input: BookingDecisionCommand) => Promise<BookingDecisionReceipt> {
  return async input => {
    const command = Object.freeze({
      bookingReference: input.bookingReference, slotReference: input.slotReference,
      expectedRevision: input.expectedRevision, action: input.action,
    })
    if (!command.bookingReference || !command.slotReference || !Number.isSafeInteger(command.expectedRevision)
      || command.expectedRevision < 1) throw new BookingDecisionError('invalid')

    const authority = await deps.authorize(command)
    const policy = authority && getBookingDecisionPolicy(authority.party, command.action)
    if (!authority?.organizationReference || !authority.actorReference || !policy) {
      throw new BookingDecisionError('forbidden')
    }

    const {organizationReference, actorReference, party} = authority
    const {bookingReference, slotReference, action, expectedRevision} = command
    return deps.repository.transact(organizationReference, async transaction => {
      const booking = await transaction.readBooking(bookingReference)
      if (booking?.reference !== bookingReference || booking.organizationReference !== organizationReference
        || (party === 'recipient' && booking.recipientReference !== actorReference)) {
        throw new BookingDecisionError('forbidden')
      }
      const plan = planBookingDecision(booking, command, policy)
      if (plan.kind === 'conflict') throw new BookingDecisionError('conflict')
      if (plan.kind === 'replay') {
        const previous = booking.lastDecision
        if (previous?.actorReference !== actorReference || previous.organizationReference !== organizationReference
          || previous.party !== party || previous.action !== action || previous.expectedRevision !== expectedRevision) {
          throw new BookingDecisionError('conflict')
        }
        return {bookingReference, slotReference, revision: booking.revision, status: booking.status}
      }

      const slot = await transaction.readSlot(slotReference)
      if (slot?.organizationReference !== organizationReference || !matchesBookingHold(booking, {
        bookingReference: slot.bookingReference, slotReference: slot.reference, status: slot.status,
      }, plan.expectedHoldStatus)) throw new BookingDecisionError('conflict')

      let changedSlot: StoredSlot | undefined
      if (plan.capacity === BookingCapacityEffects.Commit) {
        const now = (deps.now ?? Date.now)()
        if (!Number.isFinite(slot.startsAt) || !Number.isFinite(now) || slot.startsAt <= now) {
          throw new BookingDecisionError('conflict')
        }
        changedSlot = {...slot, status: BookingSlotStatuses.Occupied}
      } else if (plan.capacity === BookingCapacityEffects.Release) {
        const {bookingReference: _holdReference, status: _holdStatus, ...availableSlot} = slot
        changedSlot = availableSlot
      }

      const next = {
        ...booking, revision: plan.revision, status: plan.status,
        lastDecision: {organizationReference, actorReference, party, action, expectedRevision},
      }
      await transaction.commit(next, changedSlot)
      return {bookingReference, slotReference, revision: next.revision, status: next.status}
    })
  }
}
