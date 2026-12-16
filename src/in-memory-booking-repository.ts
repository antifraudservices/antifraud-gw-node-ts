import type {BookingDecisionRepository, BookingTransaction, StoredBooking, StoredSlot} from './booking-decision-manager.js'

type OrganizationRecords = {
  bookings: Map<string, StoredBooking>
  slots: Map<string, StoredSlot>
}

/** Process-local booking storage for the all-local profile. */
export class InMemoryBookingRepository implements BookingDecisionRepository {
  readonly #organizations = new Map<string, OrganizationRecords>()
  readonly #pending = new Map<string, Promise<void>>()

  constructor(initial: {bookings: readonly StoredBooking[]; slots: readonly StoredSlot[]}) {
    for (const booking of initial.bookings) {
      this.#records(booking.organizationReference).bookings.set(booking.reference, structuredClone(booking))
    }
    for (const slot of initial.slots) {
      this.#records(slot.organizationReference).slots.set(slot.reference, structuredClone(slot))
    }
  }

  async transact<T>(organizationReference: string, operation: (transaction: BookingTransaction) => Promise<T>): Promise<T> {
    const previous = this.#pending.get(organizationReference)
    let release!: () => void
    const turn = new Promise<void>(resolve => { release = resolve })
    this.#pending.set(organizationReference, turn)
    await previous

    try {
      const records = this.#organizations.get(organizationReference)
      let staged: {booking: StoredBooking; slot?: StoredSlot} | undefined
      const result = await operation({
        readBooking: async reference => structuredClone(records?.bookings.get(reference)),
        readSlot: async reference => structuredClone(records?.slots.get(reference)),
        async commit(booking, slot) {
          if (staged || booking.organizationReference !== organizationReference
            || (slot && (slot.organizationReference !== organizationReference || slot.reference !== booking.slotReference))) {
            throw new Error('Invalid booking transaction write.')
          }
          staged = structuredClone({booking, slot})
        },
      })
      if (staged) {
        const target = this.#records(organizationReference)
        target.bookings.set(staged.booking.reference, staged.booking)
        if (staged.slot) target.slots.set(staged.slot.reference, staged.slot)
      }
      return result
    } finally {
      if (this.#pending.get(organizationReference) === turn) this.#pending.delete(organizationReference)
      release()
    }
  }

  #records(organizationReference: string): OrganizationRecords {
    const stored = this.#organizations.get(organizationReference)
    if (stored) return stored
    const created = {bookings: new Map<string, StoredBooking>(), slots: new Map<string, StoredSlot>()}
    this.#organizations.set(organizationReference, created)
    return created
  }
}
