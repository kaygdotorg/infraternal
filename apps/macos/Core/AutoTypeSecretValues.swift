/// The lender a typing run reads its values from: one fresh locked buffer per
/// field (#888, plan slice S3).
///
/// ``AutoTypeRun`` asks for each field's value at the moment of its group.
/// This lender answers by making a new ``AutoTypeSecret``, letting the vault
/// reader write the value straight into its locked pages, lending it, and
/// wiping it the moment the loan ends, whatever happened inside. It answers
/// nil, which stops the run with nothing of that field typed, when:
/// - core dumps are not off for this process (``AutoTypeSecret/coreDumpsAreOff``);
/// - the buffer cannot be made, for example its pages cannot be locked;
/// - the reader has no value, or reports a length over the buffer's capacity.
///   A value that does not fit is refused whole, never cut short.
///
/// Make one lender per run. A lock, sleep or stop handler calls ``wipeNow()``:
/// the value on loan is wiped at once, and the lender refuses every later loan,
/// so a stop between two groups (in a pause, while focus settles, while a plain
/// field types) still keeps the next secret from being read. One loan at a time:
/// a second loan while one is open is refused, so ``wipeNow()`` always reaches
/// every open buffer.

/// Lends field values from a vault reader through locked, wiped buffers.
@MainActor
final class AutoTypeSecretValues: AutoTypeValues {
    /// Writes `field`'s value into the buffer and returns how many UTF-16 units
    /// it needs, or nil when there is no value. A value longer than the buffer
    /// must write nothing and return its full length, so the lender can refuse it.
    typealias Reader = @MainActor (AutoTypeSequenceField, UnsafeMutableBufferPointer<UInt16>) -> Int?

    /// The vault reader.
    private let read: Reader
    /// Whether the vault holds `field` as protected; its loans say so.
    private let isProtected: @MainActor (AutoTypeSequenceField) -> Bool
    /// Makes one buffer; tests pass one whose pages cannot be locked.
    private let makeBuffer: @MainActor () throws -> AutoTypeSecret
    /// Whether core dumps are off; tests pass a fixed answer.
    private let coreDumpsOff: () -> Bool
    /// The buffer on loan now, if any, so ``wipeNow()`` can reach it.
    private var onLoan: AutoTypeSecret?
    /// Set by ``wipeNow()``; from then on every loan is refused.
    private(set) var revoked = false

    /// A lender over `read`, with buffers of the largest capacity. `protected`
    /// answers whether the vault holds a field as protected, by the vault's own
    /// lookup of the name; it has no default, so no lender forgets it. The run
    /// heeds it for custom fields only (``AutoTypeSequenceField/isCustom``).
    init(read: @escaping Reader, protected: @escaping @MainActor (AutoTypeSequenceField) -> Bool,
         makeBuffer: @escaping @MainActor () throws -> AutoTypeSecret = { try AutoTypeSecret(capacity: AutoTypeSecret.maxCapacity) },
         coreDumpsOff: @escaping () -> Bool = { AutoTypeSecret.coreDumpsAreOff }) {
        self.read = read
        isProtected = protected
        self.makeBuffer = makeBuffer
        self.coreDumpsOff = coreDumpsOff
    }

    /// See ``AutoTypeValues/withValue(_:_:)``.
    func withValue(_ field: AutoTypeSequenceField, _ body: @MainActor (AutoTypeUnits) async -> Bool) async -> Bool? {
        guard !revoked, onLoan == nil, coreDumpsOff(), let secret = try? makeBuffer() else { return nil }
        onLoan = secret
        defer {
            secret.wipe()
            if onLoan === secret { onLoan = nil }
        }
        let read = self.read
        guard secret.fill({ units in read(field, units) ?? -1 }) else { return nil }
        return await secret.withValue(protected: isProtected(field), body)
    }

    /// Wipes the value on loan now, if any, and refuses every later loan. The
    /// run's next read finds nothing and it stops. Safe to call at any time.
    func wipeNow() {
        revoked = true
        onLoan?.wipe()
    }
}
