/// The one place a value that auto-type types may live (#888, plan slice S3).
///
/// A password, a protected field or a one-time code is read from the open vault
/// at the moment its group is typed, into an ``AutoTypeSecret``, and wiped as
/// soon as that group is sent or the run stops. The buffer:
/// - is its own anonymous memory pages, locked so they are never written to swap
///   (`mlock`); if they cannot be locked, it is not made and the run types
///   nothing rather than type from memory that could be swapped;
/// - holds UTF-16 units, never a Swift `String`, `Data` or `NSString`, which copy
///   themselves, share storage and are never wiped;
/// - is wiped with `memset_s`, which the compiler may not remove, on ``wipe()``
///   and again before the pages are unlocked and returned;
/// - describes itself as "AutoTypeSecret(hidden)" in every textual form and
///   mirror, so printing or dumping it shows nothing;
/// - lends its value as ``AutoTypeUnits`` that stop reading the moment the
///   buffer is wiped or refilled, and lends nothing at all unless a fill
///   succeeded since the last wipe, so a wiped buffer never passes for an
///   empty value;
/// - lives on the main actor, with the run and with the lock and stop
///   handlers that wipe it, so a wipe never lands in the middle of a read.
///
/// The process also turns core dumps off at launch (``disableCoreDumps()``), so a
/// crash cannot write these pages to disk (D432).
///
/// What this cannot do: the keys, once posted, sit in the system's event queue
/// as ordinary events, which no app can wipe. That limit is stated in the design
/// paper (section 3, "How long the secret is in memory").

import Darwin

/// Why a secret buffer could not be made.
enum AutoTypeSecretError: Error, Equatable, Sendable {
    /// The capacity was zero, negative or over ``AutoTypeSecret/maxCapacity``.
    case badCapacity
    /// The system gave no memory.
    case noMemory
    /// The memory could not be locked against swap.
    case cannotLock
}

/// A locked, wiped buffer of UTF-16 units for one value being typed.
@MainActor
final class AutoTypeSecret {
    /// The largest value one buffer holds, in UTF-16 units. A value longer than
    /// this is refused by the lender, never cut short.
    nonisolated static let maxCapacity = 4_096

    /// How many units the buffer can hold.
    let capacity: Int
    /// How many units hold the value now. Zero after a wipe.
    private(set) var count = 0
    /// Whether a fill succeeded since the last wipe. Only then is there a value.
    private(set) var isFilled = false
    /// Counts wipes and fills. A loan reads only while it is the number the
    /// loan started with, so any wipe or refill ends every loan made before it.
    private var generation = 0
    /// The start of the locked pages.
    private let base: UnsafeMutableRawPointer
    /// The length of the locked pages, in bytes: whole pages.
    private let byteLength: Int

    /// A buffer for up to `capacity` UTF-16 units, in locked pages of its own.
    /// `lock` locks the pages against swap and answers 0 on success, as `mlock`
    /// does; tests pass one that fails, to prove the buffer is then not made.
    init(capacity: Int,
         lock: (UnsafeMutableRawPointer, Int) -> Int32 = { pages, length in mlock(pages, length) }) throws {
        guard capacity > 0, capacity <= Self.maxCapacity else { throw AutoTypeSecretError.badCapacity }
        let page = Int(getpagesize())
        let bytes = capacity * MemoryLayout<UInt16>.stride
        let length = (bytes + page - 1) / page * page
        guard let pages = mmap(nil, length, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0),
              pages != UnsafeMutableRawPointer(bitPattern: -1) else {
            throw AutoTypeSecretError.noMemory
        }
        guard lock(pages, length) == 0 else {
            munmap(pages, length)
            throw AutoTypeSecretError.cannotLock
        }
        self.capacity = capacity
        base = pages
        byteLength = length
    }

    /// Lets `write` put the value into the buffer, after wiping what was there.
    /// `write` returns how many units it wrote; a count outside 0...capacity
    /// wipes the buffer and returns false.
    func fill(_ write: (UnsafeMutableBufferPointer<UInt16>) -> Int) -> Bool {
        wipe()
        let written = write(units)
        guard written >= 0, written <= capacity else {
            wipe()
            return false
        }
        count = written
        isFilled = true
        generation += 1
        return true
    }

    /// Calls `body` with the value on loan, or returns nil without calling it
    /// when no fill succeeded since the last wipe. The loan reads nothing once
    /// the buffer is wiped or refilled, even inside `body`, and nothing after
    /// `body` returns.
    ///
    /// `protected` is passed on to the loan (``AutoTypeUnits/protected``).
    func withValue<Answer>(protected: Bool, _ body: @MainActor (AutoTypeUnits) async -> Answer) async -> Answer? {
        guard isFilled else { return nil }
        let start = units.baseAddress
        let loan = generation
        let lent = AutoTypeUnits(count: count, protected: protected) { [weak self] index in
            guard let self, self.generation == loan, let start else { return nil }
            return start[index]
        }
        let answer = await body(lent)
        // The loan is over: bump the number so a kept copy reads nothing.
        if generation == loan { generation += 1 }
        return answer
    }

    /// Zeroes every byte of the pages and ends any loan. Safe to call any number
    /// of times.
    func wipe() {
        _ = memset_s(base, byteLength, 0, byteLength)
        count = 0
        isFilled = false
        generation += 1
    }

    /// Whether every byte of the pages is zero; for tests.
    var isZero: Bool {
        let bytes = UnsafeRawBufferPointer(start: base, count: byteLength)
        return bytes.allSatisfy { $0 == 0 }
    }

    /// The whole buffer as units.
    private var units: UnsafeMutableBufferPointer<UInt16> {
        UnsafeMutableBufferPointer(start: base.assumingMemoryBound(to: UInt16.self), count: capacity)
    }

    /// Wipes, unlocks and returns the pages. Only the constant `base` and
    /// `byteLength` are read, so this is safe from any thread.
    deinit {
        _ = memset_s(base, byteLength, 0, byteLength)
        munlock(base, byteLength)
        munmap(base, byteLength)
    }

    /// Turns core dumps off for this process, so a crash never writes a value to
    /// disk. Called once at launch. Returns whether the limit is now zero.
    @discardableResult
    nonisolated static func disableCoreDumps() -> Bool {
        var limit = rlimit(rlim_cur: 0, rlim_max: 0)
        guard setrlimit(RLIMIT_CORE, &limit) == 0 else { return false }
        return coreDumpsAreOff
    }

    /// Whether this process can write no core dump now: both core limits are
    /// zero. Read live, so a lender refuses if the launch call failed or the
    /// limit was raised since.
    nonisolated static var coreDumpsAreOff: Bool {
        var now = rlimit()
        return getrlimit(RLIMIT_CORE, &now) == 0 && now.rlim_cur == 0 && now.rlim_max == 0
    }
}

/// Every textual form of a secret is the same fixed text.
extension AutoTypeSecret: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    /// "AutoTypeSecret(hidden)".
    nonisolated var description: String { "AutoTypeSecret(hidden)" }
    /// "AutoTypeSecret(hidden)".
    nonisolated var debugDescription: String { "AutoTypeSecret(hidden)" }
    /// A mirror with no children, so a dump shows no field.
    nonisolated var customMirror: Mirror { Mirror(self, children: [], displayStyle: .class) }
}
