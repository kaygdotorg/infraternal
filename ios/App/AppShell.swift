/// The iPhone app's one page shell (D487, G2 on #691): the current section's page as one
/// card, the sections sidebar underneath it, and one bar at the bottom of the page.
///
/// The section button, or a left-to-right swipe, slides the page right as a rounded card
/// to 73% of the width, leaving a 27% strip of it in view. The sidebar stays still
/// underneath while its dimming veil fades from 0.35 to 0. A tap on the strip, a
/// right-to-left swipe, or the button again closes it. The card follows the finger
/// one-to-one and settles by the release velocity with an ease-out curve in 120-300 ms;
/// the button opens in 280 ms and closes in 240 ms. With Reduce Motion it moves at once.
///
/// The swipe does not start while the keyboard is up (a field or the terminal has
/// focus), and never opens while the page has somewhere to go back to: then every
/// left-to-right drag belongs to the system's back swipe, which since iOS 26 starts
/// anywhere on the page, not only at the edge. Letting both run moved the page and its
/// parent together and showed the sidebar under a back swipe (#726, kayg: "this double
/// swipe back should not be possible?"). kayg, G3: "yes all native! pay attention to detail".

import SwiftUI
import UIKit

/// One section of the app, in the web's order (Console, Mesh, ..., Settings).
enum AppSection: CaseIterable, Hashable {
    case console, mesh, settings

    /// The section's name, as the web shows it.
    var title: String {
        switch self {
        case .console: "Console"
        case .mesh: "Mesh"
        case .settings: "Settings"
        }
    }

    /// The section's system symbol.
    var symbol: String {
        switch self {
        case .console: "apple.terminal"
        case .mesh: "network"
        case .settings: "gearshape"
        }
    }
}

/// The middle of the one bar: where you are, and what you can do there.
struct ShellPill {
    /// The name shown: the open window, the current host, or the section.
    var title: String
    /// A second, quieter name after the title: the host a terminal runs on, so the window
    /// pill reads "Terminal 1bbd0e41  mbp" as one pill (kayg, 2026-12-10: "terminal/mbp
    /// should also be its own pill"). Nil shows the title alone.
    var detail: String? = nil
    /// The symbol before the name, as the web's window pill leads with its icon: the
    /// section's own symbol on Mesh and Settings (kayg, 2026-12-10: "the middle pill would
    /// look better if it showed an icon"), the server in the Console. Nil shows the name
    /// alone, as on a terminal page: there the keyboard button already says it is a
    /// terminal, and the session's name and host need the room (kayg, 2026-12-11).
    /// Decorative: the name already says it to VoiceOver.
    var symbol: String?
    /// The terminals to switch to from the pill's menu; empty makes the pill a label.
    var windows: [(id: String, title: String)] = []
    /// The window shown now, marked in the menu.
    var current: String?
    /// Shows a window from the menu.
    var show: (String) -> Void = { _ in }
    /// Whether a terminal is in front: the pill shows the keyboard button and swipes
    /// sideways through the windows.
    var windowControls = false
    /// Shows the terminal's keyboard.
    var keyboard: () -> Void = {}
    /// Hides the terminal's keyboard; the keyboard button does this while it is up.
    var hideKeyboard: () -> Void = {}
    /// Shows the previous window, or nil at the start of the list (the pill's swipe to the
    /// right).
    var previous: (() -> Void)?
    /// Shows the next window, or nil at the end of the list (the pill's swipe to the left).
    var next: (() -> Void)?
    /// The window's own actions, listed in the pill's menu under its windows. The terminal
    /// page has no top bar (D487: the window pill is the page bar), so what its top bar's
    /// "More" menu held lives here, as Close does on the web.
    var actions: [ShellPillAction] = []
}

/// One action in the pill's menu.
struct ShellPillAction: Identifiable {
    /// The action's name, unique within one menu.
    let title: String
    /// Its system symbol.
    let symbol: String
    /// Whether it can run now; a disabled one stays listed.
    var enabled = true
    /// Runs it.
    let run: () -> Void

    /// The name stands in as the id: one menu never lists an action twice.
    var id: String { title }
}

/// The shell: sidebar underneath, the page card on top with its bar.
struct AppShell<Page: View>: View {
    /// The section in front.
    @Binding var section: AppSection
    /// Whether the page leaves somewhere to go back to, so the left edge stays the
    /// system's back swipe.
    let canGoBack: Bool
    /// The bar's middle.
    let pill: ShellPill
    /// Opens Search, from the round button at the bar's right (D487).
    let search: () -> Void
    /// The current section's page.
    @ViewBuilder let page: () -> Page

    /// The account's theme: the sidebar tone, accent and card colours.
    @Environment(\.appTheme) private var theme
    /// The account's background, which shows through the bar's glass.
    @Environment(\.appPaint) private var paint
    /// The bar's glass, solved for what can be behind it: the page, its rows and a
    /// terminal's colours (`SolvedGlass`, #726 Q-GLASS-DARK).
    private var barGlass: GlassSolver.Solution { SolvedGlass.solution(theme: theme, paint: paint, terminal: true) }
    /// Reduce Motion: the card moves at once instead of animating.
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    /// 0 closed, 1 open; between while the finger moves the card.
    @State private var progress: CGFloat = 0
    /// Where `progress` was when the current drag began, or nil when no drag owns it.
    @State private var dragStart: CGFloat?
    /// Whether the system keyboard is up, which keeps the swipe for the field.
    @State private var keyboardUp = false
    /// Drives the bar's selection haptic.
    @State private var taps = 0
    /// Where the bar starts, in screen points, while it is shown; handed to the page as
    /// `shellBarTop`.
    @State private var barTop: CGFloat?

    /// The card's open offset as a share of the width: 73%, a 27% strip in view.
    private static var openShare: CGFloat { 0.73 }

    /// The sidebar under the page card, the card's offset and the swipe that moves it.
    var body: some View {
        GeometryReader { proxy in
            let width = proxy.size.width + proxy.safeAreaInsets.leading + proxy.safeAreaInsets.trailing
            let travel = width * Self.openShare
            ZStack(alignment: .topLeading) {
                // Built only while the card is away: closed, nothing of it is seen or read.
                if progress > 0 {
                    sidebar(width: travel)
                        .overlay { Color.black.opacity(0.35 * (1 - progress)).ignoresSafeArea().allowsHitTesting(false) }
                }
                card
                    // Rounded only while it moves. The mask reaches past the safe area so the
                    // page's bars and background, which draw there, round with it.
                    .mask {
                        RoundedRectangle(cornerRadius: progress > 0 ? 44 : 0, style: .continuous)
                            .padding(.top, -proxy.safeAreaInsets.top)
                            .padding(.bottom, -proxy.safeAreaInsets.bottom)
                    }
                    .shadow(color: .black.opacity(progress > 0 ? 0.25 : 0), radius: 24, x: -4)
                    .overlay {
                        if progress > 0 {
                            // The strip: tap or swipe it to close.
                            Color.clear.contentShape(.rect)
                                .onTapGesture { settle(open: false, duration: 0.24) }
                                .accessibilityElement()
                                .accessibilityLabel("Close sections")
                                .accessibilityAddTraits(.isButton)
                                .accessibilityAction { settle(open: false, duration: 0.24) }
                        }
                    }
                    .offset(x: progress * travel)
            }
            .gesture(swipe(travel: travel))
        }
        .sensoryFeedback(.selection, trigger: taps)
        .onReceive(NotificationCenter.default.publisher(for: UIResponder.keyboardWillShowNotification)) { _ in
            keyboardUp = true
        }
        .onReceive(NotificationCenter.default.publisher(for: UIResponder.keyboardWillHideNotification)) { _ in
            keyboardUp = false
        }
    }

    /// The page with the one bar at its foot.
    ///
    /// While typing in a field the bar steps away and the keyboard takes its place. In
    /// front of a terminal it stays and rides on the keyboard, above the key row, as the
    /// web phone's page bar does (apps/tracer/shell.css, "Keyboard up"): it is the
    /// terminal's only bar, so the window's name and its menu stay in reach while typing.
    private var card: some View {
        page()
            .environment(\.shellBarTop, barTop)
            .safeAreaInset(edge: .bottom, spacing: 0) {
                if !keyboardUp || pill.windowControls {
                    bar
                        .onGeometryChange(for: CGFloat.self) { $0.frame(in: .global).minY } action: { barTop = $0 }
                        .onDisappear { barTop = nil }
                }
            }
            .background(Color(web: theme.bg).ignoresSafeArea())
            .accessibilityHidden(progress == 1)
    }

    /// Every section, the current one marked, with the account's sidebar tone.
    private func sidebar(width: CGFloat) -> some View {
        List {
            Section {
                ForEach(AppSection.allCases, id: \.self) { item in
                    Button {
                        taps += 1
                        section = item
                        settle(open: false, duration: 0.24)
                    } label: {
                        Label(item.title, systemImage: item.symbol)
                            .foregroundStyle(Color(web: item == section ? theme.accent : theme.fg))
                    }
                    .listRowBackground(item == section ? Color(web: theme.accent).opacity(0.16) : Color(web: theme.card.overlay))
                    .listRowSeparatorTint(Color(web: theme.card.line))
                    .accessibilityAddTraits(item == section ? .isSelected : [])
                }
            }
        }
        .listStyle(.insetGrouped)
        // The web sidebar's wordmark, on the rows' left edge: the list's 16 pt margin
        // plus the row's own inset, as the web puts it on the tree's left edge (#726).
        .safeAreaInset(edge: .top, spacing: 0) { wordmark }
        // The card sits the same 16 pt from the screen edge and from the page card's
        // edge. Left to itself the list measured 16 and 16 in the Simulator but about
        // 18 and 8 on kayg's iPhone (#726), so both sides are set rather than inherited.
        .contentMargins(.horizontal, 16, for: .scrollContent)
        // 12 pt under the wordmark's row, the web's gap above the sidebar's blocks.
        .contentMargins(.top, 12, for: .scrollContent)
        .scrollContentBackground(.hidden)
        .frame(width: width)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
        .background(Color(web: theme.sidebar).ignoresSafeArea())
    }

    /// "infraternal" at the top of the sidebar, in the web's brand type and the
    /// sidebar's text colour. A 44 pt row like the web's on a phone.
    private var wordmark: some View {
        Text(verbatim: "infraternal")
            .font(.brand)
            .foregroundStyle(Color(web: theme.fg))
            .lineLimit(1)
            .padding(.leading, 32)
            .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
            .accessibilityAddTraits(.isHeader)
    }

    /// D487's bar from system glass parts: the round sidebar button, the pill, then Search.
    ///
    /// The round button shows the sidebar symbol, as the web's phone bar does for its
    /// "Show sidebar" button (the web's sidebar icon is a rounded rectangle with a left
    /// column, SF Symbols' `sidebar.left`). The section's own symbol is in the pill, so
    /// each symbol shows once (kayg, 12-09: the gear showed twice on Settings).
    private var bar: some View {
        GlassEffectContainer(spacing: 10) {
            HStack(spacing: 10) {
                Button {
                    taps += 1
                    settle(open: progress < 0.5, duration: progress < 0.5 ? 0.28 : 0.24)
                } label: {
                    Image(systemName: "sidebar.left")
                        .font(.system(size: 20, weight: .medium))
                        .foregroundStyle(Color(web: barGlass.colours["accent"] ?? theme.accent))
                        .frame(width: 52, height: 52)
                }
                .solvedGlass(barGlass, tint: theme.glassTint, in: .circle)
                .accessibilityLabel("Sections")
                .accessibilityValue(progress > 0.5 ? "Open" : "Closed")
                pillView
                // Search steps out while the keyboard is up, as on the web phone: the bar
                // on the keyboard is the window's, and the room goes to its name.
                if !keyboardUp {
                    Button(action: search) {
                        Image(systemName: "magnifyingglass")
                            .font(.system(size: 20, weight: .medium))
                            .foregroundStyle(Color(web: barGlass.colours["fg"] ?? theme.fg))
                            .frame(width: 52, height: 52)
                    }
                    .solvedGlass(barGlass, tint: theme.glassTint, in: .circle)
                    .accessibilityLabel("Search")
                }
            }
        }
        .padding(.horizontal, 16)
        .padding(.bottom, 6)
    }

    /// The pill: the name of where you are; a menu of windows when there are any; and, in
    /// front of a terminal, the keyboard button and the sideways swipe between windows.
    private var pillView: some View {
        HStack(spacing: 8) {
            if pill.windows.isEmpty && pill.actions.isEmpty {
                pillLabel
            } else {
                Menu {
                    ForEach(pill.windows, id: \.id) { window in
                        Button(window.title, systemImage: window.id == pill.current ? "checkmark" : "apple.terminal") {
                            pill.show(window.id)
                        }
                    }
                    if !pill.actions.isEmpty {
                        Section {
                            ForEach(pill.actions) { action in
                                Button(action.title, systemImage: action.symbol, action: action.run)
                                    .disabled(!action.enabled)
                            }
                        }
                    }
                } label: {
                    pillLabel.contentShape(.rect)
                }
                .menuStyle(.button)
                .buttonStyle(.plain)
                .accessibilityHint("Shows your open terminals")
            }
            Spacer(minLength: 4)
            if pill.windowControls {
                // The keyboard is the pill's only button (Q-PILL-TERM): previous and next
                // are the pill's sideways swipe, so the name gets the room and no gap
                // between buttons can come out uneven.
                if keyboardUp {
                    pillButton("keyboard.chevron.compact.down", "Hide keyboard", pill.hideKeyboard)
                } else {
                    pillButton("keyboard", "Show keyboard", pill.keyboard)
                }
            }
        }
        .padding(.leading, 16)
        .padding(.trailing, pill.windowControls ? 4 : 16)
        .frame(height: 52)
        .solvedGlass(barGlass, tint: theme.glassTint, in: .capsule)
        // One finger sideways across the pill steps to the next window (left) or the
        // previous one (right), by the web's rule (`WindowSwipe`); a tap still opens the
        // menu. VoiceOver gets the same two steps as actions.
        .pillSwipe(pill.windowControls) { forward in stepWindow(forward) }
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("bar-pill")
        .accessibilityActions {
            if pill.windowControls {
                if pill.next != nil { Button("Next window") { stepWindow(true) } }
                if pill.previous != nil { Button("Previous window") { stepWindow(false) } }
            }
        }
    }

    /// Shows the next window, or the previous one; nothing at either end of the list.
    private func stepWindow(_ forward: Bool) {
        guard let step = forward ? pill.next : pill.previous else { return }
        taps += 1
        step()
    }

    /// The pill's symbol and name.
    ///
    /// A name too long for the pill loses its middle, not its end: server names and
    /// session titles tell apart by both ends (a host prefix, a number at the end), and the
    /// web shortens names the same way (kayg's HM3 answer; Q-PILL (a), 2026-12-10). Section
    /// names always fit, so the rule only ever touches server and terminal names.
    private var pillLabel: some View {
        HStack(spacing: 8) {
            if let symbol = pill.symbol {
                Image(systemName: symbol).foregroundStyle(Color(web: barGlass.colours["fg2"] ?? theme.fg2))
                    .accessibilityHidden(true)
            }
            Text(pill.title).canvasFont(semibold: true).foregroundStyle(Color(web: barGlass.colours["fg"] ?? theme.fg))
                .lineLimit(1).truncationMode(.middle)
                .accessibilityIdentifier("bar-pill-title")
            if let detail = pill.detail {
                // The host stays whole; the window's name gives way, in its middle (kayg,
                // 2026-12-11: a long session name pushed the host out at 402 pt). Host
                // names are short; one too long for the pill on its own still keeps its
                // ends.
                Text(detail).canvasFont().foregroundStyle(Color(web: barGlass.colours["fg2"] ?? theme.fg2))
                    .lineLimit(1).truncationMode(.middle)
                    .layoutPriority(2)
                    .accessibilityIdentifier("bar-pill-detail")
            }
        }
        .layoutPriority(1)
    }

    /// One 44 pt button in the pill; disabled when it has nothing to do.
    private func pillButton(_ symbol: String, _ label: String, _ action: (() -> Void)?) -> some View {
        Button {
            taps += 1
            action?()
        } label: {
            Image(systemName: symbol).font(.system(size: 18, weight: .medium))
                .foregroundStyle(Color(web: barGlass.colours["fg"] ?? theme.fg))
                .frame(width: 44, height: 44).contentShape(.rect)
        }
        .buttonStyle(.plain)
        .disabled(action == nil)
        .opacity(action == nil ? 0.35 : 1)
        .accessibilityLabel(label)
        // The UI tests find the bar's own button by this: with the keyboard up, a query
        // by the label "Hide keyboard" matched two buttons (#726, round 3).
        .accessibilityIdentifier("bar-keyboard")
    }

    /// The card follows a sideways drag one-to-one, then settles by its velocity.
    ///
    /// A UIKit pan rather than a SwiftUI drag, for its direction lock: the SwiftUI drag ran
    /// beside the page's own scroll view, so a slightly diagonal swipe opened the sidebar
    /// and scrolled or rubber-banded the page under it (#726, kayg: "while swiping left for
    /// the slideover, the middle screen also scrolls down?"). `SidebarPan` decides on the
    /// first movement: sideways and allowed, it takes the touch and the page cannot scroll;
    /// otherwise it fails at once and the scroll (or the system's back swipe) runs alone.
    private func swipe(travel: CGFloat) -> SidebarPan {
        SidebarPan(
            begins: { dx in
                // Open only on a root page: a pushed page's drag is the system's back swipe.
                let opening = progress == 0 && !canGoBack && dx > 0
                let closing = progress > 0
                guard opening || closing, !keyboardUp else { return false }
                dragStart = progress
                return true
            },
            moved: { dx in
                guard let start = dragStart else { return }
                progress = min(1, max(0, start + dx / travel))
            },
            ended: { velocityX in
                guard dragStart != nil else { return }
                dragStart = nil
                let velocity = velocityX / travel
                // Where the card would come to rest after a short coast.
                let open = progress + velocity * 0.18 > 0.5
                let remaining = abs((open ? 1 : 0) - progress) * travel
                let speed = max(abs(velocityX), 1)
                // Match the settle's first frames to the finger's speed, within 120-300 ms.
                settle(open: open, duration: min(0.3, max(0.12, Double(remaining / speed) * 2)))
            })
    }

    /// Moves the card to open or closed with an ease-out curve; at once with Reduce Motion.
    private func settle(open: Bool, duration: Double) {
        if reduceMotion {
            progress = open ? 1 : 0
        } else {
            withAnimation(.easeOut(duration: duration)) { progress = open ? 1 : 0 }
        }
    }
}

/// The shell's sideways pan with a direction lock (#726).
///
/// It begins only when the finger's first movement is mostly sideways (more than 1.2
/// times its vertical movement) and `begins` agrees. Every scroll view that can only
/// scroll vertically waits for it to fail, so once it has the touch the page under the
/// card cannot scroll or rubber-band; a drag that starts vertical fails it at once and the
/// page scrolls with the sidebar shut. A scroll view that can scroll sideways (a key row,
/// a wide table) keeps its own sideways drags. The system's back swipe is not held back:
/// on a pushed page `begins` refuses to open, so this pan fails and the pop runs.
struct SidebarPan: UIGestureRecognizerRepresentable {
    /// Asked once, with the first sideways movement (positive is rightwards); true takes
    /// the touch.
    var begins: (CGFloat) -> Bool
    /// The finger's sideways travel from where it went down, in points.
    var moved: (CGFloat) -> Void
    /// The finger lifted (or the system cancelled the touch), with its sideways velocity
    /// in points per second.
    var ended: (CGFloat) -> Void

    /// A plain pan whose delegate is the coordinator.
    func makeUIGestureRecognizer(context: Context) -> UIPanGestureRecognizer {
        let pan = UIPanGestureRecognizer()
        pan.delegate = context.coordinator
        return pan
    }

    /// Keeps the coordinator asking the current view's rules.
    func updateUIGestureRecognizer(_ recognizer: UIPanGestureRecognizer, context: Context) {
        context.coordinator.begins = begins
    }

    /// The delegate that decides the direction lock.
    func makeCoordinator(converter: CoordinateSpaceConverter) -> Coordinator {
        Coordinator(begins: begins)
    }

    /// Hands the pan's travel and release to the shell.
    func handleUIGestureRecognizerAction(_ recognizer: UIPanGestureRecognizer, context: Context) {
        switch recognizer.state {
        case .changed:
            moved(recognizer.translation(in: nil).x)
        case .ended, .cancelled, .failed:
            ended(recognizer.velocity(in: nil).x)
        default:
            break
        }
    }

    /// Decides whether the pan may begin and which scroll views wait for it.
    final class Coordinator: NSObject, UIGestureRecognizerDelegate {
        /// The shell's rule for taking the touch.
        var begins: (CGFloat) -> Bool

        /// Holds the shell's first rule.
        init(begins: @escaping (CGFloat) -> Bool) {
            self.begins = begins
        }

        /// Sideways first, and only when the shell allows it.
        func gestureRecognizerShouldBegin(_ recognizer: UIGestureRecognizer) -> Bool {
            guard let pan = recognizer as? UIPanGestureRecognizer else { return false }
            // Both components from one vector: the translation so far, or the velocity when
            // the finger has not moved yet. Mixing them (points on one axis, points per
            // second on the other) let a vertical scroll with a sideways twitch open the
            // sidebar and refused a clean sideways swipe (Neon review, P1).
            let translation = pan.translation(in: nil)
            let moved = translation != .zero
            let step = moved ? translation : pan.velocity(in: nil)
            guard abs(step.x) > abs(step.y) * 1.2 else { return false }
            return begins(step.x)
        }

        /// A vertical-only scroll view's pan waits until this pan fails, so the two never
        /// move together.
        func gestureRecognizer(_ recognizer: UIGestureRecognizer,
                               shouldBeRequiredToFailBy other: UIGestureRecognizer) -> Bool {
            guard let scroll = other.view as? UIScrollView, other === scroll.panGestureRecognizer else { return false }
            let insets = scroll.adjustedContentInset
            let sideways = scroll.contentSize.width > scroll.bounds.width - insets.left - insets.right + 1
            return !sideways
        }
    }
}

private extension View {
    /// The window pill's sideways swipe, only in front of a terminal. Elsewhere the pill
    /// has no windows to step through, and a sideways drag on a root page stays the
    /// sidebar's.
    @ViewBuilder
    func pillSwipe(_ enabled: Bool, step: @escaping (Bool) -> Void) -> some View {
        if enabled { gesture(PillSwipe(step: step)) } else { self }
    }
}

extension EnvironmentValues {
    /// Where the shell's one bar starts, in screen points, or nil while it is not shown.
    /// A page that cannot rely on the bar's safe-area inset reaching it (the terminal page,
    /// inside a navigation stack with its bar hidden) keeps its content above this line.
    @Entry var shellBarTop: CGFloat? = nil
}
