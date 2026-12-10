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
    /// The symbol before the name, or nil when the round section button beside the pill
    /// already shows it (Mesh, Settings): one place for each symbol.
    var symbol: String?
    /// The terminals to switch to from the pill's menu; empty makes the pill a label.
    var windows: [(id: String, title: String)] = []
    /// The window shown now, marked in the menu.
    var current: String?
    /// Shows a window from the menu.
    var show: (String) -> Void = { _ in }
    /// Whether the keyboard, previous and next buttons apply (a terminal is in front).
    var windowControls = false
    /// Shows the terminal's keyboard.
    var keyboard: () -> Void = {}
    /// Shows the previous and next window, or nil when there is none.
    var previous: (() -> Void)?
    /// Shows the next window, or nil when there is none.
    var next: (() -> Void)?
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
            .simultaneousGesture(swipe(travel: travel))
        }
        .sensoryFeedback(.selection, trigger: taps)
        .onReceive(NotificationCenter.default.publisher(for: UIResponder.keyboardWillShowNotification)) { _ in
            keyboardUp = true
        }
        .onReceive(NotificationCenter.default.publisher(for: UIResponder.keyboardWillHideNotification)) { _ in
            keyboardUp = false
        }
    }

    /// The page with the one bar at its foot (hidden while typing: the key row and the
    /// keyboard take its place).
    private var card: some View {
        page()
            .safeAreaInset(edge: .bottom, spacing: 0) {
                if !keyboardUp { bar }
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

    /// D487's bar from system glass parts: the round section button, the pill, then Search.
    private var bar: some View {
        GlassEffectContainer(spacing: 10) {
            HStack(spacing: 10) {
                Button {
                    taps += 1
                    settle(open: progress < 0.5, duration: progress < 0.5 ? 0.28 : 0.24)
                } label: {
                    Image(systemName: section.symbol)
                        .font(.system(size: 20, weight: .medium))
                        .foregroundStyle(Color(web: theme.accent))
                        .frame(width: 52, height: 52)
                }
                .glassEffect(.regular.interactive(), in: .circle)
                .accessibilityLabel("Sections")
                .accessibilityValue(progress > 0.5 ? "Open" : "Closed")
                pillView
                Button(action: search) {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 20, weight: .medium))
                        .foregroundStyle(Color(web: theme.fg))
                        .frame(width: 52, height: 52)
                }
                .glassEffect(.regular.interactive(), in: .circle)
                .accessibilityLabel("Search")
            }
        }
        .padding(.horizontal, 16)
        .padding(.bottom, 6)
    }

    /// The pill: the name of where you are; a menu of windows when there are any; and the
    /// keyboard, previous and next buttons in front of a terminal.
    private var pillView: some View {
        HStack(spacing: 8) {
            if pill.windows.isEmpty {
                pillLabel
            } else {
                Menu {
                    ForEach(pill.windows, id: \.id) { window in
                        Button(window.title, systemImage: window.id == pill.current ? "checkmark" : "apple.terminal") {
                            pill.show(window.id)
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
                // 44 pt targets side by side: each stays HIG-sized and the name gets the room.
                HStack(spacing: 0) {
                    pillButton("keyboard", "Show keyboard", pill.keyboard)
                    pillButton("chevron.backward", "Previous window", pill.previous)
                    pillButton("chevron.forward", "Next window", pill.next)
                }
            }
        }
        .padding(.leading, 16)
        .padding(.trailing, pill.windowControls ? 4 : 16)
        .frame(height: 52)
        .glassEffect(.regular.interactive(), in: .capsule)
    }

    /// The pill's symbol and name.
    private var pillLabel: some View {
        HStack(spacing: 8) {
            if let symbol = pill.symbol {
                Image(systemName: symbol).foregroundStyle(Color(web: theme.fg2))
            }
            Text(pill.title).font(.canvas(semibold: true)).foregroundStyle(Color(web: theme.fg)).lineLimit(1)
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
                .foregroundStyle(Color(web: theme.fg))
                .frame(width: 44, height: 44).contentShape(.rect)
        }
        .buttonStyle(.plain)
        .disabled(action == nil)
        .opacity(action == nil ? 0.35 : 1)
        .accessibilityLabel(label)
    }

    /// The card follows a sideways drag one-to-one, then settles by its velocity.
    private func swipe(travel: CGFloat) -> some Gesture {
        DragGesture(minimumDistance: 12, coordinateSpace: .global)
            .onChanged { value in
                if dragStart == nil {
                    // Claim only a sideways drag, leave fields alone, and open only on a
                    // root page: a pushed page's drag is the system's back swipe.
                    let sideways = abs(value.translation.width) > abs(value.translation.height) * 1.2
                    let opening = progress == 0 && !canGoBack && value.translation.width > 0
                    let closing = progress > 0
                    guard sideways, opening || closing, !keyboardUp else { return }
                    dragStart = progress
                }
                guard let start = dragStart else { return }
                progress = min(1, max(0, start + value.translation.width / travel))
            }
            .onEnded { value in
                guard dragStart != nil else { return }
                dragStart = nil
                let velocity = value.velocity.width / travel
                // Where the card would come to rest after a short coast.
                let open = progress + velocity * 0.18 > 0.5
                let remaining = abs((open ? 1 : 0) - progress) * travel
                let speed = max(abs(value.velocity.width), 1)
                // Match the settle's first frames to the finger's speed, within 120-300 ms.
                settle(open: open, duration: min(0.3, max(0.12, Double(remaining / speed) * 2)))
            }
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
