/// The Mac app: one window for setup, the Console and this Mac (D238, #580).

import SwiftUI

/// The application entry point.
@main
struct InfraternalMacApp: App {
    /// Owns the model and handles quitting.
    @NSApplicationDelegateAdaptor(MacAppDelegate.self) private var delegate

    /// The single window and its menu command.
    var body: some Scene {
        Window("Infraternal", id: "main") {
            Group {
                #if DEBUG
                // Debug builds can open the auto-type card mock instead (AutoTypeCardMock.swift).
                if AutoTypeTypeProbe.role == .stage {
                    AutoTypeTypeStageView()
                } else if AutoTypeWindowless.requested {
                    AutoTypePanelOnlyPlaceholder()
                } else if AutoTypeMockOptions.requested && AutoTypeMockOptions.panelOnly {
                    AutoTypePanelOnlyPlaceholder()
                } else if AutoTypeMockOptions.requested {
                    AutoTypeCardMockStage()
                } else {
                    RootView(model: delegate.model)
                }
                #else
                RootView(model: delegate.model)
                #endif
            }
            .frame(minWidth: 720, minHeight: 520)
            .tint(Ink.accent)
            // Every screen's text draws in the fonts set in the app's settings (#888).
            .environment(\.appFonts, LookFonts.current())
        }
        .defaultSize(width: 960, height: 640)
        .commands { BrowserCommands(model: delegate.model) }
    }
}

/// The File menu's one command.
private struct BrowserCommands: Commands {
    /// Which server the command would open.
    @ObservedObject var model: AppModel

    /// Open in Browser, enabled once a server is known.
    var body: some Commands {
        CommandGroup(replacing: .newItem) {
            Button("Open in Browser", action: model.openInBrowser)
                .keyboardShortcut("o")
                .disabled(model.server.isEmpty || model.screen != .main)
        }
    }
}

/// Shows the step the model is on.
private struct RootView: View {
    /// Which step is current.
    @ObservedObject var model: AppModel
    #if INFRATERNAL_NATIVE_CONSOLE
    /// Lets a person open the Console before joining this Mac.
    @State private var showConsole = false
    #endif

    /// The current step, filling the window.
    var body: some View {
        Group {
            switch model.screen {
            case .loading:
                ProgressView().controlSize(.small)
            case .server:
                ServerStep(model: model)
                    #if INFRATERNAL_NATIVE_CONSOLE
                    .safeAreaInset(edge: .bottom) {
                        Button("Open Console") { showConsole = true }.padding(.bottom)
                    }
                    .sheet(isPresented: $showConsole) {
                        VStack {
                            NativeConsole(
                                server: model.serverField,
                                enrollment: MacStatus.consoleEnrollment(model.status)
                            )
                            Button("Close") { showConsole = false }.padding(.bottom)
                        }.frame(minWidth: 640, minHeight: 440)
                    }
                    #endif
            case .setup:
                SetupStep(model: model)
            case .approving, .joining:
                ApprovalStep(model: model)
            case .main:
                MainView(model: model)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Ink.background)
        .task { await model.start() }
    }
}

/// The main window: a sidebar with the Console and this Mac.
private struct MainView: View {
    /// The selected section and the facts behind it.
    @ObservedObject var model: AppModel

    /// The sidebar and the selected section.
    var body: some View {
        NavigationSplitView {
            List(selection: Binding(get: { model.section }, set: { model.section = $0 ?? .console })) {
                Label("Console", systemImage: "terminal")
                    .tag(AppModel.Section.console)
                    .accessibilityIdentifier("section-console")
                Label("This Mac", systemImage: "laptopcomputer")
                    .tag(AppModel.Section.thisMac)
                    .accessibilityIdentifier("section-this-mac")
            }
            .typeRole(.body)
            .navigationSplitViewColumnWidth(min: 180, ideal: 200, max: 280)
        } detail: {
            switch model.section {
            case .console:
                #if INFRATERNAL_NATIVE_CONSOLE
                NativeConsole(
                    server: model.server,
                    enrollment: MacStatus.consoleEnrollment(model.status)
                )
                #else
                CanvasArea(server: model.server, openInBrowser: model.openInBrowser)
                #endif
            case .thisMac:
                ThisMacView(model: model)
            }
        }
    }
}
