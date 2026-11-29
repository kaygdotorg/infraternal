/// Role: check the privacy grants used by desktop viewing and control, and ask macOS for them only after the person starts the matching action [D203,D208].
import ApplicationServices
import CoreGraphics
import Foundation

/// The permission reported to the canvas when a desktop operation needs another macOS grant.
enum DesktopPermission: String {
    /// Permission to read pixels from a window or display.
    case screenRecording = "screen_recording"
    /// Permission to inspect and control another app's window.
    case accessibility = "accessibility"
}

/// Requests the standard macOS Accessibility prompt when this companion is not trusted yet.
/// The prompt is asynchronous; callers still check the grant again before using Accessibility.
func requestAccessibilityPermission() {
    let prompt = [kAXTrustedCheckOptionPrompt.takeRetainedValue() as String: true] as CFDictionary
    _ = AXIsProcessTrustedWithOptions(prompt)
}

/// Returns whether this companion can use Accessibility and post remote input events.
/// Keeping both checks together matches what the canvas calls “Accessibility” control permission.
func canControlDesktop() -> Bool {
    AXIsProcessTrusted() && CGPreflightPostEventAccess()
}

/// Current privacy permissions as JSON with sorted keys: `screen_recording` and `device_control`
/// (Accessibility plus event posting). Both are booleans. Reading never shows a system prompt.
func permissionJSON() throws -> Data {
    try JSONSerialization.data(withJSONObject:[
        "screen_recording":CGPreflightScreenCaptureAccess(),
        "device_control":canControlDesktop()
    ],options:[.sortedKeys])
}
