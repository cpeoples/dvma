import Flutter
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    // Keep-awake seam (automation only): when the "walk every module" harness
    // launches us with DVMA_KEEP_AWAKE=1 in the environment, disable the idle
    // timer so the display cannot sleep / the device cannot auto-lock mid-walk;
    // an idle lock stalls XCUITest gesture synthesis exactly like a wedged
    // testmanagerd. This is process-scoped and resets automatically when the app
    // exits, so it never mutates a persistent device setting.
    if ProcessInfo.processInfo.environment["DVMA_KEEP_AWAKE"] == "1" {
      application.isIdleTimerDisabled = true
    }
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    // Register DVMA's native-probe MethodChannel seam (see DvmaNativeProbes).
    // Reserves the channels; unimplemented methods fall back to the Dart bridges.
    DvmaNativeProbes.register(with: engineBridge.applicationRegistrar.messenger())
  }
}
