import BackgroundTasks
import Flutter
import UIKit
import workmanager_apple

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    // Runs on every process launch, including background-task launches, before any
    // Flutter engine can open the cache. Failure must not crash the app: Rust
    // creates the folder itself, only the backup exclusion would be missed.
    AppDelegate.prepareCacheFolder()
    WorkmanagerPlugin.setPluginRegistrantCallback { registry in
      GeneratedPluginRegistrant.register(with: registry)
    }
    WorkmanagerPlugin.registerPeriodicTask(
      withIdentifier: "kamori_background_sync_task",
      earliestBeginInSeconds: NSNumber(value: 4 * 60 * 60)
    )
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    let channel = FlutterMethodChannel(
      name: "kamori/background-sync",
      binaryMessenger: engineBridge.applicationRegistrar.messenger()
    )
    channel.setMethodCallHandler { call, result in
      guard call.method == "isScheduled" else {
        result(FlutterMethodNotImplemented)
        return
      }
      if #available(iOS 13.0, *) {
        BGTaskScheduler.shared.getPendingTaskRequests { requests in
          let admitted = requests.contains { $0.identifier == "kamori_background_sync_task" }
          DispatchQueue.main.async { result(admitted) }
        }
      } else {
        result(false)
      }
    }
  }

  private static func prepareCacheFolder() {
    do {
      var folder = try FileManager.default.url(
        for: .applicationSupportDirectory, in: .userDomainMask,
        appropriateFor: nil, create: true
      ).appendingPathComponent(".kamori", isDirectory: true)
      try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
      var values = URLResourceValues()
      values.isExcludedFromBackup = true
      try folder.setResourceValues(values)
    } catch {
      NSLog("Kamori cache folder setup failed: \(error)")
    }
  }
}
