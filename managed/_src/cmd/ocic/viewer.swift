import AppKit
import Foundation
import WebKit

private let pageTimeout: TimeInterval = 25
private let windowSize = CGSize(width: 1440, height: 900)

private enum ViewerError: Error {
    case invalidURL
}

private func validatedURL(_ raw: String) throws -> URL {
    guard raw.utf8.count <= 8192, let url = URL(string: raw),
          let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
          components.scheme == "http", components.host == "127.0.0.1",
          components.user == nil, components.password == nil,
          components.query == nil, components.port != nil,
          (components.port ?? 0) > 0, (components.port ?? 0) <= 65535,
          components.path == "/vnc.html" else {
        throw ViewerError.invalidURL
    }
    guard let fragment = components.fragment else { throw ViewerError.invalidURL }
    var values: [String: String] = [:]
    for item in fragment.split(separator: "&", omittingEmptySubsequences: false) {
        let pair = item.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
        guard pair.count == 2, let key = String(pair[0]).removingPercentEncoding,
              let value = String(pair[1]).removingPercentEncoding,
              values[key] == nil else { throw ViewerError.invalidURL }
        values[key] = value
    }
    guard values.count == 7, values["autoconnect"] == "1", values["resize"] == "scale",
          values["encrypt"] == "0", values["reconnect"] == "0",
          values["host"] == "127.0.0.1",
          values["port"] == String(components.port!),
          let path = values["path"], path.hasPrefix("ws?token="),
          path.range(of: #"^ws[?]token=[A-Za-z0-9_-]{43}$"#, options: .regularExpression) != nil else {
        throw ViewerError.invalidURL
    }
    return url
}

private final class Controller: NSObject, NSApplicationDelegate, NSWindowDelegate, WKNavigationDelegate, WKUIDelegate {
    private let url: URL
    private let checkOnly: Bool
    private var window: NSWindow?
    private var webView: WKWebView?
    private var timer: Timer?
    private var didFinish = false
    private(set) var exitCode: Int32 = 1
    private var initialNavigation = true
    private var signalSource: DispatchSourceSignal?
    private var interruptSource: DispatchSourceSignal?
    private var stdinSource: DispatchSourceRead?

    init(url: URL, checkOnly: Bool) {
        self.url = url
        self.checkOnly = checkOnly
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.preferences.javaScriptCanOpenWindowsAutomatically = false
        config.suppressesIncrementalRendering = false
        let view = WKWebView(frame: NSRect(origin: .zero, size: windowSize), configuration: config)
        view.navigationDelegate = self
        view.uiDelegate = self
        view.allowsBackForwardNavigationGestures = false
        webView = view

        let frame = NSRect(origin: .zero, size: windowSize)
        let panel = NSWindow(contentRect: frame, styleMask: [.titled, .closable, .miniaturizable, .resizable],
                             backing: .buffered, defer: false)
        panel.title = "主节点 · 云端浏览器"
        panel.isRestorable = false
        panel.minSize = NSSize(width: 640, height: 420)
        if let screen = NSScreen.main?.visibleFrame, !checkOnly {
            panel.setContentSize(NSSize(width:min(1440,screen.width-32),height:min(900,screen.height-70)))
        }
        panel.delegate = self
        panel.contentView = view
        panel.isReleasedWhenClosed = false
        window = panel
        if checkOnly {
            panel.orderOut(nil)
        } else {
            panel.center()
            panel.makeKeyAndOrderFront(nil)
            panel.makeFirstResponder(view)
            NSApp.activate(ignoringOtherApps: true)
        }
        installSignals()
        view.load(URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: pageTimeout))
        timer = Timer.scheduledTimer(withTimeInterval: pageTimeout, repeats: false) { [weak self] _ in
            self?.finish(success: false)
        }
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        FileHandle.standardOutput.write(Data("WINDOW_CLOSED\n".utf8))
        finish(success: true)
        return true
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        if !checkOnly { timer?.invalidate(); return }
        guard let loaded = webView.url,
              loaded.scheme == url.scheme,
              loaded.host == url.host,
              loaded.port == url.port,
              loaded.path == url.path else { return }
        sampleTestCanvas()
    }

    // Only the isolated blank test profile takes this path. No image leaves WebKit.
    private func sampleTestCanvas() {
        guard checkOnly, !didFinish, let view = webView else { return }
        let test = """
        (() => {
          const c = document.querySelector('#noVNC_container canvas');
          if (!c || c.width !== 1440 || c.height !== 900) return false;
          const ctx = c.getContext('2d');
          if (!ctx) return false;
          const u = new Uint32Array(ctx.getImageData(0,0,1440,900).data.buffer);
          return u.some(v => v !== u[0]);
        })()
        """
        view.evaluateJavaScript(test) { [weak self] value, _ in
            guard let self, !self.didFinish else { return }
            if value as? Bool == true {
                FileHandle.standardOutput.write(Data("WINDOW_OK\n".utf8))
                self.finish(success: true)
            } else {
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.45) { [weak self] in self?.sampleTestCanvas() }
            }
        }
    }

    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        finish(success: false)
    }

    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        guard initialNavigation,
              let requestURL = action.request.url,
              requestURL.scheme == url.scheme,
              requestURL.host == url.host,
              requestURL.port == url.port,
              requestURL.path == url.path,
              requestURL.query == nil, action.targetFrame?.isMainFrame == true,
              !action.shouldPerformDownload else {
            decisionHandler(.cancel)
            return
        }
        initialNavigation = false
        decisionHandler(.allow)
    }

    func webView(_ webView: WKWebView, createWebViewWith configuration: WKWebViewConfiguration,
                 for navigationAction: WKNavigationAction, windowFeatures: WKWindowFeatures) -> WKWebView? {
        return nil
    }

    private func installSignals() {
        signal(SIGTERM, SIG_IGN)
        signal(SIGINT, SIG_IGN)
        let source = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
        source.setEventHandler { [weak self] in self?.finish(success: false) }
        source.resume()
        signalSource = source
        let interrupt = DispatchSource.makeSignalSource(signal: SIGINT, queue: .main)
        interrupt.setEventHandler { [weak self] in self?.finish(success: false) }
        interrupt.resume()
        interruptSource = interrupt
        let input = DispatchSource.makeReadSource(fileDescriptor: STDIN_FILENO, queue: .main)
        input.setEventHandler { [weak self] in
            var byte: UInt8 = 0
            if read(STDIN_FILENO, &byte, 1) == 0 { self?.finish(success: false) }
        }
        input.resume()
        stdinSource = input
    }

    private func finish(success: Bool) {
        guard !didFinish else { return }
        didFinish = true
        timer?.invalidate()
        signalSource?.cancel()
        interruptSource?.cancel()
        stdinSource?.cancel()
        webView?.stopLoading()
        webView?.navigationDelegate = nil
        webView?.uiDelegate = nil
        webView = nil
        window?.close()
        window = nil
        exitCode = success ? 0 : 1
        Darwin.exit(exitCode)
    }
}

private func run() -> Int32 {
    let arguments = Array(CommandLine.arguments.dropFirst())
    let checkOnly: Bool
    if arguments == ["--check"] { checkOnly = true }
    else if arguments.isEmpty { checkOnly = false }
    else { return 2 }
    guard let line = readLine(strippingNewline: true), line.isEmpty == false else { return 2 }
    let url: URL
    do { url = try validatedURL(line) } catch { return 2 }
    let app = NSApplication.shared
    app.setActivationPolicy(checkOnly ? .prohibited : .regular)
    let delegate = Controller(url: url, checkOnly: checkOnly)
    app.delegate = delegate
    app.run()
    return delegate.exitCode
}

exit(run())
