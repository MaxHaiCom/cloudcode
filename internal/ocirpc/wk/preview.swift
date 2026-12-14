import AppKit
import WebKit

// Only trusted instrumentation executes. Untrusted HTML remains an argument,
// parsed in an inert template, never a navigation or a script.
let program = #"""
const t = document.createElement('template');
t.innerHTML = html;
const allowed = new Set('main header footer aside article nav section div span p br hr h1 h2 h3 h4 h5 h6 button a ul li ol dl dt dd strong em b i label input select option textarea fieldset legend table caption tr th td thead tbody tfoot pre code form details summary blockquote figure figcaption style small sup sub time'.split(' '));
const title = (t.content.querySelector('title')?.textContent || '').slice(0,100);
const nodes = t.content.querySelectorAll('*');
if (nodes.length > 5000) throw Error('size');
let omitted=0;
for (const n of nodes) {
  if (n.namespaceURI !== 'http://www.w3.org/1999/xhtml' || !allowed.has(n.localName) || n.hasAttribute('is')) {
    n.remove(); omitted++; continue;
  }
  for (const a of Array.from(n.attributes)) {
    if (!['id','class','role','aria-label','disabled','style','hidden','open','colspan','rowspan','width','height','dir','lang'].includes(a.name)) n.removeAttribute(a.name);
  }
}
document.body.replaceChildren(t.content);
const root = document.documentElement;
const items = Array.from(document.querySelectorAll('h1,h2,h3,button,a,input,select,textarea,[role=button]')).slice(0,40).map(n=>{
 const r=n.getBoundingClientRect();
 return {tag:n.localName,label:(n.getAttribute('aria-label')||n.textContent||'').trim().slice(0,80),
  x:Math.round(r.x),y:Math.round(r.y),width:Math.round(r.width),height:Math.round(r.height)};
});
return JSON.stringify({title,viewport:innerWidth,overflow:root.scrollWidth>innerWidth,documentWidth:root.scrollWidth,omitted,items});
"""#
final class Offline: NSObject, WKNavigationDelegate {
    var views = [WKWebView]()
    var snapshots = [String]()
    let html: String
    init(_ input: String) { html = input }
    func render(_ width:Int) {
        let cfg = WKWebViewConfiguration()
        cfg.websiteDataStore = .nonPersistent()
        cfg.defaultWebpagePreferences.allowsContentJavaScript = false
        let web = WKWebView(frame:NSRect(x:0,y:0,width:width,height:844),configuration:cfg)
        views.append(web)
        web.navigationDelegate=self
        let blank = #"<!doctype html><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-src 'none'; object-src 'none';"><body></body>"#
        web.loadHTMLString(blank,baseURL:nil)
    }
    func webView(_ webView:WKWebView,decidePolicyFor action:WKNavigationAction,decisionHandler:@escaping (WKNavigationActionPolicy)->Void) {
        decisionHandler(action.request.url?.absoluteString == "about:blank" && action.targetFrame?.isMainFrame == true ? .allow : .cancel)
    }
    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        webView.callAsyncJavaScript(program,arguments:["html":html],in:nil,in:.defaultClient) { [self] result in
            guard case let .success(value)=result, let text=value as? String else { exit(3) }
            snapshots.append(text)
            if snapshots.count==1 { self.render(1280); return }
            let out = "["+snapshots.joined(separator:",")+"]"
            FileHandle.standardOutput.write(Data(out.utf8))
            exit(0)
        }
    }
}
guard let page=String(data:FileHandle.standardInput.readDataToEndOfFile(),encoding:.utf8) else {exit(2)}
_ = NSApplication.shared.setActivationPolicy(.prohibited)
let renderer = Offline(page)
renderer.render(390)
DispatchQueue.main.asyncAfter(deadline:.now()+8) {exit(4)}
RunLoop.main.run()
