import AppKit
import Foundation
import ImageIO

// The only surface is the remote Chromium window. No web view, browser
// launch, URL, local HTTP server or address bar on the Mac.
private let check = Array(CommandLine.arguments.dropFirst()) == ["--check"]
private let width = 1440
private let height = 900
private let wire = FileHandle.standardOutput
private let input = FileHandle.standardInput

private func send(_ fields: [Any]) {
    guard let data = try? JSONSerialization.data(withJSONObject: fields) else { Darwin.exit(1) }
    do { try wire.write(contentsOf: data + Data([10])) } catch { Darwin.exit(1) }
}
private func exact(_ count: Int) -> Data? {
    var b = Data()
    while b.count < count {
        guard let more = try? input.read(upToCount: count - b.count), !more.isEmpty else { return nil }
        b.append(more)
    }
    return b
}
private func number(_ b: Data, _ i: Int, _ n: Int) -> Int {
    b[i..<(i+n)].reduce(0) { ($0 << 8) | Int($1) }
}

private final class BrowserWindow: NSWindow {
    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { true }
}

private let keyMap: [Character:(Int,Int)] = {
    var map = [Character:(Int,Int)]()
    for (plain,shifted,start) in [
        ("1234567890-=","!@#$%^&*()_+",10),("qwertyuiop[]","QWERTYUIOP{}",24),
        ("asdfghjkl;'","ASDFGHJKL:\"",38),("`","~",49),("\\","|",51),
        ("zxcvbnm,./","ZXCVBNM<>?",52),(" "," ",65)] {
        for (i,c) in shifted.enumerated() { map[c]=(start+i,1) }
        for (i,c) in plain.enumerated() { map[c]=(start+i,0) }
    }
    return map
}()
private let special: [UInt16:Int] = [36:36,76:36,48:23,51:22,53:9,115:110,126:111,116:112,123:113,124:114,119:115,125:116,121:117,117:119]

private final class Plane: NSView, NSTextInputClient, NSWindowDelegate {
    let pixels = CGContext(data:nil,width:width,height:height,bitsPerComponent:8,bytesPerRow:width*4,
                           space:CGColorSpaceCreateDeviceRGB(),bitmapInfo:CGImageAlphaInfo.premultipliedLast.rawValue)!
    private var opened = false
    private var pending: (id:Int, change:Int, time:TimeInterval)?
    private var sequence = 0, stage = 0
    private var pressed = false
    private var point = (0,0)
    private var marked = ""
    private var zoomed: NSRect?
    private var delta: CGFloat = 0
    var started: Bool { opened }
    override var acceptsFirstResponder: Bool { true }
    override var isOpaque: Bool { true }

    override func draw(_ dirtyRect: NSRect) {
        guard let ctx=NSGraphicsContext.current?.cgContext, let image=pixels.makeImage() else { return }
        ctx.interpolationQuality = .high
        ctx.draw(image,in:bounds)
    }
    func receive(_ b: Data) {
        switch b[0] {
        case 70:
            guard b.count >= 17 else { Darwin.exit(1) }
            let top=number(b,1,2), h=number(b,3,2)
            guard h>0,top+h<=height, (opened || (top==0 && h==height)),
                  b[5..<9]==Data("RIFF".utf8),b[13..<17]==Data("WEBP".utf8),
                  let src=CGImageSourceCreateWithData(b.dropFirst(5) as CFData,nil),
                  let props=CGImageSourceCopyPropertiesAtIndex(src,0,nil) as? [String:Any],
                  props[kCGImagePropertyPixelWidth as String] as? Int == width,
                  props[kCGImagePropertyPixelHeight as String] as? Int == h,
                  let image=CGImageSourceCreateImageAtIndex(src,0,nil) else { Darwin.exit(1) }
            pixels.draw(image,in:CGRect(x:0,y:height-top-h,width:width,height:h))
            needsDisplay=true
            if !opened {
                opened=true
                if !check {
                    window?.makeKeyAndOrderFront(nil)
                    window?.makeFirstResponder(self)
                    NSApp.activate(ignoringOtherApps:true)
                }
            }
            send(["ack"])
            if check {
                // Only the ephemeral validation session uses an offline color canary.
                let p=pixels.data!.assumingMemoryBound(to: UInt8.self)
                let i=(450*width+720)*4
                if stage==0 && p[i]>135 && p[i+1]<100 { stage=1; send(["copy",1]) }
                else if stage==2 && p[i+1]>120 && p[i]<85 {
                    stage=3; send(["key",38,2])
                    DispatchQueue.main.asyncAfter(deadline:.now()+0.18) { send(["copy",2]) }
                }
            }
        case 69:
            guard b.count==1 else { Darwin.exit(1) }
            pending=nil
            if check {
                guard stage==1 else { Darwin.exit(1) }
                stage=2; send(["paste","Cloud 中文 518"])
            } else { NSSound.beep() }
        case 67:
            guard (6...65541).contains(b.count),let text=String(data:b.dropFirst(5),encoding:.utf8),
                  !text.utf8.contains(0) else { Darwin.exit(1) }
            let id=number(b,1,4)
            if check {
                guard stage==3 && id==2 && text=="Cloud 中文 518" else { Darwin.exit(1) }
                stage=4;send(["proof"])
            } else if let request=pending, request.id==id {
                pending=nil
                guard window?.isKeyWindow==true,NSApp.isActive,ProcessInfo.processInfo.systemUptime-request.time<3,
                      NSPasteboard.general.changeCount==request.change else { return }
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(text,forType:.string)
            }
        case 75:
            if check && stage==4 && b.count==1 { send(["verified"]); Darwin.exit(0) }
            Darwin.exit(1)
        default: Darwin.exit(1)
        }
    }
    func closeSession() {
        if opened && !check { send(["closed"]); Darwin.exit(0) }
        Darwin.exit(1)
    }
    func windowShouldClose(_ sender:NSWindow)->Bool { closeSession();return false }
    func windowDidResignKey(_ notification:Notification) {
        pending=nil
        marked=""
        if pressed { send(["pointer",point.0,point.1,-1]);pressed=false }
    }
    private func pointer(_ event:NSEvent,_ action:Int) {
        let loc=convert(event.locationInWindow,from:nil)
        point=(max(0,min(width-1,Int(loc.x*CGFloat(width)/bounds.width))),
               max(0,min(height-1,Int((bounds.height-loc.y)*CGFloat(height)/bounds.height))))
        send(["pointer",point.0,point.1,action])
    }
    override func mouseDown(with e:NSEvent) {
        if e.modifierFlags.contains(.option) {window?.performDrag(with:e);return}
        pressed=true;pointer(e,1)
    }
    override func mouseDragged(with e:NSEvent){if pressed {pointer(e,0)}}
    override func mouseUp(with e:NSEvent){if pressed {pressed=false;pointer(e,-1)}}
    override func mouseMoved(with e:NSEvent){pointer(e,0)}
    override func scrollWheel(with e:NSEvent) {
        delta += e.scrollingDeltaY * (e.hasPreciseScrollingDeltas ? 1 : 35)
        for _ in 0..<min(5,Int(abs(delta)/35)) { pointer(e,delta>0 ? 4:5);delta += delta>0 ? -35:35 }
    }
    private func paste(_ value:String) {
        guard !value.isEmpty,value.utf8.count<=65536,!value.utf8.contains(0) else { NSSound.beep();return }
        send(["paste",value])
    }
    private func shortcut(_ e:NSEvent)->Bool {
        guard !check, e.modifierFlags.contains(.command),let k=e.charactersIgnoringModifiers?.lowercased() else{return false}
        // The shifted 0 key produces different characters across layouts.
        if e.keyCode==29 && e.modifierFlags.contains(.shift) {
            if !e.isARepeat {
                pending=nil
                marked=""
                send(["restore"])
            }
            return true
        }
        switch k {
        case "w","q":closeSession()
        case "m":window?.miniaturize(nil)
        case "0":
            if let rect=zoomed {window?.setFrame(rect,display:true); zoomed=nil}
            else if let w=window,let screen=w.screen {zoomed=w.frame;w.setFrame(fit(screen,1),display:true)}
        case "v":
            if window?.isKeyWindow==true && NSApp.isActive,let text=NSPasteboard.general.string(forType:.string){pending=nil;paste(text)}
        case "c":
            if !e.isARepeat && window?.isKeyWindow==true && NSApp.isActive {
                sequence+=1
                pending=(sequence,NSPasteboard.general.changeCount,ProcessInfo.processInfo.systemUptime)
                send(["copy",sequence])
            }
        case "x":NSSound.beep()
        default:
            guard k.count==1, let key=keyMap[k.first!] else {return false}
            send(["key",key.0,e.modifierFlags.contains(.shift) ? 3:2])
        }
        return true
    }
    override func performKeyEquivalent(with event:NSEvent)->Bool { shortcut(event) || super.performKeyEquivalent(with:event) }
    override func keyDown(with e:NSEvent) {
        if shortcut(e) || e.modifierFlags.contains(.command) {return}
        if marked.isEmpty,let code=special[e.keyCode] {
            send(["key",code,e.modifierFlags.contains(.shift) ? 1:0]);return
        }
        if e.modifierFlags.contains(.control),let k=e.charactersIgnoringModifiers?.lowercased().first,let code=keyMap[k] {
            if k=="c" || k=="v" || k=="x" {return}
            send(["key",code.0,2]);return
        }
        interpretKeyEvents([e])
    }
    private func plain(_ value:Any)->String { (value as? NSAttributedString)?.string ?? (value as? String ?? "") }
    func insertText(_ string:Any,replacementRange:NSRange) {
        let value=plain(string);marked=""
        if value.count==1,let ch=value.first,let key=keyMap[ch] {send(["key",key.0,key.1])}
        else if !value.isEmpty {paste(value)}
    }
    func setMarkedText(_ value:Any,selectedRange:NSRange,replacementRange:NSRange) {marked=plain(value)}
    func unmarkText(){marked=""}
    func hasMarkedText()->Bool{!marked.isEmpty}
    func markedRange()->NSRange{NSRange(location:marked.isEmpty ? NSNotFound : 0,length:marked.utf16.count)}
    func selectedRange()->NSRange{NSRange(location:0,length:0)}
    func validAttributesForMarkedText()->[NSAttributedString.Key]{[]}
    func attributedSubstring(forProposedRange range:NSRange,actualRange:NSRangePointer?)->NSAttributedString?{nil}
    func characterIndex(for point:NSPoint)->Int{NSNotFound}
    func firstRect(forCharacterRange range:NSRange,actualRange:NSRangePointer?)->NSRect{
        let p=NSPoint(x:CGFloat(point.0)*bounds.width/1440,y:bounds.height*(1-CGFloat(point.1)/900))
        return window?.convertToScreen(NSRect(origin:p,size:NSSize(width:1,height:18))) ?? .zero
    }
}

private func fit(_ screen:NSScreen,_ scale:CGFloat)->NSRect{
    let area=screen.visibleFrame
    let factor=min(area.width/1440,area.height/900)*scale
    return NSRect(x:area.midX-720*factor,y:area.midY-450*factor,width:1440*factor,height:900*factor)
}
private final class App:NSObject, NSApplicationDelegate {
    var frame:BrowserWindow?
    var plane:Plane?
    func applicationDidFinishLaunching(_ notification:Notification) {
        guard let screen=NSScreen.main else { Darwin.exit(1) }
        let w=BrowserWindow(contentRect:fit(screen,0.95),styleMask:[.borderless,.miniaturizable],backing:.buffered,defer:false)
        w.title="主节点 Chromium"
        w.isRestorable=false
        w.isReleasedWhenClosed=false
        w.acceptsMouseMovedEvents=true
        w.hasShadow=true
        let v=Plane(frame:NSRect(origin:.zero,size:w.frame.size))
        v.autoresizingMask=[.width,.height]
        w.contentView=v
        w.delegate=v
        frame=w;plane=v
        guard !w.styleMask.contains(.titled),w.frame.size==v.bounds.size else { Darwin.exit(1) }
        DispatchQueue.main.asyncAfter(deadline:.now()+26) {if !v.started || check {Darwin.exit(1)} }
        DispatchQueue.global(qos:.userInitiated).async {
            while let prefix=exact(4) {
                let count=number(prefix,0,4)
                guard (1...8388608).contains(count),let body=exact(count) else {break}
                DispatchQueue.main.sync { v.receive(body) }
            }
            Darwin.exit(1)
        }
    }
    func applicationShouldTerminate(_ sender:NSApplication)->NSApplication.TerminateReply {
        plane?.closeSession()
        return .terminateNow
    }
}
private let app=NSApplication.shared
app.setActivationPolicy(check ? .prohibited:.regular)
private let delegate=App()
app.delegate=delegate
app.run()
