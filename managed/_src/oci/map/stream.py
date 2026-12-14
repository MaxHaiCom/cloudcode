"""One X11 window, WebP rectangles and explicit user input over the SSH pipe."""
import ctypes as ct
import json
import struct

W,H=1440,900
MAX_TEXT=65536
P,U,L,I=ct.c_void_p,ct.c_uint,ct.c_ulong,ct.c_int

def function(lib,name,ret,*args):
    fn=getattr(lib,name)
    fn.restype=ret
    fn.argtypes=args
    return fn

class Image(ct.Structure):
    _fields_=[("width",I),("height",I),("offset",I),("fmt",I),("data",P),
              ("order",I),("unit",I),("bits",I),("pad",I),("depth",I),("stride",I),("bpp",I)]

def packet(kind,payload=b""):
    sys.stdout.buffer.write(struct.pack("!I",len(payload)+1)+kind+payload)
    sys.stdout.buffer.flush()

class Surface:
    def __init__(self,window):
        x=ct.CDLL("libX11.so.6")
        xt=ct.CDLL("libXtst.so.6")
        wp=ct.CDLL("libwebp.so.7")
        self.window=window
        self.display=function(x,"XOpenDisplay",P,ct.c_char_p)(None)
        require(self.display,"display connection")
        self.read=function(x,"XGetImage",ct.POINTER(Image),P,L,I,I,U,U,L,I)
        self.free=function(x,"XDestroyImage",I,P)
        self.encode=function(wp,"WebPEncodeBGRA",ct.c_size_t,P,I,I,I,ct.c_float,ct.POINTER(P))
        self.release=function(wp,"WebPFree",None,P)
        self.sync=function(x,"XSync",I,P,I)
        self.press=function(xt,"XTestFakeKeyEvent",I,P,U,I,L)
        self.click=function(xt,"XTestFakeButtonEvent",I,P,U,I,L)
        self.move=function(xt,"XTestFakeMotionEvent",I,P,I,I,I,L)
        self.clip=function(x,"XInternAtom",L,P,ct.c_char_p,I)(self.display,b"CLIPBOARD",0)
        self.owner=function(x,"XGetSelectionOwner",L,P,L)
        self.clear=function(x,"XSetSelectionOwner",I,P,L,L,L)
        self.focus=function(x,"XGetInputFocus",I,P,ct.POINTER(L),ct.POINTER(I))
        self.raise_main=function(x,"XRaiseWindow",I,P,L)
        self.set_focus=function(x,"XSetInputFocus",I,P,L,I,L)
        self.lost_since=None
        self.auto_attempted=False
        self.previous=b""
        self.clipproc=None
        self.expire=0

    def restore(self):
        # Keep the original XID. Never select a popup, capture the root, or
        # replay the key/click which caused a second window to open.
        self.raise_main(self.display,self.window)
        self.set_focus(self.display,self.window,2,0)  # RevertToParent, CurrentTime
        self.sync(self.display,0)
        self.previous=b""

    def frame(self):
        # XGetImage can return black when a second Chromium window covers
        # this one. Keep the last good frame during transient focus changes.
        if not self.focused():
            now=time.monotonic()
            if self.lost_since is None:
                self.lost_since=now
            elif not self.auto_attempted and now-self.lost_since>=0.35:
                self.auto_attempted=True
                self.restore()
            return False
        self.lost_since=None
        self.auto_attempted=False
        # Never sample the desktop, any other application, or the local Mac.
        p=self.read(self.display,self.window,0,0,W,H,L(-1),2)
        require(p,"window unavailable")
        try:
            im=p.contents
            require((im.width,im.height,im.stride,im.bpp,im.order)==(W,H,4*W,32,0) and im.data,"pixel format")
            raw=ct.string_at(im.data,W*H*4)
        finally:self.free(p)
        old=self.previous
        if raw==old:return False
        self.previous=raw
        first,last=0,H
        if old:
            pitch=W*4
            a,b=memoryview(raw),memoryview(old)
            while first<H and a[first*pitch:(first+12)*pitch]==b[first*pitch:(first+12)*pitch]:first+=12
            while last>first+12 and a[(last-12)*pitch:last*pitch]==b[(last-12)*pitch:last*pitch]:last-=12
        height=last-first
        buf=bytearray(raw[first*W*4:last*W*4])
        buf[3::4]=b"\xff"*(W*height)
        data=(ct.c_ubyte*len(buf)).from_buffer(buf)
        out=P()
        n=self.encode(data,W,height,4*W,87,ct.byref(out))
        require(n and out,"webp")
        try:packet(b"F",struct.pack("!HH",first,height)+ct.string_at(out,n))
        finally:self.release(out)
        return True

    def key(self,k,mask):
        mods=[code for bit,code in ((1,50),(2,37),(4,64)) if mask&bit]
        for i in mods+[k]:self.press(self.display,i,1,0)
        for i in [k]+mods[::-1]:self.press(self.display,i,0,0)
        self.sync(self.display,0)

    def focused(self):
        wid=L()
        self.focus(self.display,ct.byref(wid),ct.byref(I()))
        return wid.value==self.window

    def reset(self):
        if self.clipproc:
            if self.clipproc.poll() is None:self.clipproc.terminate()
            self.clipproc.wait(timeout=1)
            self.clipproc=None
        self.clear(self.display,self.clip,0,0)
        self.sync(self.display,0)
        self.expire=0

    def clipboard(self,mode,value="",request=0):
        self.reset()
        if not self.focused():return packet(b"E")
        cli=["/opt/map/usr/bin/xclip","-selection","clipboard","-target","UTF8_STRING"]
        if mode=="paste":
            data=value.encode("utf-8")
            if not 0<len(data)<=MAX_TEXT or b"\0" in data:return packet(b"E")
            self.clipproc=sp.Popen(["/usr/bin/timeout","--kill-after=0.4","2",*cli,"-quiet","-in"],stdin=sp.PIPE,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
            self.clipproc.stdin.write(data)
            self.clipproc.stdin.close()
            self.expire=time.monotonic()+2
        else:
            # Clear stale selections first. Only the new response to this
            # explicit Ctrl+C request can be returned to the foreground tab.
            self.key(54,2)
        deadline=time.monotonic()+.75
        while not self.owner(self.display,self.clip):
            if time.monotonic()>deadline:return packet(b"E")
            time.sleep(.012)
        if not self.focused():return packet(b"E")
        if mode=="paste":return self.key(55,2)
        with sp.Popen(cli+["-out"],stdin=sp.DEVNULL,stdout=sp.PIPE,stderr=sp.DEVNULL) as r:
            buf=bytearray()
            try:
                while len(buf)<=MAX_TEXT:
                    timeout=max(0,deadline-time.monotonic())
                    if not select.select([r.stdout],[],[],timeout)[0]:return packet(b"E")
                    chunk=os.read(r.stdout.fileno(),8192)
                    if not chunk:break
                    buf.extend(chunk)
                if not buf or len(buf)>MAX_TEXT or r.wait(timeout=.3)!=0:return packet(b"E")
                buf.decode("utf-8")
                if self.focused():packet(b"C",struct.pack("!I",request)+bytes(buf))
            except (UnicodeError,sp.TimeoutExpired):packet(b"E")
            finally:
                if r.poll() is None:r.kill()
                self.reset()

    def event(self,v):
        require(type(v)==list and 1<=len(v)<=4,"event")
        kind,*a=v
        if kind=="restore" and not a:return self.restore()
        if kind=="paste" and len(a)==1 and type(a[0]) is str:return self.clipboard(kind,a[0])
        if kind=="copy" and len(a)==1 and type(a[0]) is int and 0<a[0]<=0xffffffff:
            return self.clipboard(kind,request=a[0])
        require(all(type(val)==int for val in a),"event values")
        if kind=="key" and len(a)==2:
            key,mask=a
            require(9<=key<=119 and key not in (37,50,62,64,66,105,108) and 0<=mask<8,"key")
            if self.focused():self.key(key,mask)
        elif kind=="pointer" and len(a)==3:
            x,y,action=a
            require(0<=x<W and 0<=y<H and action in (-1,0,1,4,5),"pointer")
            # Do not click an invisible secondary window. Always finish a
            # previously started drag, without moving to a new target.
            if not self.focused():
                if action==-1:
                    self.click(self.display,1,0,0)
                    self.sync(self.display,0)
                return
            self.move(self.display,0,x,y,0)
            if action:
                self.click(self.display,abs(action),int(action>0),0)
                if action>1:self.click(self.display,action,0,0)
            self.sync(self.display,0)
        else:raise RuntimeError("input")

def stream(window,procs,check):
    s=Surface(window)
    pending=0
    buf=b""
    next_frame=0
    print("APP_READY",flush=True)
    while all(p.poll() is None for p in procs):
        now=time.monotonic()
        if s.expire and now>=s.expire:s.reset()
        if now>=next_frame and pending<2:
            if s.frame():pending+=1
            next_frame=time.monotonic()+.065
        if not select.select([0],[],[],.02)[0]:continue
        data=os.read(0,65536)
        if not data:break
        buf+=data
        while b"\n" in buf:
            row,buf=buf.split(b"\n",1)
            require(0<len(row)<410000,"message")
            msg=json.loads(row)
            if msg==["ack"] and pending>0:pending-=1
            elif check and msg==["proof"]:
                title=run(["xdotool","getwindowname",str(window)],stdin=sp.DEVNULL).stdout
                require(title.startswith(b"Input confirmed"),"canary")
                packet(b"K")
                return
            else:s.event(msg)
        require(len(buf)<410000,"message too large")
    require(not check,"incomplete")
