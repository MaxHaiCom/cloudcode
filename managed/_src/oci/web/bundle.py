"""Pinned assets for the Primary-only desktop. Secondary has no browser dispatch."""
from pathlib import Path
import hashlib
import shutil
import json

HERE=Path(__file__).resolve().parent
GATE="REBUILD_PIN_022"
VIEW="5bd723419541e5905b1db06787e899d335f9f53f65d7cf48b3798f7f6200e152"

def change(p,before,after):
    s=p.read_text()
    if s.count(before)!=1:raise RuntimeError(str(p)+": recheck desktop integration")
    p.write_text(s.replace(before,after))

def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def bundle(kit):
    cmd=kit/"cmd/ocic"
    view=HERE/"novnc-1.6.0.zip"
    if sha(view)!=VIEW:raise RuntimeError("unreviewed viewer")
    shutil.copyfile(view,cmd/view.name)
    pins={"os/opt/desktop.py":sha(HERE/"desktop.py"),"webgate":GATE}
    control=kit.parent/"web-control.py"
    control.write_text((HERE/"control.py").read_text().replace("PINS=None","PINS="+json.dumps(pins)))
    (cmd/"browser.go").write_text((HERE/"client.go.in").read_text().replace("WEB_CONTROL_SHA",sha(control)))
    import runpy
    firefox=runpy.run_path(str(HERE/"firefox-build.py"))["build"](kit.parent,GATE)
    app=HERE.parent/"map"
    pin=runpy.run_path(str(app/"build.py"))["build"](kit.parent)
    (cmd/"app.go").write_text((app/"client.go.in").read_text().replace("APP_SHA",pin))
    shutil.copyfile(app/"client_test.go.in",cmd/"app_test.go")
    shutil.copyfile(app/"Surface.swift",cmd/"Surface.swift")
    window=HERE.parent/"window"
    (cmd/"window.go").write_text((window/"window.go.in").read_text().replace("FIREFOX_CONTROL_SHA",firefox))
    shutil.copyfile(window/"viewer.swift",cmd/"viewer.swift")
    shutil.copyfile(window/"window_test.go.in",cmd/"window_test.go")
    main=cmd/"main.go"
    change(main,"func run(argv []string) error {",'''func run(argv []string) error {
    if len(argv)>0 && argv[0]=="browser" { return webEntry(argv) }
    screenLogin:=len(argv)==2 && argv[0]=="login" && argv[1]=="--browser"
    if screenLogin { argv=argv[:1] }''')
    change(main,'args[len(args)-2] = "_login"', '''args[len(args)-2] = "_login"
        if screenLogin { return browser(ctx,home,"map",args) }''')
    change(main,"  ocic-primary login ",'''  ocic-primary browser              打开主节点专用桌面，关闭查看器时回收
  ocic-primary browser map          直接显示主节点浏览器，无外层标题栏，⌘W 退出
  ocic-primary browser map check    临时云端样例验证权限、画面和纯文本输入
  ocic-primary browser window       独立 Mac 窗口显示主节点 Chromium
  ocic-primary browser firefox      独立 Mac 窗口显示主节点 Firefox ESR
  ocic-primary browser window check 或 browser firefox check  验证临时桌面和独立窗口
  ocic-primary browser check        空资料检查出口、故障断网和远程画面
  ocic-primary browser status|stop|backup  状态、停止、仅冷备份书签
  ocic-primary login --browser      先关闭独立映射窗口，再启动主节点浏览器，由本人完成授权
  ocic-primary login ''')
    arms=HERE.parent/"arms"
    cloud=kit.parent/"arm-cloud.py"
    cloud.write_text((arms/"cloud.py").read_text().replace("WORKER_PIN",sha(arms/"worker.js")))
    shutil.copyfile(arms/"worker.js",cmd/"worker.js")
    (cmd/"arms.go").write_text((arms/"adapter.go.in").read_text().replace("ARM_SERVER_SHA",sha(cloud)))
    change(main,'func run(argv []string) error {','''func run(argv []string) error {
    if len(argv)==2 && argv[0]=="_arm" {ctx,cancel:=macSignals();defer cancel();return armServer(ctx,argv[1],os.Stdin,os.Stdout)}
    if len(argv)>=2 && argv[0]=="arms" && argv[1]=="check" {return checkArms(argv[2:])}''')
    change(main,'  ocic-primary browser              ','''  ocic-primary arms check [设备]    实测独立浏览器和 MCP
  ocic-primary dev --arm cloud      可重复添加 --arm peer-mac、peer-win 或 workstation
  ocic-primary browser              ''')
    change(main,'f.Func("mcp",', '''f.Func("arm","",func(t string)error{
        exe,e:=os.Executable()
        if e!=nil || !armName(t) || o.adapters["arm-"+t]!=""{return errArgs}
        o.adapters["arm-"+t]=exe
        return nil
    })
    f.Func("mcp",''')
    change(cmd/"bridge.go","p := exec.CommandContext(adapter, exe)",'''p := exec.CommandContext(adapter, exe)
        if self,e:=os.Executable(); e==nil && self==exe {
            if len(role)<=4 || role[:4]!="arm-" || !armName(role[4:]) {return}
            p.Args=append(p.Args,"_arm",role[4:])
        }''')
    for name in ("adapter_test","relay_test"):
        shutil.copyfile(arms/(name+".go.in"),cmd/("browser_"+name+".go"))
