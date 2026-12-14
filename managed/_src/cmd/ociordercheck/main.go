// Invoked only by sample-order after checking the exact endpoint and host.
package main

import (
	"bufio"
	"fmt"
	"github.com/MaxHaiCom/cloudcode/internal/ociorder"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

const probe = `import json,os,socket,ssl,struct,sys
def take(s,n):
 b=b""
 while len(b)<n:
  x=s.recv(n-len(b))
  if not x:raise ValueError()
  b+=x
 return b
def run():
 if os.uname().nodename!="example-secondary" or os.geteuid()==0 or len(open("/proc/swaps").readlines())!=1:return 1
 print("ORDER_READY",flush=True)
 obj=json.loads(sys.stdin.buffer.readline(8193))
 if obj["Address"]!="198.51.100.20:1080" or obj["TLSName"]!="":return 1
 u,p=(obj[n].encode("ascii") for n in ["Username","Password"])
 if not 0<len(u)<=255 or not 0<len(p)<=255:return 1
 for host in ("api.ipify.org","checkip.amazonaws.com","cloudflare-dns.com"):
  phase="dial"
  try:
   with socket.create_connection(("198.51.100.20",1080),6) as s:
    phase="method"
    s.sendall(b"\x05\x01\x02")
    if take(s,2)!=b"\x05\x02":raise ValueError()
    phase="auth"
    s.sendall(b"\x01"+bytes([len(u)])+u+bytes([len(p)])+p)
    if take(s,2)!=b"\x01\x00":raise ValueError()
    phase="connect"
    target=b"\x01\x01\x01\x01\x01" if host=="cloudflare-dns.com" else b"\x03"+bytes([len(host)])+host.encode()
    s.sendall(b"\x05\x01\x00"+target+struct.pack("!H",443))
    head=take(s,4)
    if head[:3]!=b"\x05\x00\x00":raise ValueError()
    take(s,(take(s,1)[0] if head[3]==3 else {1:4,4:16}[head[3]])+2)
    phase="tls"
    with ssl.create_default_context().wrap_socket(s,server_hostname=host) as secured:
     if host=="cloudflare-dns.com":
      print("PINNED_DOH_TLS_OK",flush=True)
      continue
     phase="echo"
     secured.sendall(("GET / HTTP/1.0\r\nHost: "+host+"\r\nAccept: text/plain\r\nConnection: close\r\n\r\n").encode())
     import http.client
     r=http.client.HTTPResponse(secured);r.begin()
     if r.status!=200:raise ValueError()
     phase="mismatch"
     if r.read(65).strip()!=b"198.51.100.20":raise ValueError()
     print("EXPECTED_EXIT_MATCH "+host,flush=True)
  except Exception:
   print("CLOSED "+phase,flush=True);return 1
 return 0
try:sys.exit(run())
except Exception:sys.exit(1)`

func run() bool {
	if syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{}) != nil {
		return false
	}
	home, _ := os.UserHomeDir()
	cmd := exec.Command("/usr/bin/ssh", "-T", "-F", "/dev/null", "-o", "IdentitiesOnly=yes", "-i", filepath.Join(home, ".ssh/cloudcode_admin"), "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no", "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2", "ubuntu@192.0.2.10",
		"sudo -n systemd-run --pipe --wait --quiet --collect -p RuntimeMaxSec=47 -p DynamicUser=yes -p MemorySwapMax=0 -p LimitCORE=0 -p NoNewPrivileges=yes -p ProtectHome=yes -p IPAddressDeny=any -p IPAddressAllow=198.51.100.20/32 /usr/bin/python3 -IBS -c '"+probe+"'")
	w, _ := cmd.StdinPipe()
	r, _ := cmd.StdoutPipe()
	if cmd.Start() != nil {
		return false
	}
	defer w.Close()
	scan := bufio.NewScanner(r)
	if !scan.Scan() || scan.Text() != "ORDER_READY" || ociorder.Deliver(w) != nil {
		cmd.Process.Kill()
		cmd.Wait()
		return false
	}
	w.Close()
	n := 0
	for scan.Scan() {
		switch scan.Text() {
		case "EXPECTED_EXIT_MATCH api.ipify.org", "EXPECTED_EXIT_MATCH checkip.amazonaws.com", "PINNED_DOH_TLS_OK":
			n++
			fmt.Println(scan.Text())
		case "CLOSED dial", "CLOSED method", "CLOSED auth", "CLOSED connect", "CLOSED tls", "CLOSED echo", "CLOSED mismatch":
			fmt.Println(scan.Text())
		}
	}
	return cmd.Wait() == nil && n == 3
}
func main() {
	if !run() {
		fmt.Println("NO_VERIFIED_EXIT")
		os.Exit(1)
	}
}
