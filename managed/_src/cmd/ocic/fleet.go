package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/MaxHaiCom/cloudcode/internal/ocihistory"
)

var errUnclosed = errors.New("上次出口回收尚未确认。请在上次使用的入口运行 lease-check，确认前不会连接另一个节点")

func setOwner(db *ocihistory.Store, owner string) error {
	_, revision, err := db.Load()
	if err != nil {
		return errUnclosed
	}
	_, err = db.Save(revision, []byte(owner))
	if err != nil {
		return errUnclosed
	}
	return nil
}

func previousLease(db *ocihistory.Store, reconcile bool, confirm func() bool) error {
	value, _, err := db.Load()
	if err != nil {
		return errUnclosed
	}
	owner := string(value)
	clear := owner == "" || owner == "clear"
	if !clear && (owner != historyScope || !reconcile) {
		return errUnclosed
	}
	if reconcile && !confirm() {
		return errors.New("未确认本节点已完全回收，保留原状。请检查 SSH 与远端服务")
	}
	if clear {
		return nil
	}
	return setOwner(db, "clear")
}

// Only the previous endpoint may reconcile its own marker. Require the correct
// host, installed gateway, empty runtime paths and inactive order AND session.
const idleCommand = `sudo -n /bin/sh -eu -c '
test "$(uname -n)" = example-primary
test -x /usr/local/libexec/ocic
for unit in ociexit.service ociengine.service; do
 test "$(systemctl show "$unit" -p LoadState --value)" = loaded
done
for unit in ocic-order.service ociexit.service ociengine.service ocic-session.scope; do
 test "$(systemctl show "$unit" -p ActiveState --value)" = inactive
done
for path in /run/oci-approval /run/oci-private /run/ociexit /run/ocic-installing; do
 test ! -e "$path" && test ! -L "$path" || exit 1
done
echo OCIC_IDLE'`

func checkLease() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	guard, err := fleetLease(home)
	if err != nil {
		return err
	}
	defer guard.Close()
	err = previousLease(guard, true, func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := orderSSH(ctx, home)
		cmd.Args[len(cmd.Args)-1] = idleCommand
		cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin", "LANG=C"}
		out, err := cmd.Output()
		return err == nil && string(out) == "OCIC_IDLE\n"
	})
	if err == nil {
		fmt.Println("主节点会话与出口已确认回收，未发送代理凭据")
	}
	return err
}
