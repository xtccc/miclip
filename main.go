// MiClip shows the Xiaomi cross-device clipboard history and keeps this
// machine's clipboard in sync with the phone in native Go UI.
package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"github.com/xtccc/miclip/internal/app"
	"github.com/xtccc/miclip/internal/clip"
	"github.com/xtccc/miclip/internal/lyra"
)

//go:embed mygo.json
var packageConfig []byte

func buildVersion() string {
	if v := strings.TrimSpace(mygo.App.Version()); v != "" {
		return v
	}
	var cfg struct {
		Version string `json:"version"`
	}
	if json.Unmarshal(packageConfig, &cfg) == nil {
		return strings.TrimSpace(cfg.Version)
	}
	return ""
}

type desktop struct {
	app    *app.App
	ctrl   *app.Controller
	main   *mygo.Window
	login  *mygo.Window
	tray   *mygo.Tray
	cancel context.CancelFunc

	quitting     bool
	notification *mygo.Notification
	pendingSend  []string
	debug        bool
}

// sendFilesFromArgs extracts file paths from `--send-files <path>...` or
// `--send-files=<path>` command-line arguments.
func sendFilesFromArgs(args []string) []string {
	var paths []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--send-files":
			paths = append(paths, args[i+1:]...)
			return paths
		case strings.HasPrefix(arg, "--send-files="):
			if path := strings.TrimPrefix(arg, "--send-files="); path != "" {
				paths = append(paths, path)
			}
		}
	}
	return paths
}

func debugRequested(args []string) bool {
	if v := strings.TrimSpace(os.Getenv("MICLIP_DEBUG")); v != "" && v != "0" && !strings.EqualFold(v, "false") {
		return true
	}
	for _, arg := range args {
		if arg == "--debug" {
			return true
		}
	}
	return false
}

// setupLogging sends logs to <user data>/miclip.log so diagnostics are
// available for the GUI build on Windows too.
func setupLogging(dir string, debug bool) {
	path := filepath.Join(dir, "miclip.log")
	if info, err := os.Stat(path); err == nil && info.Size() > 2<<20 {
		_ = os.Rename(path, path+".old")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		log.SetOutput(os.Stderr)
		return
	}
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	log.SetOutput(io.MultiWriter(f, os.Stderr))
	clip.SetDebug(debug)
	lyra.SetDebug(debug)
	log.Printf("MiClip: logging to %s (debug=%v)", path, debug)
}

func main() {
	// The name also picks PathUserData (~/.config/MiClip).
	mygo.App.SetName("MiClip")
	if !mygo.App.RequestSingleInstanceLock() {
		return
	}
	debug := debugRequested(os.Args[1:])
	d := &desktop{pendingSend: sendFilesFromArgs(os.Args[1:]), debug: debug}
	mygo.App.OnSecondInstance(func(args []string, workingDir string) {
		if paths := sendFilesFromArgs(args); len(paths) > 0 {
			go d.sendFiles(paths)
			return
		}
		d.showMain()
	})
	mygo.App.WhenReady(d.ready)
	if err := mygo.App.Run(); err != nil {
		log.Fatal(err)
	}
	d.shutdown()
}

func (d *desktop) ready() {
	registerContextMenu()
	ctx, cancel := context.WithCancel(context.Background())
	d.cancel = cancel

	dir, err := mygo.App.Path(mygo.PathUserData)
	if err != nil {
		log.Fatalf("MiClip: data directory: %v", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		log.Fatalf("MiClip: create %s: %v", dir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		log.Printf("MiClip: chmod %s: %v", dir, err)
	}
	setupLogging(dir, d.debug)

	d.ctrl = app.NewController(app.Options{Dir: dir})
	d.app = app.NewApp(d.ctrl)
	d.app.SetVersion(buildVersion())
	d.app.SetContext(ctx)
	d.app.ReadAutoStart = mygo.App.OpenAtLogin
	d.app.WriteAutoStart = mygo.App.SetOpenAtLogin

	d.main = mygo.NewWindow(mygo.WindowOptions{
		Title:     "MiClip",
		Width:     720,
		Height:    560,
		MinWidth:  560,
		MinHeight: 420,
		StateKey:  "main",
		// Started by the login item: stay in the tray instead of popping up
		// the history window on every sign-in.
		Hidden:  mygo.App.WasOpenedAtLogin(),
		Content: ui.View(d.app.MainView),
	})
	d.app.Bind(d.main.Update)
	d.app.Focused = d.main.IsFocused
	d.app.OnOpenLogin = d.showLogin
	d.app.OnCloseLogin = d.closeLogin
	d.app.OnPauseChanged = func(bool) { d.installTrayMenu() }
	d.app.OnSendFiles = func() { go d.pickAndSendFiles() }
	d.app.OnNotify = d.notify
	d.app.OnQuit = d.quit

	d.main.OnClose(func(e *mygo.CloseEvent) {
		// The window is the history panel: closing it keeps MiClip in the
		// tray. Quit from the tray really quits.
		if d.tray != nil && !d.quitting {
			e.PreventDefault()
			d.main.Hide()
		}
	})
	mygo.App.OnWillQuit(func(*mygo.QuitEvent) {
		d.quitting = true
		d.destroyTray()
	})

	d.createTray()
	go d.start(ctx)
	go d.tick(ctx)
	if len(d.pendingSend) > 0 {
		paths := d.pendingSend
		d.pendingSend = nil
		go d.sendFiles(paths)
	}
}

func (d *desktop) start(ctx context.Context) {
	if err := d.ctrl.Start(ctx); err != nil {
		log.Printf("MiClip: start: %v", err)
	}
	d.main.Update(func() {
		d.app.MarkStarted()
		d.app.Refresh()
		if !d.ctrl.LoggedIn() {
			d.showLogin()
		}
	})
}

func (d *desktop) tick(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			d.main.Update(func() { d.app.SetNow(now) })
		}
	}
}

func (d *desktop) shutdown() {
	if d.cancel != nil {
		d.cancel()
	}
	if d.ctrl != nil {
		if err := d.ctrl.Close(); err != nil {
			log.Printf("MiClip: close: %v", err)
		}
	}
}

func (d *desktop) showMain() {
	if d.main == nil || d.main.IsDestroyed() {
		return
	}
	if d.main.IsMinimized() {
		d.main.Restore()
	}
	d.main.Show()
	d.main.Focus()
}

func (d *desktop) showLogin() {
	if d.login != nil && !d.login.IsDestroyed() {
		d.login.Show()
		d.login.Focus()
		return
	}
	d.login = mygo.NewWindow(mygo.WindowOptions{
		Title:         "登录 MiClip",
		Width:         440,
		Height:        640,
		MinWidth:      400,
		MinHeight:     580,
		Parent:        d.main,
		DisableResize: true,
		Content:       ui.View(d.app.LoginView),
	})
	d.login.OnClosed(func() {
		d.login = nil
		d.app.CancelLogin()
	})
	d.app.BeginLogin()
}

func (d *desktop) closeLogin() {
	if d.login != nil && !d.login.IsDestroyed() {
		d.login.Close()
	}
	d.showMain()
	if d.main != nil {
		d.main.Update(func() { d.app.Refresh() })
	}
}

func (d *desktop) notify(title, body string) {
	n := mygo.NewNotification(mygo.NotificationOptions{
		ID:     "miclip-incoming",
		Title:  title,
		Body:   body,
		Level:  mygo.NotificationPassive,
		Group:  "miclip",
		Silent: true,
	})
	n.OnClick(func() { d.showMain() })
	if err := n.Show(); err != nil {
		log.Printf("MiClip: notification: %v", err)
		return
	}
	d.notification = n
}

func (d *desktop) createTray() {
	tray, err := mygo.NewTray(mygo.TrayOptions{
		ID:             "miclip",
		Icon:           app.TrayIcon(),
		IconIsTemplate: false,
		ToolTip:        "MiClip · 小米跨设备剪贴板",
	})
	if err != nil {
		// StatusNotifier may be missing on a bare session; the window and
		// sync still work, only the tray is gone.
		log.Printf("MiClip: tray: %v", err)
		return
	}
	d.tray = tray
	if runtime.GOOS == "linux" {
		// KDE opens the menu on a right click and sends the left click to
		// OnClick, which shows the history window.
		tray.SetMenu(d.trayMenu())
		tray.OnClick(d.showMain)
		return
	}
	tray.OnClick(d.showMain)
	tray.OnRightClick(func() {
		tray.SetMenu(d.trayMenu())
		tray.PopUpMenu()
		tray.SetMenu(nil)
	})
}

func (d *desktop) trayMenu() *mygo.Menu {
	pauseLabel := "暂停同步"
	if d.app.SyncPaused() {
		pauseLabel = "继续同步"
	}
	return mygo.NewMenu([]*mygo.MenuItem{
		{Label: "显示历史", Click: func(*mygo.MenuItem, *mygo.Window) { d.showMain() }},
		{Label: pauseLabel, Click: func(*mygo.MenuItem, *mygo.Window) { d.app.TogglePause() }},
		{Label: "发送文件到手机…", Click: func(*mygo.MenuItem, *mygo.Window) { go d.pickAndSendFiles() }},
		mygo.Separator(),
		{Label: "退出", Click: func(*mygo.MenuItem, *mygo.Window) { d.quit() }},
	})
}

func (d *desktop) installTrayMenu() {
	// Linux keeps a StatusNotifier menu attached; elsewhere the menu is a
	// temporary popup so the primary click keeps showing the window.
	if d.tray == nil || runtime.GOOS != "linux" {
		return
	}
	d.tray.SetMenu(d.trayMenu())
}

// connectedTargets returns the currently connected phones/tablets.
func (d *desktop) connectedTargets() []lyra.Device {
	if d.ctrl == nil {
		return nil
	}
	var targets []lyra.Device
	for _, device := range d.ctrl.Status().Devices {
		if device.Connected {
			targets = append(targets, device)
		}
	}
	return targets
}

// waitConnectedTargets polls briefly so a send launched while MiClip is
// still connecting does not fail immediately.
func (d *desktop) waitConnectedTargets(timeout time.Duration) []lyra.Device {
	deadline := time.Now().Add(timeout)
	for {
		if targets := d.connectedTargets(); len(targets) > 0 {
			return targets
		}
		if time.Now().After(deadline) {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// chooseTarget lets the user pick one of the connected devices; a single
// target is returned directly without a dialog.
func (d *desktop) chooseTarget(targets []lyra.Device) (string, bool) {
	if len(targets) == 0 {
		return "", false
	}
	if len(targets) == 1 {
		return targets[0].ID, true
	}
	buttons := make([]string, 0, len(targets)+1)
	for _, device := range targets {
		name := device.Name
		if name == "" {
			name = device.ID
		}
		buttons = append(buttons, name)
	}
	buttons = append(buttons, "取消")
	result, err := mygo.Dialog.Message(mygo.MessageOptions{
		Parent:       d.main,
		Type:         mygo.MessageQuestion,
		Title:        "发送文件到手机",
		Message:      "选择接收文件的手机",
		Buttons:      buttons,
		CancelButton: len(buttons) - 1,
	})
	if err != nil || result.Button < 0 || result.Button >= len(targets) {
		return "", false
	}
	return targets[result.Button].ID, true
}

// submitShareFiles sends already-selected paths to the chosen phone.
func (d *desktop) submitShareFiles(target string, paths []string) {
	d.notify("发送文件到手机", fmt.Sprintf("正在向手机发送 %d 个文件，请在手机上确认…", len(paths)))
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		sendPaths, cleanup, err := prepareSharePaths(paths)
		if err != nil {
			log.Printf("MiClip: prepare share: %v", err)
			d.notify("发送文件到手机失败", err.Error())
			return
		}
		defer cleanup()
		if err := d.ctrl.SendFiles(ctx, target, sendPaths); err != nil {
			log.Printf("MiClip: share send: %v", err)
			d.notify("发送文件到手机失败", err.Error())
			return
		}
		d.notify("文件已发送到手机", fmt.Sprintf("已发送 %d 个文件", len(paths)))
	}()
}

// sendFiles sends the given paths, waiting briefly for a phone connection
// when launched from an external caller (such as Dolphin's Share menu).
func (d *desktop) sendFiles(paths []string) {
	if d.ctrl == nil || len(paths) == 0 {
		return
	}
	targets := d.waitConnectedTargets(15 * time.Second)
	if len(targets) == 0 {
		d.notify("发送文件到手机", "尚未连接手机，请先登录并等待手机上线")
		return
	}
	target, ok := d.chooseTarget(targets)
	if !ok {
		return
	}
	d.submitShareFiles(target, paths)
}

// pickAndSendFiles lets the user pick a connected phone (when several are
// online) and files in the system's native dialogs, then sends them with
// native Mi Share. Completion and failures surface as notifications.
func (d *desktop) pickAndSendFiles() {
	if d.ctrl == nil {
		return
	}
	targets := d.connectedTargets()
	if len(targets) == 0 {
		d.notify("发送文件到手机", "尚未连接手机，请先登录并等待手机上线")
		return
	}
	target, ok := d.chooseTarget(targets)
	if !ok {
		return
	}
	paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
		Parent:      d.main,
		Title:       "选择要发送的文件",
		ButtonLabel: "发送",
		Multiple:    true,
		Filters:     []mygo.FileFilter{{Name: "所有文件", Extensions: []string{"*"}}},
	})
	if err != nil {
		log.Printf("MiClip: share file dialog: %v", err)
		d.notify("发送文件到手机", "无法打开文件选择框")
		return
	}
	if len(paths) == 0 {
		return
	}
	d.submitShareFiles(target, paths)
}

func (d *desktop) quit() {
	d.quitting = true
	d.destroyTray()
	mygo.App.Quit()
}

func (d *desktop) destroyTray() {
	if d.tray != nil {
		d.tray.Destroy()
		d.tray = nil
	}
}
