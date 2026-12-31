package app

import (
	"context"
	"log"
	"strings"
	"time"

	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/xtccc/miclip/internal/lyra"
	"github.com/xtccc/miclip/internal/store"
)

// App is the native UI's state: signals the views follow and the controller
// they act through. Create it once, before opening the windows.
type App struct {
	ctrl Service

	query         *ui.Signal[string]
	entries       *ui.Signal[[]store.Entry]
	paused        *ui.Signal[bool]
	crossSubnet   *ui.Signal[bool]
	crossNetOpen  *ui.Signal[bool]
	crossNetDraft *ui.Signal[string]
	crossNetSaved *ui.Signal[string]
	crossNetNote  *ui.Signal[string]
	online        *ui.Signal[int]
	stale         *ui.Signal[int]
	loggedIn      *ui.Signal[bool]
	starting      *ui.Signal[bool]
	lastError     *ui.Signal[string]
	deviceNames   *ui.Signal[string]
	devices       *ui.Signal[[]lyra.Device]
	devicesOpen   *ui.Signal[bool]
	autoStart     *ui.Signal[bool]
	now           *ui.Signal[time.Time]

	confirmClear *ui.Signal[bool]

	// historyList is the virtual history list of the main window, and
	// historyLoaded records that Refresh has a previous snapshot to compare
	// with when a new record arrives.
	historyList   *ui.ListElement[store.Entry, int64]
	historyLoaded bool
	entriesBefore []store.Entry

	// Login window state.
	loginStatus *ui.Signal[string]
	loginURL    *ui.Signal[string]
	loginHasQR  *ui.Signal[bool]
	loginError  *ui.Signal[string]
	loginBusy   *ui.Signal[bool]

	loginCancel context.CancelFunc
	loginGen    int
	qrBitmap    *ui.Bitmap

	baseCtx context.Context
	post    func(func())
	mainCtx *ui.Context

	version string

	subscribed bool

	// OnOpenLogin shows or focuses the login window. OnCloseLogin closes it
	// and shows the main window.
	OnOpenLogin  func()
	OnCloseLogin func()
	// OnPauseChanged lets the tray update its menu.
	OnPauseChanged func(paused bool)
	// OnSendFiles opens the file picker and sends selected files to the phone.
	OnSendFiles func()
	// ReadAutoStart and WriteAutoStart read and change whether the OS starts
	// MiClip at login. They are wired to MyGo's login item support in main;
	// nil means the feature is unavailable.
	ReadAutoStart  func() bool
	WriteAutoStart func(bool) error
	// OnNotify shows a desktop notification (main thread).
	OnNotify func(title, body string)
	// OnQuit quits the app from Cmd/Ctrl+Q.
	OnQuit func()
	// Focused reports whether the main window has keyboard focus, for
	// deciding whether an arriving text deserves a notification.
	Focused func() bool
}

// NewApp returns the UI state for a controller.
func NewApp(ctrl Service) *App {
	return &App{
		ctrl:          ctrl,
		query:         ui.NewSignal(""),
		entries:       ui.NewSignalFunc[[]store.Entry](nil, nil),
		paused:        ui.NewSignal(false),
		crossSubnet:   ui.NewSignal(false),
		crossNetOpen:  ui.NewSignal(false),
		crossNetDraft: ui.NewSignal(""),
		crossNetSaved: ui.NewSignal(""),
		crossNetNote:  ui.NewSignal(""),
		online:        ui.NewSignal(0),
		stale:         ui.NewSignal(0),
		loggedIn:      ui.NewSignal(false),
		starting:      ui.NewSignal(true),
		lastError:     ui.NewSignal(""),
		deviceNames:   ui.NewSignal(""),
		devices:       ui.NewSignalFunc[[]lyra.Device](nil, nil),
		devicesOpen:   ui.NewSignal(false),
		autoStart:     ui.NewSignal(false),
		now:           ui.NewSignal(time.Now()),
		confirmClear:  ui.NewSignal(false),
		loginStatus:   ui.NewSignal("正在获取登录二维码…"),
		loginURL:      ui.NewSignal(""),
		loginHasQR:    ui.NewSignal(false),
		loginError:    ui.NewSignal(""),
		loginBusy:     ui.NewSignal(true),
	}
}

// SetVersion sets the application version shown in the footer.
func (a *App) SetVersion(v string) {
	a.version = strings.TrimSpace(v)
}

// SetContext is the lifetime context login runs under. Call before opening
// windows.
func (a *App) SetContext(ctx context.Context) {
	a.baseCtx = ctx
}

// Bind connects the app to a window and subscribes to controller changes.
// post runs fn on the UI thread (Window.Update). Call before Start.
func (a *App) Bind(post func(func())) {
	if post != nil {
		a.post = post
	}
	if a.subscribed || a.ctrl == nil {
		return
	}
	a.subscribed = true
	a.ctrl.Subscribe(func(ev Event) {
		a.dispatch(func() { a.handleEvent(ev) })
	})
}

func (a *App) dispatch(fn func()) {
	if a.post != nil {
		a.post(fn)
		return
	}
	fn()
}

func (a *App) handleEvent(ev Event) {
	switch ev.Kind {
	case EventIncomingText:
		if a.OnNotify != nil && (a.Focused == nil || !a.Focused()) {
			a.OnNotify("来自手机", notifyBody(ev.Text))
		}
	case EventIncomingFiles:
		if a.OnNotify != nil && (a.Focused == nil || !a.Focused()) {
			a.OnNotify("已收到来自手机的文件", notifyBody(ev.Text))
		}
	}
	a.Refresh()
}

// Refresh reloads every signal from the controller. Call it on the UI
// thread; controller events already arrive there through Bind.
func (a *App) Refresh() {
	if a.ctrl == nil {
		return
	}
	a.entries.Set(a.ctrl.Entries(""))
	entries := a.entries.Peek()
	added := a.historyLoaded && hasNewEntry(a.entriesBefore, entries)
	a.historyLoaded = true
	a.entriesBefore = entries
	if added && strings.TrimSpace(a.query.Peek()) == "" && a.historyList != nil && a.historyList.Valid() {
		a.scrollToNewestAfterLayout()
	}
	a.paused.Set(a.ctrl.Paused())
	if a.ReadAutoStart != nil {
		a.autoStart.Set(a.ReadAutoStart())
	} else {
		a.autoStart.Set(false)
	}
	a.crossSubnet.Set(a.ctrl.CrossSubnetDiscovery())
	savedCIDRs := a.ctrl.CrossSubnetCIDRs()
	a.crossNetSaved.Set(savedCIDRs)
	if !a.crossNetOpen.Peek() {
		a.crossNetDraft.Set(savedCIDRs)
	}
	a.loggedIn.Set(a.ctrl.LoggedIn())
	st := a.ctrl.Status()
	online := 0
	stale := 0
	names := make([]string, 0, len(st.Devices))
	for _, d := range st.Devices {
		if d.Connected {
			online++
			if d.Health == lyra.DeviceHealthStale {
				stale++
			}
			if d.Name != "" {
				names = append(names, d.Name)
			}
		}
	}
	a.online.Set(online)
	a.stale.Set(stale)
	a.deviceNames.Set(strings.Join(names, "、"))
	a.devices.Set(append([]lyra.Device(nil), st.Devices...))
	a.lastError.Set(st.LastError)
}

// scrollToNewestAfterLayout waits one frame so the list has applied the new
// rows and settled its anchor before gliding to the newest entry. Scrolling
// before that layout makes the list's item sync shift the glide back to the
// previously anchored row, leaving the new entry just above the viewport.
func (a *App) scrollToNewestAfterLayout() {
	ctx := a.mainCtx
	if ctx == nil {
		a.scrollToNewest()
		return
	}
	ctx.Post(func() {
		ui.OnFrame(func(ui.Frame) bool {
			// This runs before the frame lays out the new rows; post the
			// glide so it runs once the frame is done.
			ctx.Post(a.scrollToNewest)
			return false
		})
	})
}

func (a *App) scrollToNewest() {
	if a.historyList != nil && a.historyList.Valid() {
		a.historyList.ScrollTo(0, style.Start, ui.Smooth)
	}
}

// MarkStarted stops the "starting" state after Start returned.
func (a *App) MarkStarted() {
	a.starting.Set(false)
}

// SetNow moves the clock rows use for relative times.
func (a *App) SetNow(t time.Time) {
	a.now.Set(t)
}

// SyncPaused reports the pause state the tray menu should show.
func (a *App) SyncPaused() bool {
	return a.paused.Peek()
}

// TogglePause pauses or resumes syncing from the toolbar or the tray.
func (a *App) TogglePause() {
	if a.ctrl == nil {
		return
	}
	paused := a.ctrl.TogglePause()
	a.paused.Set(paused)
	a.Refresh()
	if a.OnPauseChanged != nil {
		a.OnPauseChanged(paused)
	}
	if a.mainCtx != nil {
		if paused {
			a.mainCtx.Toast("已暂停同步")
		} else {
			a.mainCtx.Toast("已恢复同步")
		}
	}
}

// Errors exposes the current error text, for tests.
func (a *App) Errors() string {
	return a.lastError.Peek()
}

func (a *App) crossSubnetLabel() string {
	if a.crossSubnet.Get() {
		return "跨网段发现：开"
	}
	return "跨网段发现：关"
}

func (a *App) crossSubnetDirty() bool {
	return strings.TrimSpace(a.crossNetDraft.Get()) != strings.TrimSpace(a.crossNetSaved.Get())
}

func (a *App) crossSubnetActionLabel() string {
	if !a.crossSubnet.Get() {
		return "开启跨网段发现"
	}
	if a.crossSubnetDirty() {
		return "保存并应用"
	}
	return "关闭跨网段发现"
}

func (a *App) toggleCrossNetPanel() {
	if a.crossNetOpen.Peek() {
		if a.crossSubnetDirty() && a.ctrl != nil {
			a.crossNetDraft.Set(a.crossNetSaved.Peek())
			a.crossNetNote.Set("")
			a.toast("已还原未保存的网段")
		} else {
			a.crossNetNote.Set("")
		}
		a.crossNetOpen.Set(false)
		return
	}
	if a.ctrl != nil {
		a.crossNetDraft.Set(a.ctrl.CrossSubnetCIDRs())
		a.crossNetSaved.Set(a.ctrl.CrossSubnetCIDRs())
	}
	a.crossNetNote.Set("")
	a.crossNetOpen.Set(true)
}

// ActCrossSubnet merges enabling/disabling and saving the CIDR list into one
// action: enabling always validates and saves the current input; an already
// enabled feature with edited CIDRs saves and applies them; otherwise it turns
// the feature off.
func (a *App) ActCrossSubnet() {
	if a.ctrl == nil {
		return
	}
	wasEnabled := a.crossSubnet.Peek()
	dirty := a.crossSubnetDirty()
	enabled := !wasEnabled || dirty
	if err := a.ctrl.ApplyCrossSubnetConfig(enabled, a.crossNetDraft.Peek()); err != nil {
		a.crossNetNote.Set(err.Error())
		a.toast("网段配置无效")
		return
	}
	a.crossNetDraft.Set(a.ctrl.CrossSubnetCIDRs())
	a.crossSubnet.Set(a.ctrl.CrossSubnetDiscovery())
	a.Refresh()
	switch {
	case !enabled:
		a.crossNetNote.Set("已关闭")
		a.toast("已关闭跨网段发现")
	case wasEnabled && dirty:
		a.crossNetNote.Set("已应用")
		a.toast("已应用探测网段")
	default:
		a.crossNetNote.Set("已开启")
		a.toast("已开启跨网段发现")
	}
}

// SubmitCrossSubnetCIDRs saves/applies the input with Enter while preserving
// the current on/off state.
func (a *App) SubmitCrossSubnetCIDRs() {
	if a.ctrl == nil {
		return
	}
	enabled := a.crossSubnet.Peek()
	if err := a.ctrl.ApplyCrossSubnetConfig(enabled, a.crossNetDraft.Peek()); err != nil {
		a.crossNetNote.Set(err.Error())
		return
	}
	a.crossNetDraft.Set(a.ctrl.CrossSubnetCIDRs())
	a.crossSubnet.Set(a.ctrl.CrossSubnetDiscovery())
	a.Refresh()
	if enabled {
		a.crossNetNote.Set("已应用")
		a.toast("已应用探测网段")
	} else {
		a.crossNetNote.Set("网段已保存")
		a.toast("已保存探测网段")
	}
}

// autoStartLabel is the footer toggle's text showing the login item state.
func (a *App) autoStartLabel() string {
	if a.autoStart.Get() {
		return "开机自启：开"
	}
	return "开机自启：关"
}

// ToggleAutoStart enables or disables starting MiClip when the user logs in.
func (a *App) ToggleAutoStart() {
	if a.WriteAutoStart == nil {
		return
	}
	want := !a.autoStart.Peek()
	if err := a.WriteAutoStart(want); err != nil {
		log.Printf("MiClip: set auto-start: %v", err)
		a.toast("设置开机自启动失败")
		return
	}
	a.autoStart.Set(want)
	if want {
		a.toast("已开启开机自启动")
	} else {
		a.toast("已关闭开机自启动")
	}
}

// toast shows a message in the main window, on the UI thread.
func (a *App) toast(message string) {
	if a.mainCtx != nil {
		a.mainCtx.Toast(message)
		return
	}
	if c := ui.Current(); c != nil {
		c.Toast(message)
	}
}

// runAction runs store or clipboard work off the UI thread, then reports the
// result on it. Without a bound window (view tests) it runs inline so the
// test sees the result at once.
func (a *App) runAction(op func() error, failure, success string) {
	if a.ctrl == nil || op == nil {
		return
	}
	finish := func(err error) {
		if err != nil {
			a.lastError.Set(err.Error())
			a.Refresh()
			a.toast(failure)
			return
		}
		a.Refresh()
		a.toast(success)
	}
	if a.post == nil {
		finish(op())
		return
	}
	go func() {
		err := op()
		a.post(func() { finish(err) })
	}()
}
