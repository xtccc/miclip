package app

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"github.com/xtccc/miclip/internal/lyra"
	"github.com/xtccc/miclip/internal/store"
)

func newViewApp(t *testing.T, entries ...store.Entry) (*App, *fakeService, *ui.Tester) {
	t.Helper()
	fake := &fakeService{entries: entries, logged: true}
	a := NewApp(fake)
	a.SetNow(time.Date(2026, 12, 14, 15, 30, 0, 0, time.Local))
	a.MarkStarted()
	a.Refresh()
	tt := ui.NewTester(a.MainView, 720, 560)
	return a, fake, tt
}

func TestMainViewEmptyState(t *testing.T) {
	_, _, tt := newViewApp(t)

	if !tt.HasText("暂无剪贴板历史") {
		t.Fatalf("empty state missing, texts %q", tt.Texts())
	}
	if !tt.HasText("共 0 条记录") {
		t.Errorf("count missing, texts %q", tt.Texts())
	}
	if !tt.HasText("未连接") {
		t.Errorf("status missing, texts %q", tt.Texts())
	}
	if u := tt.Untracked(); len(u) > 0 {
		t.Errorf("signals read once outside a binding at %v", u)
	}
}

func TestMainViewFiltersLive(t *testing.T) {
	now := time.Date(2026, 12, 14, 15, 28, 0, 0, time.Local)
	entries := []store.Entry{
		testEntry(1, "会议纪要：周五评审", now),
		testEntry(2, "发票号码 12345678", now.Add(-time.Minute)),
		{ID: 3, Kind: store.KindFiles, Files: []string{"/tmp/季度报表.pdf"}, Source: "phone", Created: now.Add(-2 * time.Minute)},
	}
	_, _, tt := newViewApp(t, entries...)

	if !tt.HasText("会议纪要：周五评审") || !tt.HasText("发票号码 12345678") {
		t.Fatalf("history missing, texts %q", tt.Texts())
	}
	if err := tt.Click("搜索剪贴板历史"); err != nil {
		t.Fatal(err)
	}
	tt.Type("发票")

	if !tt.HasText("发票号码 12345678") {
		t.Errorf("match missing after search, texts %q", tt.Texts())
	}
	if tt.HasText("会议纪要：周五评审") {
		t.Errorf("non-match still shown, texts %q", tt.Texts())
	}
	if !tt.HasText("显示 1 / 共 3 条") {
		t.Errorf("filtered count missing, texts %q", tt.Texts())
	}

	tt.Key(0, ui.KeyEscape)
	if !tt.HasText("会议纪要：周五评审") || !tt.HasText("共 3 条记录") {
		t.Errorf("search not cleared, texts %q", tt.Texts())
	}
}

func TestMainViewRowCopies(t *testing.T) {
	_, fake, tt := newViewApp(t, testEntry(7, "要复制的文本", time.Now().Add(-time.Minute)))

	if err := tt.Click("要复制的文本"); err != nil {
		t.Fatal(err)
	}
	if got := fake.copiedIDs(); !slices.Equal(got, []int64{7}) {
		t.Errorf("copied %v, want [7]", got)
	}
	if !tt.HasText("已复制") {
		t.Errorf("toast missing, texts %q", tt.Texts())
	}
}

func TestMainViewDeleteButtonDoesNotCopy(t *testing.T) {
	entry := testEntry(8, "删除我", time.Now().Add(-time.Minute))
	_, fake, tt := newViewApp(t, entry)

	if err := tt.Click(deleteLabel(entry)); err != nil {
		t.Fatal(err)
	}
	if got := fake.deletedIDs(); !slices.Equal(got, []int64{8}) {
		t.Errorf("deleted %v, want [8]", got)
	}
	if got := fake.copiedIDs(); len(got) != 0 {
		t.Errorf("deleting a row copied %v", got)
	}
	if !tt.HasText("暂无剪贴板历史") {
		t.Errorf("empty state missing after delete, texts %q", tt.Texts())
	}
	if !tt.HasText("已删除") {
		t.Errorf("toast missing, texts %q", tt.Texts())
	}
}

func TestMainViewClearNeedsConfirmation(t *testing.T) {
	now := time.Now()
	_, fake, tt := newViewApp(t,
		testEntry(1, "第一条", now.Add(-time.Minute)),
		testEntry(2, "第二条", now.Add(-2*time.Minute)),
	)

	if err := tt.Click("清空全部"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("清空全部历史？") || !tt.HasText("删除全部") {
		t.Fatalf("confirmation missing, texts %q", tt.Texts())
	}
	if fake.cleared != 0 {
		t.Fatalf("cleared %d before confirmation", fake.cleared)
	}
	if err := tt.Click("取消"); err != nil {
		t.Fatal(err)
	}
	if fake.cleared != 0 {
		t.Fatalf("cleared %d after cancel", fake.cleared)
	}
	if !tt.HasText("第一条") || !tt.HasText("第二条") {
		t.Errorf("entries gone after cancel, texts %q", tt.Texts())
	}

	if err := tt.Click("清空全部"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("删除全部"); err != nil {
		t.Fatal(err)
	}
	if fake.cleared != 1 {
		t.Errorf("cleared %d times, want 1", fake.cleared)
	}
	if !tt.HasText("暂无剪贴板历史") {
		t.Errorf("empty state missing after clear, texts %q", tt.Texts())
	}
	if !tt.HasText("已清空历史") {
		t.Errorf("toast missing, texts %q", tt.Texts())
	}
}

func TestMainViewPauseToggle(t *testing.T) {
	_, fake, tt := newViewApp(t, testEntry(1, "一", time.Now()))

	if err := tt.Click("暂停同步"); err != nil {
		t.Fatal(err)
	}
	if !fake.Paused() {
		t.Fatal("not paused after clicking 暂停同步")
	}
	if !tt.HasText("已暂停同步") || !tt.HasText("继续同步") {
		t.Errorf("paused state missing, texts %q", tt.Texts())
	}
	if err := tt.Click("继续同步"); err != nil {
		t.Fatal(err)
	}
	if fake.Paused() {
		t.Error("still paused after clicking 继续同步")
	}
}

func TestMainViewSendFilesButton(t *testing.T) {
	a, _, tt := newViewApp(t, testEntry(1, "一", time.Now()))
	calls := 0
	a.OnSendFiles = func() { calls++ }
	if err := tt.Click("发送文件到手机"); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("send file callback called %d times, want 1", calls)
	}
}

func TestMainViewCrossSubnetControls(t *testing.T) {
	_, fake, tt := newViewApp(t, testEntry(1, "一", time.Now()))

	if !tt.HasText("跨网段发现：关") {
		t.Fatalf("cross-subnet button missing or not off by default, texts %q", tt.Texts())
	}
	if err := tt.Click("跨网段发现：关"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("探测网段") || !tt.HasText("开启跨网段发现") {
		t.Fatalf("cross-subnet panel missing, texts %q", tt.Texts())
	}
	// Editing the CIDRs and clicking the merged button must save the typed
	// value while enabling, not enable with the old/empty value.
	if err := tt.Click("探测网段"); err != nil {
		t.Fatal(err)
	}
	tt.Type("192.168.1.5/23, 10.0.1.0/24")
	if err := tt.Click("开启跨网段发现"); err != nil {
		t.Fatal(err)
	}
	if !fake.CrossSubnetDiscovery() {
		t.Fatal("cross-subnet discovery not enabled")
	}
	want := []string{"192.168.0.0/23", "10.0.1.0/24"}
	if got := fake.crossSubnetCIDRsList(); !slices.Equal(got, want) {
		t.Fatalf("saved CIDRs = %v, want %v", got, want)
	}
	if !tt.HasText("跨网段发现：开") || !tt.HasText("关闭跨网段发现") {
		t.Fatalf("enabled state missing, texts %q", tt.Texts())
	}
	// While enabled, editing the CIDR changes the single button to save/apply.
	if err := tt.Click("探测网段"); err != nil {
		t.Fatal(err)
	}
	tt.Key(ui.Cmd, ui.KeyA)
	tt.Type("10.0.0.0/23")
	if !tt.HasText("保存并应用") {
		t.Fatalf("dirty enabled state should show 保存并应用, texts %q", tt.Texts())
	}
	if err := tt.Click("保存并应用"); err != nil {
		t.Fatal(err)
	}
	if !fake.CrossSubnetDiscovery() {
		t.Fatal("save/apply turned discovery off")
	}
	if got := fake.crossSubnetCIDRsList(); !slices.Equal(got, []string{"10.0.0.0/23"}) {
		t.Fatalf("applied CIDRs = %v", got)
	}
	if !tt.HasText("关闭跨网段发现") {
		t.Fatalf("clean enabled state should show 关闭跨网段发现, texts %q", tt.Texts())
	}
	if err := tt.Click("关闭跨网段发现"); err != nil {
		t.Fatal(err)
	}
	if fake.CrossSubnetDiscovery() {
		t.Fatal("cross-subnet discovery still enabled")
	}
}

func TestMainViewCrossSubnetInvalidCIDRKeepsState(t *testing.T) {
	_, fake, tt := newViewApp(t, testEntry(1, "一", time.Now()))
	if err := tt.Click("跨网段发现：关"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("探测网段"); err != nil {
		t.Fatal(err)
	}
	tt.Type("not-a-cidr")
	if err := tt.Click("开启跨网段发现"); err != nil {
		t.Fatal(err)
	}
	if fake.CrossSubnetDiscovery() {
		t.Fatal("enabled despite invalid CIDR")
	}
	if !tt.HasText("无效的 CIDR 网段 \"not-a-cidr\"") {
		t.Fatalf("validation error missing, texts %q", tt.Texts())
	}
}

func TestMainViewCrossSubnetEnterSavesWithoutEnabling(t *testing.T) {
	_, fake, tt := newViewApp(t, testEntry(1, "一", time.Now()))
	if err := tt.Click("跨网段发现：关"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("探测网段"); err != nil {
		t.Fatal(err)
	}
	tt.Type("192.168.1.9/23")
	tt.Key(0, ui.KeyEnter)
	if fake.CrossSubnetDiscovery() {
		t.Fatal("Enter submit enabled cross-subnet discovery")
	}
	if got := fake.crossSubnetCIDRsList(); !slices.Equal(got, []string{"192.168.0.0/23"}) {
		t.Fatalf("saved CIDRs = %v", got)
	}
	if !tt.HasText("网段已保存") {
		t.Fatalf("saved note missing, texts %q", tt.Texts())
	}
}

func TestMainViewCrossSubnetCloseRestoresDraft(t *testing.T) {
	_, fake, tt := newViewApp(t, testEntry(1, "一", time.Now()))
	if err := tt.Click("跨网段发现：关"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("探测网段"); err != nil {
		t.Fatal(err)
	}
	tt.Type("10.0.0.0/23")
	// Close the popover by clicking the toolbar button again.
	if err := tt.Click("跨网段发现：关"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("已还原未保存的网段") {
		t.Fatalf("discard notice missing, texts %q", tt.Texts())
	}
	if err := tt.Click("跨网段发现：关"); err != nil {
		t.Fatal(err)
	}
	if fake.CrossSubnetDiscovery() || len(fake.crossSubnetCIDRsList()) != 0 {
		t.Fatalf("unsaved draft leaked into service: %+v", fake.crossSubnetCIDRsList())
	}
}

func TestMainViewShowsVersion(t *testing.T) {
	a, _, _ := newViewApp(t)
	a.SetVersion("v0.1.6")
	tt := ui.NewTester(a.MainView, 720, 560)
	if !tt.HasText("v0.1.6") {
		t.Fatalf("version missing, texts %q", tt.Texts())
	}
}

func TestMainViewAutoStartToggle(t *testing.T) {
	fake := &fakeService{logged: true}
	a := NewApp(fake)
	a.MarkStarted()
	enabled := false
	a.ReadAutoStart = func() bool { return enabled }
	a.WriteAutoStart = func(v bool) error { enabled = v; return nil }
	a.Refresh()
	tt := ui.NewTester(a.MainView, 720, 560)

	if !tt.HasText("开机自启：关") {
		t.Fatalf("auto-start toggle missing or not off, texts %q", tt.Texts())
	}
	if err := tt.Click("开机自启：关"); err != nil {
		t.Fatal(err)
	}
	if !enabled || !a.autoStart.Peek() {
		t.Fatal("auto-start not enabled")
	}
	if !tt.HasText("开机自启：开") || !tt.HasText("已开启开机自启动") {
		t.Fatalf("enabled state or toast missing, texts %q", tt.Texts())
	}
	if err := tt.Click("开机自启：开"); err != nil {
		t.Fatal(err)
	}
	if enabled || a.autoStart.Peek() {
		t.Fatal("auto-start still enabled")
	}
	if !tt.HasText("开机自启：关") || !tt.HasText("已关闭开机自启动") {
		t.Fatalf("disabled state or toast missing, texts %q", tt.Texts())
	}
}

func TestMainViewAutoStartFailureKeepsState(t *testing.T) {
	fake := &fakeService{logged: true}
	a := NewApp(fake)
	a.MarkStarted()
	a.ReadAutoStart = func() bool { return false }
	a.WriteAutoStart = func(bool) error { return errors.New("denied") }
	a.Refresh()
	tt := ui.NewTester(a.MainView, 720, 560)

	if err := tt.Click("开机自启：关"); err != nil {
		t.Fatal(err)
	}
	if a.autoStart.Peek() {
		t.Fatal("auto-start shown enabled after write failure")
	}
	if !tt.HasText("开机自启：关") || !tt.HasText("设置开机自启动失败") {
		t.Fatalf("failure toast or unchanged state missing, texts %q", tt.Texts())
	}
}

func TestMainViewShowsStaleConnection(t *testing.T) {
	fake := &fakeService{logged: true, status: lyra.Status{Devices: []lyra.Device{
		{ID: "device-1", Name: "Redmi K80", Connected: true, Health: lyra.DeviceHealthStale},
	}}}
	a := NewApp(fake)
	a.MarkStarted()
	a.Refresh()
	tt := ui.NewTester(a.MainView, 720, 560)
	if !tt.HasText("连接异常") {
		t.Errorf("stale status missing, texts %q", tt.Texts())
	}
}

func TestMainViewShowsLastError(t *testing.T) {
	fake := &fakeService{logged: true, status: lyraStatusWithError("同步不可用：无法连接手机")}
	a := NewApp(fake)
	a.MarkStarted()
	a.Refresh()
	tt := ui.NewTester(a.MainView, 720, 560)
	if !tt.HasText("同步不可用：无法连接手机") {
		t.Errorf("last error missing, texts %q", tt.Texts())
	}
	if !tt.HasText("同步异常") {
		t.Errorf("status should report an error, texts %q", tt.Texts())
	}
}

func TestLoginViewImport(t *testing.T) {
	fake := &fakeService{}
	fake.imported = testCredentials()
	a := NewApp(fake)
	closed := false
	a.OnCloseLogin = func() { closed = true }
	tt := ui.NewTester(a.LoginView, 440, 640)

	if !tt.HasText("登录小米账号") || !tt.HasText("从 mi-clip 导入") {
		t.Fatalf("login view incomplete, texts %q", tt.Texts())
	}
	if err := tt.Click("从 mi-clip 导入"); err != nil {
		t.Fatal(err)
	}
	if fake.imports != 1 {
		t.Errorf("import called %d times, want 1", fake.imports)
	}
	if !closed {
		t.Error("login window did not close after import")
	}
}

func TestLoginViewImportError(t *testing.T) {
	fake := &fakeService{importErr: errors.New("没有 session.json")}
	a := NewApp(fake)
	tt := ui.NewTester(a.LoginView, 440, 640)
	if err := tt.Click("从 mi-clip 导入"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("无法从 mi-clip 导入") {
		t.Errorf("import error missing, texts %q", tt.Texts())
	}
}

func TestIncomingTextNotifiesOnlyWhenUnfocused(t *testing.T) {
	fake := &fakeService{logged: true}
	a := NewApp(fake)
	var title, body string
	a.OnNotify = func(t, b string) { title, body = t, b }
	focused := false
	a.Focused = func() bool { return focused }

	a.handleEvent(Event{Kind: EventIncomingText, Text: "手机复制的一段文字"})
	if title != "来自手机" || body != "手机复制的一段文字" {
		t.Errorf("notification = %q / %q", title, body)
	}

	title, body = "", ""
	focused = true
	a.handleEvent(Event{Kind: EventIncomingText, Text: "窗口在前台"})
	if title != "" || body != "" {
		t.Errorf("notified while focused: %q / %q", title, body)
	}

	title = ""
	focused = false
	a.handleEvent(Event{Kind: EventRefresh})
	if title != "" {
		t.Errorf("refresh notified: %q", title)
	}
}

func TestHasNewEntry(t *testing.T) {
	old := []store.Entry{testEntry(3, "三", time.Now()), testEntry(2, "二", time.Now())}
	if !hasNewEntry(old, append([]store.Entry{testEntry(4, "四", time.Now())}, old...)) {
		t.Error("inserted entry not detected as new")
	}
	if hasNewEntry(old, old[1:]) {
		t.Error("deletion reported as a new entry")
	}
	if hasNewEntry(old, old) {
		t.Error("unchanged history reported as new")
	}
	if hasNewEntry(old, nil) {
		t.Error("empty history reported as new")
	}
}

func TestMainViewAutoScrollsToNewEntry(t *testing.T) {
	now := time.Date(2026, 12, 14, 15, 30, 0, 0, time.Local)
	entries := make([]store.Entry, 30)
	for i := range entries {
		entries[i] = testEntry(int64(30-i), fmt.Sprintf("历史记录 %02d", i), now.Add(-time.Duration(i)*time.Minute))
	}
	_, fake, tt := newViewApp(t, entries...)
	tt.Scroll(ui.Point{X: 400, Y: 300}, 0, 900)
	tt.Advance(50 * time.Millisecond)
	onscreen := func(text string) bool {
		list, ok := tt.Find("剪贴板历史")
		if !ok {
			return false
		}
		r, ok := tt.Find(text)
		return ok && r.Y >= list.Y && r.Y+r.H <= list.Y+list.H
	}
	if onscreen("历史记录 00") {
		t.Fatalf("setup: first row still visible")
	}

	fake.mu.Lock()
	fake.entries = append([]store.Entry{testEntry(100, "新的剪贴板记录", now.Add(time.Minute))}, fake.entries...)
	fake.mu.Unlock()
	// Trigger Refresh inside a UI event handler, like Window.Update batches
	// controller events in the real window.
	if err := tt.Click("暂停同步"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(time.Second)

	if !onscreen("新的剪贴板记录") {
		r, ok := tt.Find("新的剪贴板记录")
		t.Fatalf("new entry not scrolled into view: ok=%v rect=%v", ok, r)
	}
}

func TestMainViewDarkRenders(t *testing.T) {
	fake := &fakeService{logged: true, entries: []store.Entry{
		testEntry(1, "深色模式下的记录", time.Now()),
	}}
	a := NewApp(fake)
	a.MarkStarted()
	a.Refresh()
	tt := ui.NewTesterWith(a.MainView, 720, 560, ui.TesterOptions{Dark: true})
	if !tt.HasText("深色模式下的记录") {
		t.Errorf("history missing in dark mode, texts %q", tt.Texts())
	}
	if u := tt.Untracked(); len(u) > 0 {
		t.Errorf("untracked reads in dark mode: %v", u)
	}
}
