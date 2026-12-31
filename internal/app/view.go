package app

import (
	"fmt"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/xtccc/miclip/internal/lyra"
	"github.com/xtccc/miclip/internal/store"
)

var (
	appRootStyle = s.Of(
		s.Width(s.Fill), s.Height(s.Fill), s.Direction(s.Vertical),
		s.Background(s.Palette.Background),
	)
	topBarStyle = s.Of(
		s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(12),
		s.Padding(12, 18),
		s.Background(s.Palette.Surface),
		s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
	)
	logoBoxStyle = s.Of(
		s.Width(30), s.Height(30), s.Radius(8),
		s.Background(s.Palette.Accent), s.Align(s.Center), s.Justify(s.Center),
	)
	logoTextStyle   = s.Of(s.FontSize(15), s.FontWeight(s.Bold), s.TextColor(s.Palette.AccentText))
	titleStyle      = s.Of(s.FontSize(19), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
	subtitleStyle   = s.Of(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
	statusPillStyle = s.Of(
		s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(6),
		s.Padding(6, 10), s.Radius(999),
		s.Background(s.Palette.Background),
		s.BorderWidth(1), s.BorderColor(s.Palette.Border),
	)
	statusTextStyle  = s.Of(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
	compactButton    = s.Of(s.Height(30), s.Padding(0, 12), s.FontSize(12))
	searchBarStyle   = s.Of(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(10), s.Padding(12, 18))
	historyAreaStyle = s.Of(s.Grow(1), s.MinHeight(0), s.Padding(10, 14))
	historyRowStyle  = s.Of(
		s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(12),
		s.Padding(12), s.Radius(10),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1), s.BorderColor(s.Palette.Border),
		s.Cursor(s.CursorPointer),
		s.Hover(s.Background(s.Palette.SurfaceHover)),
	)
	kindBadgeStyle = s.Of(
		s.Width(46), s.Height(24), s.Radius(6),
		s.Align(s.Center), s.Justify(s.Center),
		s.Background(s.Palette.SurfacePressed),
	)
	kindTextStyle     = s.Of(s.FontSize(11), s.FontWeight(s.Semibold))
	rowTitleStyle     = s.Of(s.FontSize(13), s.TextColor(s.Palette.Text), s.MaxLines(2), s.Ellipsis("…"))
	metaTextStyle     = s.Of(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
	deleteButtonStyle = s.Of(
		s.Width(26), s.Height(26), s.Padding(0), s.Radius(6),
		s.Background(s.Transparent), s.BorderWidth(0),
		s.FontSize(15), s.TextColor(s.Palette.TextMuted),
		s.Hover(s.Background(s.Palette.SurfacePressed), s.TextColor(s.Palette.Danger)),
	)
	emptyBoxStyle = s.Of(
		s.Width(s.Fill), s.Height(s.Fill),
		s.Align(s.Center), s.Justify(s.Center), s.Gap(10),
	)
	emptyMarkStyle = s.Of(
		s.Width(52), s.Height(52), s.Radius(14),
		s.Background(s.Palette.SurfacePressed),
		s.Align(s.Center), s.Justify(s.Center),
		s.FontSize(22), s.TextColor(s.Palette.TextMuted),
	)
	emptyTitleStyle = s.Of(s.FontSize(15), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
	emptyHintStyle  = s.Of(s.FontSize(12), s.TextColor(s.Palette.TextMuted), s.TextAlign(s.Center), s.MaxLines(2))
	footerBarStyle  = s.Of(
		s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(10),
		s.Padding(9, 18),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1, 0, 0, 0), s.BorderColor(s.Palette.Border),
	)
	footerTextStyle  = s.Of(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true), s.Ellipsis("…"))
	errorTextStyle   = s.Of(s.FontSize(11), s.TextColor(s.Palette.Danger), s.SingleLine(true), s.Ellipsis("…"))
	searchFieldStyle = s.Of(s.Grow(1), s.MinWidth(0))
)

// MainView makes the history window.
func (a *App) MainView() {
	a.mainCtx = ui.Current()
	var search *ui.TextInputElement
	ui.Shortcut(ui.Cmd, ui.KeyF, func() {
		if search != nil {
			search.Focus()
		}
	})
	if a.OnQuit != nil {
		ui.Shortcut(ui.Cmd, ui.KeyQ, a.OnQuit)
	}
	ui.Column().Style(appRootStyle).Children(func() {
		a.mainTopBar()
		a.mainSearchBar(&search)
		a.mainHistory()
		a.mainFooter()
	})
	a.clearDialog()
}

func (a *App) mainTopBar() {
	ui.Row().Style(topBarStyle).Children(func() {
		ui.Box().Style(logoBoxStyle).Children(func() {
			ui.Text("M").Style(logoTextStyle)
		})
		ui.Column().Style(s.Gap(1)).Children(func() {
			ui.Text("MiClip").Style(titleStyle)
			ui.Text("小米跨设备剪贴板").Style(subtitleStyle)
		})
		ui.Spacer()
		var pill ui.Element
		pill = ui.Row().Style(statusPillStyle).Tooltip("点击查看设备状态").OnClick(func() {
			a.devicesOpen.Set(!a.devicesOpen.Peek())
		}).Children(func() {
			ui.Box().Style(s.Width(8), s.Height(8), s.Radius(4), s.Background(a.statusColor))
			ui.Text(a.statusText).Style(statusTextStyle)
		})
		ui.Popover(pill, a.devicesOpen, a.devicePanel)
		ui.Button("发送文件到手机").Style(compactButton).Tooltip("选择文件并发送到已连接的手机").
			OnClick(func() {
				if a.OnSendFiles != nil {
					a.OnSendFiles()
				}
			})
		var crossNetButton ui.Element
		crossNetButton = ui.Button(a.crossSubnetLabel).Style(compactButton).Tooltip("配置并开启跨网段 mDNS 发现").
			OnClick(a.toggleCrossNetPanel)
		ui.Popover(crossNetButton, a.crossNetOpen, a.crossSubnetPanel)
		ui.Button(a.pauseLabel).Style(compactButton).Tooltip("暂停或恢复与手机的剪贴板同步").
			OnClick(a.TogglePause)
		ui.Button(a.accountLabel).Style(compactButton).Tooltip("扫码登录，或导入 mi-clip 的凭据").
			OnClick(a.openLogin)
	})
}

func (a *App) crossSubnetPanel(panel ui.Element) {
	panel.Style(
		s.Width(360), s.Padding(14), s.Gap(10),
		s.Background(s.Palette.Surface), s.Radius(12),
		s.BorderWidth(1), s.BorderColor(s.Palette.Border),
	)
	ui.Column().Style(s.Gap(10)).Children(func() {
		ui.Text("跨网段发现").Style(s.FontSize(14), s.FontWeight(s.Bold))
		ui.Text("手机与电脑不在同一网段时，通过单播 mDNS 定期探测下列网段（不会发起 Lyra 握手）。").
			Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.MaxLines(3))
		ui.Text("探测网段（IPv4 CIDR，多个用逗号或空格分隔）").
			Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
		cidrInput := ui.TextInput(a.crossNetDraft)
		cidrInput.Placeholder("例如 192.168.0.0/23, 10.0.1.0/24")
		cidrInput.OnSubmit(a.SubmitCrossSubnetCIDRs)
		cidrInput.Label("探测网段")
		cidrInput.Style(s.Width(s.Fill), s.MinWidth(0))
		ui.Text("留空时沿用缓存 IP 的 /24；单次最多探测 4096 个地址，回车可保存网段。").
			Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.MaxLines(2))
		ui.Row().Style(s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
			ui.Text(func() string { return a.crossNetNote.Get() }).
				Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.MaxLines(2), s.MinWidth(0), s.Grow(1))
			ui.Button(a.crossSubnetActionLabel).Style(compactButton).OnClick(a.ActCrossSubnet)
		})
	})
}

func (a *App) mainSearchBar(search **ui.TextInputElement) {
	ui.Row().Style(searchBarStyle).Children(func() {
		field := ui.SearchField(a.query)
		field.Placeholder("搜索文本、文件名或来源")
		field.Label("搜索剪贴板历史")
		field.Style(searchFieldStyle)
		*search = field
		ui.Button("清空全部").
			Label("清空全部历史").
			Style(compactButton).
			Disabled(func() bool { return len(a.entries.Get()) == 0 }).
			OnClick(func() { a.confirmClear.Set(true) })
	})
}

func (a *App) mainHistory() {
	empty := func() bool { return len(a.filtered()) == 0 }
	ui.Box().Style(historyAreaStyle).Children(func() {
		ui.Show(empty, a.emptyState, func() {
			a.historyList = ui.List(a.filtered, func(e store.Entry) int64 { return e.ID }, a.entryRow).
				EstimatedRowHeight(82).
				Overscan(4).
				Label("剪贴板历史")
		})
	})
}

func (a *App) filtered() []store.Entry {
	return FilterEntries(a.entries.Get(), a.query.Get())
}

// hasNewEntry reports whether entries contains an ID that was not in before.
// The history is newest first, so a new clipboard record appears at the top;
// deletions only remove IDs and never count as additions.
func hasNewEntry(before, entries []store.Entry) bool {
	if len(entries) == 0 {
		return false
	}
	if len(before) == 0 {
		return true
	}
	seen := make(map[int64]bool, len(before))
	for _, e := range before {
		seen[e.ID] = true
	}
	for _, e := range entries {
		if !seen[e.ID] {
			return true
		}
	}
	return false
}

func (a *App) emptyState() {
	ui.Column().Style(emptyBoxStyle).Children(func() {
		ui.Text("▤").Style(emptyMarkStyle)
		ui.Text(func() string {
			if strings.TrimSpace(a.query.Get()) != "" {
				return "没有匹配的记录"
			}
			return "暂无剪贴板历史"
		}).Style(emptyTitleStyle)
		ui.Text(func() string {
			if strings.TrimSpace(a.query.Get()) != "" {
				return "换一个关键词，或按 Esc 清空搜索。"
			}
			return "在本机或手机上复制内容，它会自动出现在这里。"
		}).Style(emptyHintStyle)
	})
}

func (a *App) entryRow(e store.Entry, r ui.ListRow) {
	r.Element().Label(rowLabel(e))
	ui.Box().Style(s.PaddingBottom(6)).Children(func() {
		card := ui.Row().Style(historyRowStyle).Children(func() {
			ui.Box().Style(kindBadgeStyle).Children(func() {
				ui.Text(kindLabel(e.Kind)).Style(kindTextStyle, s.TextColor(kindColor(e.Kind)))
			})
			ui.Column().Style(s.Grow(1), s.Gap(4), s.MinWidth(0)).Children(func() {
				ui.Text(EntryPreview(e)).Style(rowTitleStyle)
				ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
					ui.Text(func() string { return RelativeTime(e.Created, a.now.Get()) }).Style(metaTextStyle)
					ui.Text("·").Style(metaTextStyle)
					ui.Text(sourceLabel(e.Source)).Style(metaTextStyle)
				})
			})
			ui.Button("×").
				Label(deleteLabel(e)).
				Tooltip("删除这条记录").
				Style(deleteButtonStyle).
				OnClick(func() { a.deleteEntry(e) })
		})
		card.OnClick(func() { a.copyEntry(e) })
	})
}

func (a *App) mainFooter() {
	ui.Row().Style(footerBarStyle).Children(func() {
		ui.Text(a.countText).Style(footerTextStyle)
		if v := strings.TrimPrefix(a.version, "v"); v != "" {
			ui.Text("·").Style(footerTextStyle)
			ui.Text("v" + v).Style(footerTextStyle).Tooltip("MiClip 版本")
		}
		ui.Button(a.autoStartLabel).Style(compactButton).Tooltip("登录系统后自动启动 MiClip").
			OnClick(a.ToggleAutoStart)
		ui.Spacer()
		ui.Show(func() bool { return a.lastError.Get() != "" }, func() {
			ui.Text(a.lastError).Style(errorTextStyle).Tooltip(a.lastError)
		}, func() {
			ui.Text("点击记录即可复制 · " + ui.ShortcutText(ui.Cmd, ui.KeyF) + " 搜索").Style(footerTextStyle)
		})
	})
}

func (a *App) clearDialog() {
	ui.AlertDialog(a.confirmClear,
		"清空全部历史？",
		"本机保存的剪贴板记录会被删除，无法恢复。手机上的剪贴板不受影响。",
		ui.AlertButton{Label: "取消"},
		ui.AlertButton{Label: "删除全部", Destructive: true, OnClick: a.clearAll},
	)
}

func (a *App) copyEntry(e store.Entry) {
	a.runAction(func() error { return a.ctrl.Copy(e.ID) }, "复制失败", "已复制")
}

func (a *App) deleteEntry(e store.Entry) {
	a.runAction(func() error { return a.ctrl.Delete(e.ID) }, "删除失败", "已删除")
}

func (a *App) clearAll() {
	a.runAction(func() error { return a.ctrl.Clear() }, "清空失败", "已清空历史")
}

func (a *App) openLogin() {
	if a.OnOpenLogin != nil {
		a.OnOpenLogin()
		return
	}
	a.BeginLogin()
}

func (a *App) accountLabel() string {
	if a.loggedIn.Get() {
		return "账号"
	}
	return "登录"
}

func (a *App) pauseLabel() string {
	if a.paused.Get() {
		return "继续同步"
	}
	return "暂停同步"
}

func (a *App) statusText() string {
	switch {
	case a.starting.Get():
		return "正在启动…"
	case a.paused.Get():
		return "已暂停同步"
	case !a.loggedIn.Get():
		return "未登录"
	case a.online.Get() > 0 && a.stale.Get() > 0:
		return "连接异常"
	case a.online.Get() > 0:
		return fmt.Sprintf("已连接 %d 台", a.online.Get())
	case a.lastError.Get() != "":
		return "同步异常"
	default:
		return "未连接"
	}
}

func (a *App) statusColor() s.Color {
	switch {
	case a.starting.Get():
		return s.Palette.TextMuted
	case a.paused.Get():
		return s.Palette.Warning
	case !a.loggedIn.Get():
		return s.Palette.TextMuted
	case a.online.Get() > 0 && a.stale.Get() > 0:
		return s.Palette.Warning
	case a.online.Get() > 0:
		return s.Palette.Success
	case a.lastError.Get() != "":
		return s.Palette.Danger
	default:
		return s.Palette.TextMuted
	}
}

func (a *App) statusTooltip() string {
	if names := a.deviceNames.Get(); names != "" {
		if a.stale.Get() > 0 {
			return "设备连接异常，正在等待保活响应：" + names
		}
		return "已连接：" + names
	}
	if a.paused.Get() {
		return "同步已暂停"
	}
	if !a.loggedIn.Get() {
		return "登录后即可与手机同步"
	}
	return "在同一局域网内自动连接手机"
}

// devicePanel is the popover shown when the status pill is clicked.
func (a *App) devicePanel(panel ui.Element) {
	panel.Style(
		s.Width(310), s.Padding(14), s.Gap(10),
		s.Background(s.Palette.Surface), s.Radius(12),
		s.BorderWidth(1), s.BorderColor(s.Palette.Border),
	)
	ui.Column().Style(s.Gap(10)).Children(func() {
		ui.Row().Style(s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
			ui.Text("设备").Style(s.FontSize(14), s.FontWeight(s.Bold))
			ui.Text("局域网自动发现").Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
		})
		ui.Show(func() bool { return len(a.devices.Get()) == 0 }, func() {
			ui.Text("暂未发现设备，确认手机与电脑在同一局域网并打开小米互联。").
				Style(s.FontSize(12), s.TextColor(s.Palette.TextMuted))
		}, func() {
			ui.For(a.devices, func(d lyra.Device) string { return d.ID }, a.deviceRow)
		})
	})
}

func (a *App) deviceRow(d lyra.Device) {
	color := s.Palette.TextMuted
	label := "离线"
	switch {
	case d.Connected && d.Health == lyra.DeviceHealthStale:
		color = s.Palette.Warning
		label = "连接异常"
	case d.Connected:
		color = s.Palette.Success
		label = "已连接"
	case d.Online:
		color = s.Palette.Warning
		label = "在线"
	}
	name := d.Name
	if name == "" {
		name = d.ID
	}
	sub := d.Model
	if d.Address != "" {
		if sub != "" {
			sub += " · "
		}
		sub += d.Address
	}
	ui.Row().Style(s.Align(s.Center), s.Gap(10), s.Padding(6, 0)).Children(func() {
		ui.Box().Style(s.Width(8), s.Height(8), s.Radius(4), s.Background(color))
		ui.Column().Style(s.Grow(1), s.Gap(2)).Children(func() {
			ui.Text(name).Style(s.FontSize(13), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
			if sub != "" {
				ui.Text(sub).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
			}
		})
		ui.Text(label).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(color))
	})
}

func (a *App) countText() string {
	total := len(a.entries.Get())
	query := strings.TrimSpace(a.query.Get())
	if query != "" {
		return fmt.Sprintf("显示 %d / 共 %d 条", len(FilterEntries(a.entries.Get(), query)), total)
	}
	if total == 1 {
		return "共 1 条记录"
	}
	return fmt.Sprintf("共 %d 条记录", total)
}
