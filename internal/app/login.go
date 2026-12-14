package app

import (
	"context"
	"errors"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/xtccc/miclip/internal/lyra"
)

var (
	loginPageStyle = s.Of(
		s.Width(s.Fill), s.Height(s.Fill), s.Direction(s.Vertical), s.Gap(14),
		s.Padding(22), s.Background(s.Palette.Background),
	)
	loginTitleStyle = s.Of(s.FontSize(20), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
	loginIntroStyle = s.Of(s.FontSize(12), s.TextColor(s.Palette.TextMuted), s.MaxLines(2))
	loginQRBoxStyle = s.Of(
		s.Width(260), s.Height(260),
		s.AlignSelf(s.Center), s.Align(s.Center), s.Justify(s.Center),
		s.Padding(10),
		s.Background(s.Hex("#ffffff")), s.Radius(14),
		s.BorderWidth(1), s.BorderColor(s.Palette.Border),
	)
	loginQRInnerStyle  = s.Of(s.Width(s.Fill), s.Height(s.Fill), s.Align(s.Center), s.Justify(s.Center), s.Gap(10))
	loginStatusStyle   = s.Of(s.FontSize(12), s.TextColor(s.Palette.TextMuted), s.TextAlign(s.Center), s.MaxLines(2))
	loginErrorStyle    = s.Of(s.FontSize(11), s.TextColor(s.Palette.Danger), s.MaxLines(3))
	loginURLLabelStyle = s.Of(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
	loginURLStyle      = s.Of(
		s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted),
		s.MaxLines(5),
	)
	loginHintStyle = s.Of(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.MaxLines(2))
)

// LoginView makes the QR login window.
func (a *App) LoginView() {
	if a.OnQuit != nil {
		ui.Shortcut(ui.Cmd, ui.KeyQ, a.OnQuit)
	}
	ui.Shortcut(0, ui.KeyEscape, a.cancelLoginAndClose)
	ui.Column().Style(loginPageStyle).Children(func() {
		ui.Column().Style(s.Gap(4)).Children(func() {
			ui.Text("登录小米账号").Style(loginTitleStyle)
			ui.Text("用手机扫描二维码并确认，之后本机与手机就能互传剪贴板。").Style(loginIntroStyle)
		})
		ui.Box().Style(loginQRBoxStyle).Children(func() {
			ui.Show(a.loginHasQR, func() {
				ui.Image(a.qrBitmap).Fit(ui.Contain).Style(s.Width(236), s.Height(236))
			}, func() {
				ui.Column().Style(loginQRInnerStyle).Children(func() {
					ui.Show(a.loginBusy, func() {
						ui.Column().Style(s.Gap(10), s.Align(s.Center)).Children(func() {
							ui.Spinner()
							ui.Text("正在获取二维码…").Style(loginStatusStyle)
						})
					}, func() {
						ui.Text("二维码不可用").Style(loginStatusStyle)
					})
				})
			})
		})
		ui.Text(a.loginStatus).Style(loginStatusStyle)
		ui.Show(func() bool { return a.loginURL.Get() != "" }, func() {
			ui.Column().Style(s.Gap(3)).Children(func() {
				ui.Text("或在浏览器中打开这个链接").Style(loginURLLabelStyle)
				ui.Text(a.loginURL).Selectable().Style(loginURLStyle)
			})
		})
		ui.Show(func() bool { return a.loginError.Get() != "" }, func() {
			ui.Text(a.loginError).Style(loginErrorStyle)
		})
		ui.Spacer()
		ui.PrimaryButton("从 mi-clip 导入").Style(s.Width(s.Fill)).OnClick(a.ImportRust)
		ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
			ui.Button("重新获取二维码").OnClick(a.BeginLogin)
			ui.Spacer()
			ui.Button("取消").OnClick(a.cancelLoginAndClose)
		})
		ui.Text("导入会读取 mi-clip 已保存的登录：" + prettyPath(DefaultRustDir())).Style(loginHintStyle)
	})
}

// BeginLogin starts a fresh QR flow. A previous attempt is canceled.
func (a *App) BeginLogin() {
	if a.ctrl == nil {
		return
	}
	a.loginGen++
	gen := a.loginGen
	if a.loginCancel != nil {
		a.loginCancel()
	}
	base := a.baseCtx
	if base == nil {
		base = context.Background()
	}
	ctx, cancel := context.WithCancel(base)
	a.loginCancel = cancel
	a.loginBusy.Set(true)
	a.loginURL.Set("")
	a.loginHasQR.Set(false)
	a.qrBitmap = nil
	a.loginError.Set("")
	a.loginStatus.Set("正在获取登录二维码…")

	run := func() {
		creds, err := a.ctrl.Login(ctx, func(loginURL string, png []byte) {
			a.dispatch(func() {
				if gen != a.loginGen {
					return
				}
				a.showQR(loginURL, png)
			})
		})
		a.dispatch(func() {
			if gen != a.loginGen {
				return
			}
			a.finishLogin(creds, err)
		})
	}
	if a.post != nil {
		go run()
		return
	}
	run()
}

func (a *App) showQR(loginURL string, pngBytes []byte) {
	a.loginURL.Set(loginURL)
	a.loginBusy.Set(false)
	a.loginStatus.Set("等待扫码…")
	if len(pngBytes) == 0 {
		if loginURL == "" {
			a.loginError.Set("登录服务没有返回二维码")
		} else {
			a.loginError.Set("没有二维码图片，请用下方的链接登录")
		}
		return
	}
	bitmap, err := ui.DecodeBitmap(pngBytes)
	if err != nil {
		a.loginError.Set("二维码图片无效：" + err.Error())
		return
	}
	a.qrBitmap = bitmap
	a.loginHasQR.Set(true)
}

func (a *App) finishLogin(creds *lyra.Credentials, err error) {
	a.loginBusy.Set(false)
	if a.loginCancel != nil {
		a.loginCancel()
		a.loginCancel = nil
	}
	if creds == nil {
		switch {
		case err == nil:
			a.loginStatus.Set("登录未完成")
			a.loginError.Set("登录服务没有返回凭据")
		case errors.Is(err, context.Canceled):
			a.loginStatus.Set("已取消")
		default:
			a.loginStatus.Set("登录未完成")
			a.loginError.Set(err.Error())
		}
		return
	}
	a.loginStatus.Set("登录成功")
	a.loginError.Set("")
	if err != nil {
		a.lastError.Set(err.Error())
	}
	a.Refresh()
	if a.mainCtx != nil {
		a.mainCtx.Toast("已登录")
	}
	if a.OnCloseLogin != nil {
		a.OnCloseLogin()
	}
}

// CancelLogin drops the pending flow. Closing the window calls it too.
func (a *App) CancelLogin() {
	a.loginGen++
	if a.loginCancel != nil {
		a.loginCancel()
		a.loginCancel = nil
	}
	a.loginBusy.Set(false)
	a.loginURL.Set("")
	a.loginHasQR.Set(false)
	a.qrBitmap = nil
	a.loginError.Set("")
	a.loginStatus.Set("登录已取消")
}

// ImportRust reads the mi-clip credentials and closes the login window on
// success. It runs the file work on its own goroutine when a window is
// bound.
func (a *App) ImportRust() {
	if a.ctrl == nil {
		return
	}
	a.loginGen++
	gen := a.loginGen
	if a.loginCancel != nil {
		a.loginCancel()
		a.loginCancel = nil
	}
	a.loginBusy.Set(false)
	a.loginHasQR.Set(false)
	a.loginURL.Set("")
	a.qrBitmap = nil
	a.loginStatus.Set("正在从 mi-clip 导入…")
	a.loginError.Set("")
	run := func() {
		creds, err := a.ctrl.ImportRust()
		a.dispatch(func() {
			if gen != a.loginGen {
				return
			}
			a.finishImport(creds, err)
		})
	}
	if a.post != nil {
		go run()
		return
	}
	run()
}

func (a *App) finishImport(creds *lyra.Credentials, err error) {
	if creds == nil {
		if err == nil {
			err = errors.New("没有找到可用的凭据")
		}
		a.loginStatus.Set("导入失败")
		a.loginError.Set("无法从 mi-clip 导入：" + err.Error())
		return
	}
	a.loginBusy.Set(false)
	a.loginStatus.Set("导入成功")
	a.loginError.Set("")
	if err != nil {
		a.lastError.Set(err.Error())
	}
	a.Refresh()
	if a.mainCtx != nil {
		a.mainCtx.Toast("已从 mi-clip 导入凭据")
	}
	if a.OnCloseLogin != nil {
		a.OnCloseLogin()
	}
}

func (a *App) cancelLoginAndClose() {
	a.CancelLogin()
	if a.OnCloseLogin != nil {
		a.OnCloseLogin()
	}
}
