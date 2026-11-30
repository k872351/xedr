//go:build windows

package main

import (
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")
	gdi32    = windows.NewLazySystemDLL("gdi32.dll")
	msimg32  = windows.NewLazySystemDLL("msimg32.dll")

	procRegisterClassExW    = user32.NewProc("RegisterClassExW")
	procCreateWindowExW     = user32.NewProc("CreateWindowExW")
	procDefWindowProcW      = user32.NewProc("DefWindowProcW")
	procGetMessageW         = user32.NewProc("GetMessageW")
	procTranslateMessage    = user32.NewProc("TranslateMessage")
	procDispatchMessageW    = user32.NewProc("DispatchMessageW")
	procShowWindow          = user32.NewProc("ShowWindow")
	procUpdateWindow        = user32.NewProc("UpdateWindow")
	procPostQuitMessage     = user32.NewProc("PostQuitMessage")
	procPostMessageW        = user32.NewProc("PostMessageW")
	procLoadCursorW         = user32.NewProc("LoadCursorW")
	procSetCursor           = user32.NewProc("SetCursor")
	procDestroyWindow       = user32.NewProc("DestroyWindow")
	procSetWindowPos        = user32.NewProc("SetWindowPos")
	procGetModuleHandleW    = kernel32.NewProc("GetModuleHandleW")
	procGetSystemMetrics    = user32.NewProc("GetSystemMetrics")
	procAdjustWindowRect    = user32.NewProc("AdjustWindowRect")
	procGetClientRect       = user32.NewProc("GetClientRect")
	procBeginPaint          = user32.NewProc("BeginPaint")
	procEndPaint            = user32.NewProc("EndPaint")
	procInvalidateRect      = user32.NewProc("InvalidateRect")
	procFillRect            = user32.NewProc("FillRect")
	procDrawTextW           = user32.NewProc("DrawTextW")
	procSetCapture          = user32.NewProc("SetCapture")
	procReleaseCapture      = user32.NewProc("ReleaseCapture")
	procSetTimer            = user32.NewProc("SetTimer")
	procKillTimer           = user32.NewProc("KillTimer")
	procTrackMouseEvent     = user32.NewProc("TrackMouseEvent")
	procGetKeyState         = user32.NewProc("GetKeyState")
	procGetDC               = user32.NewProc("GetDC")
	procReleaseDC           = user32.NewProc("ReleaseDC")
	procSetProcessDPIAware  = user32.NewProc("SetProcessDPIAware")
	procOpenClipboard       = user32.NewProc("OpenClipboard")
	procCloseClipboard      = user32.NewProc("CloseClipboard")
	procEmptyClipboard      = user32.NewProc("EmptyClipboard")
	procSetClipboardData    = user32.NewProc("SetClipboardData")
	procGetClipboardData    = user32.NewProc("GetClipboardData")
	procIsClipboardFormat   = user32.NewProc("IsClipboardFormatAvailable")
	procCreateFontW         = gdi32.NewProc("CreateFontW")
	procCreateSolidBrush    = gdi32.NewProc("CreateSolidBrush")
	procSelectObject        = gdi32.NewProc("SelectObject")
	procDeleteObject        = gdi32.NewProc("DeleteObject")
	procSetTextColor        = gdi32.NewProc("SetTextColor")
	procSetBkMode           = gdi32.NewProc("SetBkMode")
	procGetTextExtent       = gdi32.NewProc("GetTextExtentPoint32W")
	procCreateCompatibleDC  = gdi32.NewProc("CreateCompatibleDC")
	procCreateCompatibleBmp = gdi32.NewProc("CreateCompatibleBitmap")
	procDeleteDC            = gdi32.NewProc("DeleteDC")
	procBitBlt              = gdi32.NewProc("BitBlt")
	procCreateDIBSection    = gdi32.NewProc("CreateDIBSection")
	procSaveDC              = gdi32.NewProc("SaveDC")
	procRestoreDC           = gdi32.NewProc("RestoreDC")
	procIntersectClipRect   = gdi32.NewProc("IntersectClipRect")
	procAlphaBlend          = msimg32.NewProc("AlphaBlend")
	procGlobalAlloc         = kernel32.NewProc("GlobalAlloc")
	procGlobalLock          = kernel32.NewProc("GlobalLock")
	procGlobalUnlock        = kernel32.NewProc("GlobalUnlock")
	procGlobalFree          = kernel32.NewProc("GlobalFree")
)

const (
	wsVisible     = 0x10000000
	wsCaption     = 0x00C00000
	wsSysMenu     = 0x00080000
	wsMinimizeBox = 0x00020000

	swShow   = 5
	idcArrow = 32512
	idcHand  = 32649
	idcIBeam = 32513

	wmDestroy     = 0x0002
	wmPaint       = 0x000F
	wmEraseBkgnd  = 0x0014
	wmKeyDown     = 0x0100
	wmChar        = 0x0102
	wmSetCursor   = 0x0020
	wmMouseMove   = 0x0200
	wmLButtonDown = 0x0201
	wmLButtonUp   = 0x0202
	wmTimer       = 0x0113
	wmMouseLeave  = 0x02A3
	wmPoke        = 0x0400 + 20

	smCXScreen = 0
	smCYScreen = 1
	srcCopy    = 0x00CC0020

	dtCenter   = 0x0001
	dtVCenter  = 0x0004
	dtSingle   = 0x0020
	dtNoClip   = 0x0100
	dtNoPrefix = 0x0800
	dtLeft     = 0x0000
	dtWordBreak = 0x0010
	dtEditCtrl  = 0x2000

	productVersion = "0.13.10"
	designW        = 440
	designH        = 460
	maxLogLines    = 6
)

type rgba struct{ r, g, b, a byte }

type box struct{ L, T, R, B int32 }

func (b box) contains(x, y int32) bool { return x >= b.L && x < b.R && y >= b.T && y < b.B }
func (b box) w() int                    { return int(b.R - b.L) }
func (b box) h() int                    { return int(b.B - b.T) }
func (b box) rect() rect                { return rect{b.L, b.T, b.R, b.B} }

type layout struct {
	icon, name, badge, hint, pathLabel, pathBox, check, agree, proto, button, title, bar, pct, logBox, tip, dest box
}

type wndClassEx struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   windows.Handle
	Icon       windows.Handle
	Cursor     windows.Handle
	Background windows.Handle
	MenuName   *uint16
	ClassName  *uint16
	IconSm     windows.Handle
}

type point struct{ X, Y int32 }
type rect struct{ Left, Top, Right, Bottom int32 }
type sizeL struct{ CX, CY int32 }
type msg struct {
	Hwnd    windows.Handle
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
}
type paintStruct struct {
	HDC         windows.Handle
	Erase       int32
	RcPaint     rect
	Restore     int32
	IncUpdate   int32
	RgbReserved [32]byte
}
type bitmapInfoHeader struct {
	Size          uint32
	Width         int32
	Height        int32
	Planes        uint16
	BitCount      uint16
	Compression   uint32
	SizeImage     uint32
	XPelsPerMeter int32
	YPelsPerMeter int32
	ClrUsed       uint32
	ClrImportant  uint32
}
type trackMouse struct {
	Size  uint32
	Flags uint32
	Hwnd  windows.Handle
	Time  uint32
}

type uiState struct {
	mu sync.Mutex

	root, serverURL string
	hwnd            windows.Handle
	cw, ch          int32

	fontTitle, fontUI, fontSmall, fontBtn, fontIcon uintptr
	brushBg, brushSel, brushCaret                   windows.Handle
	curArrow, curHand, curIBeam                     uintptr

	agreed    bool
	path      string
	caret     int
	sel       int
	scroll    int32
	pathFocus bool
	caretOn   bool
	pathDrag  bool
	tracking  bool
	pressBtn  bool
	hoverBtn  bool
	hoverAgree bool
	hoverProto bool

	phase      int // 0 ready, 1 installing, 2 done
	installOK  bool
	pct        int
	status     string
	errDetail  string
	logLines   []string
	busy       int32
	ly         layout
}

var (
	gUI       *uiState
	wndProcCB uintptr
)

func runInstallerUI(root, serverURL string) int {
	runtime.LockOSThread()
	procSetProcessDPIAware.Call()
	gUI = &uiState{
		root:      root,
		serverURL: serverURL,
		path:      filepath.Join(os.Getenv("ProgramData"), "ForensicAgent"),
		status:    "准备安装",
		logLines:  nil,
	}
	gUI.caret = len([]rune(gUI.path))
	gUI.sel = gUI.caret

	hInst, _, _ := procGetModuleHandleW.Call(0)
	className, _ := windows.UTF16PtrFromString("ForensicAgentSetupCard")
	gUI.curArrow, _, _ = procLoadCursorW.Call(0, idcArrow)
	gUI.curHand, _, _ = procLoadCursorW.Call(0, idcHand)
	gUI.curIBeam, _, _ = procLoadCursorW.Call(0, idcIBeam)
	br, _, _ := procCreateSolidBrush.Call(uintptr(cref(255, 255, 255)))
	gUI.brushBg = windows.Handle(br)
	sbr, _, _ := procCreateSolidBrush.Call(uintptr(cref(217, 245, 230)))
	gUI.brushSel = windows.Handle(sbr)
	cbr, _, _ := procCreateSolidBrush.Call(uintptr(cref(7, 193, 96)))
	gUI.brushCaret = windows.Handle(cbr)
	gUI.fontTitle = createUIFont(-22, 600)
	gUI.fontUI = createUIFont(-14, 400)
	gUI.fontSmall = createUIFont(-12, 400)
	gUI.fontBtn = createUIFont(-16, 500)
	gUI.fontIcon = createUIFont(-26, 600)

	wndProcCB = windows.NewCallback(mainWndProc)
	wc := wndClassEx{
		Size:       uint32(unsafe.Sizeof(wndClassEx{})),
		Style:      0x0003,
		WndProc:    wndProcCB,
		Instance:   windows.Handle(hInst),
		Cursor:     windows.Handle(gUI.curArrow),
		Background: gUI.brushBg,
		ClassName:  className,
	}
	if atom, _, err := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); atom == 0 {
		msgBox("注册窗口失败: "+err.Error(), "ForensicAgent 安装", true)
		return 1
	}

	style := uintptr(wsCaption | wsSysMenu | wsMinimizeBox)
	outer := rect{Right: designW, Bottom: designH}
	procAdjustWindowRect.Call(uintptr(unsafe.Pointer(&outer)), style, 0)
	ww, wh := outer.Right-outer.Left, outer.Bottom-outer.Top
	title, _ := windows.UTF16PtrFromString("ForensicAgent 安装")
	hwnd, _, err2 := procCreateWindowExW.Call(
		0, uintptr(unsafe.Pointer(className)), uintptr(unsafe.Pointer(title)), style|wsVisible,
		uintptr(centerX(ww)), uintptr(centerY(wh)), uintptr(ww), uintptr(wh),
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		msgBox("创建窗口失败: "+err2.Error(), "ForensicAgent 安装", true)
		return 1
	}
	gUI.hwnd = windows.Handle(hwnd)
	procSetWindowPos.Call(hwnd, 0, uintptr(centerX(ww)), uintptr(centerY(wh)), uintptr(ww), uintptr(wh), 0x0040)
	refreshClient()
	procShowWindow.Call(hwnd, swShow)
	procUpdateWindow.Call(hwnd)

	var m msg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
	gUI.mu.Lock()
	ok := gUI.installOK
	gUI.mu.Unlock()
	if ok {
		return 0
	}
	return 1
}

func refreshClient() {
	if gUI == nil || gUI.hwnd == 0 {
		return
	}
	var rc rect
	procGetClientRect.Call(uintptr(gUI.hwnd), uintptr(unsafe.Pointer(&rc)))
	gUI.cw, gUI.ch = rc.Right, rc.Bottom
}

func cref(r, g, b int) uint32 { return uint32(r) | uint32(g)<<8 | uint32(b)<<16 }

func centerX(w int32) int32 {
	r, _, _ := procGetSystemMetrics.Call(smCXScreen)
	return (int32(r) - w) / 2
}
func centerY(h int32) int32 {
	r, _, _ := procGetSystemMetrics.Call(smCYScreen)
	return (int32(r) - h) / 2
}

func createUIFont(height, weight int32) uintptr {
	face, _ := windows.UTF16PtrFromString("Microsoft YaHei UI")
	r, _, _ := procCreateFontW.Call(
		uintptr(height), 0, 0, 0, uintptr(weight), 0, 0, 0,
		1, 0, 0, 5, 0, uintptr(unsafe.Pointer(face)),
	)
	return r
}

func calcLayout(hdc uintptr) layout {
	u := gUI
	cw := u.cw
	if cw < 100 {
		cw = designW
	}
	var ly layout
	pad := int32(36)
	colL, colR := pad, cw-pad

	isz := int32(64)
	top := int32(28)
	ly.icon = box{(cw - isz) / 2, top, (cw-isz)/2 + isz, top + isz}

	nw := textWidth(hdc, u.fontTitle, "ForensicAgent")
	vw := textWidth(hdc, u.fontSmall, productVersion)
	badgeW, badgeH := vw+16, int32(20)
	gap := int32(10)
	total := nw + gap + badgeW
	left := (cw - total) / 2
	titleTop := ly.icon.B + 14
	titleH := int32(30)
	ly.name = box{left, titleTop, left + nw, titleTop + titleH}
	by := titleTop + (titleH-badgeH)/2
	ly.badge = box{ly.name.R + gap, by, ly.name.R + gap + badgeW, by + badgeH}

	ly.hint = box{colL, ly.name.B + 2, colR, ly.name.B + 22}
	ly.pathLabel = box{colL, ly.hint.B + 16, colR, ly.hint.B + 36}
	ly.pathBox = box{colL, ly.pathLabel.B + 4, colR, ly.pathLabel.B + 40}

	aw := textWidth(hdc, u.fontUI, "我已阅读并同意")
	pw := textWidth(hdc, u.fontUI, "服务协议")
	chk := int32(16)
	rowH := int32(22)
	rowTop := ly.pathBox.B + 14
	group := chk + 8 + aw + 12 + pw
	gx := (cw - group) / 2
	ly.check = box{gx, rowTop + (rowH-chk)/2, gx + chk, rowTop + (rowH-chk)/2 + chk}
	ly.agree = box{ly.check.R + 8, rowTop, ly.check.R + 8 + aw, rowTop + rowH}
	ly.proto = box{ly.agree.R + 12, rowTop, ly.agree.R + 12 + pw, rowTop + rowH}

	btnH := int32(44)
	phase, _, _, _, _, _ := snap()
	if phase == 0 {
		ly.button = box{colL, ly.agree.B + 20, colR, ly.agree.B + 20 + btnH}
	} else {
		btnBottom := u.ch - 28
		if btnBottom < 360 {
			btnBottom = 360
		}
		ly.button = box{colL, btnBottom - btnH, colR, btnBottom}
	}

	// progress / result page
	ly.title = box{colL, 36, colR, 70}
	ly.bar = box{colL, 118, colR, 126}
	ly.pct = box{colL, 132, colR, 154}
	ly.logBox = box{colL, 168, colR, ly.button.T - 48}
	ly.tip = box{colL, 168, colR, ly.button.T - 48}
	ly.dest = box{colL, ly.button.T - 40, colR, ly.button.T - 16}
	return ly
}

func textWidth(hdc uintptr, font uintptr, s string) int32 {
	if s == "" || font == 0 {
		return 0
	}
	procSelectObject.Call(hdc, font)
	p, err := windows.UTF16FromString(s)
	if err != nil || len(p) < 2 {
		return 0
	}
	var sz sizeL
	procGetTextExtent.Call(hdc, uintptr(unsafe.Pointer(&p[0])), uintptr(len(p)-1), uintptr(unsafe.Pointer(&sz)))
	return sz.CX
}

func drawText(hdc uintptr, font uintptr, color uint32, s string, rc rect, flags uint32) {
	if s == "" || font == 0 {
		return
	}
	procSelectObject.Call(hdc, font)
	procSetTextColor.Call(hdc, uintptr(color))
	procSetBkMode.Call(hdc, 1)
	p, _ := windows.UTF16PtrFromString(s)
	procDrawTextW.Call(hdc, uintptr(unsafe.Pointer(p)), ^uintptr(0), uintptr(unsafe.Pointer(&rc)), uintptr(flags))
}

func mainWndProc(hwnd windows.Handle, message uint32, wParam, lParam uintptr) uintptr {
	switch message {
	case wmEraseBkgnd:
		return 1
	case wmPaint:
		paintCard(hwnd)
		return 0
	case wmSetCursor:
		if lParam&0xFFFF == 1 && gUI != nil {
			var pt point
			procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
			procScreenToClient.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&pt)))
			if cur := cursorFor(pt.X, pt.Y); cur != 0 {
				procSetCursor.Call(cur)
				return 1
			}
		}
	case wmMouseMove:
		mx, my := mouseXY(lParam)
		onMouseMove(hwnd, mx, my)
		return 0
	case wmMouseLeave:
		if gUI != nil {
			gUI.tracking = false
			gUI.hoverBtn, gUI.hoverAgree, gUI.hoverProto = false, false, false
			invalidate()
		}
		return 0
	case wmLButtonDown:
		dx, dy := mouseXY(lParam)
		onMouseDown(hwnd, dx, dy)
		return 0
	case wmLButtonUp:
		ux, uy := mouseXY(lParam)
		onMouseUp(hwnd, ux, uy)
		return 0
	case wmKeyDown:
		if gUI != nil && gUI.pathFocus && gUI.phase == 0 {
			onPathKey(wParam)
			return 0
		}
		if gUI != nil && wParam == 13 {
			activate(hwnd)
			return 0
		}
		if gUI != nil && gUI.phase == 0 && wParam == 32 && !gUI.pathFocus {
			gUI.agreed = !gUI.agreed
			invalidate()
			return 0
		}
	case wmChar:
		if gUI != nil && gUI.pathFocus && gUI.phase == 0 {
			onPathChar(rune(wParam))
			return 0
		}
	case wmTimer:
		if gUI != nil && gUI.pathFocus {
			gUI.caretOn = !gUI.caretOn
			invalidate()
		}
		return 0
	case wmPoke:
		onPoke()
		return 0
	case wmDestroy:
		procKillTimer.Call(uintptr(hwnd), 1)
		procPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(uintptr(hwnd), uintptr(message), wParam, lParam)
	return r
}

var (
	procGetCursorPos   = user32.NewProc("GetCursorPos")
	procScreenToClient = user32.NewProc("ScreenToClient")
)

func mouseXY(lp uintptr) (int32, int32) {
	return int32(int16(lp & 0xFFFF)), int32(int16((lp >> 16) & 0xFFFF))
}

func invalidate() {
	if gUI == nil || gUI.hwnd == 0 {
		return
	}
	procInvalidateRect.Call(uintptr(gUI.hwnd), 0, 0)
}

func poke() {
	if gUI == nil || gUI.hwnd == 0 {
		return
	}
	procPostMessageW.Call(uintptr(gUI.hwnd), wmPoke, 0, 0)
}

func onPoke() { invalidate() }

func snap() (phase, pct int, status, errDetail string, ok bool, logs []string) {
	gUI.mu.Lock()
	defer gUI.mu.Unlock()
	logs = append([]string(nil), gUI.logLines...)
	return gUI.phase, gUI.pct, gUI.status, gUI.errDetail, gUI.installOK, logs
}

func buttonLive(phase int) bool {
	if phase == 1 {
		return false
	}
	if phase == 2 {
		return true
	}
	return gUI.agreed
}

func cursorFor(x, y int32) uintptr {
	ly := gUI.ly
	phase, _, _, _, _, _ := snap()
	if ly.button.contains(x, y) && buttonLive(phase) {
		return gUI.curHand
	}
	if phase == 0 {
		if ly.check.contains(x, y) || ly.agree.contains(x, y) || ly.proto.contains(x, y) {
			return gUI.curHand
		}
		if ly.pathBox.contains(x, y) {
			return gUI.curIBeam
		}
	}
	return 0
}

func onMouseMove(hwnd windows.Handle, x, y int32) {
	if gUI == nil {
		return
	}
	if !gUI.tracking {
		t := trackMouse{Size: uint32(unsafe.Sizeof(trackMouse{})), Flags: 2, Hwnd: hwnd}
		procTrackMouseEvent.Call(uintptr(unsafe.Pointer(&t)))
		gUI.tracking = true
	}
	hdc, _, _ := procGetDC.Call(uintptr(hwnd))
	refreshClient()
	gUI.ly = calcLayout(hdc)
	if gUI.pathDrag && gUI.phase == 0 {
		placeCaret(hdc, x, gUI.ly.pathBox)
	}
	procReleaseDC.Call(uintptr(hwnd), hdc)
	ly := gUI.ly
	phase, _, _, _, _, _ := snap()
	hb := ly.button.contains(x, y) && buttonLive(phase)
	ha := phase == 0 && (ly.check.contains(x, y) || ly.agree.contains(x, y))
	hp := phase == 0 && ly.proto.contains(x, y)
	if hb != gUI.hoverBtn || ha != gUI.hoverAgree || hp != gUI.hoverProto || gUI.pathDrag {
		gUI.hoverBtn, gUI.hoverAgree, gUI.hoverProto = hb, ha, hp
		invalidate()
	}
}

func onMouseDown(hwnd windows.Handle, x, y int32) {
	if gUI == nil {
		return
	}
	ly := gUI.ly
	phase, _, _, _, _, _ := snap()
	switch {
	case ly.button.contains(x, y) && buttonLive(phase):
		gUI.pressBtn = true
		procSetCapture.Call(uintptr(hwnd))
		invalidate()
	case phase == 0 && ly.pathBox.contains(x, y):
		focusPath(true)
		hdc, _, _ := procGetDC.Call(uintptr(hwnd))
		anchor := gUI.sel
		placeCaret(hdc, x, ly.pathBox)
		procReleaseDC.Call(uintptr(hwnd), hdc)
		if keyDown(0x10) {
			gUI.sel = anchor
		} else {
			gUI.sel = gUI.caret
		}
		gUI.pathDrag = true
		gUI.caretOn = true
		procSetCapture.Call(uintptr(hwnd))
		invalidate()
	default:
		if gUI.pathFocus {
			focusPath(false)
			invalidate()
		}
	}
}

func onMouseUp(hwnd windows.Handle, x, y int32) {
	if gUI == nil {
		return
	}
	ly := gUI.ly
	phase, _, _, _, _, _ := snap()
	if gUI.pressBtn {
		gUI.pressBtn = false
		procReleaseCapture.Call()
		invalidate()
		if ly.button.contains(x, y) {
			activate(hwnd)
		}
		return
	}
	if gUI.pathDrag {
		gUI.pathDrag = false
		procReleaseCapture.Call()
		return
	}
	if phase != 0 {
		return
	}
	switch {
	case ly.check.contains(x, y) || ly.agree.contains(x, y):
		gUI.agreed = !gUI.agreed
		invalidate()
	case ly.proto.contains(x, y):
		msgBox("安装即表示你同意在本机安装 ForensicAgent 终端服务，用于接入当前平台并采集安全遥测。\n\n服务随 Windows 启动，可在「程序和功能」中卸载。", "服务协议", false)
	}
}

func activate(hwnd windows.Handle) {
	phase, _, _, _, _, _ := snap()
	if phase == 2 {
		procDestroyWindow.Call(uintptr(hwnd))
		return
	}
	if phase != 0 || !gUI.agreed {
		return
	}
	dest := strings.TrimSpace(gUI.path)
	if dest == "" {
		msgBox("请先填写安装目录。", "ForensicAgent 安装", true)
		return
	}
	if !filepath.IsAbs(dest) {
		msgBox("安装目录请使用绝对路径，例如：\nC:\\ProgramData\\ForensicAgent", "ForensicAgent 安装", true)
		return
	}
	startInstall()
}

func focusPath(on bool) {
	if gUI.pathFocus == on {
		return
	}
	gUI.pathFocus = on
	if on {
		gUI.caretOn = true
		procSetTimer.Call(uintptr(gUI.hwnd), 1, 520, 0)
	} else {
		procKillTimer.Call(uintptr(gUI.hwnd), 1)
	}
}

func keyDown(vk int) bool {
	r, _, _ := procGetKeyState.Call(uintptr(vk))
	return int16(r) < 0
}

func onPathKey(vk uintptr) {
	runes := []rune(gUI.path)
	shift := keyDown(0x10)
	switch vk {
	case 8:
		if hasSel() {
			deleteSel()
		} else if gUI.caret > 0 && gUI.caret <= len(runes) {
			gUI.path = string(runes[:gUI.caret-1]) + string(runes[gUI.caret:])
			gUI.caret--
			gUI.sel = gUI.caret
		}
	case 46:
		if hasSel() {
			deleteSel()
		} else if gUI.caret < len(runes) {
			gUI.path = string(runes[:gUI.caret]) + string(runes[gUI.caret+1:])
			gUI.sel = gUI.caret
		}
	case 37:
		if gUI.caret > 0 {
			gUI.caret--
		}
		if !shift {
			gUI.sel = gUI.caret
		}
	case 39:
		if gUI.caret < len(runes) {
			gUI.caret++
		}
		if !shift {
			gUI.sel = gUI.caret
		}
	case 36:
		gUI.caret = 0
		if !shift {
			gUI.sel = 0
		}
	case 35:
		gUI.caret = len(runes)
		if !shift {
			gUI.sel = gUI.caret
		}
	case 13:
		focusPath(false)
	case 0x41:
		if keyDown(0x11) {
			gUI.sel = 0
			gUI.caret = len(runes)
		}
	case 0x43:
		if keyDown(0x11) {
			copySelection(true)
			return
		}
	case 0x58:
		if keyDown(0x11) && hasSel() {
			copySelection(false)
			deleteSel()
		}
	case 0x56:
		if keyDown(0x11) {
			if t := pasteText(); t != "" {
				insertPath(t)
			}
		}
	default:
		return
	}
	gUI.caretOn = true
	invalidate()
}

func onPathChar(ch rune) {
	if ch < 32 || ch == 127 {
		return
	}
	insertPath(string(ch))
	gUI.caretOn = true
	invalidate()
}

func hasSel() bool { return gUI.sel != gUI.caret }

func selRange() (int, int) {
	a, b := gUI.sel, gUI.caret
	if a > b {
		a, b = b, a
	}
	return a, b
}

func deleteSel() {
	a, b := selRange()
	r := []rune(gUI.path)
	if a < 0 {
		a = 0
	}
	if b > len(r) {
		b = len(r)
	}
	gUI.path = string(r[:a]) + string(r[b:])
	gUI.caret = a
	gUI.sel = a
}

func insertPath(s string) {
	s = strings.Map(func(r rune) rune {
		if r < 32 {
			return -1
		}
		return r
	}, s)
	if s == "" {
		return
	}
	if hasSel() {
		deleteSel()
	}
	r := []rune(gUI.path)
	if gUI.caret > len(r) {
		gUI.caret = len(r)
	}
	ins := []rune(s)
	n := make([]rune, 0, len(r)+len(ins))
	n = append(n, r[:gUI.caret]...)
	n = append(n, ins...)
	n = append(n, r[gUI.caret:]...)
	if len(n) > 240 {
		n = n[:240]
	}
	gUI.path = string(n)
	gUI.caret += len(ins)
	if gUI.caret > len([]rune(gUI.path)) {
		gUI.caret = len([]rune(gUI.path))
	}
	gUI.sel = gUI.caret
}

func copySelection(allIfEmpty bool) {
	a, b := selRange()
	r := []rune(gUI.path)
	text := ""
	if a != b && a >= 0 && b <= len(r) {
		text = string(r[a:b])
	} else if allIfEmpty {
		text = gUI.path
	}
	if text == "" {
		return
	}
	u, err := windows.UTF16FromString(text)
	if err != nil || len(u) == 0 {
		return
	}
	h, _, _ := procGlobalAlloc.Call(0x0002, uintptr(len(u)*2))
	if h == 0 {
		return
	}
	p, _, _ := procGlobalLock.Call(h)
	if p == 0 {
		procGlobalFree.Call(h)
		return
	}
	for i, c := range u {
		*(*uint16)(unsafe.Pointer(p + uintptr(i*2))) = c
	}
	procGlobalUnlock.Call(h)
	if r, _, _ := procOpenClipboard.Call(uintptr(gUI.hwnd)); r == 0 {
		procGlobalFree.Call(h)
		return
	}
	procEmptyClipboard.Call()
	if r, _, _ := procSetClipboardData.Call(13, h); r == 0 {
		procGlobalFree.Call(h)
	}
	procCloseClipboard.Call()
}

func pasteText() string {
	if r, _, _ := procIsClipboardFormat.Call(13); r == 0 {
		return ""
	}
	if r, _, _ := procOpenClipboard.Call(uintptr(gUI.hwnd)); r == 0 {
		return ""
	}
	defer procCloseClipboard.Call()
	h, _, _ := procGetClipboardData.Call(13)
	if h == 0 {
		return ""
	}
	p, _, _ := procGlobalLock.Call(h)
	if p == 0 {
		return ""
	}
	defer procGlobalUnlock.Call(h)
	var u []uint16
	for i := 0; i < 2048; i++ {
		c := *(*uint16)(unsafe.Pointer(p + uintptr(i*2)))
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return windows.UTF16ToString(u)
}

func placeCaret(hdc uintptr, x int32, b box) {
	runes := []rune(gUI.path)
	textL := b.L + 12
	rel := x - textL + gUI.scroll
	best, bestD := 0, int32(1<<30)
	for i := 0; i <= len(runes); i++ {
		w := textWidth(hdc, gUI.fontUI, string(runes[:i]))
		d := w - rel
		if d < 0 {
			d = -d
		}
		if d < bestD {
			bestD = d
			best = i
		}
	}
	gUI.caret = best
}

func pathScroll(hdc uintptr, innerW int32) int32 {
	runes := []rune(gUI.path)
	if gUI.caret > len(runes) {
		gUI.caret = len(runes)
	}
	fullW := textWidth(hdc, gUI.fontUI, gUI.path)
	if fullW <= innerW {
		gUI.scroll = 0
		return 0
	}
	pad := int32(8)
	caretW := textWidth(hdc, gUI.fontUI, string(runes[:gUI.caret]))
	if !gUI.pathFocus {
		gUI.scroll = fullW - innerW
		return gUI.scroll
	}
	if caretW-gUI.scroll > innerW-pad {
		gUI.scroll = caretW - innerW + pad
	}
	if caretW-gUI.scroll < pad {
		gUI.scroll = caretW - pad
	}
	if gUI.scroll < 0 {
		gUI.scroll = 0
	}
	maxS := fullW - innerW
	if gUI.scroll > maxS {
		gUI.scroll = maxS
	}
	return gUI.scroll
}

func paintCard(hwnd windows.Handle) {
	var ps paintStruct
	hdc, _, _ := procBeginPaint.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&ps)))
	refreshClient()
	w, h := gUI.cw, gUI.ch
	mem, _, _ := procCreateCompatibleDC.Call(hdc)
	bmp, _, _ := procCreateCompatibleBmp.Call(hdc, uintptr(w), uintptr(h))
	target := hdc
	var old uintptr
	if mem != 0 && bmp != 0 {
		old, _, _ = procSelectObject.Call(mem, bmp)
		target = mem
	}
	bg := rect{0, 0, w, h}
	procFillRect.Call(target, uintptr(unsafe.Pointer(&bg)), uintptr(gUI.brushBg))
	gUI.ly = calcLayout(target)
	phase, _, _, _, _, _ := snap()
	if phase == 0 {
		paintReady(target)
	} else {
		paintProgress(target)
	}
	if target != hdc {
		procBitBlt.Call(hdc, 0, 0, uintptr(w), uintptr(h), target, 0, 0, srcCopy)
		procSelectObject.Call(mem, old)
		procDeleteObject.Call(bmp)
		procDeleteDC.Call(mem)
	}
	procEndPaint.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&ps)))
}

func paintReady(hdc uintptr) {
	ly := gUI.ly
	blitFill(hdc, int(ly.icon.L), int(ly.icon.T)+4, ly.icon.w(), ly.icon.h(), 16, rgba{0, 0, 0, 24})
	blitFill(hdc, int(ly.icon.L), int(ly.icon.T), ly.icon.w(), ly.icon.h(), 16, rgba{7, 193, 96, 255})
	drawText(hdc, gUI.fontIcon, cref(255, 255, 255), "FA", ly.icon.rect(), dtCenter|dtVCenter|dtSingle|dtNoPrefix)

	drawText(hdc, gUI.fontTitle, cref(22, 22, 22), "ForensicAgent", ly.name.rect(), dtLeft|dtVCenter|dtSingle|dtNoPrefix)
	blitFill(hdc, int(ly.badge.L), int(ly.badge.T), ly.badge.w(), ly.badge.h(), 4, rgba{236, 236, 236, 255})
	drawText(hdc, gUI.fontSmall, cref(120, 120, 120), productVersion, ly.badge.rect(), dtCenter|dtVCenter|dtSingle|dtNoPrefix)
	drawText(hdc, gUI.fontSmall, cref(140, 140, 140), "安装后作为系统服务运行", ly.hint.rect(), dtCenter|dtVCenter|dtSingle|dtNoPrefix)

	drawText(hdc, gUI.fontSmall, cref(90, 90, 90), "安装目录", ly.pathLabel.rect(), dtLeft|dtVCenter|dtSingle|dtNoPrefix)
	paintPath(hdc, ly.pathBox)

	blitCheckbox(hdc, int(ly.check.L), int(ly.check.T), ly.check.w(), gUI.agreed, gUI.hoverAgree)
	ac := cref(70, 70, 70)
	if gUI.hoverAgree {
		ac = cref(20, 20, 20)
	}
	drawText(hdc, gUI.fontUI, ac, "我已阅读并同意", ly.agree.rect(), dtLeft|dtVCenter|dtSingle|dtNoPrefix)
	pc := cref(87, 107, 149)
	if gUI.hoverProto {
		pc = cref(53, 74, 122)
	}
	drawText(hdc, gUI.fontUI, pc, "服务协议", ly.proto.rect(), dtLeft|dtVCenter|dtSingle|dtNoPrefix)

	paintButton(hdc, "安装", gUI.agreed)
}

func paintProgress(hdc uintptr) {
	ly := gUI.ly
	phase, pct, status, errDetail, ok, logs := snap()

	title := "正在安装"
	titleColor := cref(22, 22, 22)
	if phase == 2 && ok {
		title = "安装完成"
		titleColor = cref(7, 150, 80)
	} else if phase == 2 {
		title = "安装失败"
		titleColor = cref(200, 60, 60)
	}
	drawText(hdc, gUI.fontTitle, titleColor, title, ly.title.rect(), dtCenter|dtVCenter|dtSingle|dtNoPrefix)

	sub := status
	if sub == "" {
		sub = "请稍候…"
	}
	drawText(hdc, gUI.fontUI, cref(100, 100, 100), sub, rect{ly.title.L, ly.title.B + 4, ly.title.R, ly.title.B + 28}, dtCenter|dtVCenter|dtSingle|dtNoPrefix)

	blitFill(hdc, int(ly.bar.L), int(ly.bar.T), ly.bar.w(), ly.bar.h(), 3, rgba{230, 230, 230, 255})
	fw := int(float64(ly.bar.w()) * float64(pct) / 100)
	if pct > 0 && fw < 8 {
		fw = 8
	}
	if fw > ly.bar.w() {
		fw = ly.bar.w()
	}
	barColor := rgba{7, 193, 96, 255}
	if phase == 2 && !ok {
		barColor = rgba{220, 80, 80, 255}
	}
	if fw > 0 {
		blitFill(hdc, int(ly.bar.L), int(ly.bar.T), fw, ly.bar.h(), 3, barColor)
	}
	drawText(hdc, gUI.fontSmall, cref(110, 110, 110), formatPct(pct), ly.pct.rect(), dtCenter|dtVCenter|dtSingle|dtNoPrefix)

	if phase == 2 && !ok {
		blitFill(hdc, int(ly.tip.L), int(ly.tip.T), ly.tip.w(), ly.tip.h(), 10, rgba{255, 245, 245, 255})
		blitStroke(hdc, int(ly.tip.L), int(ly.tip.T), ly.tip.w(), ly.tip.h(), 10, 1, rgba{240, 190, 190, 255})
		tip := errDetail
		if tip == "" {
			tip = "安装未完成，请检查目录权限后重试。"
		}
		tip = "失败原因：\n" + tip + "\n\n可检查：\n• 安装目录是否可写\n• 是否已用管理员权限运行\n• 杀软是否拦截 forensic-agent.exe"
		drawText(hdc, gUI.fontSmall, cref(140, 50, 50), tip, rect{ly.tip.L + 14, ly.tip.T + 12, ly.tip.R - 14, ly.tip.B - 12}, dtLeft|dtWordBreak|dtEditCtrl|dtNoPrefix)
	} else {
		y := ly.logBox.T
		if len(logs) == 0 {
			drawText(hdc, gUI.fontSmall, cref(150, 150, 150), "准备复制文件与注册服务…", rect{ly.logBox.L, y, ly.logBox.R, y + 20}, dtLeft|dtVCenter|dtSingle|dtNoPrefix)
		}
		for _, line := range logs {
			drawText(hdc, gUI.fontSmall, cref(80, 80, 80), "• "+line, rect{ly.logBox.L, y, ly.logBox.R, y + 22}, dtLeft|dtVCenter|dtSingle|dtNoPrefix)
			y += 22
		}
		if phase == 2 && ok {
			drawText(hdc, gUI.fontSmall, cref(90, 90, 90), "安装目录："+gUI.path, ly.dest.rect(), dtLeft|dtVCenter|dtSingle|dtNoPrefix)
		}
	}

	label := "请稍候"
	live := false
	if phase == 2 && ok {
		label = "完成"
		live = true
	} else if phase == 2 {
		label = "关闭"
		live = true
	}
	paintButtonLabel(hdc, label, live, phase == 2 && ok)
}

func formatPct(n int) string {
	if n < 0 {
		n = 0
	}
	if n > 100 {
		n = 100
	}
	return itoa(n) + "%"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

func paintButton(hdc uintptr, label string, enabled bool) {
	paintButtonLabel(hdc, label, enabled, enabled)
}

func paintButtonLabel(hdc uintptr, label string, enabled, green bool) {
	ly := gUI.ly
	btn := rgba{244, 244, 244, 255}
	fg := cref(168, 168, 168)
	switch {
	case !enabled:
		// gray
	case green && gUI.pressBtn && gUI.hoverBtn:
		btn = rgba{5, 150, 74, 255}
		fg = cref(255, 255, 255)
	case green && gUI.hoverBtn:
		btn = rgba{6, 176, 86, 255}
		fg = cref(255, 255, 255)
	case green:
		btn = rgba{7, 193, 96, 255}
		fg = cref(255, 255, 255)
	default:
		btn = rgba{244, 244, 244, 255}
		fg = cref(80, 80, 80)
		if gUI.hoverBtn {
			btn = rgba{236, 236, 236, 255}
		}
	}
	blitFill(hdc, int(ly.button.L), int(ly.button.T), ly.button.w(), ly.button.h(), 8, btn)
	if !enabled {
		blitStroke(hdc, int(ly.button.L), int(ly.button.T), ly.button.w(), ly.button.h(), 8, 1, rgba{226, 226, 226, 255})
	}
	drawText(hdc, gUI.fontBtn, fg, label, ly.button.rect(), dtCenter|dtVCenter|dtSingle|dtNoPrefix)
}

func paintPath(hdc uintptr, b box) {
	border := rgba{220, 220, 220, 255}
	if gUI.pathFocus {
		border = rgba{7, 193, 96, 255}
	}
	blitFill(hdc, int(b.L), int(b.T), b.w(), b.h(), 8, rgba{255, 255, 255, 255})
	blitStroke(hdc, int(b.L), int(b.T), b.w(), b.h(), 8, 1, border)
	textL := b.L + 12
	textR := b.R - 12
	if gUI.path == "" && !gUI.pathFocus {
		drawText(hdc, gUI.fontUI, cref(180, 180, 180), `例如 C:\ProgramData\ForensicAgent`, rect{textL, b.T, textR, b.B}, dtLeft|dtVCenter|dtSingle|dtNoPrefix)
		return
	}
	scroll := pathScroll(hdc, textR-textL)
	procSaveDC.Call(hdc)
	procIntersectClipRect.Call(hdc, uintptr(textL), uintptr(b.T+6), uintptr(textR), uintptr(b.B-6))
	runes := []rune(gUI.path)
	if hasSel() {
		a, c := selRange()
		x0 := textL + textWidth(hdc, gUI.fontUI, string(runes[:a])) - scroll
		x1 := textL + textWidth(hdc, gUI.fontUI, string(runes[:c])) - scroll
		sel := rect{x0, b.T + 8, x1, b.B - 8}
		procFillRect.Call(hdc, uintptr(unsafe.Pointer(&sel)), uintptr(gUI.brushSel))
	}
	tw := textWidth(hdc, gUI.fontUI, gUI.path)
	drawText(hdc, gUI.fontUI, cref(32, 32, 32), gUI.path, rect{textL - scroll, b.T, textL - scroll + tw + 8, b.B}, dtLeft|dtVCenter|dtSingle|dtNoPrefix|dtNoClip)
	if gUI.pathFocus && gUI.caretOn && !hasSel() {
		cw := textWidth(hdc, gUI.fontUI, string(runes[:gUI.caret]))
		cx := textL + cw - scroll
		caret := rect{cx, b.T + 9, cx + 1, b.B - 9}
		procFillRect.Call(hdc, uintptr(unsafe.Pointer(&caret)), uintptr(gUI.brushCaret))
	}
	procRestoreDC.Call(hdc, ^uintptr(0))
}

func blitFill(dst uintptr, x, y, w, h int, rad float64, c rgba) {
	if w <= 1 || h <= 1 || c.a == 0 {
		return
	}
	pad := 2
	bw, bh := w+pad*2, h+pad*2
	pix := make([]byte, bw*bh*4)
	fillPix(pix, bw, bh, float64(pad), float64(pad), float64(pad+w), float64(pad+h), rad, c)
	blitPix(dst, x-pad, y-pad, bw, bh, pix)
}

func blitStroke(dst uintptr, x, y, w, h int, rad, width float64, c rgba) {
	if w <= 1 || h <= 1 || width <= 0 {
		return
	}
	pad := 2
	bw, bh := w+pad*2, h+pad*2
	pix := make([]byte, bw*bh*4)
	strokePix(pix, bw, bh, float64(pad), float64(pad), float64(pad+w), float64(pad+h), rad, width, c)
	blitPix(dst, x-pad, y-pad, bw, bh, pix)
}

func blitCheckbox(dst uintptr, x, y, size int, checked, hover bool) {
	if size <= 1 {
		return
	}
	pad := 2
	bw, bh := size+pad*2, size+pad*2
	pix := make([]byte, bw*bh*4)
	rad := float64(size) * 0.28
	l, t := float64(pad), float64(pad)
	r, b := float64(pad+size), float64(pad+size)
	if checked {
		fillPix(pix, bw, bh, l, t, r, b, rad, rgba{7, 193, 96, 255})
		drawCheck(pix, bw, pad, size)
	} else {
		fillPix(pix, bw, bh, l, t, r, b, rad, rgba{255, 255, 255, 255})
		col := rgba{198, 198, 198, 255}
		if hover {
			col = rgba{140, 140, 140, 255}
		}
		strokePix(pix, bw, bh, l, t, r, b, rad, 1.4, col)
	}
	blitPix(dst, x-pad, y-pad, bw, bh, pix)
}

func fillPix(pix []byte, bw, bh int, l, t, r, b, rad float64, c rgba) {
	for py := 0; py < bh; py++ {
		for px := 0; px < bw; px++ {
			cov := cover(px, py, l, t, r, b, rad)
			if cov <= 0 {
				continue
			}
			putPM(pix, (py*bw+px)*4, c, cov)
		}
	}
}

func strokePix(pix []byte, bw, bh int, l, t, r, b, rad, width float64, c rgba) {
	il, it, ir, ib := l+width, t+width, r-width, b-width
	irad := rad - width
	if irad < 0 {
		irad = 0
	}
	for py := 0; py < bh; py++ {
		for px := 0; px < bw; px++ {
			cov := cover(px, py, l, t, r, b, rad)
			if ir > il && ib > it {
				cov -= cover(px, py, il, it, ir, ib, irad)
			}
			if cov <= 0 {
				continue
			}
			if cov > 1 {
				cov = 1
			}
			putPM(pix, (py*bw+px)*4, c, cov)
		}
	}
}

func drawCheck(pix []byte, bw, pad, size int) {
	s := float64(size)
	x1, y1 := float64(pad)+s*0.26, float64(pad)+s*0.52
	x2, y2 := float64(pad)+s*0.44, float64(pad)+s*0.70
	x3, y3 := float64(pad)+s*0.76, float64(pad)+s*0.32
	half := math.Max(1.1, s*0.09)
	bh := len(pix) / 4 / bw
	for py := 0; py < bh; py++ {
		for px := 0; px < bw; px++ {
			var hit float64
			const n = 4
			for sy := 0; sy < n; sy++ {
				for sx := 0; sx < n; sx++ {
					x := float64(px) + (float64(sx)+0.5)/n
					y := float64(py) + (float64(sy)+0.5)/n
					d := math.Min(distSeg(x, y, x1, y1, x2, y2), distSeg(x, y, x2, y2, x3, y3))
					if d <= half {
						hit++
					}
				}
			}
			if hit == 0 {
				continue
			}
			a := int(hit / (n * n) * 255)
			i := (py*bw + px) * 4
			inv := 255 - a
			pix[i+0] = byte(a + int(pix[i+0])*inv/255)
			pix[i+1] = byte(a + int(pix[i+1])*inv/255)
			pix[i+2] = byte(a + int(pix[i+2])*inv/255)
			pix[i+3] = byte(a + int(pix[i+3])*inv/255)
		}
	}
}

func putPM(pix []byte, i int, c rgba, cov float64) {
	a := int(cov*float64(c.a) + 0.5)
	if a <= 0 {
		return
	}
	if a > 255 {
		a = 255
	}
	pix[i+0] = byte(int(c.b) * a / 255)
	pix[i+1] = byte(int(c.g) * a / 255)
	pix[i+2] = byte(int(c.r) * a / 255)
	pix[i+3] = byte(a)
}

func cover(px, py int, l, t, r, b, rad float64) float64 {
	if r <= l || b <= t {
		return 0
	}
	x, y := float64(px)+0.5, float64(py)+0.5
	if x < l-1 || y < t-1 || x >= r+1 || y >= b+1 {
		return 0
	}
	maxR := math.Min(r-l, b-t) / 2
	if rad > maxR {
		rad = maxR
	}
	if rad < 0 {
		rad = 0
	}
	if x >= l+rad+1 && x < r-rad-1 && y >= t+1 && y < b-1 {
		return 1
	}
	if y >= t+rad+1 && y < b-rad-1 && x >= l+1 && x < r-1 {
		return 1
	}
	var hit float64
	const n = 4
	for sy := 0; sy < n; sy++ {
		for sx := 0; sx < n; sx++ {
			sx1 := float64(px) + (float64(sx)+0.5)/n
			sy1 := float64(py) + (float64(sy)+0.5)/n
			cx, cy := sx1, sy1
			if cx < l+rad {
				cx = l + rad
			} else if cx > r-rad {
				cx = r - rad
			}
			if cy < t+rad {
				cy = t + rad
			} else if cy > b-rad {
				cy = b - rad
			}
			dx, dy := sx1-cx, sy1-cy
			if dx*dx+dy*dy <= rad*rad {
				hit++
			}
		}
	}
	return hit / (n * n)
}

func distSeg(px, py, x1, y1, x2, y2 float64) float64 {
	dx, dy := x2-x1, y2-y1
	l2 := dx*dx + dy*dy
	if l2 == 0 {
		return math.Hypot(px-x1, py-y1)
	}
	tt := ((px-x1)*dx + (py-y1)*dy) / l2
	if tt < 0 {
		tt = 0
	} else if tt > 1 {
		tt = 1
	}
	return math.Hypot(px-(x1+tt*dx), py-(y1+tt*dy))
}

func blitPix(dst uintptr, x, y, w, h int, pix []byte) {
	if w <= 0 || h <= 0 || len(pix) < w*h*4 {
		return
	}
	hdr := bitmapInfoHeader{Size: 40, Width: int32(w), Height: -int32(h), Planes: 1, BitCount: 32}
	var bits unsafe.Pointer
	hbmp, _, _ := procCreateDIBSection.Call(dst, uintptr(unsafe.Pointer(&hdr)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if hbmp == 0 || bits == nil {
		return
	}
	dstPix := unsafe.Slice((*byte)(bits), w*h*4)
	copy(dstPix, pix[:w*h*4])
	sdc, _, _ := procCreateCompatibleDC.Call(dst)
	old, _, _ := procSelectObject.Call(sdc, hbmp)
	bf := uintptr(255)<<16 | uintptr(1)<<24
	procAlphaBlend.Call(dst, uintptr(int32(x)), uintptr(int32(y)), uintptr(w), uintptr(h), sdc, 0, 0, uintptr(w), uintptr(h), bf)
	procSelectObject.Call(sdc, old)
	procDeleteObject.Call(hbmp)
	procDeleteDC.Call(sdc)
}

func startInstall() {
	if gUI == nil {
		return
	}
	gUI.mu.Lock()
	if gUI.phase != 0 || atomic.LoadInt32(&gUI.busy) != 0 {
		gUI.mu.Unlock()
		return
	}
	gUI.phase = 1
	gUI.status = "正在安装…"
	gUI.pct = 2
	gUI.errDetail = ""
	gUI.logLines = nil
	gUI.installOK = false
	gUI.mu.Unlock()
	atomic.StoreInt32(&gUI.busy, 1)
	focusPath(false)

	dest := strings.TrimSpace(gUI.path)
	if dest == "" {
		dest = filepath.Join(os.Getenv("ProgramData"), "ForensicAgent")
	}
	installDestOverride = dest
	poke()

	root, url := gUI.root, gUI.serverURL
	go func() {
		err := doInstall(root, url, false, func(s string) {
			pushLog(s)
			setStatus(s)
		}, setProgress)
		gUI.mu.Lock()
		atomic.StoreInt32(&gUI.busy, 0)
		gUI.phase = 2
		if err != nil {
			gUI.installOK = false
			gUI.status = "安装失败"
			gUI.errDetail = err.Error()
			if gUI.pct < 8 {
				gUI.pct = 8
			}
		} else {
			gUI.installOK = true
			gUI.pct = 100
			gUI.status = "安装完成，服务已启动"
		}
		gUI.mu.Unlock()
		poke()
	}()
}

func pushLog(s string) {
	s = strings.TrimSpace(s)
	if s == "" || gUI == nil {
		return
	}
	gUI.mu.Lock()
	gUI.logLines = append(gUI.logLines, s)
	if len(gUI.logLines) > maxLogLines {
		gUI.logLines = gUI.logLines[len(gUI.logLines)-maxLogLines:]
	}
	gUI.mu.Unlock()
	poke()
}

func setProgress(pct int) {
	if gUI == nil {
		return
	}
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	gUI.mu.Lock()
	if pct > gUI.pct {
		gUI.pct = pct
	}
	gUI.mu.Unlock()
	poke()
}

func setStatus(s string) {
	if gUI == nil {
		return
	}
	gUI.mu.Lock()
	gUI.status = strings.TrimSpace(s)
	gUI.mu.Unlock()
	poke()
}
