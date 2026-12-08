#include "DarkMode.h"

#include <commctrl.h>
#include <uxtheme.h>
#include <vssym32.h>

#include <algorithm>
#include <string>
#include <utility>

namespace DarkMode {

namespace {

int g_override = -1;
int g_darkDialogs = 0;
int g_appModeBefore = 0;

constexpr COLORREF kBackground = RGB(32, 32, 32);
constexpr COLORREF kControl = RGB(43, 43, 43);
constexpr COLORREF kText = RGB(240, 240, 240);
constexpr COLORREF kDisabledText = RGB(128, 128, 128);
constexpr COLORREF kFrame = RGB(80, 80, 80);
constexpr UINT_PTR kDialogSubclass = 0x5346'4450; // "SFDP"
constexpr UINT_PTR kButtonSubclass = 0x5346'4442; // "SFDB"

HBRUSH BackgroundBrush()
{
    static HBRUSH brush = CreateSolidBrush(kBackground);
    return brush;
}

HBRUSH ControlBrush()
{
    static HBRUSH brush = CreateSolidBrush(kControl);
    return brush;
}

// Dynamic bindings to uxtheme.dll and dwmapi.dll (loaded from System32)
// so no new static DLL imports are added to the plugin binary.
struct ThemeApis {
    bool (WINAPI* allowDarkModeForWindow)(HWND, bool) = nullptr;             // uxtheme #133
    int (WINAPI* setPreferredAppMode)(int) = nullptr;                        // uxtheme #135
    void (WINAPI* refreshImmersiveColorPolicyState)() = nullptr;             // uxtheme #104
    HTHEME (WINAPI* openThemeData)(HWND, LPCWSTR) = nullptr;
    HRESULT (WINAPI* getThemePartSize)(HTHEME, HDC, int, int, LPCRECT, enum THEMESIZE, SIZE*) = nullptr;
    HRESULT (WINAPI* drawThemeBackground)(HTHEME, HDC, int, int, LPCRECT, LPCRECT) = nullptr;
    HRESULT (WINAPI* closeThemeData)(HTHEME) = nullptr;
    HRESULT (WINAPI* setWindowTheme)(HWND, LPCWSTR, LPCWSTR) = nullptr;
    HRESULT (WINAPI* dwmGetWindowAttribute)(HWND, DWORD, PVOID, DWORD) = nullptr;
    HRESULT (WINAPI* dwmSetWindowAttribute)(HWND, DWORD, LPCVOID, DWORD) = nullptr;

    ThemeApis()
    {
        if (HMODULE ux = LoadLibraryExW(L"uxtheme.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32)) {
            allowDarkModeForWindow = reinterpret_cast<decltype(allowDarkModeForWindow)>(GetProcAddress(ux, MAKEINTRESOURCEA(133)));
            setPreferredAppMode = reinterpret_cast<decltype(setPreferredAppMode)>(GetProcAddress(ux, MAKEINTRESOURCEA(135)));
            refreshImmersiveColorPolicyState = reinterpret_cast<decltype(refreshImmersiveColorPolicyState)>(GetProcAddress(ux, MAKEINTRESOURCEA(104)));
            openThemeData = reinterpret_cast<decltype(openThemeData)>(GetProcAddress(ux, "OpenThemeData"));
            getThemePartSize = reinterpret_cast<decltype(getThemePartSize)>(GetProcAddress(ux, "GetThemePartSize"));
            drawThemeBackground = reinterpret_cast<decltype(drawThemeBackground)>(GetProcAddress(ux, "DrawThemeBackground"));
            closeThemeData = reinterpret_cast<decltype(closeThemeData)>(GetProcAddress(ux, "CloseThemeData"));
            setWindowTheme = reinterpret_cast<decltype(setWindowTheme)>(GetProcAddress(ux, "SetWindowTheme"));
        }
        if (HMODULE dwm = LoadLibraryExW(L"dwmapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32)) {
            dwmGetWindowAttribute = reinterpret_cast<decltype(dwmGetWindowAttribute)>(GetProcAddress(dwm, "DwmGetWindowAttribute"));
            dwmSetWindowAttribute = reinterpret_cast<decltype(dwmSetWindowAttribute)>(GetProcAddress(dwm, "DwmSetWindowAttribute"));
        }
    }
};

const ThemeApis& Api()
{
    static const ThemeApis api;
    return api;
}

bool IsClass(HWND hwnd, const wchar_t* name)
{
    wchar_t cls[32] = {};
    GetClassNameW(hwnd, cls, 32);
    return _wcsicmp(cls, name) == 0;
}

HWND TotalCommanderWindow()
{
    if (HWND active = GetActiveWindow()) {
        HWND root = GetAncestor(active, GA_ROOTOWNER);
        if (root && IsClass(root, L"TTOTAL_CMD"))
            return root;
    }
    std::pair<DWORD, HWND> search{GetCurrentProcessId(), nullptr};
    EnumWindows([](HWND h, LPARAM lp) -> BOOL {
        auto* s = reinterpret_cast<std::pair<DWORD, HWND>*>(lp);
        DWORD owner = 0;
        GetWindowThreadProcessId(h, &owner);
        if (owner == s->first && IsClass(h, L"TTOTAL_CMD")) {
            s->second = h;
            return FALSE;
        }
        return TRUE;
    }, reinterpret_cast<LPARAM>(&search));
    return search.second;
}

std::wstring TextOf(HWND hwnd)
{
    const int len = GetWindowTextLengthW(hwnd);
    std::wstring s(static_cast<size_t>(len) + 1, L'\0');
    GetWindowTextW(hwnd, s.data(), len + 1);
    s.resize(static_cast<size_t>(len));
    return s;
}

UINT TextFlags(HWND hwnd)
{
    const LRESULT ui = SendMessageW(hwnd, WM_QUERYUISTATE, 0, 0);
    return (ui & UISF_HIDEACCEL) ? DT_HIDEPREFIX : 0;
}

void PaintCheck(HWND hwnd, HDC dc, const RECT& rc, LONG type)
{
    const bool radio = type == BS_RADIOBUTTON || type == BS_AUTORADIOBUTTON;
    const bool enabled = IsWindowEnabled(hwnd) != FALSE;
    const LRESULT check = SendMessageW(hwnd, BM_GETCHECK, 0, 0);
    const LRESULT state = SendMessageW(hwnd, BM_GETSTATE, 0, 0);
    const bool pressed = (state & BST_PUSHED) != 0;
    const bool hot = (state & BST_HOT) != 0;

    int part = radio ? BP_RADIOBUTTON : BP_CHECKBOX;
    int partState;
    if (radio) {
        const int base = check == BST_CHECKED ? RBS_CHECKEDNORMAL : RBS_UNCHECKEDNORMAL;
        partState = base + (!enabled ? 3 : pressed ? 2 : hot ? 1 : 0);
    } else {
        const int base = check == BST_CHECKED ? CBS_CHECKEDNORMAL
                       : check == BST_INDETERMINATE ? CBS_MIXEDNORMAL : CBS_UNCHECKEDNORMAL;
        partState = base + (!enabled ? 3 : pressed ? 2 : hot ? 1 : 0);
    }

    SIZE glyph{13, 13};
    HTHEME theme = Api().openThemeData ? Api().openThemeData(hwnd, L"Button") : nullptr;
    if (theme && Api().getThemePartSize)
        Api().getThemePartSize(theme, dc, part, partState, nullptr, TS_DRAW, &glyph);
    RECT box{rc.left, rc.top + (rc.bottom - rc.top - glyph.cy) / 2, rc.left + glyph.cx, 0};
    box.bottom = box.top + glyph.cy;

    HFONT font = reinterpret_cast<HFONT>(SendMessageW(hwnd, WM_GETFONT, 0, 0));
    HGDIOBJ oldFont = font ? SelectObject(dc, font) : nullptr;
    TEXTMETRICW tm{};
    GetTextMetricsW(dc, &tm);

    const int band = (std::max)(static_cast<int>(glyph.cy), static_cast<int>(tm.tmHeight)) + 2;
    const int bandTop = rc.top + (rc.bottom - rc.top - band) / 2;
    RECT clear{rc.left, (std::max)(static_cast<int>(rc.top), bandTop), rc.right,
               (std::min)(static_cast<int>(rc.bottom), bandTop + band)};
    FillRect(dc, &clear, BackgroundBrush());
    if (theme && Api().drawThemeBackground) {
        Api().drawThemeBackground(theme, dc, part, partState, &box, nullptr);
        if (Api().closeThemeData)
            Api().closeThemeData(theme);
    } else {
        if (theme && Api().closeThemeData)
            Api().closeThemeData(theme);
        DrawFrameControl(dc, &box, DFC_BUTTON,
                         (radio ? DFCS_BUTTONRADIO : DFCS_BUTTONCHECK) | (check == BST_CHECKED ? DFCS_CHECKED : 0));
    }

    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, enabled ? kText : kDisabledText);
    RECT text{box.right + MulDiv(glyph.cx, 1, 3), rc.top, rc.right, rc.bottom};
    const std::wstring s = TextOf(hwnd);
    DrawTextW(dc, s.c_str(), static_cast<int>(s.size()), &text, DT_SINGLELINE | DT_VCENTER | TextFlags(hwnd));
    if (GetFocus() == hwnd && !(SendMessageW(hwnd, WM_QUERYUISTATE, 0, 0) & UISF_HIDEFOCUS)) {
        RECT focus = text;
        DrawTextW(dc, s.c_str(), static_cast<int>(s.size()), &focus, DT_SINGLELINE | DT_CALCRECT | TextFlags(hwnd));
        OffsetRect(&focus, 0, (text.bottom - text.top - (focus.bottom - focus.top)) / 2);
        InflateRect(&focus, 1, 1);
        DrawFocusRect(dc, &focus);
    }
    if (oldFont)
        SelectObject(dc, oldFont);
}

void PaintGroupBox(HWND hwnd, HDC dc, const RECT& rc)
{
    HFONT font = reinterpret_cast<HFONT>(SendMessageW(hwnd, WM_GETFONT, 0, 0));
    HGDIOBJ oldFont = font ? SelectObject(dc, font) : nullptr;
    const std::wstring s = TextOf(hwnd);
    RECT textSize{0, 0, 0, 0};
    DrawTextW(dc, s.empty() ? L" " : s.c_str(), s.empty() ? 1 : static_cast<int>(s.size()), &textSize,
              DT_SINGLELINE | DT_CALCRECT);
    const int textH = textSize.bottom - textSize.top;

    RECT frame{rc.left, rc.top + textH / 2, rc.right, rc.bottom};
    HPEN pen = CreatePen(PS_SOLID, 1, kFrame);
    HGDIOBJ oldPen = SelectObject(dc, pen);
    HGDIOBJ oldBrush = SelectObject(dc, GetStockObject(NULL_BRUSH));
    Rectangle(dc, frame.left, frame.top, frame.right, frame.bottom);
    SelectObject(dc, oldBrush);
    SelectObject(dc, oldPen);
    DeleteObject(pen);

    if (!s.empty()) {
        const int indent = MulDiv(textH, 1, 2);
        RECT text{rc.left + indent, rc.top, rc.left + indent + (textSize.right - textSize.left) + 4, rc.top + textH};
        FillRect(dc, &text, BackgroundBrush());
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, IsWindowEnabled(hwnd) ? kText : kDisabledText);
        text.left += 2;
        DrawTextW(dc, s.c_str(), static_cast<int>(s.size()), &text, DT_SINGLELINE | TextFlags(hwnd));
    }
    if (oldFont)
        SelectObject(dc, oldFont);
}

LRESULT CALLBACK ButtonProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR type)
{
    switch (msg) {
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hwnd, &ps);
        RECT rc{};
        GetClientRect(hwnd, &rc);
        HDC mem = CreateCompatibleDC(dc);
        HBITMAP bmp = CreateCompatibleBitmap(dc, rc.right, rc.bottom);
        HGDIOBJ oldBmp = SelectObject(mem, bmp);
        BitBlt(mem, 0, 0, rc.right, rc.bottom, dc, 0, 0, SRCCOPY);
        if (static_cast<LONG>(type) == BS_GROUPBOX)
            PaintGroupBox(hwnd, mem, rc);
        else
            PaintCheck(hwnd, mem, rc, static_cast<LONG>(type));
        BitBlt(dc, 0, 0, rc.right, rc.bottom, mem, 0, 0, SRCCOPY);
        SelectObject(mem, oldBmp);
        DeleteObject(bmp);
        DeleteDC(mem);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_PRINTCLIENT: {
        RECT rc{};
        GetClientRect(hwnd, &rc);
        if (static_cast<LONG>(type) == BS_GROUPBOX)
            PaintGroupBox(hwnd, reinterpret_cast<HDC>(wp), rc);
        else
            PaintCheck(hwnd, reinterpret_cast<HDC>(wp), rc, static_cast<LONG>(type));
        return 0;
    }
    case WM_ERASEBKGND:
        return 1;
    case WM_ENABLE:
    case WM_SETTEXT:
    case BM_SETCHECK:
    case BM_SETSTATE:
    case WM_SETFOCUS:
    case WM_KILLFOCUS:
    case WM_UPDATEUISTATE:
    case WM_LBUTTONDOWN:
    case WM_LBUTTONUP:
    case WM_KEYUP:
    case WM_MOUSELEAVE: {
        // Hidden controls must not receive WM_SETREDRAW(TRUE), which sets WS_VISIBLE.
        if (!(GetWindowLongW(hwnd, GWL_STYLE) & WS_VISIBLE))
            break;
        SendMessageW(hwnd, WM_SETREDRAW, FALSE, 0);
        const LRESULT r = DefSubclassProc(hwnd, msg, wp, lp);
        SendMessageW(hwnd, WM_SETREDRAW, TRUE, 0);
        InvalidateRect(hwnd, nullptr, FALSE);
        return r;
    }
    case WM_NCDESTROY:
        RemoveWindowSubclass(hwnd, ButtonProc, id);
        break;
    default:
        break;
    }
    return DefSubclassProc(hwnd, msg, wp, lp);
}

LRESULT CALLBACK DialogProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR)
{
    switch (msg) {
    case WM_CTLCOLORDLG:
        return reinterpret_cast<LRESULT>(BackgroundBrush());
    case WM_CTLCOLORSTATIC: {
        HDC dc = reinterpret_cast<HDC>(wp);
        HWND ctrl = reinterpret_cast<HWND>(lp);
        const bool field = IsClass(ctrl, L"Edit");
        SetTextColor(dc, IsWindowEnabled(ctrl) ? kText : kDisabledText);
        SetBkColor(dc, field ? kControl : kBackground);
        return reinterpret_cast<LRESULT>(field ? ControlBrush() : BackgroundBrush());
    }
    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORLISTBOX: {
        HDC dc = reinterpret_cast<HDC>(wp);
        SetTextColor(dc, kText);
        SetBkColor(dc, kControl);
        return reinterpret_cast<LRESULT>(ControlBrush());
    }
    case WM_CTLCOLORBTN:
        return reinterpret_cast<LRESULT>(BackgroundBrush());
    case WM_NCDESTROY:
        RemoveWindowSubclass(hwnd, DialogProc, id);
        if (g_darkDialogs > 0 && --g_darkDialogs == 0 && Api().setPreferredAppMode) {
            Api().setPreferredAppMode(g_appModeBefore);
            if (Api().refreshImmersiveColorPolicyState)
                Api().refreshImmersiveColorPolicyState();
        }
        break;
    default:
        break;
    }
    return DefSubclassProc(hwnd, msg, wp, lp);
}

void ThemeControl(HWND ctrl)
{
    if (Api().allowDarkModeForWindow)
        Api().allowDarkModeForWindow(ctrl, true);
    if (!Api().setWindowTheme)
        return;
    if (IsClass(ctrl, L"Button")) {
        const LONG type = GetWindowLongW(ctrl, GWL_STYLE) & BS_TYPEMASK;
        switch (type) {
        case BS_CHECKBOX: case BS_AUTOCHECKBOX: case BS_3STATE: case BS_AUTO3STATE:
        case BS_RADIOBUTTON: case BS_AUTORADIOBUTTON: case BS_GROUPBOX:
            Api().setWindowTheme(ctrl, L"DarkMode_Explorer", nullptr);
            SetWindowSubclass(ctrl, ButtonProc, kButtonSubclass, static_cast<DWORD_PTR>(type));
            break;
        default:
            Api().setWindowTheme(ctrl, L"DarkMode_Explorer", nullptr);
            break;
        }
    } else if (IsClass(ctrl, L"Edit")) {
        const bool multiline = (GetWindowLongW(ctrl, GWL_STYLE) & ES_MULTILINE) != 0;
        Api().setWindowTheme(ctrl, multiline ? L"DarkMode_Explorer" : L"DarkMode_CFD", nullptr);
    } else if (IsClass(ctrl, L"ComboBox")) {
        Api().setWindowTheme(ctrl, L"DarkMode_CFD", nullptr);
    } else if (IsClass(ctrl, L"ScrollBar") || IsClass(ctrl, L"ListBox")) {
        Api().setWindowTheme(ctrl, L"DarkMode_Explorer", nullptr);
    } else if (IsClass(ctrl, L"SysListView32")) {
        Api().setWindowTheme(ctrl, L"DarkMode_Explorer", nullptr);
        ListView_SetBkColor(ctrl, kControl);
        ListView_SetTextBkColor(ctrl, kControl);
        ListView_SetTextColor(ctrl, kText);
    }
    SendMessageW(ctrl, WM_THEMECHANGED, 0, 0);
}

} // namespace

void SetOverride(int mode)
{
    g_override = mode;
}

bool IsEnabled()
{
    if (g_override >= 0)
        return g_override == 1;
    if (!Api().dwmGetWindowAttribute)
        return false;
    HWND tc = TotalCommanderWindow();
    if (!tc)
        return false;
    BOOL dark = FALSE;
    // DWMWA_USE_IMMERSIVE_DARK_MODE: 20 (Win10 20H1+), 19 (older Win10 1809/1903).
    if (FAILED(Api().dwmGetWindowAttribute(tc, 20, &dark, sizeof(dark))) &&
        FAILED(Api().dwmGetWindowAttribute(tc, 19, &dark, sizeof(dark))))
        return false;
    return dark != FALSE;
}

void ApplyTitleBar(HWND hWnd)
{
    if (!hWnd || !IsEnabled())
        return;
    if (Api().allowDarkModeForWindow)
        Api().allowDarkModeForWindow(hWnd, true);
    if (Api().dwmSetWindowAttribute) {
        const BOOL dark = TRUE;
        if (FAILED(Api().dwmSetWindowAttribute(hWnd, 20, &dark, sizeof(dark))))
            Api().dwmSetWindowAttribute(hWnd, 19, &dark, sizeof(dark));
    }
}

void Apply(HWND hDlg)
{
    if (!hDlg || !IsEnabled())
        return;
    if (Api().setPreferredAppMode) {
        const int before = Api().setPreferredAppMode(2); // ForceDark
        if (g_darkDialogs++ == 0)
            g_appModeBefore = before;
    }
    if (Api().refreshImmersiveColorPolicyState)
        Api().refreshImmersiveColorPolicyState();
    ApplyTitleBar(hDlg);

    SetWindowSubclass(hDlg, DialogProc, kDialogSubclass, 0);
    for (HWND c = GetWindow(hDlg, GW_CHILD); c; c = GetWindow(c, GW_HWNDNEXT))
        ThemeControl(c);
    InvalidateRect(hDlg, nullptr, TRUE);
}

} // namespace DarkMode
