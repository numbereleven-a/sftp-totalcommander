#pragma once
#include <windows.h>

// Dark mode styling for plugin dialogs, following Total Commander's dark caption
// state (DWMWA_USE_IMMERSIVE_DARK_MODE). Does nothing when TC is in light mode.
namespace DarkMode {

bool IsEnabled();
void Apply(HWND hDlg);
void ApplyTitleBar(HWND hWnd);
void SetOverride(int mode);

} // namespace DarkMode
