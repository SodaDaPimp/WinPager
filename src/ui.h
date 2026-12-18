#pragma once
#include "app.h"

namespace wp {

void UiInit();                         // after the ImGui context and fonts exist
int UiPickScale(HWND hwnd, int wanted);// 1..3 (wanted 0 = auto)
void UiChassisSize(int k, int& w, int& h);
int UiScale();
void UiSetScale(int k);
void UiFrame();                        // between ImGui::NewFrame and ImGui::Render
bool UiIsInteractive(int x, int y);    // client coords: true over LCD/buttons, false over the case (drag)
bool UiQuitRequested();
void UiApplyWindowLook();              // DWM border colour, rounded corners, topmost
void UiOnWindowMoved(int x, int y);
bool UiIsShaking();
// --uitest: press a pager button ("up", "down", "left", "right", "a", "b", "p",
// "bksp") or type text, exactly as if it came from the keyboard.
void UiInjectKey(const std::string& key);
void UiInjectText(const std::string& text);
std::string UiDebugState(); // "RECON tab=0 sel=3 dialogs=1"

} // namespace wp
