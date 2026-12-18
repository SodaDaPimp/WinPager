// --uitest <script>: drives a hidden pager with scripted button presses and
// saves a PNG of the window at each "shot" step (for checking every screen).
#pragma once
#include "common.h"

namespace wp {

struct UiTestStep {
    std::string op;  // key, text, wait, shot, log
    std::string arg;
};

std::vector<UiTestStep> LoadUiTestScript(const fs::path& file, std::string& error);
bool WritePngRgba(const fs::path& file, int width, int height, const uint8_t* rgba, size_t stride);

} // namespace wp
