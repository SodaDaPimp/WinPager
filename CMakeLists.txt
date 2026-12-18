cmake_minimum_required(VERSION 3.20)
# MinGW installed under a folder with a space (C:\Users\First Last\...) cannot link
# its built-in default-manifest.o, which breaks CMake's "does the compiler work"
# test. Skip that test; the real link lines below leave that object out.
if(CMAKE_HOST_WIN32 AND NOT CMAKE_GENERATOR MATCHES "Visual Studio")
  set(CMAKE_C_COMPILER_WORKS 1)
  set(CMAKE_CXX_COMPILER_WORKS 1)
endif()
project(WinPager VERSION 1.4 LANGUAGES C CXX RC)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release)
endif()
# One self-contained exe: no VC++ redistributable, no MinGW DLLs.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

# --- Lua 5.4, compiled as C++ so script errors unwind C++ destructors (locks, files)
file(GLOB LUA_SRC ${CMAKE_SOURCE_DIR}/third_party/lua/*.c)
list(FILTER LUA_SRC EXCLUDE REGEX "/(lua|luac)\\.c$")
set_source_files_properties(${LUA_SRC} PROPERTIES LANGUAGE CXX)
add_library(lua STATIC ${LUA_SRC})
target_include_directories(lua PUBLIC ${CMAKE_SOURCE_DIR}/third_party/lua)
if(MSVC)
  target_compile_options(lua PRIVATE /w)
  target_compile_definitions(lua PRIVATE _CRT_SECURE_NO_WARNINGS)
else()
  target_compile_options(lua PRIVATE -w)
endif()

# --- Dear ImGui (Win32 + Direct3D 11 backends)
set(IMGUI ${CMAKE_SOURCE_DIR}/third_party/imgui)
add_library(imgui STATIC
  ${IMGUI}/imgui.cpp ${IMGUI}/imgui_draw.cpp ${IMGUI}/imgui_tables.cpp ${IMGUI}/imgui_widgets.cpp
  ${IMGUI}/backends/imgui_impl_win32.cpp ${IMGUI}/backends/imgui_impl_dx11.cpp)
target_include_directories(imgui PUBLIC ${IMGUI} ${IMGUI}/backends)
target_compile_definitions(imgui PUBLIC IMGUI_DISABLE_OBSOLETE_FUNCTIONS UNICODE _UNICODE)

set(CORE_SRC
  src/common.cpp src/wifi_parse.cpp src/config.cpp src/audio.cpp src/oui.cpp src/recon_export.cpp src/vm_guide.cpp src/demo.cpp src/wids.cpp src/expansion.cpp)
set(APP_SRC
  src/main.cpp src/app.cpp src/wlan.cpp src/capture.cpp src/alerts.cpp src/payloads.cpp
  src/lock.cpp src/sysinfo.cpp src/ui.cpp src/uitest.cpp src/location.cpp src/wids_live.cpp src/expansion_win.cpp)

# _wfopen is used on purpose (wide paths); MSVC would call it unsafe.
set(WIN_DEFS UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0A00 WINVER=0x0A00 _CRT_SECURE_NO_WARNINGS)
set(WIN_LIBS d3d11 dxgi d3dcompiler dwmapi wlanapi iphlpapi ws2_32 wininet winmm bcrypt shell32 ole32 user32
  gdi32 psapi advapi32 imm32 runtimeobject shlwapi setupapi)

add_library(wpcore STATIC ${CORE_SRC})
target_include_directories(wpcore PUBLIC src)
target_compile_definitions(wpcore PUBLIC ${WIN_DEFS})
target_link_libraries(wpcore PUBLIC ${WIN_LIBS})

# The resource script gets no include folders: windres's preprocessor splits
# paths at spaces. It only needs <windows.h> and files next to itself.
add_library(wpres OBJECT res/winpager.rc)
add_executable(WinPager WIN32 ${APP_SRC} $<TARGET_OBJECTS:wpres>)
target_link_libraries(WinPager PRIVATE wpcore imgui lua)
set_target_properties(WinPager PROPERTIES OUTPUT_NAME "WinPager")

add_executable(test_core tests/test_core.cpp)
target_link_libraries(test_core PRIVATE wpcore)

if(MSVC)
  target_compile_options(wpcore PRIVATE /W4 /utf-8 /permissive-)
  target_compile_options(WinPager PRIVATE /W4 /utf-8 /permissive-)
  target_compile_options(test_core PRIVATE /utf-8)
  target_compile_options(imgui PRIVATE /utf-8)
  # res/winpager.rc carries the manifest; don't let the linker add a second one.
  target_link_options(WinPager PRIVATE /MANIFEST:NO /ENTRY:wWinMainCRTStartup)
else()
  target_compile_options(wpcore PRIVATE -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers)
  target_compile_options(WinPager PRIVATE -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers)
  target_link_options(WinPager PRIVATE -municode -static)
  target_link_options(test_core PRIVATE -static)
  # MinGW links its own default manifest unless told not to; ours (with DPI and
  # long-path settings) is in res/winpager.rc. Using a specs file without it also
  # avoids the MinGW bug with spaces in the compiler's folder name.
  execute_process(COMMAND ${CMAKE_CXX_COMPILER} -dumpspecs OUTPUT_VARIABLE GCC_SPECS RESULT_VARIABLE SPECS_RC)
  if(SPECS_RC EQUAL 0 AND GCC_SPECS MATCHES "default-manifest")
    string(REPLACE "%:if-exists(default-manifest.o%s)" "" GCC_SPECS "${GCC_SPECS}")
    file(WRITE ${CMAKE_BINARY_DIR}/nodm.specs "${GCC_SPECS}")
    target_link_options(WinPager PRIVATE "-specs=${CMAKE_BINARY_DIR}/nodm.specs")
    target_link_options(test_core PRIVATE "-specs=${CMAKE_BINARY_DIR}/nodm.specs")
  endif()
endif()
