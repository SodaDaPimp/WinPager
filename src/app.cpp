#include "app.h"
#include <cstdio>

namespace wp {

App& G() {
    static App app;
    return app;
}

fs::path LootDir() { return AppPath("loot"); }
fs::path PayloadDir() { return AppPath("payloads"); }

Config App::Cfg() {
    std::lock_guard<std::mutex> lk(cfgMx);
    return cfg;
}

void App::Post(std::function<void()> fn) {
    if (headless) return; // no UI thread in self-test mode
    std::lock_guard<std::mutex> lk(uiMx);
    uiQueue.push_back(std::move(fn));
}

void App::RunPosted() {
    std::vector<std::function<void()>> q;
    {
        std::lock_guard<std::mutex> lk(uiMx);
        q.swap(uiQueue);
    }
    for (auto& fn : q) fn();
}

void App::SetStatus(const std::string& s, int ms) {
    {
        std::lock_guard<std::mutex> lk(statusMx);
        status = s;
        statusUntil = TickMs() + (uint64_t)ms;
    }
    Log("status: " + s);
}

std::string App::Status() {
    std::lock_guard<std::mutex> lk(statusMx);
    return TickMs() < statusUntil ? status : std::string();
}

void App::Log(const std::string& s) {
    std::string line = TimeOfDay(UnixNow()) + " " + s;
    std::lock_guard<std::mutex> lk(logMx);
    log.push_back(line);
    while (log.size() > 600) log.pop_front();
    static FILE* f = [] {
        fs::path p = AppPath("winpager.log");
        std::error_code ec;
        if (fs::exists(p, ec) && fs::file_size(p, ec) > 2 * 1024 * 1024) fs::remove(p, ec);
        return _wfopen(p.c_str(), L"ab");
    }();
    if (f) {
        fputs((line + "\r\n").c_str(), f);
        fflush(f);
    }
}

std::vector<std::string> App::LogLines() {
    std::lock_guard<std::mutex> lk(logMx);
    return std::vector<std::string>(log.begin(), log.end());
}

void App::Spawn(std::function<void()> fn) {
    std::lock_guard<std::mutex> lk(thMx);
    misc.emplace_back(std::move(fn));
}

void App::JoinAll() {
    quitting = true;
    capStop = true;
    runCancel = true;
    reconCv.notify_all();
    alertCv.notify_all();
    {
        std::lock_guard<std::mutex> lk(dlgMx);
        for (auto& d : dialogs) {
            if (!d->wait) continue;
            std::lock_guard<std::mutex> wl(d->wait->m);
            d->wait->done = true;
            d->wait->ok = false;
            d->wait->cv.notify_all();
        }
    }
    if (capThread.joinable()) capThread.join();
    if (runThread.joinable()) runThread.join();
    if (reconThread.joinable()) reconThread.join();
    if (alertThread.joinable()) alertThread.join();
    std::vector<std::thread> rest;
    {
        std::lock_guard<std::mutex> lk(thMx);
        rest.swap(misc);
    }
    for (auto& t : rest)
        if (t.joinable()) t.join();
}

} // namespace wp
