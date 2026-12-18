#include "audio.h"
#include <mmsystem.h>
#include <algorithm>
#include <cctype>
#include <cmath>
#include <deque>
#include <memory>
#include <mutex>

namespace wp {

namespace {
std::mutex g_mx;
std::deque<std::shared_ptr<std::vector<uint8_t>>> g_alive; // buffers PlaySound may still read
std::atomic<bool> g_enabled{true};
std::atomic<int> g_volume{50};
constexpr int kRate = 22050;
}

void AudioConfigure(bool enabled, int volume) {
    g_enabled = enabled;
    g_volume = std::clamp(volume, 0, 100);
    if (!enabled) AudioStop();
}

std::vector<uint8_t> RenderWav(const std::vector<Note>& notes, int volume) {
    std::vector<int16_t> pcm;
    const double amp = 9000.0 * std::clamp(volume, 0, 100) / 100.0;
    for (const Note& n : notes) {
        int total = std::max(1, n.ms) * kRate / 1000;
        if (n.freq <= 0) { pcm.insert(pcm.end(), total, 0); continue; }
        int gap = std::min(total / 6, kRate * 8 / 1000); // short silence so repeated notes are heard
        int tone = total - gap;
        int attack = kRate * 2 / 1000, release = kRate * 6 / 1000;
        double period = (double)kRate / n.freq;
        for (int i = 0; i < tone; i++) {
            double env = 1.0;
            if (i < attack) env = (double)i / attack;
            else if (i > tone - release) env = std::max(0.0, (double)(tone - i) / release);
            double phase = std::fmod(i, period) / period;
            double s = phase < 0.5 ? 1.0 : -1.0;
            pcm.push_back((int16_t)(s * amp * env));
        }
        pcm.insert(pcm.end(), gap, 0);
    }
    uint32_t dataBytes = (uint32_t)(pcm.size() * 2);
    std::vector<uint8_t> wav(44 + dataBytes);
    auto put32 = [&](size_t at, uint32_t v) { memcpy(&wav[at], &v, 4); };
    auto put16 = [&](size_t at, uint16_t v) { memcpy(&wav[at], &v, 2); };
    memcpy(&wav[0], "RIFF", 4);
    put32(4, 36 + dataBytes);
    memcpy(&wav[8], "WAVEfmt ", 8);
    put32(16, 16);
    put16(20, 1);              // PCM
    put16(22, 1);              // mono
    put32(24, kRate);
    put32(28, kRate * 2);
    put16(32, 2);
    put16(34, 16);
    memcpy(&wav[36], "data", 4);
    put32(40, dataBytes);
    if (dataBytes) memcpy(&wav[44], pcm.data(), dataBytes);
    return wav;
}

int NotesDurationMs(const std::vector<Note>& notes) {
    int t = 0;
    for (const Note& n : notes) t += std::max(0, n.ms);
    return t;
}

bool PlayNotes(const std::vector<Note>& notes, bool wait, const std::atomic<bool>* cancel) {
    if (!g_enabled || g_volume == 0 || notes.empty()) {
        if (wait) {
            // Keep timing the same when muted so payload scripts behave alike.
            uint64_t end = TickMs() + NotesDurationMs(notes);
            while (TickMs() < end) {
                if (cancel && cancel->load()) return false;
                Sleep(15);
            }
        }
        return true;
    }
    auto buf = std::make_shared<std::vector<uint8_t>>(RenderWav(notes, g_volume));
    {
        std::lock_guard<std::mutex> lk(g_mx);
        g_alive.push_back(buf);
        PlaySoundW(reinterpret_cast<LPCWSTR>(buf->data()), nullptr, SND_MEMORY | SND_ASYNC | SND_NODEFAULT);
        while (g_alive.size() > 4) g_alive.pop_front();
    }
    if (wait) {
        uint64_t end = TickMs() + NotesDurationMs(notes);
        while (TickMs() < end) {
            if (cancel && cancel->load()) { AudioStop(); return false; }
            Sleep(15);
        }
    }
    return true;
}

void AudioStop() {
    std::lock_guard<std::mutex> lk(g_mx);
    PlaySoundW(nullptr, nullptr, 0);
}

void PlaySfx(Sfx s) {
    std::vector<Note> n;
    switch (s) {
    case Sfx::Nav: n = {{1760, 14}}; break;
    case Sfx::Confirm: n = {{1046, 35}, {1568, 55}}; break;
    case Sfx::Back: n = {{784, 35}, {523, 50}}; break;
    case Sfx::ScanDone: n = {{988, 40}, {1319, 40}, {1568, 70}}; break;
    case Sfx::PayloadDone: n = {{523, 60}, {659, 60}, {784, 60}, {1046, 130}}; break;
    case Sfx::Error: n = {{220, 140}, {185, 200}}; break;
    case Sfx::Boot: n = {{392, 70}, {523, 70}, {659, 70}, {784, 160}}; break;
    case Sfx::Lock: n = {{880, 40}, {440, 80}}; break;
    case Sfx::Unlock: n = {{440, 40}, {880, 80}}; break;
    }
    PlayNotes(n, false);
}

// ---------------------------------------------------------------- RTTTL

static int NoteFreq(int semitone, int octave) {
    int midi = 12 * (octave + 1) + semitone;
    return (int)std::lround(440.0 * std::pow(2.0, (midi - 69) / 12.0));
}

bool ParseRtttl(const std::string& textIn, std::vector<Note>& notes, std::string* name, std::string* err) {
    notes.clear();
    std::string text;
    for (char c : textIn) if (!std::isspace((unsigned char)c)) text.push_back((char)std::tolower((unsigned char)c));
    size_t c1 = text.find(':');
    size_t c2 = c1 == std::string::npos ? std::string::npos : text.find(':', c1 + 1);
    if (c2 == std::string::npos) {
        if (err) *err = "RTTTL needs name:settings:notes";
        return false;
    }
    if (name) *name = Trim(textIn.substr(0, textIn.find(':')));
    int defDur = 4, defOct = 6, bpm = 63;
    for (const std::string& kv : Split(text.substr(c1 + 1, c2 - c1 - 1), ',')) {
        size_t eq = kv.find('=');
        if (eq == std::string::npos) continue;
        std::string k = kv.substr(0, eq);
        int v = atoi(kv.c_str() + eq + 1);
        if (k == "d" && v > 0) defDur = v;
        else if (k == "o" && v >= 3 && v <= 8) defOct = v;
        else if (k == "b" && v > 0) bpm = v;
    }
    bpm = std::clamp(bpm, 10, 900);
    for (const std::string& tok : Split(text.substr(c2 + 1), ',')) {
        if (tok.empty()) continue;
        size_t i = 0;
        int dur = 0;
        while (i < tok.size() && std::isdigit((unsigned char)tok[i])) dur = dur * 10 + (tok[i++] - '0');
        if (dur == 0) dur = defDur;
        if (i >= tok.size()) {
            if (err) *err = "missing note in '" + tok + "'";
            return false;
        }
        char letter = tok[i++];
        static const int kSemis[7] = {9, 11, 0, 2, 4, 5, 7}; // a b c d e f g
        int semi = -1;
        if (letter >= 'a' && letter <= 'g') semi = kSemis[letter - 'a'];
        else if (letter != 'p') {
            if (err) *err = std::string("bad note '") + letter + "'";
            return false;
        }
        bool dotted = false;
        if (i < tok.size() && tok[i] == '#') { semi++; i++; }
        if (i < tok.size() && tok[i] == '.') { dotted = true; i++; }
        int oct = defOct;
        if (i < tok.size() && std::isdigit((unsigned char)tok[i])) oct = tok[i++] - '0';
        if (i < tok.size() && tok[i] == '.') { dotted = true; i++; }
        if (i != tok.size()) {
            if (err) *err = "extra characters in '" + tok + "'";
            return false;
        }
        int ms = 240000 / (bpm * std::max(1, dur));
        if (dotted) ms = ms * 3 / 2;
        int freq = 0;
        if (semi >= 0) {
            if (semi >= 12) { semi -= 12; oct++; }
            freq = NoteFreq(semi, std::clamp(oct, 1, 9));
        }
        notes.push_back({freq, ms});
    }
    if (notes.empty()) {
        if (err) *err = "no notes";
        return false;
    }
    return true;
}

fs::path RingtoneDir() { return AppPath("ringtones"); }

bool LoadTune(const std::string& nameOrRtttl, std::vector<Note>& notes, std::string* err) {
    std::string src = Trim(nameOrRtttl);
    if (src.find(':') == std::string::npos) {
        std::string base = src;
        if (EndsWithI(base, ".rtttl")) base.resize(base.size() - 6);
        fs::path p = RingtoneDir() / Utf8ToPath(base + ".rtttl");
        std::error_code ec;
        if (!fs::exists(p, ec)) {
            if (err) *err = "no ringtone named '" + base + "'";
            return false;
        }
        src = Trim(ReadFileText(p, 64 * 1024));
    }
    return ParseRtttl(src, notes, nullptr, err);
}

std::vector<std::string> ListRingtones() {
    std::vector<std::string> out;
    std::error_code ec;
    for (auto& e : fs::directory_iterator(RingtoneDir(), ec)) {
        if (!e.is_regular_file()) continue;
        std::string f = PathToUtf8(e.path().filename());
        if (EndsWithI(f, ".rtttl")) out.push_back(f.substr(0, f.size() - 6));
    }
    std::sort(out.begin(), out.end());
    return out;
}

void WriteDefaultRingtones() {
    // Original WinPager tunes (RTTTL). Users can drop more *.rtttl files in the folder.
    static const char* kTunes[][2] = {
        {"alert", "alert:d=16,o=6,b=180:c,e,g,c7,8p,c,e,g,c7"},
        {"error", "error:d=8,o=4,b=160:c5,p,a,p,4f"},
        {"bonus", "bonus:d=16,o=5,b=200:c,e,g,c6,e6,g6,4c7"},
        {"warning", "warning:d=8,o=5,b=140:a,p,a,p,a,4p"},
        {"urgent", "urgent:d=32,o=6,b=200:e,c,e,c,e,c,e,c,8p,e,c,e,c,e,c,e,c"},
        {"chirp", "chirp:d=32,o=7,b=240:c,e,g,e,c"},
        {"ladder", "ladder:d=16,o=5,b=160:c,d,e,f,g,a,b,4c6"},
    };
    std::error_code ec;
    fs::create_directories(RingtoneDir(), ec);
    for (auto& t : kTunes) {
        fs::path p = RingtoneDir() / (std::string(t[0]) + ".rtttl");
        if (!fs::exists(p, ec)) WriteFileText(p, std::string(t[1]) + "\n");
    }
}

} // namespace wp
