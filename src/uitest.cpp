#include "uitest.h"
#include <algorithm>
#include <cstdio>

namespace wp {

std::vector<UiTestStep> LoadUiTestScript(const fs::path& file, std::string& error) {
    std::vector<UiTestStep> steps;
    std::string text = ReadFileText(file, 1024 * 1024);
    if (text.empty()) {
        error = "cannot read " + PathToUtf8(file);
        return steps;
    }
    int lineNo = 0;
    for (std::string line : Split(text, '\n')) {
        lineNo++;
        line = Trim(line);
        if (line.empty() || line[0] == '#') continue;
        size_t sp = line.find(' ');
        std::string op = ToLower(sp == std::string::npos ? line : line.substr(0, sp));
        std::string arg = sp == std::string::npos ? "" : Trim(line.substr(sp + 1));
        if (op == "keys" || op == "key") {
            // "keys down,down,a" or "keys down*3,a" = one press per step
            for (std::string k : Split(arg, ',')) {
                k = ToLower(Trim(k));
                int times = 1;
                size_t star = k.find('*');
                if (star != std::string::npos) {
                    times = std::max(1, atoi(k.c_str() + star + 1));
                    k = k.substr(0, star);
                }
                for (int i = 0; i < times; i++) steps.push_back({"key", k});
            }
        } else if (op == "text" || op == "wait" || op == "shot" || op == "log") {
            steps.push_back({op, arg});
        } else {
            error = Fmt("line %d: unknown step '%s'", lineNo, op.c_str());
            return {};
        }
    }
    return steps;
}

// PNG with "stored" (uncompressed) deflate blocks: no zlib needed.
namespace {
uint32_t Crc(const uint8_t* p, size_t n, uint32_t c = 0xFFFFFFFFu) {
    static uint32_t table[256];
    static bool init = false;
    if (!init) {
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t v = i;
            for (int k = 0; k < 8; k++) v = (v & 1) ? 0xEDB88320u ^ (v >> 1) : v >> 1;
            table[i] = v;
        }
        init = true;
    }
    for (size_t i = 0; i < n; i++) c = table[(c ^ p[i]) & 0xFF] ^ (c >> 8);
    return c;
}
void Be32(std::string& s, uint32_t v) {
    s.push_back((char)(v >> 24));
    s.push_back((char)(v >> 16));
    s.push_back((char)(v >> 8));
    s.push_back((char)v);
}
void Chunk(std::string& out, const char* type, const std::string& data) {
    Be32(out, (uint32_t)data.size());
    std::string td = std::string(type, 4) + data;
    out += td;
    Be32(out, Crc(reinterpret_cast<const uint8_t*>(td.data()), td.size()) ^ 0xFFFFFFFFu);
}
} // namespace

bool WritePngRgba(const fs::path& file, int w, int h, const uint8_t* rgba, size_t stride) {
    std::string raw;
    raw.reserve((size_t)h * (w * 4 + 1));
    for (int y = 0; y < h; y++) {
        raw.push_back(0);
        const uint8_t* row = rgba + (size_t)y * stride;
        for (int x = 0; x < w; x++) {
            raw.append(reinterpret_cast<const char*>(row + x * 4), 3);
            raw.push_back('\xFF');
        }
    }
    std::string z = "\x78\x01";
    uint32_t a = 1, b = 0;
    for (unsigned char c : raw) {
        a = (a + c) % 65521;
        b = (b + a) % 65521;
    }
    size_t pos = 0;
    do {
        size_t n = std::min<size_t>(65535, raw.size() - pos);
        bool last = pos + n >= raw.size();
        z.push_back(last ? 1 : 0);
        z.push_back((char)(n & 0xFF));
        z.push_back((char)(n >> 8));
        z.push_back((char)(~n & 0xFF));
        z.push_back((char)((~n >> 8) & 0xFF));
        z.append(raw, pos, n);
        pos += n;
    } while (pos < raw.size());
    Be32(z, (b << 16) | a);
    std::string png = "\x89PNG\r\n\x1a\n";
    std::string ihdr;
    Be32(ihdr, (uint32_t)w);
    Be32(ihdr, (uint32_t)h);
    ihdr += std::string("\x08\x06\x00\x00\x00", 5);
    Chunk(png, "IHDR", ihdr);
    Chunk(png, "IDAT", z);
    Chunk(png, "IEND", "");
    std::error_code ec;
    fs::create_directories(file.parent_path(), ec);
    FILE* f = _wfopen(file.c_str(), L"wb");
    if (!f) return false;
    bool ok = fwrite(png.data(), 1, png.size(), f) == png.size();
    fclose(f);
    return ok;
}

} // namespace wp
