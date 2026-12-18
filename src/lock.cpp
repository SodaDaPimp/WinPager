// PIN lock: salted, stretched SHA-256 through Windows CNG (bcrypt.dll).
#include "app.h"
#include <bcrypt.h>

namespace wp {

namespace {
std::string ToHex(const uint8_t* p, size_t n) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; i++) {
        s.push_back(d[p[i] >> 4]);
        s.push_back(d[p[i] & 15]);
    }
    return s;
}

bool FromHex(const std::string& h, std::vector<uint8_t>& out) {
    if (h.size() % 2) return false;
    out.clear();
    for (size_t i = 0; i < h.size(); i += 2) {
        int v = 0;
        for (int k = 0; k < 2; k++) {
            char c = h[i + k];
            v <<= 4;
            if (c >= '0' && c <= '9') v |= c - '0';
            else if (c >= 'a' && c <= 'f') v |= c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') v |= c - 'A' + 10;
            else return false;
        }
        out.push_back((uint8_t)v);
    }
    return true;
}

bool Stretch(const std::string& pin, const std::vector<uint8_t>& salt, std::string& hex) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return false;
    std::vector<uint8_t> buf(salt);
    buf.insert(buf.end(), pin.begin(), pin.end());
    uint8_t d[32];
    bool ok = true;
    for (int i = 0; i < 20000 && ok; i++) {
        BCRYPT_HASH_HANDLE h = nullptr;
        ok = BCryptCreateHash(alg, &h, nullptr, 0, nullptr, 0, 0) == 0 &&
             BCryptHashData(h, buf.data(), (ULONG)buf.size(), 0) == 0 && BCryptFinishHash(h, d, 32, 0) == 0;
        if (h) BCryptDestroyHash(h);
        buf.assign(d, d + 32);
        buf.insert(buf.end(), salt.begin(), salt.end());
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    if (ok) hex = ToHex(d, 32);
    return ok;
}
} // namespace

bool MakePinHash(const std::string& pin, std::string& saltHex, std::string& hashHex) {
    uint8_t salt[16];
    if (BCryptGenRandom(nullptr, salt, sizeof(salt), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) return false;
    saltHex = ToHex(salt, sizeof(salt));
    return Stretch(pin, std::vector<uint8_t>(salt, salt + 16), hashHex);
}

bool CheckPin(const std::string& pin, const std::string& saltHex, const std::string& hashHex) {
    std::vector<uint8_t> salt;
    if (!FromHex(saltHex, salt) || salt.empty()) return false;
    std::string h;
    if (!Stretch(pin, salt, h)) return false;
    // constant-time compare
    if (h.size() != hashHex.size()) return false;
    int diff = 0;
    for (size_t i = 0; i < h.size(); i++) diff |= h[i] ^ hashHex[i];
    return diff == 0;
}

} // namespace wp
