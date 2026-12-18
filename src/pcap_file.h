// Minimal classic .pcap writer (Wireshark-compatible), so saving a capture
// never depends on which pcap library version is installed.
#pragma once
#include "common.h"
#include <cstdio>

namespace wp {

class PcapFile {
public:
    ~PcapFile() { Close(); }
    bool Open(const fs::path& p, int linkType, uint32_t snaplen = 262144) {
        Close();
        f_ = _wfopen(p.c_str(), L"wb");
        if (!f_) return false;
        struct {
            uint32_t magic = 0xA1B2C3D4;
            uint16_t major = 2, minor = 4;
            int32_t zone = 0;
            uint32_t sigfigs = 0;
            uint32_t snap;
            uint32_t link;
        } h;
        h.snap = snaplen;
        h.link = (uint32_t)linkType;
        bytes_ = fwrite(&h, 1, sizeof(h), f_);
        return bytes_ == 24;
    }
    bool Write(uint32_t sec, uint32_t usec, const uint8_t* data, uint32_t caplen, uint32_t origLen) {
        if (!f_) return false;
        uint32_t rec[4] = {sec, usec, caplen, origLen};
        size_t n = fwrite(rec, 1, sizeof(rec), f_);
        n += fwrite(data, 1, caplen, f_);
        bytes_ += n;
        return n == sizeof(rec) + caplen;
    }
    void Flush() { if (f_) fflush(f_); }
    void Close() {
        if (f_) fclose(f_);
        f_ = nullptr;
    }
    bool IsOpen() const { return f_ != nullptr; }
    uint64_t Bytes() const { return bytes_; }

private:
    FILE* f_ = nullptr;
    uint64_t bytes_ = 0;
};

} // namespace wp
