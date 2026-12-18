// Recon exports: the scan table and single-AP snapshots as CSV (RFC 4180) and JSON.
#pragma once
#include "recon_types.h"

namespace wp {

std::string CsvField(const std::string& s);  // quoted only when needed, "" for "
std::string CsvText(const std::string& s);   // CsvField, and a leading = + - @ can't start a spreadsheet formula
std::string JsonString(const std::string& s);// "..." with JSON escapes (UTF-8 kept)
std::string IsoTime(int64_t unixTime);       // 2026-12-17T20:15:03 (local time)
std::string OuiPrefix(const std::string& bssid); // "3C:84:6A"
std::string BandText(int band);               // "2.4", "5", "6", "?"

std::string ReconCsv(const std::vector<ApInfo>& aps);
std::string ReconJson(const std::vector<ApInfo>& aps, int64_t when, const std::string& adapter,
                      const std::string& generator);
std::string ApSnapshotCsv(const ApInfo& a, const std::vector<RssiSample>& history);
std::string ApSnapshotJson(const ApInfo& a, const std::vector<RssiSample>& history, int64_t when,
                           const std::string& generator);

} // namespace wp
