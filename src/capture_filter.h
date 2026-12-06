// Shared WinDivert capture filter text — production engine and LinkHelmProbe.
// Keeping one builder prevents the diagnostic tool from silently testing a
// stale, hand-copied filter string (v0.6.4 review §06).
#pragma once

#include <cstdint>
#include <string>

namespace linkhelm {

inline std::string BuildCaptureFilterText(const std::string& phone8,
                                          uint16_t local_port) {
    std::string f =
        "(outbound and !loopback and !impostor and ip.DstAddr != " +
        phone8 + " and (tcp or udp))";
    // DNS to the phone itself must be captured so it can be remapped.
    f += " or (outbound and !loopback and !impostor and ip.DstAddr == " +
         phone8 + " and udp.DstPort == 53)";
    f += " or (outbound and !loopback and !impostor and ipv6)";
    f += " or (tcp.SrcPort == " + std::to_string(local_port) +
         " and !impostor)";
    return f;
}

}  // namespace linkhelm
