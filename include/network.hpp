#pragma once
#include <string>
#include <vector>
#include <cstdint>
#include <functional>

// ─────────────────────────────────────────────────────────────────────────────
//  TCP helpers — 4-byte big-endian length-prefixed framing
//  runServer() spawns one thread per client
// ─────────────────────────────────────────────────────────────────────────────
namespace Net {
bool                 sendMsg(int fd, const std::vector<uint8_t> &data);
std::vector<uint8_t> recvMsg(int fd);
int                  connectTo(const std::string &host, uint16_t port);
void                 runServer(uint16_t port,
                               std::function<void(int)> handler,
                               volatile bool &stopFlag);
std::vector<uint8_t> requestResponse(const std::string &host, uint16_t port,
                                     const std::vector<uint8_t> &request);
} // namespace Net

// ─────────────────────────────────────────────────────────────────────────────
//  Msg::Fields — key=value line-based message format
// ─────────────────────────────────────────────────────────────────────────────
namespace Msg {
struct Fields {
    std::vector<std::pair<std::string,std::string>> kv;
    void        set(const std::string &k, const std::string &v);
    std::string get(const std::string &k, const std::string &def = "") const;
    bool        has(const std::string &k) const;
    std::vector<uint8_t> encode() const;
    static Fields decode(const std::vector<uint8_t> &data);
    static Fields decode(const std::string &data);
};
} // namespace Msg
