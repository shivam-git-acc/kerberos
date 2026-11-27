/*
 * network.cpp
 *
 * Minimal POSIX TCP helpers with 4-byte length-prefixed framing.
 * Also provides a simple key=value message format.
 */

#include "../include/network.hpp"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <netdb.h>
#include <cstring>
#include <stdexcept>
#include <sstream>
#include <iostream>
#include <iomanip>

namespace Net {

// ─────────────────────────────────────────────────────────────────────────────

static bool writeAll(int fd, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = write(fd, buf + sent, len - sent);
        if (n <= 0) return false;
        sent += n;
    }
    return true;
}

static bool readAll(int fd, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, buf + got, len - got);
        if (n <= 0) return false;
        got += n;
    }
    return true;
}

bool sendMsg(int fd, const std::vector<uint8_t> &data) {
    uint32_t len = (uint32_t)data.size();
    // Big-endian length prefix
    uint8_t hdr[4] = {
        (uint8_t)(len >> 24), (uint8_t)(len >> 16),
        (uint8_t)(len >>  8), (uint8_t)(len)
    };
    if (!writeAll(fd, hdr, 4)) return false;
    if (!data.empty() && !writeAll(fd, data.data(), data.size())) return false;
    return true;
}

std::vector<uint8_t> recvMsg(int fd) {
    uint8_t hdr[4];
    if (!readAll(fd, hdr, 4)) throw std::runtime_error("recvMsg: connection closed");
    uint32_t len = ((uint32_t)hdr[0] << 24) | ((uint32_t)hdr[1] << 16)
                 | ((uint32_t)hdr[2] <<  8) | (uint32_t)hdr[3];
    if (len > 16 * 1024 * 1024) throw std::runtime_error("recvMsg: message too large");
    std::vector<uint8_t> buf(len);
    if (len > 0 && !readAll(fd, buf.data(), len))
        throw std::runtime_error("recvMsg: partial read");
    return buf;
}

int connectTo(const std::string &host, uint16_t port) {
    struct hostent *he = gethostbyname(host.c_str());
    if (!he) return -1;

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(port);
    memcpy(&addr.sin_addr, he->h_addr_list[0], he->h_length);

    if (connect(fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

void runServer(uint16_t port,
               std::function<void(int)> handler,
               volatile bool &stopFlag) {
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) throw std::runtime_error("socket() failed");

    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port        = htons(port);

    if (bind(srv, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        close(srv);
        throw std::runtime_error("bind() failed on port " + std::to_string(port));
    }
    listen(srv, 16);

    // Set accept timeout so we can check stopFlag
    struct timeval tv;
    tv.tv_sec  = 1;
    tv.tv_usec = 0;
    setsockopt(srv, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    while (!stopFlag) {
        struct sockaddr_in cli;
        socklen_t len = sizeof(cli);
        int cfd = accept(srv, (struct sockaddr*)&cli, &len);
        if (cfd < 0) continue;
        handler(cfd);
        close(cfd);
    }
    close(srv);
}

std::vector<uint8_t> requestResponse(const std::string &host, uint16_t port,
                                     const std::vector<uint8_t> &request) {
    int fd = connectTo(host, port);
    if (fd < 0) throw std::runtime_error("Cannot connect to " + host + ":" + std::to_string(port));
    sendMsg(fd, request);
    auto resp = recvMsg(fd);
    close(fd);
    return resp;
}

} // namespace Net

// ─────────────────────────────────────────────────────────────────────────────
//  Msg::Fields  — simple key=value message format
// ─────────────────────────────────────────────────────────────────────────────

namespace Msg {

void Fields::set(const std::string &k, const std::string &v) {
    for (auto &p : kv) {
        if (p.first == k) { p.second = v; return; }
    }
    kv.push_back({k, v});
}

std::string Fields::get(const std::string &k, const std::string &def) const {
    for (auto &p : kv)
        if (p.first == k) return p.second;
    return def;
}

bool Fields::has(const std::string &k) const {
    for (auto &p : kv)
        if (p.first == k) return true;
    return false;
}

// Wire format: "key=value\n" lines, with value base64-like hex-encoded if needed
// We use a simple escaping: values containing '=' or '\n' are hex-encoded.
// Format line: "KEY=VALUE\n"  where VALUE is hex if it starts with "@"
// else raw string.

static std::string encodeVal(const std::string &v) {
    // Check if safe (printable ASCII, no = or \n)
    for (char c : v) {
        if (c == '\n' || c == '\r' || (uint8_t)c > 126) {
            // Hex encode
            std::ostringstream oss;
            oss << "@";
            for (uint8_t b : v)
                oss << std::hex << std::setw(2) << std::setfill('0') << (int)b;
            return oss.str();
        }
    }
    return v;
}

static std::string decodeVal(const std::string &v) {
    if (!v.empty() && v[0] == '@') {
        std::string hex = v.substr(1);
        std::string out;
        for (size_t i = 0; i + 1 < hex.size(); i += 2) {
            out += (char)(uint8_t)std::stoul(hex.substr(i,2), nullptr, 16);
        }
        return out;
    }
    return v;
}

std::vector<uint8_t> Fields::encode() const {
    std::string text;
    for (auto &p : kv) {
        text += p.first + "=" + encodeVal(p.second) + "\n";
    }
    return std::vector<uint8_t>(text.begin(), text.end());
}

Fields Fields::decode(const std::vector<uint8_t> &data) {
    return decode(std::string(data.begin(), data.end()));
}

Fields Fields::decode(const std::string &data) {
    Fields f;
    std::istringstream ss(data);
    std::string line;
    while (std::getline(ss, line)) {
        if (line.empty()) continue;
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string key = line.substr(0, eq);
        std::string val = decodeVal(line.substr(eq+1));
        f.kv.push_back({key, val});
    }
    return f;
}

} // namespace Msg
