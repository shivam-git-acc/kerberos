/*
 * as_node.cpp
 *
 * Authentication Server node.
 *
 * Usage:  ./as_node <nodeID> <port>
 *   nodeID: AS1, AS2, or AS3
 *   port:   e.g. 8001, 8002, 8003
 *
 * Reads keys from:
 *   keys/tgs.key         (TGS shared key)
 *   keys/<lower_id>.priv (own Schnorr private key)
 *   keys/pubkeys.conf    (all public keys, for cross-verification)
 */

#include "../include/authority.hpp"
#include <iostream>
#include <fstream>
#include <sstream>
#include <csignal>

static volatile bool g_stop = false;

static std::string readFile(const std::string &path) {
    std::ifstream f(path);
    if (!f) throw std::runtime_error("Cannot read " + path);
    std::ostringstream ss; ss << f.rdbuf();
    return ss.str();
}

static std::string trim(const std::string &s) {
    size_t a = s.find_first_not_of(" \t\r\n");
    size_t b = s.find_last_not_of (" \t\r\n");
    return (a == std::string::npos) ? "" : s.substr(a, b-a+1);
}

static void loadPubkeys(const std::string &path,
                        std::map<std::string, BigInt::Limbs> &out) {
    std::ifstream f(path);
    if (!f) { std::cerr << "Warning: cannot open " << path << "\n"; return; }
    std::string line;
    while (std::getline(f, line)) {
        if (line.empty() || line[0] == '#') continue;
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string id  = trim(line.substr(0, eq));
        std::string hex = trim(line.substr(eq+1));
        out[id] = BigInt::fromHex(hex);
    }
    std::cout << "Loaded " << out.size() << " public keys from " << path << "\n";
}

int main(int argc, char *argv[]) {
    if (argc < 3) {
        std::cerr << "Usage: " << argv[0] << " <nodeID> <port>\n";
        return 1;
    }
    std::string nodeID = argv[1];
    uint16_t    port   = (uint16_t)std::stoi(argv[2]);

    // Convert nodeID to lowercase for file names, e.g. AS1 → as1
    std::string lower = nodeID;
    std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);

    // Load TGS key
    auto tgsKeyHex  = trim(readFile("keys/tgs.key"));
    auto tgsKeyBytes = Util::hexToBytes(tgsKeyHex);

    // Create AS node (generates fresh keypair)
    ASNode node(nodeID, port, tgsKeyBytes);

    // Override keypair with persisted key
    auto privHex = trim(readFile("keys/" + lower + ".priv"));
    auto pubHex  = trim(readFile("keys/" + lower + ".pub"));
    node.keypair.x = BigInt::fromHex(privHex);
    node.keypair.y = BigInt::fromHex(pubHex);
    std::cout << "[" << nodeID << "] Loaded persisted Schnorr keypair.\n";

    // Load peer public keys (for display / future cross-checks)
    loadPubkeys("keys/pubkeys.conf", node.peerPubkeys);

    // Signal handler
    std::signal(SIGINT, [](int){ g_stop = true; });
    node.stopFlag = false;

    node.run();
    return 0;
}
