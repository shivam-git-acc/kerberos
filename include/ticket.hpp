#pragma once
#include "crypto_utils.hpp"
#include <string>
#include <vector>
#include <map>
#include <set>
#include <cstdint>

// ─────────────────────────────────────────────────────────────────────────────
//  TicketPayload — inner content of TGT or Service Ticket
//  signable() returns bytes WITHOUT signatures (what AS/TGS signs)
//  serialise() returns signable() + signature list
// ─────────────────────────────────────────────────────────────────────────────
struct TicketPayload {
    std::string clientID;       // "alice" or "fileserver"
    std::string serviceID;      // "TGS" or "fileserver"
    uint64_t    issueTime  = 0;
    uint64_t    lifetime   = 0;
    std::vector<uint8_t> sessionKey;   // session_key_TGS or session_key_service
    uint32_t    keyVersion = 1;
    std::vector<SchnorrSig> signatures;

    std::vector<uint8_t> signable()   const;
    std::vector<uint8_t> serialise()  const;
    static TicketPayload deserialise(const std::vector<uint8_t> &data);
};

// ─────────────────────────────────────────────────────────────────────────────
//  EncryptedBlob — AES-256-CBC encrypted payload with IV prepended
// ─────────────────────────────────────────────────────────────────────────────
struct EncryptedBlob {
    std::vector<uint8_t> iv;
    std::vector<uint8_t> ciphertext;

    std::vector<uint8_t> serialise()  const;
    static EncryptedBlob deserialise(const std::vector<uint8_t> &data);

    static EncryptedBlob encrypt(const std::vector<uint8_t> &plain,
                                  const std::vector<uint8_t> &key);
    std::vector<uint8_t> decrypt(const std::vector<uint8_t> &key) const;
};

// ─────────────────────────────────────────────────────────────────────────────
//  Authenticator — built by client, encrypted under session key
// ─────────────────────────────────────────────────────────────────────────────
struct Authenticator {
    std::string clientID;
    std::string serviceID;
    uint64_t    timestamp = 0;

    std::vector<uint8_t> serialise()  const;
    static Authenticator deserialise(const std::vector<uint8_t> &data);
};

// ─────────────────────────────────────────────────────────────────────────────
//  Helper: serialise a SchnorrSig to/from bytes
// ─────────────────────────────────────────────────────────────────────────────
namespace SigSerial {
std::vector<uint8_t> encode(const SchnorrSig &sig);
SchnorrSig           decode(const std::vector<uint8_t> &data, size_t &pos);
} // namespace SigSerial
