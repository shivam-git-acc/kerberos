#pragma once
#include <vector>
#include <string>
#include <cstdint>
#include <array>
#include <fstream>

// ─────────────────────────────────────────────────────────────────────────────
//  BigInt: arbitrary-precision unsigned integers (little-endian 32-bit limbs)
// ─────────────────────────────────────────────────────────────────────────────
namespace BigInt {
using Limbs = std::vector<uint32_t>;
Limbs fromHex(const std::string &hex);
std::string toHex(const Limbs &n);
Limbs fromU64(uint64_t v);
int   cmp(const Limbs &a, const Limbs &b);
bool  isZero(const Limbs &n);
Limbs trim(Limbs n);
Limbs add(const Limbs &a, const Limbs &b);
Limbs sub(const Limbs &a, const Limbs &b);
Limbs mul(const Limbs &a, const Limbs &b);
Limbs mod(const Limbs &a, const Limbs &m);
Limbs addmod(const Limbs &a, const Limbs &b, const Limbs &m);
Limbs mulmod(const Limbs &a, const Limbs &b, const Limbs &m);
Limbs powmod(const Limbs &base, const Limbs &exp, const Limbs &mod);
std::vector<uint8_t> toBytes(const Limbs &n, size_t width = 0);
Limbs fromBytes(const std::vector<uint8_t> &bytes);
} // namespace BigInt

// ─────────────────────────────────────────────────────────────────────────────
//  Schnorr group parameters (257-bit verified safe prime)
// ─────────────────────────────────────────────────────────────────────────────
namespace SchnorrParams {
extern const std::string P_HEX;
extern const std::string Q_HEX;
extern const std::string G_HEX;
extern const BigInt::Limbs P;
extern const BigInt::Limbs Q;
extern const BigInt::Limbs G;
} // namespace SchnorrParams

// ─────────────────────────────────────────────────────────────────────────────
//  SHA-256 (manual FIPS 180-4)
// ─────────────────────────────────────────────────────────────────────────────
namespace SHA256 {
std::array<uint8_t,32> hash(const uint8_t *data, size_t len);
std::array<uint8_t,32> hash(const std::vector<uint8_t> &data);
std::array<uint8_t,32> hash(const std::string &data);
} // namespace SHA256

// ─────────────────────────────────────────────────────────────────────────────
//  HMAC-SHA256
// ─────────────────────────────────────────────────────────────────────────────
namespace HMAC_SHA256 {
std::array<uint8_t,32> compute(const std::vector<uint8_t> &key,
                                const std::vector<uint8_t> &data);
bool verify(const std::vector<uint8_t> &key,
            const std::vector<uint8_t> &data,
            const std::array<uint8_t,32> &mac);
} // namespace HMAC_SHA256

// ─────────────────────────────────────────────────────────────────────────────
//  AES-256-CBC (manual, PKCS#7 padding)
// ─────────────────────────────────────────────────────────────────────────────
namespace AES256CBC {
std::vector<uint8_t> encrypt(const std::vector<uint8_t> &plaintext,
                              const std::vector<uint8_t> &key,
                              const std::vector<uint8_t> &iv);
std::vector<uint8_t> decrypt(const std::vector<uint8_t> &ciphertext,
                              const std::vector<uint8_t> &key,
                              const std::vector<uint8_t> &iv);
} // namespace AES256CBC

// ─────────────────────────────────────────────────────────────────────────────
//  Schnorr keypair and signature
// ─────────────────────────────────────────────────────────────────────────────
struct SchnorrKeyPair {
    BigInt::Limbs x;     // private key ∈ Zq
    BigInt::Limbs y;     // public key  = g^x mod p
    uint32_t      version = 1;
};

struct SchnorrSig {
    BigInt::Limbs R;
    BigInt::Limbs s;
    std::string   authorityID;
    uint32_t      keyVersion = 1;
};

namespace Schnorr {
SchnorrKeyPair keygen(const std::string &id);
SchnorrSig     sign(const SchnorrKeyPair &kp,
                    const std::vector<uint8_t> &message,
                    const std::string &authorityID);
bool           verify(const SchnorrSig &sig,
                      const BigInt::Limbs &publicKey,
                      const std::vector<uint8_t> &message);
BigInt::Limbs  challenge(const std::vector<uint8_t> &m,
                         const BigInt::Limbs &R,
                         const std::string &IDi);
BigInt::Limbs  randomZq();
} // namespace Schnorr

// ─────────────────────────────────────────────────────────────────────────────
//  Utility helpers
// ─────────────────────────────────────────────────────────────────────────────
namespace Util {
std::string          bytesToHex(const std::vector<uint8_t> &v);
std::string          bytesToHex(const std::array<uint8_t,32> &a);
std::vector<uint8_t> hexToBytes(const std::string &hex);
std::vector<uint8_t> randomBytes(size_t n);
std::vector<uint8_t> deriveKey(const std::string &id, const std::string &suffix);
uint64_t             unixTime();
std::string          timestamp();
} // namespace Util
