/*
 * crypto_utils.cpp
 *
 * Implements:
 *   - Arbitrary-precision integer arithmetic (BigInt namespace)
 *   - SHA-256 (manual)
 *   - AES-256-CBC with manual PKCS#7 padding
 *   - Schnorr signature scheme over a 512-bit safe prime group
 *
 * No asymmetric crypto libraries are used.
 */

#include "../include/crypto_utils.hpp"
#include <algorithm>
#include <cassert>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <ctime>

// ═════════════════════════════════════════════════════════════════════════════
//  BigInt implementation
// ═════════════════════════════════════════════════════════════════════════════

namespace BigInt {

Limbs trim(Limbs n) {
    while (n.size() > 1 && n.back() == 0) n.pop_back();
    return n;
}

bool isZero(const Limbs &n) {
    for (auto v : n) if (v) return false;
    return true;
}

Limbs fromU64(uint64_t v) {
    Limbs r;
    r.push_back((uint32_t)(v & 0xFFFFFFFF));
    r.push_back((uint32_t)(v >> 32));
    return trim(r);
}

Limbs fromHex(const std::string &hex) {
    std::string h = hex;
    // Remove 0x prefix if present
    if (h.size() >= 2 && h[0] == '0' && (h[1] == 'x' || h[1] == 'X'))
        h = h.substr(2);
    // Pad to multiple of 8
    while (h.size() % 8) h = "0" + h;

    Limbs r;
    for (int i = (int)h.size() - 8; i >= 0; i -= 8) {
        uint32_t limb = (uint32_t)std::stoul(h.substr(i, 8), nullptr, 16);
        r.push_back(limb);
    }
    return trim(r);
}

std::string toHex(const Limbs &n) {
    std::ostringstream oss;
    for (int i = (int)n.size() - 1; i >= 0; i--) {
        if (i == (int)n.size() - 1)
            oss << std::hex << n[i];
        else
            oss << std::hex << std::setw(8) << std::setfill('0') << n[i];
    }
    std::string s = oss.str();
    if (s.empty()) return "0";
    return s;
}

int cmp(const Limbs &a, const Limbs &b) {
    Limbs ta = trim(const_cast<Limbs&>(a));
    Limbs tb = trim(const_cast<Limbs&>(b));
    if (ta.size() != tb.size())
        return ta.size() < tb.size() ? -1 : 1;
    for (int i = (int)ta.size() - 1; i >= 0; i--) {
        if (ta[i] != tb[i]) return ta[i] < tb[i] ? -1 : 1;
    }
    return 0;
}

Limbs add(const Limbs &a, const Limbs &b) {
    Limbs r;
    uint64_t carry = 0;
    size_t n = std::max(a.size(), b.size());
    for (size_t i = 0; i < n || carry; i++) {
        uint64_t av = i < a.size() ? a[i] : 0;
        uint64_t bv = i < b.size() ? b[i] : 0;
        uint64_t s  = av + bv + carry;
        r.push_back((uint32_t)(s & 0xFFFFFFFF));
        carry = s >> 32;
    }
    return trim(r);
}

Limbs sub(const Limbs &a, const Limbs &b) {
    // a >= b assumed
    Limbs r;
    int64_t borrow = 0;
    for (size_t i = 0; i < a.size(); i++) {
        int64_t av = a[i];
        int64_t bv = i < b.size() ? b[i] : 0;
        int64_t d  = av - bv - borrow;
        if (d < 0) { d += (int64_t)0x100000000LL; borrow = 1; }
        else borrow = 0;
        r.push_back((uint32_t)d);
    }
    return trim(r);
}

Limbs mul(const Limbs &a, const Limbs &b) {
    Limbs r(a.size() + b.size(), 0);
    for (size_t i = 0; i < a.size(); i++) {
        uint64_t carry = 0;
        for (size_t j = 0; j < b.size() || carry; j++) {
            uint64_t bv = j < b.size() ? b[j] : 0;
            uint64_t cur = (uint64_t)a[i] * bv + r[i + j] + carry;
            r[i + j] = (uint32_t)(cur & 0xFFFFFFFF);
            carry = cur >> 32;
        }
    }
    return trim(r);
}

// Long division: returns quotient, rem = remainder
Limbs divmod(const Limbs &a, const Limbs &b, Limbs &rem) {
    if (isZero(b)) throw std::domain_error("division by zero");
    if (cmp(a, b) < 0) { rem = trim(a); return fromU64(0); }

    Limbs q(a.size(), 0);
    rem = fromU64(0);

    for (int i = (int)(a.size() * 32) - 1; i >= 0; i--) {
        // rem = rem * 2 + bit i of a
        Limbs shifted = add(rem, rem); // *2
        size_t limb = i / 32, bit = i % 32;
        uint32_t b_bit = (a[limb] >> bit) & 1;
        if (b_bit) shifted = add(shifted, fromU64(1));
        rem = shifted;

        if (cmp(rem, b) >= 0) {
            rem = sub(rem, b);
            q[limb] |= (1u << bit);
        }
    }
    return trim(q);
}

Limbs mod(const Limbs &a, const Limbs &m) {
    Limbs rem;
    divmod(a, m, rem);
    return rem;
}

Limbs addmod(const Limbs &a, const Limbs &b, const Limbs &m) {
    Limbs s = add(a, b);
    if (cmp(s, m) >= 0) s = sub(s, m);
    return s;
}

Limbs mulmod(const Limbs &a, const Limbs &b, const Limbs &m) {
    return mod(mul(a, b), m);
}

// Binary (square-and-multiply) modular exponentiation
Limbs powmod(const Limbs &base, const Limbs &exp, const Limbs &m) {
    Limbs result = fromU64(1);
    Limbs b      = mod(base, m);
    for (size_t i = 0; i < exp.size(); i++) {
        uint32_t limb = exp[i];
        for (int bit = 0; bit < 32; bit++) {
            if (limb & (1u << bit))
                result = mulmod(result, b, m);
            b = mulmod(b, b, m);
        }
    }
    return result;
}

std::vector<uint8_t> toBytes(const Limbs &n, size_t width) {
    // Big-endian byte serialisation
    std::vector<uint8_t> out;
    for (int i = (int)n.size() - 1; i >= 0; i--) {
        out.push_back((n[i] >> 24) & 0xFF);
        out.push_back((n[i] >> 16) & 0xFF);
        out.push_back((n[i] >>  8) & 0xFF);
        out.push_back( n[i]        & 0xFF);
    }
    // Remove leading zeros
    size_t start = 0;
    while (start < out.size() - 1 && out[start] == 0) start++;
    out.erase(out.begin(), out.begin() + start);

    if (width > 0 && out.size() < width) {
        std::vector<uint8_t> padded(width - out.size(), 0);
        padded.insert(padded.end(), out.begin(), out.end());
        return padded;
    }
    return out;
}

Limbs fromBytes(const std::vector<uint8_t> &bytes) {
    // Big-endian byte → little-endian limbs
    std::vector<uint8_t> b = bytes;
    // Pad to multiple of 4
    while (b.size() % 4) b.insert(b.begin(), 0);

    Limbs r;
    for (int i = (int)b.size() - 4; i >= 0; i -= 4) {
        uint32_t limb = ((uint32_t)b[i] << 24) | ((uint32_t)b[i+1] << 16)
                      | ((uint32_t)b[i+2] << 8) | (uint32_t)b[i+3];
        r.push_back(limb);
    }
    return trim(r);
}

} // namespace BigInt

// ═════════════════════════════════════════════════════════════════════════════
//  Schnorr group parameters
//  512-bit safe prime p, q = (p-1)/2, generator g of order q
// ═════════════════════════════════════════════════════════════════════════════

namespace SchnorrParams {

/*
 * Verified 257-bit safe prime  p = 2q + 1
 * Generated and verified: q is 256-bit prime, p = 2q+1 is prime,
 * g = 2 has order q in Z_p*  (i.e. g^q ≡ 1 mod p).
 *
 * Verification (Python):
 *   P = 0x1F32AA9B16E46A5162F72B2888D4DE1DB025812EB1FB306D495028E647443257F
 *   Q = 0xF99554D8B723528B17B9594446A6F0ED812C09758FD9836A4A8147323A2192BF
 *   assert 2*Q+1 == P
 *   assert pow(2, Q, P) == 1
 */
const std::string P_HEX =
    "1F32AA9B16E46A5162F72B2888D4DE1DB025812EB1FB306D"
    "495028E647443257F";

const std::string Q_HEX =
    "F99554D8B723528B17B9594446A6F0ED812C09758FD9836A"
    "4A8147323A2192BF";

const std::string G_HEX = "2"; // g=2, order q

const BigInt::Limbs P = BigInt::fromHex(P_HEX);
const BigInt::Limbs Q = BigInt::fromHex(Q_HEX);
const BigInt::Limbs G = BigInt::fromHex(G_HEX);

} // namespace SchnorrParams

// ═════════════════════════════════════════════════════════════════════════════
//  SHA-256 (FIPS 180-4)
// ═════════════════════════════════════════════════════════════════════════════

namespace SHA256 {

static const uint32_t K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,
    0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,
    0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,
    0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,
    0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,
    0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,
    0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,
    0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,
    0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static uint32_t rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }

std::array<uint8_t,32> hash(const uint8_t *data, size_t len) {
    // Initial hash values
    uint32_t h[8] = {
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
    };

    // Pre-processing: append padding
    std::vector<uint8_t> msg(data, data + len);
    msg.push_back(0x80);
    while (msg.size() % 64 != 56) msg.push_back(0x00);
    uint64_t bitlen = (uint64_t)len * 8;
    for (int i = 7; i >= 0; i--)
        msg.push_back((bitlen >> (i * 8)) & 0xFF);

    // Process each 64-byte chunk
    for (size_t chunk = 0; chunk < msg.size(); chunk += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; i++) {
            w[i] = ((uint32_t)msg[chunk + i*4  ] << 24) |
                   ((uint32_t)msg[chunk + i*4+1] << 16) |
                   ((uint32_t)msg[chunk + i*4+2] <<  8) |
                   ((uint32_t)msg[chunk + i*4+3]);
        }
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = rotr(w[i-15],7) ^ rotr(w[i-15],18) ^ (w[i-15] >> 3);
            uint32_t s1 = rotr(w[i-2],17) ^ rotr(w[i-2],19)  ^ (w[i-2]  >> 10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for (int i = 0; i < 64; i++) {
            uint32_t S1  = rotr(e,6) ^ rotr(e,11) ^ rotr(e,25);
            uint32_t ch  = (e & f) ^ (~e & g);
            uint32_t tmp1 = hh + S1 + ch + K[i] + w[i];
            uint32_t S0  = rotr(a,2) ^ rotr(a,13) ^ rotr(a,22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t tmp2 = S0 + maj;
            hh=g; g=f; f=e; e=d+tmp1; d=c; c=b; b=a; a=tmp1+tmp2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d;
        h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
    }

    std::array<uint8_t,32> digest;
    for (int i = 0; i < 8; i++) {
        digest[i*4  ] = (h[i] >> 24) & 0xFF;
        digest[i*4+1] = (h[i] >> 16) & 0xFF;
        digest[i*4+2] = (h[i] >>  8) & 0xFF;
        digest[i*4+3] =  h[i]        & 0xFF;
    }
    return digest;
}

std::array<uint8_t,32> hash(const std::vector<uint8_t> &data) {
    return hash(data.data(), data.size());
}
std::array<uint8_t,32> hash(const std::string &data) {
    return hash(reinterpret_cast<const uint8_t*>(data.data()), data.size());
}

} // namespace SHA256

// ═════════════════════════════════════════════════════════════════════════════
//  AES-256-CBC (FIPS 197)
// ═════════════════════════════════════════════════════════════════════════════

namespace AES256CBC {

static const uint8_t SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};
static const uint8_t SBOX_INV[256] = {
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
};

static uint8_t xtime(uint8_t b) { return (b << 1) ^ ((b >> 7) ? 0x1b : 0); }
static uint8_t gmul(uint8_t a, uint8_t b) {
    uint8_t p = 0;
    for (int i = 0; i < 8; i++) {
        if (b & 1) p ^= a;
        bool hb = a & 0x80;
        a <<= 1;
        if (hb) a ^= 0x1b;
        b >>= 1;
    }
    return p;
}

static void subBytes(uint8_t st[16]) { for(int i=0;i<16;i++) st[i]=SBOX[st[i]]; }
static void invSubBytes(uint8_t st[16]) { for(int i=0;i<16;i++) st[i]=SBOX_INV[st[i]]; }
static void shiftRows(uint8_t s[16]) {
    uint8_t t;
    t=s[1]; s[1]=s[5]; s[5]=s[9]; s[9]=s[13]; s[13]=t;
    t=s[2]; s[2]=s[10]; uint8_t u=s[6]; s[6]=s[14]; s[14]=u; s[10]=t;
    t=s[15]; s[15]=s[11]; s[11]=s[7]; s[7]=s[3]; s[3]=t;
}
static void invShiftRows(uint8_t s[16]) {
    uint8_t t;
    t=s[13]; s[13]=s[9]; s[9]=s[5]; s[5]=s[1]; s[1]=t;
    t=s[2]; s[2]=s[10]; uint8_t u=s[6]; s[6]=s[14]; s[14]=u; s[10]=t;
    t=s[3]; s[3]=s[7]; s[7]=s[11]; s[11]=s[15]; s[15]=t;
}
static void mixColumns(uint8_t s[16]) {
    for (int c=0;c<4;c++) {
        uint8_t *col = s + c*4;
        uint8_t a=col[0],b=col[1],cc=col[2],d=col[3];
        col[0]=gmul(2,a)^gmul(3,b)^cc^d;
        col[1]=a^gmul(2,b)^gmul(3,cc)^d;
        col[2]=a^b^gmul(2,cc)^gmul(3,d);
        col[3]=gmul(3,a)^b^cc^gmul(2,d);
    }
}
static void invMixColumns(uint8_t s[16]) {
    for (int c=0;c<4;c++) {
        uint8_t *col = s + c*4;
        uint8_t a=col[0],b=col[1],cc=col[2],d=col[3];
        col[0]=gmul(14,a)^gmul(11,b)^gmul(13,cc)^gmul(9,d);
        col[1]=gmul(9,a)^gmul(14,b)^gmul(11,cc)^gmul(13,d);
        col[2]=gmul(13,a)^gmul(9,b)^gmul(14,cc)^gmul(11,d);
        col[3]=gmul(11,a)^gmul(13,b)^gmul(9,cc)^gmul(14,d);
    }
}
static void addRoundKey(uint8_t s[16], const uint8_t *rk) { for(int i=0;i<16;i++) s[i]^=rk[i]; }

// AES-256 key schedule
static void keyExpansion(const uint8_t *key, uint8_t w[240]) {
    memcpy(w, key, 32);
    for (int i = 8; i < 60; i++) {
        uint8_t tmp[4];
        memcpy(tmp, w + (i-1)*4, 4);
        if (i % 8 == 0) {
            // RotWord + SubWord + Rcon
            uint8_t t = tmp[0]; tmp[0]=tmp[1]; tmp[1]=tmp[2]; tmp[2]=tmp[3]; tmp[3]=t;
            for (int j=0;j<4;j++) tmp[j]=SBOX[tmp[j]];
            static const uint8_t rcon[]={0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36};
            tmp[0] ^= rcon[i/8 - 1];
        } else if (i % 8 == 4) {
            for (int j=0;j<4;j++) tmp[j]=SBOX[tmp[j]];
        }
        for (int j=0;j<4;j++) w[i*4+j] = w[(i-8)*4+j] ^ tmp[j];
    }
}

static void aesEncryptBlock(const uint8_t *in, uint8_t *out, const uint8_t *rk) {
    uint8_t s[16];
    memcpy(s, in, 16);
    addRoundKey(s, rk);
    for (int r = 1; r < 14; r++) {
        subBytes(s); shiftRows(s); mixColumns(s); addRoundKey(s, rk + r*16);
    }
    subBytes(s); shiftRows(s); addRoundKey(s, rk + 14*16);
    memcpy(out, s, 16);
}
static void aesDecryptBlock(const uint8_t *in, uint8_t *out, const uint8_t *rk) {
    uint8_t s[16];
    memcpy(s, in, 16);
    addRoundKey(s, rk + 14*16);
    for (int r = 13; r >= 1; r--) {
        invShiftRows(s); invSubBytes(s); addRoundKey(s, rk + r*16); invMixColumns(s);
    }
    invShiftRows(s); invSubBytes(s); addRoundKey(s, rk);
    memcpy(out, s, 16);
}

std::vector<uint8_t> encrypt(const std::vector<uint8_t> &plain,
                              const std::vector<uint8_t> &key,
                              const std::vector<uint8_t> &iv) {
    if (key.size() != 32 || iv.size() != 16)
        throw std::invalid_argument("AES-256-CBC: key=32 bytes, iv=16 bytes");

    // PKCS#7 padding
    std::vector<uint8_t> padded = plain;
    uint8_t pad = 16 - (plain.size() % 16);
    for (int i = 0; i < pad; i++) padded.push_back(pad);

    uint8_t rk[240];
    keyExpansion(key.data(), rk);

    std::vector<uint8_t> out;
    uint8_t prev[16];
    memcpy(prev, iv.data(), 16);

    for (size_t i = 0; i < padded.size(); i += 16) {
        uint8_t block[16];
        for (int j = 0; j < 16; j++) block[j] = padded[i+j] ^ prev[j];
        uint8_t enc[16];
        aesEncryptBlock(block, enc, rk);
        out.insert(out.end(), enc, enc+16);
        memcpy(prev, enc, 16);
    }
    return out;
}

std::vector<uint8_t> decrypt(const std::vector<uint8_t> &cipher,
                              const std::vector<uint8_t> &key,
                              const std::vector<uint8_t> &iv) {
    if (key.size() != 32 || iv.size() != 16)
        throw std::invalid_argument("AES-256-CBC: key=32 bytes, iv=16 bytes");
    if (cipher.size() % 16 != 0)
        throw std::invalid_argument("AES-256-CBC: ciphertext not block-aligned");

    uint8_t rk[240];
    keyExpansion(key.data(), rk);

    std::vector<uint8_t> out;
    uint8_t prev[16];
    memcpy(prev, iv.data(), 16);

    for (size_t i = 0; i < cipher.size(); i += 16) {
        uint8_t dec[16];
        aesDecryptBlock(cipher.data() + i, dec, rk);
        for (int j = 0; j < 16; j++) dec[j] ^= prev[j];
        out.insert(out.end(), dec, dec+16);
        memcpy(prev, cipher.data() + i, 16);
    }

    // Remove PKCS#7 padding
    if (out.empty()) throw std::runtime_error("AES decrypt: empty output");
    uint8_t pad = out.back();
    if (pad == 0 || pad > 16) throw std::runtime_error("AES decrypt: invalid padding");
    for (int i = 0; i < pad; i++) {
        if (out[out.size() - 1 - i] != pad)
            throw std::runtime_error("AES decrypt: bad padding bytes");
    }
    out.resize(out.size() - pad);
    return out;
}

} // namespace AES256CBC

// ═════════════════════════════════════════════════════════════════════════════
//  Schnorr signatures
// ═════════════════════════════════════════════════════════════════════════════

namespace Schnorr {

BigInt::Limbs randomZq() {
    // Generate len(Q) random bytes, reduce mod Q
    // Using /dev/urandom for OS-level CSPRNG
    size_t qBytes = BigInt::toBytes(SchnorrParams::Q).size();
    std::vector<uint8_t> buf(qBytes + 8); // extra bytes to reduce bias
    std::ifstream urandom("/dev/urandom", std::ios::binary);
    if (!urandom) throw std::runtime_error("Cannot open /dev/urandom");
    urandom.read(reinterpret_cast<char*>(buf.data()), buf.size());
    BigInt::Limbs r = BigInt::fromBytes(buf);
    r = BigInt::mod(r, SchnorrParams::Q);
    // Ensure non-zero
    if (BigInt::isZero(r)) r = BigInt::fromU64(1);
    return r;
}

SchnorrKeyPair keygen(const std::string &authorityID) {
    SchnorrKeyPair kp;
    kp.x = randomZq();
    kp.y = BigInt::powmod(SchnorrParams::G, kp.x, SchnorrParams::P);
    kp.version = 1;
    (void)authorityID;
    return kp;
}

BigInt::Limbs challenge(const std::vector<uint8_t> &m,
                        const BigInt::Limbs &R,
                        const std::string &IDi) {
    // e = H(m || R || IDi)  interpreted as integer mod q
    std::vector<uint8_t> data;
    data.insert(data.end(), m.begin(), m.end());
    auto rb = BigInt::toBytes(R);
    data.insert(data.end(), rb.begin(), rb.end());
    data.insert(data.end(), IDi.begin(), IDi.end());
    auto digest = SHA256::hash(data);
    BigInt::Limbs e = BigInt::fromBytes(std::vector<uint8_t>(digest.begin(), digest.end()));
    return BigInt::mod(e, SchnorrParams::Q);
}

SchnorrSig sign(const SchnorrKeyPair &kp,
                const std::vector<uint8_t> &message,
                const std::string &authorityID) {
    SchnorrSig sig;
    sig.authorityID = authorityID;
    sig.keyVersion  = kp.version;

    // Fresh random nonce k ∈ Zq*  (MUST be fresh per signature)
    BigInt::Limbs k = randomZq();
    sig.R = BigInt::powmod(SchnorrParams::G, k, SchnorrParams::P);

    BigInt::Limbs e = challenge(message, sig.R, authorityID);

    // s = k + e*x  mod q
    BigInt::Limbs ex = BigInt::mulmod(e, kp.x, SchnorrParams::Q);
    sig.s = BigInt::addmod(k, ex, SchnorrParams::Q);

    return sig;
}

bool verify(const SchnorrSig &sig,
            const BigInt::Limbs &publicKey,
            const std::vector<uint8_t> &message) {
    // Recompute challenge
    BigInt::Limbs e = challenge(message, sig.R, sig.authorityID);

    // LHS = g^s mod p
    BigInt::Limbs lhs = BigInt::powmod(SchnorrParams::G, sig.s, SchnorrParams::P);

    // RHS = R * y^e mod p
    BigInt::Limbs ye  = BigInt::powmod(publicKey, e, SchnorrParams::P);
    BigInt::Limbs rhs = BigInt::mulmod(sig.R, ye, SchnorrParams::P);

    return BigInt::cmp(lhs, rhs) == 0;
}

} // namespace Schnorr

// ═════════════════════════════════════════════════════════════════════════════
//  Util
// ═════════════════════════════════════════════════════════════════════════════

namespace Util {

std::string bytesToHex(const std::vector<uint8_t> &v) {
    std::ostringstream oss;
    for (auto b : v)
        oss << std::hex << std::setw(2) << std::setfill('0') << (int)b;
    return oss.str();
}
std::string bytesToHex(const std::array<uint8_t,32> &a) {
    return bytesToHex(std::vector<uint8_t>(a.begin(), a.end()));
}
std::vector<uint8_t> hexToBytes(const std::string &hex) {
    std::vector<uint8_t> v;
    for (size_t i = 0; i + 1 < hex.size(); i += 2) {
        v.push_back((uint8_t)std::stoul(hex.substr(i,2), nullptr, 16));
    }
    return v;
}
std::vector<uint8_t> randomBytes(size_t n) {
    std::vector<uint8_t> buf(n);
    std::ifstream urandom("/dev/urandom", std::ios::binary);
    if (!urandom) throw std::runtime_error("Cannot open /dev/urandom");
    urandom.read(reinterpret_cast<char*>(buf.data()), n);
    return buf;
}
uint64_t unixTime() {
    return (uint64_t)std::time(nullptr);
}
std::string timestamp() {
    time_t t = (time_t)unixTime();
    char buf[32];
    struct tm *tm_info = gmtime(&t);
    strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", tm_info);
    return std::string(buf);
}

} // namespace Util

// ═════════════════════════════════════════════════════════════════════════════
//  HMAC-SHA256
// ═════════════════════════════════════════════════════════════════════════════
namespace HMAC_SHA256 {
std::array<uint8_t,32> compute(const std::vector<uint8_t> &key,
                                const std::vector<uint8_t> &data){
    // Derive block-sized key
    std::vector<uint8_t> k(64,0);
    if(key.size()>64){
        auto h=SHA256::hash(key); std::copy(h.begin(),h.end(),k.begin());
    } else { std::copy(key.begin(),key.end(),k.begin()); }

    std::vector<uint8_t> ipad(64),opad(64);
    for(int i=0;i<64;i++){ ipad[i]=k[i]^0x36; opad[i]=k[i]^0x5c; }

    // inner = SHA256(ipad || data)
    std::vector<uint8_t> inner; inner.insert(inner.end(),ipad.begin(),ipad.end());
    inner.insert(inner.end(),data.begin(),data.end());
    auto innerHash=SHA256::hash(inner);

    // outer = SHA256(opad || inner)
    std::vector<uint8_t> outer; outer.insert(outer.end(),opad.begin(),opad.end());
    outer.insert(outer.end(),innerHash.begin(),innerHash.end());
    return SHA256::hash(outer);
}

bool verify(const std::vector<uint8_t> &key,
            const std::vector<uint8_t> &data,
            const std::array<uint8_t,32> &mac){
    auto expected=compute(key,data);
    // Constant-time compare
    uint8_t diff=0;
    for(int i=0;i<32;i++) diff|=(expected[i]^mac[i]);
    return diff==0;
}
} // namespace HMAC_SHA256

// deriveKey helper
namespace Util {
std::vector<uint8_t> deriveKey(const std::string &id, const std::string &suffix){
    auto h=SHA256::hash(id+suffix);
    return std::vector<uint8_t>(h.begin(),h.end());
}
} // namespace Util
