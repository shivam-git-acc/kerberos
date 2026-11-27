#include "../include/ticket.hpp"
#include <stdexcept>
#include <cstring>
#include <sstream>

// ── Wire format helpers ───────────────────────────────────────────────────────
static void wU32(std::vector<uint8_t> &b, uint32_t v){
    b.push_back((v>>24)&0xFF); b.push_back((v>>16)&0xFF);
    b.push_back((v>>8)&0xFF);  b.push_back(v&0xFF);
}
static void wU64(std::vector<uint8_t> &b, uint64_t v){
    for(int i=7;i>=0;i--) b.push_back((v>>(i*8))&0xFF);
}
static void wBytes(std::vector<uint8_t> &b, const std::vector<uint8_t> &d){
    wU32(b,(uint32_t)d.size()); b.insert(b.end(),d.begin(),d.end());
}
static void wStr(std::vector<uint8_t> &b, const std::string &s){
    wBytes(b,std::vector<uint8_t>(s.begin(),s.end()));
}
static uint32_t rU32(const std::vector<uint8_t> &b, size_t &p){
    if(p+4>b.size()) throw std::runtime_error("deserialise: short (u32)");
    uint32_t v=((uint32_t)b[p]<<24)|((uint32_t)b[p+1]<<16)|((uint32_t)b[p+2]<<8)|b[p+3];
    p+=4; return v;
}
static uint64_t rU64(const std::vector<uint8_t> &b, size_t &p){
    if(p+8>b.size()) throw std::runtime_error("deserialise: short (u64)");
    uint64_t v=0; for(int i=0;i<8;i++) v=(v<<8)|b[p+i]; p+=8; return v;
}
static std::vector<uint8_t> rBytes(const std::vector<uint8_t> &b, size_t &p){
    uint32_t n=rU32(b,p);
    if(p+n>b.size()) throw std::runtime_error("deserialise: short (bytes)");
    std::vector<uint8_t> v(b.begin()+p,b.begin()+p+n); p+=n; return v;
}
static std::string rStr(const std::vector<uint8_t> &b, size_t &p){
    auto v=rBytes(b,p); return std::string(v.begin(),v.end());
}

// ── SigSerial ─────────────────────────────────────────────────────────────────
namespace SigSerial {
std::vector<uint8_t> encode(const SchnorrSig &sig){
    std::vector<uint8_t> b;
    wStr(b,BigInt::toHex(sig.R));
    wStr(b,BigInt::toHex(sig.s));
    wStr(b,sig.authorityID);
    wU32(b,sig.keyVersion);
    return b;
}
SchnorrSig decode(const std::vector<uint8_t> &data, size_t &pos){
    SchnorrSig sig;
    sig.R           = BigInt::fromHex(rStr(data,pos));
    sig.s           = BigInt::fromHex(rStr(data,pos));
    sig.authorityID = rStr(data,pos);
    sig.keyVersion  = rU32(data,pos);
    return sig;
}
} // namespace SigSerial

// ── TicketPayload ─────────────────────────────────────────────────────────────
std::vector<uint8_t> TicketPayload::signable() const {
    std::vector<uint8_t> b;
    wStr(b,clientID); wStr(b,serviceID);
    wU64(b,issueTime); wU64(b,lifetime);
    wBytes(b,sessionKey); wU32(b,keyVersion);
    return b;
}

std::vector<uint8_t> TicketPayload::serialise() const {
    std::vector<uint8_t> b = signable();
    wU32(b,(uint32_t)signatures.size());
    for(auto &sig:signatures){
        auto enc=SigSerial::encode(sig);
        wBytes(b,enc);
    }
    return b;
}

TicketPayload TicketPayload::deserialise(const std::vector<uint8_t> &data){
    TicketPayload tp; size_t pos=0;
    tp.clientID   = rStr(data,pos);
    tp.serviceID  = rStr(data,pos);
    tp.issueTime  = rU64(data,pos);
    tp.lifetime   = rU64(data,pos);
    tp.sessionKey = rBytes(data,pos);
    tp.keyVersion = rU32(data,pos);
    uint32_t nsigs=rU32(data,pos);
    for(uint32_t i=0;i<nsigs;i++){
        auto enc=rBytes(data,pos);
        size_t p2=0;
        tp.signatures.push_back(SigSerial::decode(enc,p2));
    }
    return tp;
}

// ── EncryptedBlob ─────────────────────────────────────────────────────────────
EncryptedBlob EncryptedBlob::encrypt(const std::vector<uint8_t> &plain,
                                      const std::vector<uint8_t> &key){
    EncryptedBlob b;
    b.iv         = Util::randomBytes(16);
    b.ciphertext = AES256CBC::encrypt(plain,key,b.iv);
    return b;
}

std::vector<uint8_t> EncryptedBlob::decrypt(const std::vector<uint8_t> &key) const {
    return AES256CBC::decrypt(ciphertext,key,iv);
}

std::vector<uint8_t> EncryptedBlob::serialise() const {
    std::vector<uint8_t> b;
    b.insert(b.end(),iv.begin(),iv.end());
    wBytes(b,ciphertext);
    return b;
}

EncryptedBlob EncryptedBlob::deserialise(const std::vector<uint8_t> &data){
    EncryptedBlob b;
    if(data.size()<16) throw std::runtime_error("EncryptedBlob: too short");
    b.iv=std::vector<uint8_t>(data.begin(),data.begin()+16);
    size_t pos=16;
    b.ciphertext=rBytes(data,pos);
    return b;
}

// ── Authenticator ─────────────────────────────────────────────────────────────
std::vector<uint8_t> Authenticator::serialise() const {
    std::vector<uint8_t> b;
    wStr(b,clientID); wStr(b,serviceID); wU64(b,timestamp);
    return b;
}

Authenticator Authenticator::deserialise(const std::vector<uint8_t> &data){
    Authenticator a; size_t pos=0;
    a.clientID  = rStr(data,pos);
    a.serviceID = rStr(data,pos);
    a.timestamp = rU64(data,pos);
    return a;
}
