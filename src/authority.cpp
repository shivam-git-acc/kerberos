/*
 * authority.cpp — Complete implementation of the new Kerberos 2-of-3 scheme
 *
 * AS handles:
 *   PUBKEY_REQ  → return public key
 *   AS_REQ      → verify HMAC, build payload, sign, return enc_tgt + enc_response
 *   AS_REQ2     → verify HMAC, decrypt enc_payload, countersign, return enc_response
 *
 * TGS handles:
 *   PUBKEY_REQ    → return public key
 *   SVC_REGISTER  → service registers, store service_session_key
 *   TGS_REQ       → decrypt enc_tgt, decrypt authenticator, build ST, sign, return
 *   TGS_REQ2      → decrypt enc_tgt, decrypt authenticator + enc_st_payload, countersign
 */
#include "../include/authority.hpp"
#include <iostream>
#include <thread>
#include <set>
#include <unistd.h>

// ─────────────────────────────────────────────────────────────────────────────
//  AuthorityNode base
// ─────────────────────────────────────────────────────────────────────────────
AuthorityNode::AuthorityNode(const std::string &id_, uint16_t port_)
    : id(id_), port(port_) {}

void AuthorityNode::run(){
    std::cout<<"["<<id<<"] Starting on port "<<port<<"\n";
    Net::runServer(port,[this](int fd){this->handleClient(fd);},stopFlag);
}
void AuthorityNode::stop(){ stopFlag=true; }

SchnorrSig AuthorityNode::signPayload(const std::vector<uint8_t> &bytes){
    if(compromised){
        std::cout<<"["<<id<<"] WARNING: compromised — producing invalid sig\n";
        auto fakeKP=Schnorr::keygen(id+"_FAKE");
        return Schnorr::sign(fakeKP,bytes,id);
    }
    return Schnorr::sign(keypair,bytes,id);
}
std::string AuthorityNode::pubkeyHex() const { return BigInt::toHex(keypair.y); }

// ─────────────────────────────────────────────────────────────────────────────
//  ASNode
// ─────────────────────────────────────────────────────────────────────────────
ASNode::ASNode(const std::string &id_, uint16_t port_,
               const std::vector<uint8_t> &tgsKey)
    : AuthorityNode(id_,port_), tgsLongTermKey(tgsKey) {
    keypair=Schnorr::keygen(id_);
    std::cout<<"["<<id<<"] AS ready. Pub: "<<pubkeyHex().substr(0,16)<<"...\n";
}

void ASNode::handleClient(int fd){
    try{
        auto raw=Net::recvMsg(fd);
        auto req=Msg::Fields::decode(raw);
        std::string type=req.get("type");
        Msg::Fields rep;
        if(type=="PUBKEY_REQ"){
            rep.set("type","PUBKEY_REP");
            rep.set("authorityID",id);
            rep.set("pubkey",pubkeyHex());
        } else if(type=="AS_REQ"){
            rep=processASReq(req);
        } else if(type=="AS_REQ2"){
            rep=processASReq2(req);
        } else {
            rep.set("type","ERROR"); rep.set("reason","Unknown type: "+type);
        }
        Net::sendMsg(fd,rep.encode());
    } catch(std::exception &e){
        std::cerr<<"["<<id<<"] error: "<<e.what()<<"\n";
        Msg::Fields err; err.set("type","ERROR"); err.set("reason",e.what());
        try{Net::sendMsg(fd,err.encode());}catch(...){}
    }
}

// AS_REQ — First request
// Client/Service sends: entityID, entityType, timestamp, mac
// We verify HMAC, build payload, sign, encrypt, return enc_tgt + enc_response
Msg::Fields ASNode::processASReq(const Msg::Fields &req){
    std::string entityID   = req.get("entityID");
    std::string entityType = req.get("entityType"); // "client" or "service"
    std::string tsHex      = req.get("timestamp");
    std::string macHex     = req.get("mac");

    std::cout<<"["<<id<<"] AS_REQ from "<<entityID<<" (type="<<entityType<<")\n";

    // Derive long-term key
    auto ltk = Util::deriveKey(entityID, "LTKEY");

    // Verify HMAC(timestamp_bytes, ltk)
    auto tsBytes  = Util::hexToBytes(tsHex);
    auto macBytes = Util::hexToBytes(macHex);
    std::array<uint8_t,32> macArr;
    if(macBytes.size()!=32) throw std::runtime_error("Bad MAC size");
    std::copy(macBytes.begin(),macBytes.end(),macArr.begin());
    if(!HMAC_SHA256::verify(ltk, tsBytes, macArr))
        throw std::runtime_error("HMAC verification failed — identity not proven");

    // Check timestamp freshness
    uint64_t ts = 0;
    for(auto b:tsBytes) ts=(ts<<8)|b;
    uint64_t now = Util::unixTime();
    if(ts+300<now||ts>now+300)
        throw std::runtime_error("Timestamp stale — possible replay");

    // Build payload
    TicketPayload payload;
    payload.clientID   = entityID;
    payload.serviceID  = (entityType=="service") ? entityID : "TGS";
    payload.issueTime  = now;
    payload.lifetime   = (entityType=="service") ? 86400 : 28800;
    payload.sessionKey = Util::randomBytes(32);
    payload.keyVersion = keypair.version;

    auto signBytes = payload.signable();
    SchnorrSig sig1 = signPayload(signBytes);

    // enc_tgt / enc_reg — encrypted under TGS long-term key (opaque to entity)
    auto encTgt = EncryptedBlob::encrypt(payload.serialise(), tgsLongTermKey);

    // enc_response — for entity: sig1 + payload + sessionKey, encrypted under LTK
    // Serialise: [sig1_bytes][payload_bytes][sessionKey]
    auto sig1enc = SigSerial::encode(sig1);
    auto payloadBytes = payload.serialise();
    std::vector<uint8_t> responseInner;
    // Format: [4B sig1 len][sig1][4B payload len][payload][4B sk len][sk]
    auto wU32v=[](std::vector<uint8_t>&b,uint32_t v){
        b.push_back((v>>24)&0xFF);b.push_back((v>>16)&0xFF);
        b.push_back((v>>8)&0xFF);b.push_back(v&0xFF);};
    wU32v(responseInner,(uint32_t)sig1enc.size());
    responseInner.insert(responseInner.end(),sig1enc.begin(),sig1enc.end());
    wU32v(responseInner,(uint32_t)payloadBytes.size());
    responseInner.insert(responseInner.end(),payloadBytes.begin(),payloadBytes.end());
    wU32v(responseInner,(uint32_t)payload.sessionKey.size());
    responseInner.insert(responseInner.end(),payload.sessionKey.begin(),payload.sessionKey.end());

    auto encResponse = EncryptedBlob::encrypt(responseInner, ltk);

    Msg::Fields rep;
    rep.set("type",       "AS_REP");
    rep.set("authorityID",id);
    rep.set("enc_tgt",    Util::bytesToHex(encTgt.serialise()));
    rep.set("enc_response",Util::bytesToHex(encResponse.serialise()));
    return rep;
}

// AS_REQ2 — Second signature request
// Entity sends: entityID, timestamp, mac, enc_payload (payload encrypted under LTK)
// We verify HMAC, decrypt payload, countersign, return enc_response with sig2
Msg::Fields ASNode::processASReq2(const Msg::Fields &req){
    std::string entityID = req.get("entityID");
    std::string tsHex    = req.get("timestamp");
    std::string macHex   = req.get("mac");
    std::string encPayHex= req.get("enc_payload");

    std::cout<<"["<<id<<"] AS_REQ2 from "<<entityID<<"\n";

    auto ltk     = Util::deriveKey(entityID, "LTKEY");
    auto tsBytes = Util::hexToBytes(tsHex);
    auto macBytes= Util::hexToBytes(macHex);
    std::array<uint8_t,32> macArr;
    if(macBytes.size()!=32) throw std::runtime_error("Bad MAC size");
    std::copy(macBytes.begin(),macBytes.end(),macArr.begin());
    if(!HMAC_SHA256::verify(ltk, tsBytes, macArr))
        throw std::runtime_error("HMAC2 verification failed");

    uint64_t ts=0; for(auto b:tsBytes) ts=(ts<<8)|b;
    uint64_t now=Util::unixTime();
    if(ts+300<now||ts>now+300) throw std::runtime_error("Timestamp2 stale");

    // Decrypt enc_payload
    auto encPayBlob = EncryptedBlob::deserialise(Util::hexToBytes(encPayHex));
    auto payloadBytes= encPayBlob.decrypt(ltk);
    auto payload     = TicketPayload::deserialise(payloadBytes);

    // Check entityID matches payload
    if(payload.clientID != entityID)
        throw std::runtime_error("Payload entityID mismatch");

    // Sign same signable bytes
    auto signBytes = payload.signable();
    SchnorrSig sig2 = signPayload(signBytes);

    // enc_response: sig2 only, encrypted under LTK
    auto sig2enc = SigSerial::encode(sig2);
    std::vector<uint8_t> responseInner;
    auto wU32v=[](std::vector<uint8_t>&b,uint32_t v){
        b.push_back((v>>24)&0xFF);b.push_back((v>>16)&0xFF);
        b.push_back((v>>8)&0xFF);b.push_back(v&0xFF);};
    wU32v(responseInner,(uint32_t)sig2enc.size());
    responseInner.insert(responseInner.end(),sig2enc.begin(),sig2enc.end());

    auto encResponse = EncryptedBlob::encrypt(responseInner, ltk);

    Msg::Fields rep;
    rep.set("type",        "AS_REP2");
    rep.set("authorityID", id);
    rep.set("enc_response",Util::bytesToHex(encResponse.serialise()));
    return rep;
}

// ─────────────────────────────────────────────────────────────────────────────
//  TGSNode
// ─────────────────────────────────────────────────────────────────────────────

// Verify that a TicketPayload has >= 2 valid Schnorr signatures from
// distinct known AS authorities. Called after AES decryption of TGT/reg blob.
static void verifyTGTSignatures(
        const TicketPayload &payload,
        const std::map<std::string, BigInt::Limbs> &pubkeys) {

    auto signableBytes = payload.signable();
    std::set<std::string> verified;

    for (auto &sig : payload.signatures) {
        auto it = pubkeys.find(sig.authorityID);
        if (it == pubkeys.end()) continue;          // unknown authority
        if (verified.count(sig.authorityID)) continue; // duplicate authority

        // Schnorr verification: g^s == R * y^e mod p
        // e = SHA256(signableBytes || R || authorityID) mod q
        auto e   = Schnorr::challenge(signableBytes, sig.R, sig.authorityID);
        auto lhs = BigInt::powmod(SchnorrParams::G, sig.s, SchnorrParams::P);
        auto ye  = BigInt::powmod(it->second, e,     SchnorrParams::P);
        auto rhs = BigInt::mulmod(sig.R, ye,          SchnorrParams::P);

        if (BigInt::cmp(lhs, rhs) == 0)
            verified.insert(sig.authorityID);
    }

    if ((int)verified.size() < 2) {
        throw std::runtime_error(
            "TGT has only " + std::to_string(verified.size()) +
            " valid AS signature(s) — need 2. Possible single-authority forgery.");
    }
}

TGSNode::TGSNode(const std::string &id_, uint16_t port_,
                 const std::vector<uint8_t> &tgsKey)
    : AuthorityNode(id_,port_), tgsLongTermKey(tgsKey) {
    keypair=Schnorr::keygen(id_);
    std::cout<<"["<<id<<"] TGS ready. Pub: "<<pubkeyHex().substr(0,16)<<"...\n";
}

void TGSNode::handleClient(int fd){
    try{
        auto raw=Net::recvMsg(fd);
        auto req=Msg::Fields::decode(raw);
        std::string type=req.get("type");
        Msg::Fields rep;
        if(type=="PUBKEY_REQ"){
            rep.set("type","PUBKEY_REP");
            rep.set("authorityID",id);
            rep.set("pubkey",pubkeyHex());
        } else if(type=="SVC_REGISTER"){
            rep=processSvcRegister(req);
        } else if(type=="TGS_REQ"){
            rep=processTGSReq(req);
        } else if(type=="TGS_REQ2"){
            rep=processTGSReq2(req);
        } else {
            rep.set("type","ERROR"); rep.set("reason","Unknown type: "+type);
        }
        Net::sendMsg(fd,rep.encode());
    } catch(std::exception &e){
        std::cerr<<"["<<id<<"] error: "<<e.what()<<"\n";
        Msg::Fields err; err.set("type","ERROR"); err.set("reason",e.what());
        try{Net::sendMsg(fd,err.encode());}catch(...){}
    }
}

// SVC_REGISTER — Service sends enc_reg + enc_authenticator
// TGS decrypts enc_reg, gets service_session_key, stores it
Msg::Fields TGSNode::processSvcRegister(const Msg::Fields &req){
    std::string encRegHex  = req.get("enc_reg");
    std::string encAuthHex = req.get("enc_authenticator");

    std::cout<<"["<<id<<"] SVC_REGISTER\n";

    // Decrypt enc_reg using TGS long-term key
    auto encRegBlob  = EncryptedBlob::deserialise(Util::hexToBytes(encRegHex));
    auto regBytes    = encRegBlob.decrypt(tgsLongTermKey);
    auto regPayload  = TicketPayload::deserialise(regBytes);

    // Check not expired
    uint64_t now=Util::unixTime();
    if(regPayload.issueTime+regPayload.lifetime < now)
        throw std::runtime_error("Registration payload expired");

    // Verify 2-of-3 AS signatures on the registration payload
    // Ensures a single compromised AS cannot register a fake service
    verifyTGTSignatures(regPayload, asPubkeys);
    std::cout<<"["<<id<<"] Registration: 2-of-3 AS signatures verified.\n";

    auto svcSessionKey = regPayload.sessionKey;

    // Decrypt authenticator using service_session_key
    auto encAuthBlob = EncryptedBlob::deserialise(Util::hexToBytes(encAuthHex));
    auto authBytes   = encAuthBlob.decrypt(svcSessionKey);
    auto auth        = Authenticator::deserialise(authBytes);

    if(auth.timestamp+300<now||auth.timestamp>now+300)
        throw std::runtime_error("Registration authenticator stale");

    // Store service_session_key
    serviceKeys[regPayload.clientID] = svcSessionKey;
    std::cout<<"["<<id<<"] Registered service: "<<regPayload.clientID<<"\n";

    // Send confirmation
    std::vector<uint8_t> confInner;
    std::string ok="OK";
    confInner.insert(confInner.end(),ok.begin(),ok.end());
    auto encConf = EncryptedBlob::encrypt(confInner, svcSessionKey);

    Msg::Fields rep;
    rep.set("type","SVC_REG_OK");
    rep.set("enc_confirmation",Util::bytesToHex(encConf.serialise()));
    return rep;
}

// Helper: parse response inner bytes from AS_REP (sig + payload + sessionKey)
static void parseASRepInner(const std::vector<uint8_t> &inner,
                             SchnorrSig &sig, std::vector<uint8_t> &payloadBytes,
                             std::vector<uint8_t> &sessionKey){
    size_t pos=0;
    auto rU32=[&]()->uint32_t{
        if(pos+4>inner.size()) throw std::runtime_error("parse: short");
        uint32_t v=((uint32_t)inner[pos]<<24)|((uint32_t)inner[pos+1]<<16)|
                   ((uint32_t)inner[pos+2]<<8)|inner[pos+3]; pos+=4; return v;};
    auto rBytes=[&]()->std::vector<uint8_t>{
        uint32_t n=rU32();
        if(pos+n>inner.size()) throw std::runtime_error("parse: short bytes");
        std::vector<uint8_t> v(inner.begin()+pos,inner.begin()+pos+n);
        pos+=n; return v;};

    auto sig1enc=rBytes(); size_t p2=0; sig=SigSerial::decode(sig1enc,p2);
    payloadBytes=rBytes();
    sessionKey  =rBytes();
}

// TGS_REQ — First TGS request
// Client sends: enc_tgt, enc_authenticator
// TGS decrypts, builds ST, signs, returns enc_st + enc_response
Msg::Fields TGSNode::processTGSReq(const Msg::Fields &req){
    std::string encTgtHex  = req.get("enc_tgt");
    std::string encAuthHex = req.get("enc_authenticator");

    std::cout<<"["<<id<<"] TGS_REQ\n";

    // Decrypt enc_tgt
    auto encTgtBlob  = EncryptedBlob::deserialise(Util::hexToBytes(encTgtHex));
    auto tgtBytes    = encTgtBlob.decrypt(tgsLongTermKey);
    auto tgtPayload  = TicketPayload::deserialise(tgtBytes);

    uint64_t now=Util::unixTime();
    if(tgtPayload.issueTime+tgtPayload.lifetime < now)
        throw std::runtime_error("TGT expired");

    // Verify 2-of-3 AS Schnorr signatures on the TGT payload
    // g^s == R * y^e mod p  for each sig, using AS public keys
    // Protects against a single compromised AS forging a TGT alone
    verifyTGTSignatures(tgtPayload, asPubkeys);
    std::cout<<"["<<id<<"] TGT: 2-of-3 AS signatures verified.\n";

    auto sessionKeyTGS = tgtPayload.sessionKey;

    // Decrypt authenticator
    auto encAuthBlob = EncryptedBlob::deserialise(Util::hexToBytes(encAuthHex));
    auto authBytes   = encAuthBlob.decrypt(sessionKeyTGS);
    auto auth        = Authenticator::deserialise(authBytes);

    if(auth.clientID != tgtPayload.clientID)
        throw std::runtime_error("Authenticator clientID mismatch");
    if(auth.timestamp+300<now||auth.timestamp>now+300)
        throw std::runtime_error("Authenticator stale");

    std::string clientID  = auth.clientID;
    std::string serviceID = auth.serviceID;

    // Look up service_session_key
    if(!serviceKeys.count(serviceID))
        throw std::runtime_error("Service not registered: "+serviceID);
    auto svcSessionKey = serviceKeys[serviceID];

    // Build ST
    TicketPayload st;
    st.clientID   = clientID;
    st.serviceID  = serviceID;
    st.issueTime  = now;
    st.lifetime   = 3600;
    st.sessionKey = Util::randomBytes(32);
    st.keyVersion = keypair.version;

    auto stSignBytes = st.signable();
    SchnorrSig sig1_tgs = signPayload(stSignBytes);

    // enc_st — encrypted under service_session_key (opaque to client)
    auto encST = EncryptedBlob::encrypt(st.serialise(), svcSessionKey);

    // enc_response — for client: sig1_tgs + st_payload + session_key_service
    auto sig1enc     = SigSerial::encode(sig1_tgs);
    auto stPayload   = st.serialise();
    std::vector<uint8_t> responseInner;
    auto wU32v=[](std::vector<uint8_t>&b,uint32_t v){
        b.push_back((v>>24)&0xFF);b.push_back((v>>16)&0xFF);
        b.push_back((v>>8)&0xFF);b.push_back(v&0xFF);};
    wU32v(responseInner,(uint32_t)sig1enc.size());
    responseInner.insert(responseInner.end(),sig1enc.begin(),sig1enc.end());
    wU32v(responseInner,(uint32_t)stPayload.size());
    responseInner.insert(responseInner.end(),stPayload.begin(),stPayload.end());
    wU32v(responseInner,(uint32_t)st.sessionKey.size());
    responseInner.insert(responseInner.end(),st.sessionKey.begin(),st.sessionKey.end());

    auto encResponse = EncryptedBlob::encrypt(responseInner, sessionKeyTGS);

    Msg::Fields rep;
    rep.set("type",        "TGS_REP");
    rep.set("authorityID", id);
    rep.set("enc_st",      Util::bytesToHex(encST.serialise()));
    rep.set("enc_response",Util::bytesToHex(encResponse.serialise()));
    return rep;
}

// TGS_REQ2 — Second TGS signature request
// Client sends: enc_tgt, enc_authenticator, enc_st_payload
// TGS decrypts, verifies, countersigns ST, returns enc_response with sig2_tgs
Msg::Fields TGSNode::processTGSReq2(const Msg::Fields &req){
    std::string encTgtHex    = req.get("enc_tgt");
    std::string encAuthHex   = req.get("enc_authenticator");
    std::string encStPayHex  = req.get("enc_st_payload");

    std::cout<<"["<<id<<"] TGS_REQ2\n";

    // Decrypt enc_tgt
    auto encTgtBlob = EncryptedBlob::deserialise(Util::hexToBytes(encTgtHex));
    auto tgtBytes   = encTgtBlob.decrypt(tgsLongTermKey);
    auto tgtPayload = TicketPayload::deserialise(tgtBytes);

    uint64_t now=Util::unixTime();
    if(tgtPayload.issueTime+tgtPayload.lifetime < now)
        throw std::runtime_error("TGT expired");

    // Verify 2-of-3 AS signatures on TGT (same check as TGS_REQ)
    verifyTGTSignatures(tgtPayload, asPubkeys);
    std::cout<<"["<<id<<"] TGT2: 2-of-3 AS signatures verified.\n";

    auto sessionKeyTGS = tgtPayload.sessionKey;

    // Decrypt authenticator
    auto encAuthBlob = EncryptedBlob::deserialise(Util::hexToBytes(encAuthHex));
    auto authBytes   = encAuthBlob.decrypt(sessionKeyTGS);
    auto auth        = Authenticator::deserialise(authBytes);

    if(auth.clientID != tgtPayload.clientID)
        throw std::runtime_error("Authenticator2 clientID mismatch");
    if(auth.timestamp+300<now||auth.timestamp>now+300)
        throw std::runtime_error("Authenticator2 stale");

    // Decrypt enc_st_payload
    auto encStBlob  = EncryptedBlob::deserialise(Util::hexToBytes(encStPayHex));
    auto stPayBytes = encStBlob.decrypt(sessionKeyTGS);
    auto stPayload  = TicketPayload::deserialise(stPayBytes);

    // Verify consistency
    if(stPayload.clientID != auth.clientID)
        throw std::runtime_error("ST clientID mismatch");
    if(stPayload.serviceID != auth.serviceID)
        throw std::runtime_error("ST serviceID mismatch");

    // Sign same ST signable bytes
    SchnorrSig sig2_tgs = signPayload(stPayload.signable());

    // enc_response: sig2_tgs only, encrypted under session_key_TGS
    auto sig2enc = SigSerial::encode(sig2_tgs);
    std::vector<uint8_t> responseInner;
    auto wU32v=[](std::vector<uint8_t>&b,uint32_t v){
        b.push_back((v>>24)&0xFF);b.push_back((v>>16)&0xFF);
        b.push_back((v>>8)&0xFF);b.push_back(v&0xFF);};
    wU32v(responseInner,(uint32_t)sig2enc.size());
    responseInner.insert(responseInner.end(),sig2enc.begin(),sig2enc.end());

    auto encResponse = EncryptedBlob::encrypt(responseInner, sessionKeyTGS);

    Msg::Fields rep;
    rep.set("type",        "TGS_REP2");
    rep.set("authorityID", id);
    rep.set("enc_response",Util::bytesToHex(encResponse.serialise()));
    return rep;
}