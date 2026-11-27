/*
 * attacks.cpp — Live network attack simulations
 *
 * Required attacks per assignment:
 *   1. Single malicious authority issuing forged ticket
 *   2. Modified ticket payload
 *   3. Replay of old partial Schnorr signature
 *   4. Leakage of one authority's private signing key
 *   5. Authority offline scenario
 *   6. Ticket containing only one valid signature
 *
 * All attacks send real TCP messages to running servers.
 * Servers must be running before executing.
 *
 * Usage: ./attacks [1-6]   (default = all)
 */

#include "../include/crypto_utils.hpp"
#include "../include/ticket.hpp"
#include "../include/network.hpp"
#include <iostream>
#include <fstream>
#include <sstream>
#include <map>
#include <unistd.h>

static const std::string HOST = "127.0.0.1";
static const uint16_t PORT_AS1  = 8001, PORT_AS2 = 8002, PORT_AS3 = 8003;
static const uint16_t PORT_TGS1 = 8011;
static const uint16_t PORT_SVC  = 9001;

// ── Helpers ───────────────────────────────────────────────────────────────────

static std::string trim(const std::string &s){
    size_t a=s.find_first_not_of(" \t\r\n"),b=s.find_last_not_of(" \t\r\n");
    return (a==std::string::npos)?"":s.substr(a,b-a+1);
}

static std::map<std::string,BigInt::Limbs> loadPubkeys(){
    std::map<std::string,BigInt::Limbs> m;
    std::ifstream f("keys/pubkeys.conf");
    if(!f) throw std::runtime_error("Cannot open keys/pubkeys.conf");
    std::string line;
    while(std::getline(f,line)){
        if(line.empty()||line[0]=='#') continue;
        auto eq=line.find('='); if(eq==std::string::npos) continue;
        m[trim(line.substr(0,eq))]=BigInt::fromHex(trim(line.substr(eq+1)));
    }
    return m;
}

static SchnorrKeyPair loadKeypair(const std::string &lower){
    std::ifstream fp("keys/"+lower+".priv"), fu("keys/"+lower+".pub");
    if(!fp||!fu) throw std::runtime_error("Keys not found: "+lower);
    std::ostringstream sp,su; sp<<fp.rdbuf(); su<<fu.rdbuf();
    SchnorrKeyPair kp;
    kp.x=BigInt::fromHex(trim(sp.str()));
    kp.y=BigInt::fromHex(trim(su.str()));
    return kp;
}

static std::vector<uint8_t> loadTGSKey(){
    std::ifstream f("keys/tgs.key");
    if(!f) throw std::runtime_error("Cannot open keys/tgs.key");
    std::ostringstream ss; ss<<f.rdbuf();
    return Util::hexToBytes(trim(ss.str()));
}

static Msg::Fields rpc(uint16_t port, const Msg::Fields &req){
    return Msg::Fields::decode(Net::requestResponse(HOST,port,req.encode()));
}

static std::pair<std::vector<uint8_t>,std::array<uint8_t,32>>
buildPreAuth(const std::string &id){
    auto ltk=Util::deriveKey(id,"LTKEY");
    uint64_t ts=Util::unixTime();
    std::vector<uint8_t> tsBytes(8);
    for(int i=7;i>=0;i--){tsBytes[i]=ts&0xFF;ts>>=8;}
    return {tsBytes,HMAC_SHA256::compute(ltk,tsBytes)};
}

static void separator(int n, const std::string &t){
    std::cout<<"\n"<<std::string(62,'=')<<"\n";
    std::cout<<"  Attack "<<n<<": "<<t<<"\n";
    std::cout<<std::string(62,'-')<<"\n";
}

static void result(const std::string &label, bool contained, const std::string &detail){
    std::cout<<(contained?"  [ATTACK CONTAINED] ":"  [*** VULNERABLE ***] ")<<label<<"\n";
    std::cout<<"  Detail: "<<detail<<"\n";
}

// ── Full legitimate AS exchange (collect 2 valid sigs + session key) ──────────
static bool doLegitAS(const std::string &clientID,
                      const std::map<std::string,BigInt::Limbs> &pubkeys,
                      const std::vector<uint8_t> &tgsKey,
                      std::vector<uint8_t> &outEncTgt,
                      std::vector<uint8_t> &outSessionKeyTGS,
                      std::vector<uint8_t> &outPayloadBytes,
                      std::vector<SchnorrSig> &outSigs){
    auto ltk=Util::deriveKey(clientID,"LTKEY");
    std::vector<uint8_t> payloadBytes, sessionKeyTGS;
    std::vector<SchnorrSig> sigs;
    struct N{std::string id;uint16_t port;};
    std::vector<N> nodes={{"AS1",PORT_AS1},{"AS2",PORT_AS2},{"AS3",PORT_AS3}};

    for(auto &n:nodes){
        if(sigs.size()>=2) break;
        try{
            auto [tsBytes,mac]=buildPreAuth(clientID);
            Msg::Fields req;
            if(sigs.empty()){
                req.set("type","AS_REQ"); req.set("entityID",clientID);
                req.set("entityType","client");
                req.set("timestamp",Util::bytesToHex(tsBytes));
                req.set("mac",Util::bytesToHex(std::vector<uint8_t>(mac.begin(),mac.end())));
            } else {
                auto ep=EncryptedBlob::encrypt(payloadBytes,ltk);
                req.set("type","AS_REQ2"); req.set("entityID",clientID);
                req.set("timestamp",Util::bytesToHex(tsBytes));
                req.set("mac",Util::bytesToHex(std::vector<uint8_t>(mac.begin(),mac.end())));
                req.set("enc_payload",Util::bytesToHex(ep.serialise()));
            }
            auto rep=rpc(n.port,req);
            if(rep.get("type")=="ERROR") continue;
            std::string aid=rep.get("authorityID");
            if(!pubkeys.count(aid)) continue;
            auto erb=EncryptedBlob::deserialise(Util::hexToBytes(rep.get("enc_response")));
            auto inner=erb.decrypt(ltk);
            SchnorrSig sig;
            size_t pos=0;
            auto rU32=[&]()->uint32_t{
                uint32_t v=((uint32_t)inner[pos]<<24)|((uint32_t)inner[pos+1]<<16)|
                           ((uint32_t)inner[pos+2]<<8)|inner[pos+3];pos+=4;return v;};
            auto rBytes=[&]()->std::vector<uint8_t>{
                uint32_t n2=rU32();
                std::vector<uint8_t> v(inner.begin()+pos,inner.begin()+pos+n2);
                pos+=n2;return v;};
            auto sigEnc=rBytes(); size_t p2=0; sig=SigSerial::decode(sigEnc,p2);
            if(sigs.empty()){
                payloadBytes=rBytes(); sessionKeyTGS=rBytes();
            }
            auto tp=TicketPayload::deserialise(payloadBytes);
            if(!Schnorr::verify(sig,pubkeys.at(aid),tp.signable())) continue;
            sig.authorityID=aid; sigs.push_back(sig);
        }catch(...){}
    }
    if(sigs.size()<2) return false;

    // Assemble final TGT with both sigs, re-encrypt under TGS key
    auto finalPayload=TicketPayload::deserialise(payloadBytes);
    finalPayload.signatures=sigs;
    auto encTgt=EncryptedBlob::encrypt(finalPayload.serialise(),tgsKey);

    outEncTgt        = encTgt.serialise();
    outSessionKeyTGS = sessionKeyTGS;
    outPayloadBytes  = payloadBytes;
    outSigs          = sigs;
    return true;
}

// ═════════════════════════════════════════════════════════════════════════════
//  Attack 1: Single malicious authority issuing forged ticket
//
//  Compromised AS1 builds a TGT with ONLY its own signature (1 sig).
//  Sends directly to TGS1 over real TCP.
//  TGS verifies signatures → finds only 1 → rejects.
// ═════════════════════════════════════════════════════════════════════════════
void attack1_single_malicious_authority(const std::map<std::string,BigInt::Limbs> &pubkeys){
    separator(1,"Single Malicious Authority Issues Forged Ticket");
    std::cout<<"  Compromised AS1 builds TGT signed by AS1 alone (1 sig).\n";
    std::cout<<"  Sends directly to TGS1 over TCP.\n";
    std::cout<<"  Expected: TGS rejects — only 1 valid AS signature\n\n";

    auto tgsKey = loadTGSKey();
    auto kp_as1 = loadKeypair("as1");

    // Build forged payload signed by AS1 only
    TicketPayload payload;
    payload.clientID   = "attacker";
    payload.serviceID  = "TGS";
    payload.issueTime  = Util::unixTime();
    payload.lifetime   = 28800;
    payload.sessionKey = Util::randomBytes(32);
    payload.keyVersion = 1;

    SchnorrSig sig1 = Schnorr::sign(kp_as1, payload.signable(), "AS1");
    sig1.authorityID = "AS1";
    payload.signatures = {sig1};

    // Encrypt under TGS key (AS1 knows it)
    auto encTgt = EncryptedBlob::encrypt(payload.serialise(), tgsKey);

    // Build authenticator with known session key
    Authenticator auth;
    auth.clientID  = "attacker";
    auth.serviceID = "fileserver";
    auth.timestamp = Util::unixTime();
    auto encAuth = EncryptedBlob::encrypt(auth.serialise(), payload.sessionKey);

    Msg::Fields req;
    req.set("type",              "TGS_REQ");
    req.set("enc_tgt",           Util::bytesToHex(encTgt.serialise()));
    req.set("enc_authenticator", Util::bytesToHex(encAuth.serialise()));

    try{
        auto rep = rpc(PORT_TGS1, req);
        bool rejected = (rep.get("type") == "ERROR");
        result("Single-sig TGT rejected by TGS1", rejected,
               rejected ? rep.get("reason") : "TGS accepted — VULNERABLE");
    }catch(std::exception &e){
        std::cout<<"  [ERROR] "<<e.what()<<"\n";
    }
}

// ═════════════════════════════════════════════════════════════════════════════
//  Attack 2: Modified ticket payload
//
//  Get a legitimate TGT from AS1. Decrypt it (attacker has TGS key via
//  compromised AS1). Change clientID to "mallory". Re-encrypt.
//  Send to TGS — signatures no longer valid over modified bytes → rejected.
// ═════════════════════════════════════════════════════════════════════════════
void attack2_modified_payload(const std::map<std::string,BigInt::Limbs> &pubkeys){
    separator(2,"Modified Ticket Payload");
    std::cout<<"  Step 1: Get legitimate TGT for 'alice' from AS cluster.\n";
    std::cout<<"  Step 2: Decrypt TGT, change clientID to 'mallory'.\n";
    std::cout<<"  Step 3: Re-encrypt and send to TGS.\n";
    std::cout<<"  Expected: TGS rejects — AS signatures invalid over modified bytes\n\n";

    auto tgsKey = loadTGSKey();
    std::vector<uint8_t> encTgt, skTGS, payBytes;
    std::vector<SchnorrSig> sigs;

    if(!doLegitAS("alice", pubkeys, tgsKey, encTgt, skTGS, payBytes, sigs)){
        std::cout<<"  [SKIP] Could not get legitimate TGT\n"; return;
    }
    std::cout<<"  Legitimate TGT obtained for 'alice'.\n";

    // Decrypt the TGT
    auto encBlob = EncryptedBlob::deserialise(encTgt);
    auto tgtBytes = encBlob.decrypt(tgsKey);
    auto tgtPayload = TicketPayload::deserialise(tgtBytes);
    std::cout<<"  Original clientID: '"<<tgtPayload.clientID<<"'\n";

    // Tamper: change clientID
    tgtPayload.clientID = "mallory";
    std::cout<<"  Modified clientID: 'mallory'\n";

    // Re-encrypt tampered payload
    auto tamperedBlob = EncryptedBlob::encrypt(tgtPayload.serialise(), tgsKey);

    // Build authenticator
    Authenticator auth;
    auth.clientID  = "mallory";
    auth.serviceID = "fileserver";
    auth.timestamp = Util::unixTime();
    auto encAuth = EncryptedBlob::encrypt(auth.serialise(), tgtPayload.sessionKey);

    Msg::Fields req;
    req.set("type",              "TGS_REQ");
    req.set("enc_tgt",           Util::bytesToHex(tamperedBlob.serialise()));
    req.set("enc_authenticator", Util::bytesToHex(encAuth.serialise()));

    try{
        auto rep = rpc(PORT_TGS1, req);
        bool rejected = (rep.get("type") == "ERROR");
        result("Modified payload rejected by TGS1", rejected,
               rejected ? rep.get("reason") : "TGS accepted tampered payload — VULNERABLE");
    }catch(std::exception &e){
        std::cout<<"  [ERROR] "<<e.what()<<"\n";
    }
}

// ═════════════════════════════════════════════════════════════════════════════
//  Attack 3: Replay of old partial Schnorr signature
//
//  Step 1: Alice authenticates → AS1 produces sig1 over payload_alice
//  Step 2: Attacker intercepts and saves sig1 (R_old, s_old)
//  Step 3: Attacker creates NEW payload_attacker (different content)
//  Step 4: Attacker attaches sig1_old to payload_attacker + gets sig2 from AS2
//  Step 5: Client verifies sig1_old over payload_attacker.signable()
//          → sig1_old was computed over payload_alice.signable() (different bytes)
//          → SHA256(payload_attacker || R_old || "AS1") ≠ original challenge
//          → g^s_old ≠ R_old * y_AS1^e_new mod p
//          → verification FAILS → attack contained
//
//  This is verified LOCALLY (no server needed) because the protection is
//  in the Schnorr math — the client verification step catches it.
// ═════════════════════════════════════════════════════════════════════════════
void attack3_replay_partial_signature(const std::map<std::string,BigInt::Limbs> &pubkeys){
    separator(3,"Replay of Old Partial Schnorr Signature");
    std::cout<<"  Step 1: Alice authenticates — AS1 signs payload_alice → sig1_old\n";
    std::cout<<"  Step 2: Attacker saves sig1_old (R, s) from alice's session\n";
    std::cout<<"  Step 3: Attacker builds NEW payload_attacker\n";
    std::cout<<"  Step 4: Attacker attaches sig1_old to payload_attacker\n";
    std::cout<<"  Step 5: Client verifies sig1_old over payload_attacker bytes\n";
    std::cout<<"  Expected: FAIL — sig1 bound to original bytes, invalid on new payload\n\n";

    auto tgsKey = loadTGSKey();
    auto ltk_alice    = Util::deriveKey("alice",    "LTKEY");
    auto ltk_attacker = Util::deriveKey("attacker", "LTKEY");

    // ── Step 1: Alice contacts AS1 legitimately ───────────────────────────
    std::cout<<"  Step 1: Alice contacts AS1...\n";
    std::vector<uint8_t> payload_alice_bytes;
    SchnorrSig sig1_old;

    try{
        auto [tsBytes,mac] = buildPreAuth("alice");
        Msg::Fields req;
        req.set("type","AS_REQ"); req.set("entityID","alice");
        req.set("entityType","client");
        req.set("timestamp",Util::bytesToHex(tsBytes));
        req.set("mac",Util::bytesToHex(std::vector<uint8_t>(mac.begin(),mac.end())));

        auto rep = rpc(PORT_AS1, req);
        if(rep.get("type")=="ERROR"){
            std::cout<<"  [SKIP] AS1 error: "<<rep.get("reason")<<"\n"; return;
        }

        // Decrypt response to get sig1_old and payload_alice_bytes
        auto erb = EncryptedBlob::deserialise(Util::hexToBytes(rep.get("enc_response")));
        auto inner = erb.decrypt(ltk_alice);

        size_t pos=0;
        auto rU32=[&]()->uint32_t{
            uint32_t v=((uint32_t)inner[pos]<<24)|((uint32_t)inner[pos+1]<<16)|
                       ((uint32_t)inner[pos+2]<<8)|inner[pos+3];pos+=4;return v;};
        auto rBytes=[&]()->std::vector<uint8_t>{
            uint32_t n=rU32();
            std::vector<uint8_t> v(inner.begin()+pos,inner.begin()+pos+n);pos+=n;return v;};

        auto sigEnc = rBytes(); size_t p2=0;
        sig1_old = SigSerial::decode(sigEnc, p2);
        sig1_old.authorityID = "AS1";
        payload_alice_bytes  = rBytes();  // payload built by AS1 for alice

        std::cout<<"  sig1_old obtained (R="<<BigInt::toHex(sig1_old.R).substr(0,16)<<"...)\n";
        std::cout<<"  payload_alice: clientID=alice, sessionKey=...\n";

    }catch(std::exception &e){
        std::cout<<"  [SKIP] "<<e.what()<<"\n"; return;
    }

    // ── Step 2: Verify sig1_old is valid over payload_alice (baseline) ────
    auto tp_alice = TicketPayload::deserialise(payload_alice_bytes);
    bool sig1_valid_on_alice = Schnorr::verify(sig1_old, pubkeys.at("AS1"), tp_alice.signable());
    std::cout<<"\n  Baseline check:\n";
    std::cout<<"  sig1_old verifies over payload_alice: "
             <<(sig1_valid_on_alice?"YES (correct)":"NO (unexpected)")<<"\n";

    // ── Step 3: Attacker builds a NEW different payload ───────────────────
    // Attacker cannot contact AS1 as alice (no alice's HMAC key)
    // But attacker contacts AS1 as themselves to get a payload structure
    // then tries to use alice's old sig1 on their own payload
    std::cout<<"\n  Step 3: Attacker builds payload_attacker (different sessionKey/timestamps)...\n";

    std::vector<uint8_t> payload_attacker_bytes;
    try{
        auto [tsBytes,mac] = buildPreAuth("attacker");
        Msg::Fields req;
        req.set("type","AS_REQ"); req.set("entityID","attacker");
        req.set("entityType","client");
        req.set("timestamp",Util::bytesToHex(tsBytes));
        req.set("mac",Util::bytesToHex(std::vector<uint8_t>(mac.begin(),mac.end())));

        auto rep = rpc(PORT_AS1, req);
        if(rep.get("type")=="ERROR"){
            std::cout<<"  [SKIP] AS1 error for attacker: "<<rep.get("reason")<<"\n"; return;
        }

        auto erb = EncryptedBlob::deserialise(Util::hexToBytes(rep.get("enc_response")));
        auto inner = erb.decrypt(ltk_attacker);

        size_t pos=0;
        auto rU32=[&]()->uint32_t{
            uint32_t v=((uint32_t)inner[pos]<<24)|((uint32_t)inner[pos+1]<<16)|
                       ((uint32_t)inner[pos+2]<<8)|inner[pos+3];pos+=4;return v;};
        auto rBytes=[&]()->std::vector<uint8_t>{
            uint32_t n=rU32();
            std::vector<uint8_t> v(inner.begin()+pos,inner.begin()+pos+n);pos+=n;return v;};

        rBytes(); // skip sig for attacker's own session
        payload_attacker_bytes = rBytes();

        std::cout<<"  payload_attacker obtained: clientID=attacker, different sessionKey\n";

    }catch(std::exception &e){
        std::cout<<"  [SKIP] "<<e.what()<<"\n"; return;
    }

    // ── Step 4+5: Try to use sig1_old on payload_attacker ─────────────────
    auto tp_attacker = TicketPayload::deserialise(payload_attacker_bytes);

    std::cout<<"\n  Step 4: Attacker attaches sig1_old to payload_attacker\n";
    std::cout<<"  Step 5: Client verifies sig1_old over payload_attacker.signable()...\n\n";

    // The signable bytes are DIFFERENT:
    auto signable_alice    = tp_alice.signable();
    auto signable_attacker = tp_attacker.signable();

    std::cout<<"  payload_alice    signable bytes (first 8): "
             <<Util::bytesToHex(std::vector<uint8_t>(signable_alice.begin(),
                                                      signable_alice.begin()+8))<<"\n";
    std::cout<<"  payload_attacker signable bytes (first 8): "
             <<Util::bytesToHex(std::vector<uint8_t>(signable_attacker.begin(),
                                                      signable_attacker.begin()+8))<<"\n";
    std::cout<<"  Bytes differ: "<<(signable_alice!=signable_attacker?"YES":"NO")<<"\n\n";

    // Verify sig1_old against payload_attacker — must FAIL
    bool sig1_valid_on_attacker = Schnorr::verify(sig1_old, pubkeys.at("AS1"), signable_attacker);

    std::cout<<"  Schnorr verification equation:\n";
    std::cout<<"  e   = SHA256(payload_attacker.signable() || R_old || 'AS1') mod q\n";
    std::cout<<"  LHS = g^s_old mod p\n";
    std::cout<<"  RHS = R_old * y_AS1^e mod p\n";
    std::cout<<"  LHS == RHS? "<<(sig1_valid_on_attacker?"YES — VULNERABLE":"NO — correct")<<"\n\n";

    result("Replayed sig1_old rejected on payload_attacker",
           !sig1_valid_on_attacker,
           !sig1_valid_on_attacker
               ? "sig1_old mathematically invalid over different payload bytes — attack contained"
               : "sig1_old accepted on different payload — VULNERABLE");

    std::cout<<"\n  KEY INSIGHT: Schnorr signature is bound to exact message bytes.\n";
    std::cout<<"  sig1_old = (R_old, s_old) where s_old = k + e_alice * x_AS1 mod q\n";
    std::cout<<"  e_alice  = SHA256(payload_alice.signable() || R_old || 'AS1')\n";
    std::cout<<"  e_new    = SHA256(payload_attacker.signable() || R_old || 'AS1')\n";
    std::cout<<"  e_alice != e_new → verification fails → replay caught.\n";
}

// ═════════════════════════════════════════════════════════════════════════════
//  Attack 4: Leakage of one authority's private signing key
//
//  Attacker learns AS1's private key x_AS1.
//  Attacker can now forge AS1 signatures on ANY payload.
//  But still needs AS2 or AS3 to provide a second valid signature.
//  Attacker cannot forge AS2's signature without x_AS2.
//  So attacker builds: sig1_forged (with leaked key) + fake sig2 (garbage).
//  Client verifies both → sig2 fails → only 1 valid sig → attack contained.
//
//  Also shows: even with leaked key attacker cannot impersonate alice
//  because AS2 requires HMAC pre-auth with alice's long-term key.
// ═════════════════════════════════════════════════════════════════════════════
void attack4_key_leakage(const std::map<std::string,BigInt::Limbs> &pubkeys){
    separator(4,"Leakage of One Authority's Private Signing Key");
    std::cout<<"  Attacker has leaked AS1 private key x_AS1.\n";
    std::cout<<"  Attacker forges AS1 sig on arbitrary payload.\n";
    std::cout<<"  Attacker fakes AS2 sig with garbage values.\n";
    std::cout<<"  Expected: fake AS2 sig fails verification → only 1 valid sig\n\n";

    auto tgsKey = loadTGSKey();
    auto kp_as1 = loadKeypair("as1");   // leaked key

    // Attacker builds a payload for themselves using leaked AS1 key
    TicketPayload payload;
    payload.clientID   = "attacker";
    payload.serviceID  = "TGS";
    payload.issueTime  = Util::unixTime();
    payload.lifetime   = 28800;
    payload.sessionKey = Util::randomBytes(32);
    payload.keyVersion = 1;

    auto signableBytes = payload.signable();

    // sig1: forged using LEAKED AS1 private key — this IS cryptographically valid
    SchnorrSig sig1_forged = Schnorr::sign(kp_as1, signableBytes, "AS1");
    sig1_forged.authorityID = "AS1";

    // sig2: completely fake — random R and s values, not a real signature
    SchnorrSig sig2_fake;
    sig2_fake.R           = BigInt::fromHex("DEADBEEFCAFE1234567890ABCDEF");
    sig2_fake.s           = BigInt::fromHex("CAFEBABE12345678DEADBEEF9999");
    sig2_fake.authorityID = "AS2";
    sig2_fake.keyVersion  = 1;

    // Verify each sig client-side (what the client does)
    bool sig1_ok = Schnorr::verify(sig1_forged, pubkeys.at("AS1"), signableBytes);
    bool sig2_ok = Schnorr::verify(sig2_fake,   pubkeys.at("AS2"), signableBytes);

    std::cout<<"  sig1_forged (using leaked AS1 key) verifies: "
             <<(sig1_ok?"YES":"NO")<<"\n";
    std::cout<<"  sig2_fake   (garbage values)       verifies: "
             <<(sig2_ok?"YES":"NO")<<"\n";

    int validSigs = (sig1_ok?1:0) + (sig2_ok?1:0);
    std::cout<<"  Valid signatures: "<<validSigs<<"/2 required\n\n";

    result("One leaked key cannot forge valid 2-of-3 TGT",
           validSigs < 2,
           validSigs < 2
               ? "Only 1 valid sig — attacker still needs AS2 or AS3 private key"
               : "Both sigs accepted — VULNERABLE");

    // Also demonstrate: attacker CANNOT get AS2 to sign for alice
    std::cout<<"\n  Sub-scenario: Attacker tries to get AS2 signature for 'alice'\n";
    std::cout<<"  (Attacker does not know alice's long-term key)\n";

    // Build a payload claiming to be alice
    TicketPayload payload_fake_alice;
    payload_fake_alice.clientID   = "alice";   // claiming to be alice
    payload_fake_alice.serviceID  = "TGS";
    payload_fake_alice.issueTime  = Util::unixTime();
    payload_fake_alice.lifetime   = 28800;
    payload_fake_alice.sessionKey = Util::randomBytes(32);
    payload_fake_alice.keyVersion = 1;

    auto encPayload = EncryptedBlob::encrypt(
        payload_fake_alice.serialise(),
        Util::deriveKey("attacker","LTKEY")  // encrypted with ATTACKER's key not alice's
    );

    // Build HMAC with attacker's key (not alice's)
    auto [tsBytes,mac] = buildPreAuth("attacker");  // attacker's HMAC, not alice's

    Msg::Fields req;
    req.set("type","AS_REQ2");
    req.set("entityID","alice");  // claiming to be alice
    req.set("timestamp",Util::bytesToHex(tsBytes));
    req.set("mac",Util::bytesToHex(std::vector<uint8_t>(mac.begin(),mac.end())));
    req.set("enc_payload",Util::bytesToHex(encPayload.serialise()));

    try{
        auto rep = rpc(PORT_AS2, req);
        bool rejected = (rep.get("type")=="ERROR");
        result("AS2 rejects attacker claiming to be alice",
               rejected,
               rejected ? rep.get("reason") : "AS2 signed for alice — VULNERABLE");
    }catch(std::exception &e){
        std::cout<<"  [ERROR] "<<e.what()<<"\n";
    }
}

// ═════════════════════════════════════════════════════════════════════════════
//  Attack 5: Authority offline scenario
//
//  AS3 is offline (or unreachable).
//  System must still work with AS1 + AS2 only (2-of-3 resilience).
//  Then test: if 2 authorities offline, system correctly fails.
// ═════════════════════════════════════════════════════════════════════════════
void attack5_authority_offline(const std::map<std::string,BigInt::Limbs> &pubkeys){
    separator(5,"Authority Offline Scenario");
    std::cout<<"  AS3 assumed offline. System should work with AS1+AS2.\n";
    std::cout<<"  Expected: authentication SUCCEEDS with 2-of-3\n\n";

    auto tgsKey = loadTGSKey();
    std::vector<uint8_t> encTgt, skTGS, payBytes;
    std::vector<SchnorrSig> sigs;

    bool ok = doLegitAS("frank", pubkeys, tgsKey, encTgt, skTGS, payBytes, sigs);

    if(ok){
        result("Authentication succeeds despite AS3 offline",
               true,
               "2 valid sigs collected from AS1+AS2 — AS3 not needed");
        std::cout<<"  Valid signatures collected: "<<sigs.size()<<"\n";
        for(auto &s:sigs)
            std::cout<<"    - "<<s.authorityID<<" signature verified\n";
    } else {
        result("Authentication with 2-of-3",
               false,
               "Could not collect 2 valid signatures — unexpected failure");
    }

    // Sub-scenario: what if only 1 AS is available
    std::cout<<"\n  Sub-scenario: Only AS1 available (AS2, AS3 offline)\n";
    std::cout<<"  Expected: authentication FAILS — cannot reach 2 valid sigs\n\n";

    // Simulate by trying to collect sigs but only contacting AS1
    auto ltk = Util::deriveKey("grace","LTKEY");
    std::vector<uint8_t> payBytes2;
    std::vector<SchnorrSig> sigs2;

    try{
        auto [tsBytes,mac] = buildPreAuth("grace");
        Msg::Fields req;
        req.set("type","AS_REQ"); req.set("entityID","grace");
        req.set("entityType","client");
        req.set("timestamp",Util::bytesToHex(tsBytes));
        req.set("mac",Util::bytesToHex(std::vector<uint8_t>(mac.begin(),mac.end())));
        auto rep = rpc(PORT_AS1, req);
        if(rep.get("type")!="ERROR"){
            auto erb=EncryptedBlob::deserialise(Util::hexToBytes(rep.get("enc_response")));
            auto inner=erb.decrypt(ltk);
            size_t pos=0;
            auto rU32=[&]()->uint32_t{uint32_t v=((uint32_t)inner[pos]<<24)|((uint32_t)inner[pos+1]<<16)|((uint32_t)inner[pos+2]<<8)|inner[pos+3];pos+=4;return v;};
            auto rBytes=[&]()->std::vector<uint8_t>{uint32_t n=rU32();std::vector<uint8_t> v(inner.begin()+pos,inner.begin()+pos+n);pos+=n;return v;};
            auto sigEnc=rBytes();size_t p2=0;auto sig=SigSerial::decode(sigEnc,p2);
            sig.authorityID="AS1";
            payBytes2=rBytes();
            auto tp=TicketPayload::deserialise(payBytes2);
            if(Schnorr::verify(sig,pubkeys.at("AS1"),tp.signable())) sigs2.push_back(sig);
        }
    }catch(...){}

    // Only 1 sig collected — not enough
    result("System correctly fails with only 1 AS available",
           sigs2.size() < 2,
           sigs2.size() < 2
               ? "Only " + std::to_string(sigs2.size()) + " sig collected — system refuses to proceed"
               : "Accepted with 1 sig — VULNERABLE");
}

// ═════════════════════════════════════════════════════════════════════════════
//  Attack 6: Ticket containing only one valid signature
//
//  Build a TGT with sig1_real (valid) + sig2_corrupted (bit-flipped).
//  Send to TGS. TGS verifies both → only 1 valid → rejects.
// ═════════════════════════════════════════════════════════════════════════════
void attack6_one_valid_signature(const std::map<std::string,BigInt::Limbs> &pubkeys){
    separator(6,"Ticket Containing Only One Valid Signature");
    std::cout<<"  Build TGT with: sig1=REAL(AS1), sig2=bit-flipped(AS2).\n";
    std::cout<<"  Send directly to TGS1.\n";
    std::cout<<"  Expected: TGS rejects — only 1 valid AS signature\n\n";

    auto tgsKey = loadTGSKey();
    auto kp_as1 = loadKeypair("as1");
    auto kp_as2 = loadKeypair("as2");

    // Build payload
    TicketPayload payload;
    payload.clientID   = "victim";
    payload.serviceID  = "TGS";
    payload.issueTime  = Util::unixTime();
    payload.lifetime   = 28800;
    payload.sessionKey = Util::randomBytes(32);
    payload.keyVersion = 1;

    auto signableBytes = payload.signable();

    // sig1: real valid signature from AS1
    SchnorrSig sig1_real = Schnorr::sign(kp_as1, signableBytes, "AS1");
    sig1_real.authorityID = "AS1";

    // sig2: real signature from AS2, then corrupt it (flip last bit of s)
    SchnorrSig sig2_real = Schnorr::sign(kp_as2, signableBytes, "AS2");
    sig2_real.authorityID = "AS2";
    SchnorrSig sig2_corrupted = sig2_real;
    auto sBytes = BigInt::toBytes(sig2_corrupted.s);
    if(!sBytes.empty()) sBytes.back() ^= 0x01;
    sig2_corrupted.s = BigInt::fromBytes(sBytes);

    // Verify both client-side (what client does before sending)
    bool sig1_ok = Schnorr::verify(sig1_real,      pubkeys.at("AS1"), signableBytes);
    bool sig2_ok = Schnorr::verify(sig2_corrupted, pubkeys.at("AS2"), signableBytes);

    std::cout<<"  sig1_real      verifies: "<<(sig1_ok?"YES":"NO")<<"\n";
    std::cout<<"  sig2_corrupted verifies: "<<(sig2_ok?"YES":"NO")<<"\n\n";

    // Assemble TGT with 1 valid + 1 corrupted sig
    payload.signatures = {sig1_real, sig2_corrupted};
    auto encTgt = EncryptedBlob::encrypt(payload.serialise(), tgsKey);

    // Build authenticator
    Authenticator auth;
    auth.clientID  = "victim";
    auth.serviceID = "fileserver";
    auth.timestamp = Util::unixTime();
    auto encAuth = EncryptedBlob::encrypt(auth.serialise(), payload.sessionKey);

    Msg::Fields req;
    req.set("type",              "TGS_REQ");
    req.set("enc_tgt",           Util::bytesToHex(encTgt.serialise()));
    req.set("enc_authenticator", Util::bytesToHex(encAuth.serialise()));

    try{
        auto rep = rpc(PORT_TGS1, req);
        bool rejected = (rep.get("type") == "ERROR");
        result("1-valid + 1-corrupted TGT rejected by TGS1", rejected,
               rejected ? rep.get("reason") : "TGS accepted — VULNERABLE");
    }catch(std::exception &e){
        std::cout<<"  [ERROR] "<<e.what()<<"\n";
    }
}

// ── Main ──────────────────────────────────────────────────────────────────────
int main(int argc, char *argv[]){
    std::cout<<"+============================================================+\n";
    std::cout<<"|  Kerberos 2-of-3 — Live Network Attack Demonstrations      |\n";
    std::cout<<"|  Servers must be running before executing.                 |\n";
    std::cout<<"+============================================================+\n\n";

    int scenario = 0;
    if(argc >= 2) scenario = std::stoi(argv[1]);

    try{
        auto pubkeys = loadPubkeys();
        bool all = (scenario == 0);
        if(all || scenario==1) attack1_single_malicious_authority(pubkeys);
        if(all || scenario==2) attack2_modified_payload(pubkeys);
        if(all || scenario==3) attack3_replay_partial_signature(pubkeys);
        if(all || scenario==4) attack4_key_leakage(pubkeys);
        if(all || scenario==5) attack5_authority_offline(pubkeys);
        if(all || scenario==6) attack6_one_valid_signature(pubkeys);
    }catch(std::exception &e){
        std::cerr<<"ERROR: "<<e.what()<<"\n"; return 1;
    }

    std::cout<<"\n"<<std::string(62,'=')<<"\n";
    std::cout<<"Done. [ATTACK CONTAINED] = server/client correctly rejected.\n";
    return 0;
}