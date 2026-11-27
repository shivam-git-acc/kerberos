/*
 * client.cpp — Full Kerberos 2-of-3 client
 *
 * Phase 1 (AS Exchange):
 *   - Contact AS1: send HMAC pre-auth → get enc_tgt + enc_response(sig1+payload+sk_TGS)
 *   - Decrypt enc_response → verify sig1
 *   - Contact AS2: send HMAC + enc_payload → get enc_response(sig2)
 *   - Decrypt → verify sig2
 *   - Have 2 valid sigs, session_key_TGS, enc_tgt (opaque)
 *
 * Phase 2 (TGS Exchange):
 *   - Contact TGS1: send enc_tgt + enc_authenticator
 *     → get enc_st + enc_response(sig1_tgs+st_payload+sk_service)
 *   - Decrypt enc_response → verify sig1_tgs
 *   - Contact TGS2: send enc_tgt + enc_authenticator + enc_st_payload
 *     → get enc_response(sig2_tgs)
 *   - Decrypt → verify sig2_tgs
 *
 * Phase 3 (Service):
 *   - Send enc_st + enc_authenticator → get enc_response
 */
#include "../include/crypto_utils.hpp"
#include "../include/ticket.hpp"
#include "../include/network.hpp"
#include <iostream>
#include <fstream>
#include <sstream>
#include <map>

static const std::string HOST = "127.0.0.1";
struct NodeCfg { std::string id; uint16_t port; };
static const std::vector<NodeCfg> AS_NODES  = {{"AS1",8001},{"AS2",8002},{"AS3",8003}};
static const std::vector<NodeCfg> TGS_NODES = {{"TGS1",8011},{"TGS2",8012},{"TGS3",8013}};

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
static Msg::Fields rpc(uint16_t port, const Msg::Fields &req){
    return Msg::Fields::decode(Net::requestResponse(HOST,port,req.encode()));
}

// Build HMAC pre-authenticator timestamp bytes + MAC
static std::pair<std::vector<uint8_t>,std::array<uint8_t,32>>
buildPreAuth(const std::string &entityID){
    auto ltk = Util::deriveKey(entityID,"LTKEY");
    uint64_t ts = Util::unixTime();
    std::vector<uint8_t> tsBytes(8);
    for(int i=7;i>=0;i--){ tsBytes[i]=ts&0xFF; ts>>=8; }
    auto mac = HMAC_SHA256::compute(ltk, tsBytes);
    return {tsBytes, mac};
}

// Parse AS_REP inner (sig + payloadBytes + sessionKey)
static void parseASRepInner(const std::vector<uint8_t> &inner,
                             SchnorrSig &sig,
                             std::vector<uint8_t> &payloadBytes,
                             std::vector<uint8_t> &sessionKey){
    size_t pos=0;
    auto rU32=[&]()->uint32_t{
        uint32_t v=((uint32_t)inner[pos]<<24)|((uint32_t)inner[pos+1]<<16)|
                   ((uint32_t)inner[pos+2]<<8)|inner[pos+3]; pos+=4; return v;};
    auto rBytes=[&]()->std::vector<uint8_t>{
        uint32_t n=rU32();
        std::vector<uint8_t> v(inner.begin()+pos,inner.begin()+pos+n);
        pos+=n; return v;};
    auto sigEnc=rBytes(); size_t p2=0; sig=SigSerial::decode(sigEnc,p2);
    payloadBytes=rBytes();
    sessionKey  =rBytes();
}

// Parse TGS_REP inner (sig + st_payloadBytes + sessionKey)
static void parseTGSRepInner(const std::vector<uint8_t> &inner,
                              SchnorrSig &sig,
                              std::vector<uint8_t> &stPayloadBytes,
                              std::vector<uint8_t> &sessionKey){
    parseASRepInner(inner, sig, stPayloadBytes, sessionKey); // same format
}

// ── Phase 1 ───────────────────────────────────────────────────────────────────
static bool phase1(const std::string &clientID,
                   const std::map<std::string,BigInt::Limbs> &pubkeys,
                   const std::vector<uint8_t> &tgsKey,
                   std::vector<uint8_t> &outEncTgt,
                   std::vector<uint8_t> &outSessionKeyTGS,
                   std::vector<uint8_t> &outPayloadBytes){

    std::cout<<"── Phase 1: AS Exchange ─────────────────────────────────\n";
    auto ltk = Util::deriveKey(clientID,"LTKEY");

    std::vector<uint8_t> encTgt, payloadBytes, sessionKeyTGS;
    std::vector<SchnorrSig> sigs;
    std::string firstID;

    // Unified loop over all AS nodes
    for(auto &n:AS_NODES){
        if(sigs.size()>=2) break;
        std::cout<<"  Contacting "<<n.id<<" (port "<<n.port<<")...\n";
        try{
            auto [tsBytes,mac]=buildPreAuth(clientID);
            Msg::Fields req;

            if(sigs.empty()){
                // First contact — AS_REQ
                req.set("type","AS_REQ");
                req.set("entityID",clientID);
                req.set("entityType","client");
                req.set("timestamp",Util::bytesToHex(tsBytes));
                req.set("mac",Util::bytesToHex(std::vector<uint8_t>(mac.begin(),mac.end())));
            } else {
                // Subsequent — AS_REQ2 with enc_payload
                auto encPayload=EncryptedBlob::encrypt(payloadBytes,ltk);
                req.set("type","AS_REQ2");
                req.set("entityID",clientID);
                req.set("timestamp",Util::bytesToHex(tsBytes));
                req.set("mac",Util::bytesToHex(std::vector<uint8_t>(mac.begin(),mac.end())));
                req.set("enc_payload",Util::bytesToHex(encPayload.serialise()));
            }

            auto rep=rpc(n.port,req);
            if(rep.get("type")=="ERROR"){
                std::cerr<<"  ["<<n.id<<"] "<<rep.get("reason")<<"\n"; continue;
            }

            std::string aid=rep.get("authorityID");
            if(!pubkeys.count(aid)){std::cerr<<"  Unknown authority: "<<aid<<"\n";continue;}

            // Decrypt enc_response
            auto encRespBlob=EncryptedBlob::deserialise(Util::hexToBytes(rep.get("enc_response")));
            auto inner=encRespBlob.decrypt(ltk);

            SchnorrSig sig; std::vector<uint8_t> payBytes, sk;
            if(sigs.empty()){
                // First: get sig1 + payload + sessionKey
                parseASRepInner(inner,sig,payBytes,sk);
                // Store enc_tgt (opaque)
                encTgt=Util::hexToBytes(rep.get("enc_tgt"));
                payloadBytes   = payBytes;
                sessionKeyTGS  = sk;
            } else {
                // Subsequent: get sig2 only
                size_t pos=0;
                auto rU32=[&]()->uint32_t{
                    uint32_t v=((uint32_t)inner[pos]<<24)|((uint32_t)inner[pos+1]<<16)|
                               ((uint32_t)inner[pos+2]<<8)|inner[pos+3]; pos+=4; return v;};
                uint32_t n2=rU32(); (void)n2;
                std::vector<uint8_t> sigEnc(inner.begin()+pos,inner.begin()+pos+n2);
                size_t p2=0; sig=SigSerial::decode(sigEnc,p2);
            }

            // Verify signature
            auto tp=TicketPayload::deserialise(payloadBytes);
            if(!Schnorr::verify(sig,pubkeys.at(aid),tp.signable())){
                std::cerr<<"  ["<<n.id<<"] Signature verify FAILED\n";
                if(sigs.empty()){encTgt.clear();payloadBytes.clear();sessionKeyTGS.clear();}
                continue;
            }
            sig.authorityID=aid;
            sigs.push_back(sig);
            firstID=n.id;
            std::cout<<"  ["<<n.id<<"] Signature "<<sigs.size()<<"/2 OK\n";

        }catch(std::exception &e){
            std::cerr<<"  ["<<n.id<<"] "<<e.what()<<"\n";
            if(sigs.empty()){encTgt.clear();payloadBytes.clear();sessionKeyTGS.clear();}
        }
    }

    if(sigs.size()<2){
        std::cerr<<"  ERROR: Only "<<sigs.size()<<"/2 AS signatures\n"; return false;
    }
    // Assemble final TGT: deserialise payload, attach both sigs, re-encrypt under TGS key
    // Client needs TGS key to produce the final enc_tgt with signatures inside.
    // This is a known limitation — real Kerberos would have AS do this final encryption.
    // Security is still enforced by TGS verifying the 2-of-3 Schnorr signatures.
    auto finalPayload = TicketPayload::deserialise(payloadBytes);
    finalPayload.signatures = sigs;
    auto finalEncTgt = EncryptedBlob::encrypt(finalPayload.serialise(), tgsKey);

    std::cout<<"  TGT assembled with "<<sigs.size()<<" sigs. Encrypted under TGS key.\n";
    outEncTgt        = finalEncTgt.serialise();
    outSessionKeyTGS = sessionKeyTGS;
    outPayloadBytes  = payloadBytes;
    return true;
}

// ── Phase 2 ───────────────────────────────────────────────────────────────────
static bool phase2(const std::string &clientID,
                   const std::string &serviceID,
                   const std::vector<uint8_t> &encTgt,
                   const std::vector<uint8_t> &sessionKeyTGS,
                   const std::map<std::string,BigInt::Limbs> &pubkeys,
                   std::vector<uint8_t> &outEncST,
                   std::vector<uint8_t> &outSessionKeySvc,
                   std::vector<uint8_t> &outStPayloadBytes){

    std::cout<<"\n── Phase 2: TGS Exchange ─────────────────────────────────\n";

    std::vector<uint8_t> encST, stPayloadBytes, sessionKeySvc;
    std::vector<SchnorrSig> sigs;
    std::string firstID;

    auto makeAuth=[&]()->std::vector<uint8_t>{
        Authenticator auth;
        auth.clientID  = clientID;
        auth.serviceID = serviceID;
        auth.timestamp = Util::unixTime();
        auto encAuth=EncryptedBlob::encrypt(auth.serialise(),sessionKeyTGS);
        return encAuth.serialise();
    };

    for(auto &n:TGS_NODES){
        if(sigs.size()>=2) break;
        std::cout<<"  Contacting "<<n.id<<" (port "<<n.port<<")...\n";
        try{
            Msg::Fields req;
            req.set("enc_tgt",Util::bytesToHex(encTgt));
            req.set("enc_authenticator",Util::bytesToHex(makeAuth()));

            if(sigs.empty()){
                req.set("type","TGS_REQ");
            } else {
                req.set("type","TGS_REQ2");
                auto encStPay=EncryptedBlob::encrypt(stPayloadBytes,sessionKeyTGS);
                req.set("enc_st_payload",Util::bytesToHex(encStPay.serialise()));
            }

            auto rep=rpc(n.port,req);
            if(rep.get("type")=="ERROR"){
                std::cerr<<"  ["<<n.id<<"] "<<rep.get("reason")<<"\n"; continue;
            }

            std::string aid=rep.get("authorityID");
            if(!pubkeys.count(aid)){std::cerr<<"  Unknown TGS: "<<aid<<"\n";continue;}

            auto encRespBlob=EncryptedBlob::deserialise(Util::hexToBytes(rep.get("enc_response")));
            auto inner=encRespBlob.decrypt(sessionKeyTGS);

            SchnorrSig sig;
            if(sigs.empty()){
                // First: sig1_tgs + st_payload + session_key_service
                std::vector<uint8_t> stPayBytes, sk;
                parseTGSRepInner(inner,sig,stPayBytes,sk);
                encST          = Util::hexToBytes(rep.get("enc_st"));
                stPayloadBytes = stPayBytes;
                sessionKeySvc  = sk;
            } else {
                // Subsequent: sig2_tgs only
                size_t pos=0;
                auto rU32=[&]()->uint32_t{
                    uint32_t v=((uint32_t)inner[pos]<<24)|((uint32_t)inner[pos+1]<<16)|
                               ((uint32_t)inner[pos+2]<<8)|inner[pos+3]; pos+=4; return v;};
                uint32_t n2=rU32(); (void)n2;
                std::vector<uint8_t> sigEnc(inner.begin()+pos,inner.begin()+pos+n2);
                size_t p2=0; sig=SigSerial::decode(sigEnc,p2);
            }

            auto stp=TicketPayload::deserialise(stPayloadBytes);
            if(!Schnorr::verify(sig,pubkeys.at(aid),stp.signable())){
                std::cerr<<"  ["<<n.id<<"] TGS sig verify FAILED\n";
                if(sigs.empty()){encST.clear();stPayloadBytes.clear();sessionKeySvc.clear();}
                continue;
            }
            sig.authorityID=aid;
            sigs.push_back(sig);
            firstID=n.id;
            std::cout<<"  ["<<n.id<<"] TGS Signature "<<sigs.size()<<"/2 OK\n";

        }catch(std::exception &e){
            std::cerr<<"  ["<<n.id<<"] "<<e.what()<<"\n";
            if(sigs.empty()){encST.clear();stPayloadBytes.clear();sessionKeySvc.clear();}
        }
    }

    if(sigs.size()<2){
        std::cerr<<"  ERROR: Only "<<sigs.size()<<"/2 TGS signatures\n"; return false;
    }
    std::cout<<"  ST ready. session_key_service obtained.\n";
    outEncST          = encST;
    outSessionKeySvc  = sessionKeySvc;
    outStPayloadBytes = stPayloadBytes;
    return true;
}

// ── Phase 3 ───────────────────────────────────────────────────────────────────
static bool phase3(const std::string &clientID,
                   const std::string &serviceID,
                   uint16_t svcPort,
                   const std::vector<uint8_t> &encST,
                   const std::vector<uint8_t> &sessionKeySvc){

    std::cout<<"\n── Phase 3: Service Authentication ──────────────────────\n";
    std::cout<<"  Contacting "<<serviceID<<" (port "<<svcPort<<")...\n";

    Authenticator auth;
    auth.clientID  = clientID;
    auth.serviceID = serviceID;
    auth.timestamp = Util::unixTime();
    auto encAuth=EncryptedBlob::encrypt(auth.serialise(),sessionKeySvc);

    Msg::Fields req;
    req.set("type","SVC_REQ");
    req.set("enc_st",Util::bytesToHex(encST));
    req.set("enc_authenticator",Util::bytesToHex(encAuth.serialise()));

    try{
        auto rep=rpc(svcPort,req);
        if(rep.get("type")=="ERROR"){
            std::cerr<<"  REJECTED: "<<rep.get("reason")<<"\n"; return false;
        }
        // Decrypt service response
        auto encRespBlob=EncryptedBlob::deserialise(Util::hexToBytes(rep.get("enc_response")));
        auto inner=encRespBlob.decrypt(sessionKeySvc);
        std::string msg(inner.begin(),inner.end());
        std::cout<<"\n  *** Authentication SUCCESS ***\n";
        std::cout<<"  Service: "<<msg<<"\n\n";
        return true;
    }catch(std::exception &e){
        std::cerr<<"  "<<e.what()<<"\n"; return false;
    }
}

// ── Main ──────────────────────────────────────────────────────────────────────
int main(int argc,char *argv[]){
    if(argc<3){std::cerr<<"Usage: "<<argv[0]<<" <clientID> <serviceID> [port]\n";return 1;}
    std::string clientID=argv[1], serviceID=argv[2];
    uint16_t svcPort=(argc>=4)?(uint16_t)std::stoi(argv[3]):9001;

    std::cout<<"=========================================================\n";
    std::cout<<" Kerberos 2-of-3 Multi-Signature Authentication\n";
    std::cout<<" Client: "<<clientID<<"   Service: "<<serviceID<<"\n";
    std::cout<<"=========================================================\n\n";

    try{
        auto pubkeys=loadPubkeys();
        std::cout<<"Loaded "<<pubkeys.size()<<" authority public keys.\n\n";

        std::vector<uint8_t> encTgt, sessionKeyTGS, tgtPayloadBytes;
        std::vector<uint8_t> encST, sessionKeySvc, stPayloadBytes;

        std::ifstream tf("keys/tgs.key");
        if(!tf) throw std::runtime_error("Cannot open keys/tgs.key");
        std::ostringstream tss; tss<<tf.rdbuf();
        auto tgsKey=Util::hexToBytes(
            [](std::string s){size_t a=s.find_first_not_of(" \t\r\n"),
            b=s.find_last_not_of(" \t\r\n");
            return (a==std::string::npos)?"":s.substr(a,b-a+1);}(tss.str()));

        if(!phase1(clientID,pubkeys,tgsKey,encTgt,sessionKeyTGS,tgtPayloadBytes)) return 1;
        if(!phase2(clientID,serviceID,encTgt,sessionKeyTGS,pubkeys,
                   encST,sessionKeySvc,stPayloadBytes)) return 1;
        if(!phase3(clientID,serviceID,svcPort,encST,sessionKeySvc)) return 1;

    }catch(std::exception &e){
        std::cerr<<"Fatal: "<<e.what()<<"\n"; return 1;
    }
    return 0;
}