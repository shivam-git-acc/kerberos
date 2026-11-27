/*
 * service_server.cpp
 *
 * Startup:
 *   1. Contact AS1 with HMAC pre-auth → get enc_reg + enc_response(sig1+payload+svcSessionKey)
 *   2. Verify sig1, store enc_reg, svcSessionKey, payload
 *   3. Contact AS2 with enc_payload → get enc_response(sig2)
 *   4. Verify sig2 → 2 valid sigs
 *   5. Contact TGS with enc_reg + enc_authenticator → get confirmation
 *   6. Store svcSessionKey — ready to decrypt service tickets
 *
 * Client requests (SVC_REQ):
 *   Decrypt enc_st using svcSessionKey
 *   Decrypt enc_authenticator using sessionKey inside ST
 *   Verify clientID, timestamp, replay
 *   Send enc_response encrypted under session_key_service
 */
#include "../include/crypto_utils.hpp"
#include "../include/ticket.hpp"
#include "../include/network.hpp"
#include <iostream>
#include <fstream>
#include <sstream>
#include <map>
#include <csignal>

static volatile bool g_stop = false;
static std::string   g_serviceID;
static std::vector<uint8_t> g_svcSessionKey;
static std::map<std::string,uint64_t> g_replayCache;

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

static std::pair<std::vector<uint8_t>,std::array<uint8_t,32>>
buildPreAuth(const std::string &id){
    auto ltk=Util::deriveKey(id,"LTKEY");
    uint64_t ts=Util::unixTime();
    std::vector<uint8_t> tsBytes(8);
    for(int i=7;i>=0;i--){tsBytes[i]=ts&0xFF;ts>>=8;}
    return {tsBytes,HMAC_SHA256::compute(ltk,tsBytes)};
}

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

// Register with AS cluster (2-of-3) then notify TGS
static bool doRegistration(const std::map<std::string,BigInt::Limbs> &pubkeys){
    std::cout<<"["<<g_serviceID<<"] Starting 2-of-3 registration with AS cluster...\n";
    auto ltk=Util::deriveKey(g_serviceID,"LTKEY");

    std::vector<uint8_t> encReg, payloadBytes, svcSessionKey;
    std::vector<SchnorrSig> sigs;
    std::string firstID;

    for(auto &n:AS_NODES){
        if(sigs.size()>=2) break;
        std::cout<<"  ["<<g_serviceID<<"] Contacting "<<n.id<<"...\n";
        try{
            auto [tsBytes,mac]=buildPreAuth(g_serviceID);
            Msg::Fields req;

            if(sigs.empty()){
                req.set("type","AS_REQ");
                req.set("entityID",g_serviceID);
                req.set("entityType","service");
                req.set("timestamp",Util::bytesToHex(tsBytes));
                req.set("mac",Util::bytesToHex(std::vector<uint8_t>(mac.begin(),mac.end())));
            } else {
                auto encPayload=EncryptedBlob::encrypt(payloadBytes,ltk);
                req.set("type","AS_REQ2");
                req.set("entityID",g_serviceID);
                req.set("timestamp",Util::bytesToHex(tsBytes));
                req.set("mac",Util::bytesToHex(std::vector<uint8_t>(mac.begin(),mac.end())));
                req.set("enc_payload",Util::bytesToHex(encPayload.serialise()));
            }

            auto rep=rpc(n.port,req);
            if(rep.get("type")=="ERROR"){
                std::cerr<<"  ["<<n.id<<"] "<<rep.get("reason")<<"\n"; continue;
            }

            std::string aid=rep.get("authorityID");
            if(!pubkeys.count(aid)) continue;

            auto encRespBlob=EncryptedBlob::deserialise(Util::hexToBytes(rep.get("enc_response")));
            auto inner=encRespBlob.decrypt(ltk);

            SchnorrSig sig;
            if(sigs.empty()){
                std::vector<uint8_t> payBytes,sk;
                parseASRepInner(inner,sig,payBytes,sk);
                encReg=Util::hexToBytes(rep.get("enc_tgt"));
                payloadBytes  =payBytes;
                svcSessionKey =sk;
            } else {
                size_t pos=0;
                auto rU32=[&]()->uint32_t{
                    uint32_t v=((uint32_t)inner[pos]<<24)|((uint32_t)inner[pos+1]<<16)|
                               ((uint32_t)inner[pos+2]<<8)|inner[pos+3]; pos+=4; return v;};
                uint32_t n2=rU32();
                std::vector<uint8_t> sigEnc(inner.begin()+pos,inner.begin()+pos+n2);
                size_t p2=0; sig=SigSerial::decode(sigEnc,p2);
            }

            auto tp=TicketPayload::deserialise(payloadBytes);
            if(!Schnorr::verify(sig,pubkeys.at(aid),tp.signable())){
                std::cerr<<"  ["<<n.id<<"] Reg sig FAILED\n";
                if(sigs.empty()){encReg.clear();payloadBytes.clear();svcSessionKey.clear();}
                continue;
            }
            sig.authorityID=aid;
            sigs.push_back(sig);
            std::cout<<"  ["<<n.id<<"] Reg sig "<<sigs.size()<<"/2 OK\n";
        }catch(std::exception &e){
            std::cerr<<"  ["<<n.id<<"] "<<e.what()<<"\n";
            if(sigs.empty()){encReg.clear();payloadBytes.clear();svcSessionKey.clear();}
        }
    }

    if(sigs.size()<2){
        std::cerr<<"["<<g_serviceID<<"] Registration failed: only "<<sigs.size()<<" sigs\n";
        return false;
    }

    // Reassemble registration payload with BOTH signatures inside,
    // then re-encrypt under TGS key so TGS finds 2 sigs when it decrypts.
    // (enc_reg from AS1 only had 0 sigs inside — same issue as client TGT)
    std::ifstream tgsKeyFile("keys/tgs.key");
    if(!tgsKeyFile) throw std::runtime_error("Cannot open keys/tgs.key");
    std::ostringstream tksStream; tksStream<<tgsKeyFile.rdbuf();
    auto tgsLongTermKey = Util::hexToBytes(trim(tksStream.str()));

    auto finalRegPayload = TicketPayload::deserialise(payloadBytes);
    finalRegPayload.signatures = sigs;
    auto finalEncReg = EncryptedBlob::encrypt(finalRegPayload.serialise(), tgsLongTermKey);
    encReg = finalEncReg.serialise();
    std::cout<<"["<<g_serviceID<<"] Registration payload assembled with "
             <<sigs.size()<<" sigs. Re-encrypted under TGS key.\n";

    // Now notify TGS
    std::cout<<"["<<g_serviceID<<"] Notifying TGS...\n";
    Authenticator auth;
    auth.clientID  = g_serviceID;
    auth.serviceID = g_serviceID;
    auth.timestamp = Util::unixTime();
    auto encAuth=EncryptedBlob::encrypt(auth.serialise(),svcSessionKey);

    int tgsSuccessCount = 0;
    for(auto &n:TGS_NODES){
        try{
            Msg::Fields req;
            req.set("type","SVC_REGISTER");
            req.set("enc_reg",Util::bytesToHex(encReg));
            req.set("enc_authenticator",Util::bytesToHex(encAuth.serialise()));
            auto rep=rpc(n.port,req);
            if(rep.get("type")=="SVC_REG_OK"){
                std::cout<<"["<<g_serviceID<<"] Registered with "<<n.id<<"\n";
                tgsSuccessCount++;
            } else {
                std::cerr<<"["<<g_serviceID<<"] TGS "<<n.id<<" error: "<<rep.get("reason")<<"\n";
            }
        }catch(std::exception &e){
            std::cerr<<"["<<g_serviceID<<"] "<<n.id<<" unreachable: "<<e.what()<<"\n";
        }
    }

    if(tgsSuccessCount == 0){
        std::cerr<<"["<<g_serviceID<<"] Registration FAILED: no TGS node accepted registration.\n";
        std::cerr<<"["<<g_serviceID<<"] Service cannot start — clients cannot be authenticated.\n";
        return false;
    }

    g_svcSessionKey = svcSessionKey;
    std::cout<<"["<<g_serviceID<<"] Registration complete ("
             <<tgsSuccessCount<<" TGS node(s) registered). Ready.\n";
    return true;
}

// Handle client SVC_REQ
static void handleClient(int fd){
    try{
        auto raw=Net::recvMsg(fd);
        auto req=Msg::Fields::decode(raw);

        auto sendErr=[&](const std::string &r){
            Msg::Fields e; e.set("type","ERROR"); e.set("reason",r);
            Net::sendMsg(fd,e.encode());
        };

        if(req.get("type")!="SVC_REQ"){sendErr("Expected SVC_REQ");return;}

        // Decrypt enc_st using service_session_key
        auto encSTBlob=EncryptedBlob::deserialise(Util::hexToBytes(req.get("enc_st")));
        TicketPayload st;
        try{
            auto stBytes=encSTBlob.decrypt(g_svcSessionKey);
            st=TicketPayload::deserialise(stBytes);
        }catch(std::exception &e){
            sendErr("ST decryption failed: "+std::string(e.what())); return;
        }

        // Check ST not expired
        uint64_t now=Util::unixTime();
        if(st.issueTime+st.lifetime<now){sendErr("ST expired");return;}
        if(st.serviceID!=g_serviceID){sendErr("Wrong serviceID");return;}

        auto sessionKeySvc=st.sessionKey;

        // Decrypt authenticator using session_key_service
        auto encAuthBlob=EncryptedBlob::deserialise(Util::hexToBytes(req.get("enc_authenticator")));
        Authenticator auth;
        try{
            auto authBytes=encAuthBlob.decrypt(sessionKeySvc);
            auth=Authenticator::deserialise(authBytes);
        }catch(std::exception &e){
            sendErr("Authenticator decryption failed: "+std::string(e.what())); return;
        }

        // Checks
        if(auth.clientID!=st.clientID){sendErr("Auth clientID mismatch");return;}
        if(auth.timestamp+300<now||auth.timestamp>now+300){sendErr("Auth stale");return;}

        // Replay check
        auto it=g_replayCache.find(auth.clientID);
        if(it!=g_replayCache.end()&&auth.timestamp<=it->second){
            sendErr("Replay detected");return;
        }
        g_replayCache[auth.clientID]=auth.timestamp;

        std::cout<<"["<<g_serviceID<<"] Authenticated: "<<auth.clientID<<"\n";

        // Send response encrypted under session_key_service
        std::string msg="Welcome to "+g_serviceID+", "+auth.clientID+"! "+Util::timestamp();
        std::vector<uint8_t> msgBytes(msg.begin(),msg.end());
        auto encResp=EncryptedBlob::encrypt(msgBytes,sessionKeySvc);

        Msg::Fields rep;
        rep.set("type","SVC_REP");
        rep.set("enc_response",Util::bytesToHex(encResp.serialise()));
        Net::sendMsg(fd,rep.encode());

    }catch(std::exception &e){
        std::cerr<<"["<<g_serviceID<<"] "<<e.what()<<"\n";
        Msg::Fields err; err.set("type","ERROR"); err.set("reason",e.what());
        try{Net::sendMsg(fd,err.encode());}catch(...){}
    }
}

int main(int argc,char *argv[]){
    if(argc<3){std::cerr<<"Usage: "<<argv[0]<<" <serviceID> <port>\n";return 1;}
    g_serviceID=argv[1];
    uint16_t port=(uint16_t)std::stoi(argv[2]);

    std::cout<<"["<<g_serviceID<<"] Starting on port "<<port<<"\n";

    auto pubkeys=loadPubkeys();
    if(!doRegistration(pubkeys)){
        std::cerr<<"Registration failed. Exiting.\n"; return 1;
    }

    std::signal(SIGINT,[](int){g_stop=true;});
    Net::runServer(port,handleClient,g_stop);
    return 0;
}