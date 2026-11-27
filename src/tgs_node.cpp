#include "../include/authority.hpp"
#include <iostream>
#include <fstream>
#include <sstream>
#include <algorithm>
#include <csignal>

static std::string trim(const std::string &s){
    size_t a=s.find_first_not_of(" \t\r\n"),b=s.find_last_not_of(" \t\r\n");
    return (a==std::string::npos)?"":s.substr(a,b-a+1);
}
static std::string readFile(const std::string &p){
    std::ifstream f(p); if(!f) throw std::runtime_error("Cannot read "+p);
    std::ostringstream ss; ss<<f.rdbuf(); return ss.str();
}
static void loadPubkeys(const std::string &path,
                        std::map<std::string,BigInt::Limbs> &out,
                        const std::string &prefix=""){
    std::ifstream f(path); std::string line;
    while(std::getline(f,line)){
        if(line.empty()||line[0]=='#') continue;
        auto eq=line.find('='); if(eq==std::string::npos) continue;
        std::string id=trim(line.substr(0,eq)),hex=trim(line.substr(eq+1));
        if(prefix.empty()||id.substr(0,prefix.size())==prefix)
            out[id]=BigInt::fromHex(hex);
    }
}

int main(int argc,char *argv[]){
    if(argc<3){std::cerr<<"Usage: "<<argv[0]<<" <nodeID> <port>\n";return 1;}
    std::string nodeID=argv[1]; uint16_t port=(uint16_t)std::stoi(argv[2]);
    std::string lower=nodeID;
    std::transform(lower.begin(),lower.end(),lower.begin(),::tolower);

    auto tgsKey=Util::hexToBytes(trim(readFile("keys/tgs.key")));
    TGSNode node(nodeID,port,tgsKey);
    node.keypair.x=BigInt::fromHex(trim(readFile("keys/"+lower+".priv")));
    node.keypair.y=BigInt::fromHex(trim(readFile("keys/"+lower+".pub")));
    std::cout<<"["<<nodeID<<"] Loaded keypair.\n";
    loadPubkeys("keys/pubkeys.conf",node.asPubkeys,"AS");
    node.peerPubkeys=node.asPubkeys;
    std::cout<<"["<<nodeID<<"] Loaded "<<node.asPubkeys.size()<<" AS pubkeys.\n";
    std::signal(SIGINT,[](int){});
    node.run();
    return 0;
}
