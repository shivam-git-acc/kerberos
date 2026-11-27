/*
 * master_keygen.cpp
 * Generates:
 *   keys/tgs.key          — TGS long-term key (shared AS↔TGS)
 *   keys/as1.pub/priv ... — Schnorr keypairs for AS1,AS2,AS3
 *   keys/tgs1.pub/priv .. — Schnorr keypairs for TGS1,TGS2,TGS3
 *   keys/pubkeys.conf     — all public keys
 *
 * Note: service_long_term_key = SHA256(serviceID+"LTKEY") derived on demand
 *       client_long_term_key  = SHA256(clientID+"LTKEY")  derived on demand
 *       No static service.key needed anymore
 */
#include "../include/crypto_utils.hpp"
#include <iostream>
#include <fstream>
#include <sys/stat.h>

static void writeFile(const std::string &p,const std::string &c){
    std::ofstream f(p); if(!f) throw std::runtime_error("Cannot write "+p);
    f<<c; std::cout<<"  Wrote: "<<p<<"\n";
}
static void genAuthority(const std::string &id,const std::string &prefix,
                         std::ofstream &conf){
    auto kp=Schnorr::keygen(id);
    writeFile("keys/"+prefix+".pub", BigInt::toHex(kp.y));
    writeFile("keys/"+prefix+".priv",BigInt::toHex(kp.x));
    conf<<id<<"="<<BigInt::toHex(kp.y)<<"\n";
    std::cout<<"  ["<<id<<"] pub: "<<BigInt::toHex(kp.y).substr(0,16)<<"...\n";
}

int main(){
    std::cout<<"=== Kerberos 2-of-3 Key Generation ===\n\n";
    mkdir("keys",0700);

    // TGS long-term key
    auto tgsKey=Util::randomBytes(32);
    writeFile("keys/tgs.key",Util::bytesToHex(tgsKey));
    std::cout<<"  TGS key: "<<Util::bytesToHex(tgsKey).substr(0,24)<<"...\n\n";

    std::ofstream conf("keys/pubkeys.conf");
    conf<<"# Authority public keys\n";

    std::cout<<"Generating AS Schnorr keypairs...\n";
    genAuthority("AS1","as1",conf);
    genAuthority("AS2","as2",conf);
    genAuthority("AS3","as3",conf);

    std::cout<<"\nGenerating TGS Schnorr keypairs...\n";
    genAuthority("TGS1","tgs1",conf);
    genAuthority("TGS2","tgs2",conf);
    genAuthority("TGS3","tgs3",conf);

    conf.close();
    std::cout<<"\n=== Key generation complete ===\n";
    std::cout<<"Note: client and service long-term keys are derived as\n";
    std::cout<<"      SHA256(ID + \"LTKEY\") — no files needed.\n";
    return 0;
}
