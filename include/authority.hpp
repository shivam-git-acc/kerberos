#pragma once
#include "crypto_utils.hpp"
#include "ticket.hpp"
#include "network.hpp"
#include <string>
#include <map>

// ─────────────────────────────────────────────────────────────────────────────
//  AuthorityNode — base for AS and TGS nodes
// ─────────────────────────────────────────────────────────────────────────────
struct AuthorityNode {
    std::string    id;
    uint16_t       port;
    SchnorrKeyPair keypair;
    bool           compromised = false;
    std::map<std::string, BigInt::Limbs> peerPubkeys;
    volatile bool  stopFlag = false;

    AuthorityNode(const std::string &id, uint16_t port);
    virtual void handleClient(int fd) = 0;
    void         run();
    void         stop();
    SchnorrSig   signPayload(const std::vector<uint8_t> &bytes);
    std::string  pubkeyHex() const;
};

// ─────────────────────────────────────────────────────────────────────────────
//  ASNode — Authentication Server
//
//  Handles:
//    AS_REQ       — client/service initial authentication request
//    AS_REQ2      — client/service second signature request
//    PUBKEY_REQ   — public key query
// ─────────────────────────────────────────────────────────────────────────────
struct ASNode : public AuthorityNode {
    std::vector<uint8_t> tgsLongTermKey;  // shared with TGS, used to encrypt TGT/reg blobs

    ASNode(const std::string &id, uint16_t port,
           const std::vector<uint8_t> &tgsKey);
    void handleClient(int fd) override;

private:
    // First request: build payload, sign, encrypt, return
    Msg::Fields processASReq(const Msg::Fields &req);
    // Second request: verify identity, decrypt payload, countersign
    Msg::Fields processASReq2(const Msg::Fields &req);
};

// ─────────────────────────────────────────────────────────────────────────────
//  TGSNode — Ticket Granting Server
//
//  Handles:
//    SVC_REGISTER  — service registration (stores service_session_key)
//    TGS_REQ       — client TGT presentation, issues partial ST
//    TGS_REQ2      — client second TGS signature request
//    PUBKEY_REQ    — public key query
// ─────────────────────────────────────────────────────────────────────────────
struct TGSNode : public AuthorityNode {
    std::vector<uint8_t> tgsLongTermKey;
    std::map<std::string, BigInt::Limbs> asPubkeys;

    // serviceID → service_session_key (populated during SVC_REGISTER)
    std::map<std::string, std::vector<uint8_t>> serviceKeys;

    TGSNode(const std::string &id, uint16_t port,
            const std::vector<uint8_t> &tgsKey);
    void handleClient(int fd) override;

private:
    Msg::Fields processSvcRegister(const Msg::Fields &req);
    Msg::Fields processTGSReq(const Msg::Fields &req);
    Msg::Fields processTGSReq2(const Msg::Fields &req);
};
