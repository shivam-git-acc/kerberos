# SECURITY.md — Security Analysis
## Kerberos 2-of-3 Schnorr Multi-Signature System

---

## 1. Why One Compromised Authority Cannot Forge Tickets

### Formal Argument

A Schnorr signature `(R, s)` by authority i over message m satisfies:

```
g^s ≡ R · yᵢ^eᵢ  (mod p)
where  eᵢ = H(m ‖ R ‖ IDᵢ)
```

To forge a signature without knowing `xᵢ` (the private key), an adversary would need to:

1. Find `s` such that `g^s ≡ R · yᵢ^e (mod p)` for a chosen `(R, e)`, which requires computing a discrete logarithm — computationally infeasible under the DL assumption.
2. Or find a collision in SHA-256 to produce a matching challenge — infeasible under standard hash security assumptions.

**2-of-3 threshold**: Our system requires signatures from **at least 2 distinct, independently-keyed** authorities. Even if one authority is fully compromised (its private key `xᵢ` is known), the adversary can forge only **one** valid signature. To produce a second valid signature from an honest authority, they must break either:

- The **Discrete Logarithm Problem** (to forge a Schnorr sig without the key), or
- The **SHA-256 collision resistance** (to manipulate the challenge `e`).

Both are computationally infeasible with our 512-bit safe prime group.

**Conclusion**: A single compromised authority provides the adversary with 1 valid forged signature. The service/TGS verifier requires ≥ 2, so the ticket is **rejected**.

---

## 2. Why Two Compromised Authorities Break Security

If an adversary controls **two** authorities (say AS1 and AS2), they have:

- Private keys `x₁` and `x₂`
- Can sign arbitrary payloads as both AS1 and AS2
- Produces a ticket with 2 valid Schnorr signatures

The service verifier checks `validSigs ≥ 2` — this condition is satisfied. The 2-of-3 threshold **cannot protect** against a 2-authority compromise; this is mathematically inherent to any t-of-n scheme with t = 2 and n = 3.

**Mitigation** (outside this assignment's scope): Raising to 3-of-5 or using a 3-of-3 scheme would increase resilience, at the cost of availability.

---

## 3. Why Two Independent Schnorr Signatures Prevent Single-Authority Forgery

Each authority holds an **independently generated** Schnorr keypair. There is:

- **No shared secret** between authorities (no key aggregation)
- **No coordination during signing** (each authority signs independently)
- **Different private keys**: `x₁ ≠ x₂ ≠ x₃`

A signature from authority i is bound to:
- The specific message bytes (payload)
- The authority's own nonce commitment `Rᵢ = g^kᵢ mod p`
- The authority's identity `IDᵢ` (included in the hash challenge)

These three bindings ensure:
1. A signature cannot be **transferred** from one payload to another (challenge depends on message)
2. A signature cannot be **attributed** to a different authority (ID in hash)
3. A signature cannot be **replayed** across different nonces (R is part of the challenge)

**Requiring two independent signatures** means the adversary must break two independent Schnorr instances simultaneously — which is not meaningfully easier than breaking one (no joint weakness).

---

## 4. Nonce Reuse Risks

**Critical vulnerability**: In Schnorr signatures, reusing a nonce `k` across two signatures with the **same private key** leaks the private key.

Given two signatures `(R, s₁)` and `(R, s₂)` over messages `m₁` and `m₂` using the same nonce:

```
s₁ = k + e₁·x  mod q
s₂ = k + e₂·x  mod q
⟹  s₁ - s₂ = (e₁ - e₂)·x  mod q
⟹  x = (s₁ - s₂) / (e₁ - e₂)  mod q
```

If `e₁ ≠ e₂` (which is almost certainly the case for different messages), the private key `x` is immediately computable.

**Our defence**: Every `sign()` call in `crypto_utils.cpp` generates a **fresh cryptographic random** `k` from `/dev/urandom`. The `randomZq()` function:
1. Reads entropy from the OS CSPRNG
2. Reduces modulo `q` to ensure uniform distribution
3. Guarantees `k ≠ 0`

There is **no nonce caching or reuse** in the implementation. Each call to `Schnorr::sign()` is stateless and independent.

---

## 5. Key Share Leakage Impact

### One Key Leaked (Partial Compromise)

If adversary learns `x₁` (AS1's private key):

- Can forge signatures attributed to AS1 on **any payload**
- **Cannot** produce a second valid signature (no knowledge of `x₂` or `x₃`)
- Result: forged ticket has 1 valid sig → **rejected** by all verifiers

### One Key Leaked + Compromise Contained

Assuming the leak is detected, the response is:
1. Increment `keyVersion` (triggers rejection of tickets with old version)
2. Re-run `master_keygen` for the affected authority
3. Redistribute the new public key via `pubkeys.conf`

The `keyVersion` field in each `SchnorrSig` is checked during validation. Tickets carrying old-version signatures from the compromised authority are rejected outright, **invalidating all in-flight forged tickets**.

### Two Keys Leaked (System Broken)

If `x₁` and `x₂` are both known, the system's threshold is violated. An adversary can forge fully valid 2-of-3 tickets. This underscores the importance of:

- Isolated key storage (HSM or separate hardware)
- Independent deployment of each authority
- Monitoring for simultaneous compromise

---

## 6. Performance Overhead of Multi-Authority Signing

| Operation                | 1-of-1 Kerberos | 2-of-3 System    | Overhead    |
|--------------------------|-----------------|------------------|-------------|
| Key generation           | 1× powmod       | 6× powmod (once) | one-time    |
| Per-signature (sign)     | 1× powmod       | 2× powmod        | ~2×         |
| Per-verification (verify)| 1× verify       | 2× verify        | ~2×         |
| Network round trips (AS) | 1               | 2–3              | 2–3×        |
| Network round trips (TGS)| 1               | 2–3              | 2–3×        |
| AES encrypt/decrypt      | 1×              | 1× (no change)   | 0%          |
| SHA-256 hashes           | 1×              | 2× (per verify)  | ~2×         |

**Dominant cost**: The 512-bit modular exponentiation in `powmod` (square-and-multiply, ~512 iterations of 512-bit multiplications). On modern hardware this is approximately **50–200ms per operation** in pure C++ without hardware acceleration. This is a direct consequence of using a safe prime group for security; in production, ECDSA-based Schnorr on a 256-bit elliptic curve (e.g., Ed25519) would be orders of magnitude faster.

**Latency impact**: Each authentication flow requires 4–6 extra network round trips (collecting 2 AS + 2 TGS responses) and 4 additional Schnorr verify operations at the service. For typical internal network latencies (< 1ms RTT), the overhead is dominated by the cryptographic operations (~100–400ms total per authentication). This is acceptable for session-establishment flows where authentication occurs once per session.

---

## 7. Threat Model Coverage

| Threat                              | Handled? | Mechanism                                    |
|-------------------------------------|----------|----------------------------------------------|
| Single authority compromised        | ✓        | 2-of-3 threshold; 1 sig insufficient         |
| Forged ticket from bad authority    | ✓        | Service verifies ≥ 2 independent sigs        |
| Replay of old signature             | ✓        | Challenge binds to message; different R each |
| Modified ticket payload             | ✓        | Sigs bind to signable bytes; fail on tamper  |
| Leaked private key (1 authority)    | ✓        | Still can't forge 2nd sig; key rotation      |
| Replay of old authenticator         | ✓        | Timestamp window + server-side cache         |
| Authority offline                   | ✓        | System works with any 2 of 3                 |
| Brute-force private key             | ✓        | 512-bit DLP hardness                         |
| AES key brute-force                 | ✓        | AES-256 (2²⁵⁶ key space)                    |
| Two authorities compromised         | ✗        | Inherent to 2-of-3 threshold (see §2)        |
| Network eavesdropping               | ~        | Session keys protect content; TLS recommended|

---

## 8. Assumptions and Limitations

1. **Key distribution** is assumed secure (offline, out-of-band). In production, a PKI would manage this.
2. **Clock synchronisation** is required for timestamp-based replay prevention (NTP assumed).
3. **No TLS**: network communication is unencrypted in this demo; production should add TLS.
4. **Safe prime group**: The 512-bit group provides adequate security for a course assignment. Production Schnorr should use a standardised curve (e.g., Ristretto255).
5. **Client long-term keys** are derived from `SHA256(clientID || "LTKEY")` for simplicity. Production would use a proper password-based KDF (e.g., Argon2).
