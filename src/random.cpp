#include "keel/crypto/random.h"

#include "keel/crypto/ct.h"
#include "keel/crypto/curve25519.h"
#include "keel/os_random.h"

namespace keel::crypto {

Error random_bytes(MutByteRef out) noexcept {
    if (out.empty()) return Error::ok();
    return os_random_bytes(out);
}

X25519KeyPair::~X25519KeyPair() noexcept {
    secure_zero(secret_key.as_mut_ref());
}

X25519KeyPair::X25519KeyPair(X25519KeyPair&& other) noexcept
    : secret_key(other.secret_key), public_key(other.public_key) {
    secure_zero(other.secret_key.as_mut_ref());
    other.public_key.fill(0u);
}

X25519KeyPair& X25519KeyPair::operator=(X25519KeyPair&& other) noexcept {
    if (this != &other) {
        secure_zero(secret_key.as_mut_ref());
        secret_key = other.secret_key;
        public_key = other.public_key;
        secure_zero(other.secret_key.as_mut_ref());
        other.public_key.fill(0u);
    }
    return *this;
}

Ed25519KeyPair::~Ed25519KeyPair() noexcept {
    secure_zero(seed.as_mut_ref());
}

Ed25519KeyPair::Ed25519KeyPair(Ed25519KeyPair&& other) noexcept
    : seed(other.seed), public_key(other.public_key) {
    secure_zero(other.seed.as_mut_ref());
    other.public_key.fill(0u);
}

Ed25519KeyPair& Ed25519KeyPair::operator=(Ed25519KeyPair&& other) noexcept {
    if (this != &other) {
        secure_zero(seed.as_mut_ref());
        seed = other.seed;
        public_key = other.public_key;
        secure_zero(other.seed.as_mut_ref());
        other.public_key.fill(0u);
    }
    return *this;
}

Result<X25519KeyPair> generate_x25519_keypair() noexcept {
    X25519KeyPair kp{};
    KEEL_TRY(random_bytes(kp.secret_key.as_mut_ref()));
    x25519_public_key(kp.secret_key, kp.public_key);
    return kp;
}

Result<Ed25519KeyPair> generate_ed25519_keypair() noexcept {
    Ed25519KeyPair kp{};
    KEEL_TRY(random_bytes(kp.seed.as_mut_ref()));
    ed25519_public_key(kp.seed, kp.public_key);
    return kp;
}

} // namespace keel::crypto
