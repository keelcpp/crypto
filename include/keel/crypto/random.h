#pragma once

#include "keel/core.h"
#include "keel/error.h"
#include "keel/ref.h"
#include "keel/result.h"
#include "keel/static_array.h"

namespace keel::crypto {

// ---------------------------------------------------------------------------
// Cryptographically secure OS randomness & keypair generation (via keel::os_random)
// ---------------------------------------------------------------------------

// Fills `out` with CSPRNG bytes from the host OS.
[[nodiscard]] Error random_bytes(MutByteRef out) noexcept;

struct X25519KeyPair {
    StaticArray<u8, 32u> secret_key{};
    StaticArray<u8, 32u> public_key{};

    X25519KeyPair() noexcept = default;
    ~X25519KeyPair() noexcept;

    X25519KeyPair(const X25519KeyPair&) = delete;
    X25519KeyPair& operator=(const X25519KeyPair&) = delete;
    X25519KeyPair(X25519KeyPair&& other) noexcept;
    X25519KeyPair& operator=(X25519KeyPair&& other) noexcept;
};

struct Ed25519KeyPair {
    StaticArray<u8, 32u> seed{};
    StaticArray<u8, 32u> public_key{};

    Ed25519KeyPair() noexcept = default;
    ~Ed25519KeyPair() noexcept;

    Ed25519KeyPair(const Ed25519KeyPair&) = delete;
    Ed25519KeyPair& operator=(const Ed25519KeyPair&) = delete;
    Ed25519KeyPair(Ed25519KeyPair&& other) noexcept;
    Ed25519KeyPair& operator=(Ed25519KeyPair&& other) noexcept;
};

[[nodiscard]] Result<X25519KeyPair> generate_x25519_keypair() noexcept;
[[nodiscard]] Result<Ed25519KeyPair> generate_ed25519_keypair() noexcept;

} // namespace keel::crypto
