// Demonstrates defensive post-quantum software protection using
// BinaryHardening/lzrc (https://github.com/BinaryHardening/lzrc) in C++23:
//   1. ML-KEM-1024 key generation and public-key fingerprinting
//   2. Build-time string protection and runtime unwrapping
//   3. Authenticated envelope encryption for configuration / license records
//   4. Chunked authenticated payload sealing
//   5. Post-quantum session handshake with ordered, replay-protected records

#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "lzrc/base64.hpp"
#include "lzrc/envelope.hpp"
#include "lzrc/error.hpp"
#include "lzrc/mlkem1024.hpp"
#include "lzrc/payload.hpp"
#include "lzrc/secure.hpp"
#include "lzrc/session.hpp"
#include "lzrc/strings.hpp"

using namespace lzrc;
using namespace std;

namespace {

span<const byte> as_bytes(string_view text) noexcept {
    return span<const byte>(reinterpret_cast<const byte*>(text.data()), text.size());
}

string as_string(span<const byte> data) {
    return string(reinterpret_cast<const char*>(data.data()), data.size());
}

int fail(string_view step, const Error& error) {
    cerr << "[fail] " << step << ": " << error_code_name(error.code())
         << " (" << error.message() << ")\n";
    return 1;
}

} // namespace

int main() {
    // 1. Generate a recipient ML-KEM-1024 key pair (1,568-byte pk, 3,168-byte sk).
    auto keypair = mlkem1024_generate();
    if (!keypair) {
        return fail("mlkem1024_generate", keypair.error());
    }

    const span<const byte> public_key(keypair->public_key);
    const span<const byte> secret_key(keypair->secret_key.as_span());
    const Digest256 fingerprint = mlkem1024_fingerprint(public_key);
    cout << "[1] Generated ML-KEM-1024 keypair; fingerprint = "
         << hex_encode(fingerprint).substr(0, 16) << "...\n";

    // 2. Protect a sensitive string at build time and recover it at runtime.
    constexpr string_view endpoint = "https://license.internal.example/v2/validate";
    constexpr string_view string_label = "license.endpoint";

    auto sealed_string = protect_string(public_key, endpoint, string_label);
    if (!sealed_string) {
        return fail("protect_string", sealed_string.error());
    }

    auto cpp_fragment = protect_string_as_cpp_source(
        public_key, endpoint, "kProtectedLicenseEndpoint", string_label);
    if (!cpp_fragment) {
        return fail("protect_string_as_cpp_source", cpp_fragment.error());
    }

    ProtectedString protected_endpoint(move(*sealed_string));
    auto recovered_string = protected_endpoint.open(secret_key, string_label);
    if (!recovered_string || *recovered_string != endpoint) {
        return fail("ProtectedString::open", recovered_string.error());
    }

    // Opening with a mismatched label must fail authentication.
    if (protected_endpoint.open(secret_key, "wrong.label").has_value()) {
        cerr << "[fail] ProtectedString::open accepted a mismatched label\n";
        return 1;
    }
    cout << "[2] Protected string sealed (" << protected_endpoint.sealed().size()
         << " bytes), C++ source emitted (" << cpp_fragment->size()
         << " chars), runtime recovery verified.\n";

    // 3. Seal and open an authenticated configuration envelope with context binding.
    constexpr string_view config_json = R"({"tier":"enterprise","max_seats":250})";
    constexpr string_view config_aad = "tenant:acme-prod|schema:v1";

    auto envelope = seal_envelope(public_key, as_bytes(config_json), as_bytes(config_aad));
    if (!envelope) {
        return fail("seal_envelope", envelope.error());
    }

    auto opened_config = open_envelope(secret_key, envelope->as_span(), as_bytes(config_aad));
    if (!opened_config || as_string(opened_config->as_span()) != config_json) {
        return fail("open_envelope", opened_config.error());
    }

    // Tampering with a single ciphertext byte must fail ChaCha20-Poly1305 verification.
    vector<byte> tampered(envelope->data(), envelope->data() + envelope->size());
    tampered.back() ^= byte{0x01};
    if (open_envelope(secret_key, tampered, as_bytes(config_aad)).has_value()) {
        cerr << "[fail] open_envelope accepted a tampered envelope\n";
        return 1;
    }
    cout << "[3] Configuration envelope sealed (" << envelope->size()
         << " bytes), authenticated, and tamper-checked.\n";

    // 4. Seal and open a multi-chunk binary payload (for protected modules or assets).
    vector<byte> module_image(128 * 1024);
    for (size_t index = 0; index < module_image.size(); ++index) {
        module_image[index] = static_cast<byte>((index * 31 + 7) & 0xFF);
    }
    constexpr string_view payload_aad = "module:core-engine|arch:x64";
    constexpr size_t chunk_bytes = 32 * 1024;

    auto sealed_module = seal_payload(public_key, module_image, as_bytes(payload_aad), chunk_bytes);
    if (!sealed_module) {
        return fail("seal_payload", sealed_module.error());
    }

    auto opened_module = open_payload(secret_key, sealed_module->as_span(), as_bytes(payload_aad));
    if (!opened_module || opened_module->size() != module_image.size()) {
        return fail("open_payload", opened_module.error());
    }
    cout << "[4] Chunked payload sealed (" << module_image.size() << " -> "
         << sealed_module->size() << " bytes) and verified.\n";

    // 5. Establish a post-quantum session for bidirectional protected communications.
    auto offer = SessionFactory::initiate(public_key);
    if (!offer) {
        return fail("SessionFactory::initiate", offer.error());
    }

    auto accepted = SessionFactory::accept(secret_key, offer->hello.as_span());
    if (!accepted) {
        return fail("SessionFactory::accept", accepted.error());
    }

    auto finished = offer->session.finish(accepted->reply.as_span());
    if (!finished) {
        return fail("Session::finish", finished.error());
    }

    auto client_record = offer->session.send_text("heartbeat:ok;build=2026.12");
    if (!client_record) {
        return fail("Session::send_text (client)", client_record.error());
    }

    auto server_received = accepted->session.receive(client_record->as_span());
    if (!server_received || as_string(server_received->as_span()) != "heartbeat:ok;build=2026.12") {
        return fail("Session::receive (server)", server_received.error());
    }

    // Replaying the same record must be rejected by monotonic sequence tracking.
    if (accepted->session.receive(client_record->as_span()).has_value()) {
        cerr << "[fail] Session::receive accepted a replayed record\n";
        return 1;
    }

    auto server_record = accepted->session.send_text("ack:session-active");
    if (!server_record) {
        return fail("Session::send_text (server)", server_record.error());
    }

    auto client_received = offer->session.receive(server_record->as_span());
    if (!client_received || as_string(client_received->as_span()) != "ack:session-active") {
        return fail("Session::receive (client)", client_received.error());
    }

    cout << "[5] Post-quantum session established; bidirectional records and replay rejection verified.\n";
    return 0;
}
