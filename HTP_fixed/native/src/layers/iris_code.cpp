#include "iris_code.h"
#include "../core/htp_sha256.h"   // SHA-256 ya presente en el proyecto
#include <cstdio>
#include <cstring>

namespace htp {
namespace iris {

IrisCodeGenerator::IrisCodeGenerator() {
  reset();
}

bool IrisCodeGenerator::processFrame(const double* gabor_real,
                                      const double* gabor_imag,
                                      const double sector_energy[20]) {
  std::memcpy(state_.prev_iris_code, state_.iris_code, IrisCodeState::CODE_BYTES);

  if (gabor_real && gabor_imag) {
    generateFromGabor(gabor_real, gabor_imag);
  } else if (sector_energy) {
    generateFromSectors(sector_energy);
  } else {
    return false;
  }

  if (state_.valid) {
    state_.hamming_distance = hammingDistance(state_.iris_code, state_.prev_iris_code);

    state_.temporal_hamming_drift = state_.temporal_hamming_drift * 0.8 +
                                     state_.hamming_distance * 0.2;

    if (state_.hamming_distance > IrisCodeState::MAX_HAMMING_DRIFT) {
      state_.stable_frame_count = 0;
      state_.iris_hash_ready    = false;
    } else if (state_.hamming_distance < IrisCodeState::STABLE_HAMMING_MAX) {
      state_.stable_frame_count++;

      if (state_.stable_frame_count == 1) {
        std::memcpy(state_.stable_code, state_.iris_code, IrisCodeState::CODE_BYTES);
      }

      if (state_.stable_frame_count >= IrisCodeState::STABILITY_FRAMES) {
        state_.iris_hash_ready = true;
        std::memcpy(state_.stable_code, state_.iris_code, IrisCodeState::CODE_BYTES);
      }
    } else {
      state_.stable_frame_count = 0;
    }
  }

  state_.valid = true;
  return true;
}

const uint8_t* IrisCodeGenerator::getStableCode() const {
  return state_.iris_hash_ready ? state_.stable_code : nullptr;
}

// FIX: hash XOR débil reemplazado por SHA-256 real.
// El iris code de 256 bytes es el input; el output es un hash de 32 bytes
// representado como 64 hex chars.
// NOTA: Requiere que htp_sha256.h exponga sha256_bytes(input, len, output).
void IrisCodeGenerator::getIrisHash(char out_hex[65]) const {
  if (!state_.iris_hash_ready || !out_hex) {
    if (out_hex) out_hex[0] = '\0';
    return;
  }

  uint8_t hash[32];
  htp::sha256_bytes(state_.stable_code, IrisCodeState::CODE_BYTES, hash);

  for (int i = 0; i < 32; i++) {
    std::snprintf(out_hex + i * 2, 3, "%02x", hash[i]);
  }
  out_hex[64] = '\0';
}

void IrisCodeGenerator::reset() {
  state_ = IrisCodeState{};
}

void IrisCodeGenerator::generateFromSectors(const double sector_energy[20]) {
  std::memset(state_.iris_code, 0, IrisCodeState::CODE_BYTES);

  for (int s = 0; s < 20; s++) {
    double energy = sector_energy[s];
    // Spread de cada sector a múltiples posiciones de bit
    for (int b = 0; b < IrisCodeState::CODE_BYTES * 4; b++) {
      int byte_idx = (s * 53 + b * 7) % IrisCodeState::CODE_BYTES;
      int bit_idx  = (s * 11 + b * 3) % 8;
      if (energy > 0.5) {
        state_.iris_code[byte_idx] |= (1 << bit_idx);
      }
    }
  }
}

void IrisCodeGenerator::generateFromGabor(const double* gabor_real,
                                            const double* gabor_imag) {
  std::memset(state_.iris_code, 0, IrisCodeState::CODE_BYTES);
  // Codificación Daugman: signo de parte real y parte imaginaria → 2 bits por muestra
  for (int i = 0; i < IrisCodeState::CODE_BYTES * 4 && i < 256; i++) {
    int byte_idx  = i / 4;
    int bit_offset = (i % 4) * 2;
    uint8_t real_bit = (gabor_real[i] >= 0.0) ? 1 : 0;
    uint8_t imag_bit = (gabor_imag[i] >= 0.0) ? 1 : 0;
    state_.iris_code[byte_idx] |= (real_bit << bit_offset);
    state_.iris_code[byte_idx] |= (imag_bit << (bit_offset + 1));
  }
}

double IrisCodeGenerator::hammingDistance(const uint8_t* a, const uint8_t* b) const {
  int bits_diff  = 0;
  int total_bits = IrisCodeState::CODE_BYTES * 8;
  for (int i = 0; i < IrisCodeState::CODE_BYTES; i++) {
    uint8_t diff = a[i] ^ b[i];
    // Popcount de 8 bits
    diff = diff - ((diff >> 1) & 0x55u);
    diff = (diff & 0x33u) + ((diff >> 2) & 0x33u);
    bits_diff += (diff + (diff >> 4)) & 0x0Fu;
  }
  return static_cast<double>(bits_diff) / static_cast<double>(total_bits);
}

} // namespace iris
} // namespace htp
