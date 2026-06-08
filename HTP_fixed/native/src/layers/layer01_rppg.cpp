#include "layer01_rppg.h"
#include <numeric>
#include <cmath>

namespace htp {
namespace layer01 {

void RPPGDetector::ingest(double g_value, uint64_t ts_us) {
  state_.g_buffer[state_.head] = g_value;
  state_.ts_buffer[state_.head] = ts_us;
  state_.head = (state_.head + 1) % RPPGState::MAX_SAMPLES;
  if (state_.count < RPPGState::MAX_SAMPLES) state_.count++;
  state_.dirty = true;
}

void RPPGDetector::evaluate() {
  if (!state_.dirty) return;

  if (state_.count < RPPGState::MIN_SAMPLES) {
    state_.rppg_score = 0.0;
    state_.snr = 0.0;
    state_.snr_spectral = 0.0;
    state_.bpm = 0.0;
    state_.peak_count = 0;
    state_.dirty = false;
    return;
  }

  const size_t n = state_.count;

  std::vector<double> samples(n);
  std::vector<uint64_t> timestamps(n);

  for (size_t i = 0; i < n; i++) {
    size_t idx = (state_.head - n + i + RPPGState::MAX_SAMPLES) % RPPGState::MAX_SAMPLES;
    samples[i] = state_.g_buffer[idx];
    timestamps[i] = state_.ts_buffer[idx];
  }

  // ── Muestra real (desde timestamps) ──────────────────────
  // FIX S-02: derivar siempre desde timestamps cuando n >= 2,
  // rechazar si la duración es inválida.
  if (n < 2) {
    state_.dirty = false;
    return;
  }
  double duration_sec = static_cast<double>(timestamps[n-1] - timestamps[0]) / 1'000'000.0;
  if (duration_sec <= 0.0) {
    state_.dirty = false;
    return;
  }
  double sample_rate_hz = static_cast<double>(n - 1) / duration_sec;
  // Sanidad: rango razonable de FPS de cámara frontal
  if (sample_rate_hz < 5.0 || sample_rate_hz > 120.0) {
    sample_rate_hz = 30.0;
  }

  // ── Filtro bandpass verdadero ─────────────────────────────
  // FIX B-10: el original solo era paso-alto (señal - media móvil).
  // Ahora: paso-alto (elimina DC/tendencia lenta) +
  //        paso-bajo  (elimina ruido > HR_MAX_HZ * 2)
  std::vector<double> hp(n);
  bandpassFilter(samples.data(), n, hp.data(),
                 RPPGState::BANDPASS_W,
                 static_cast<int>(sample_rate_hz / (RPPGState::HR_MAX_HZ * 2.0) + 0.5));

  // ── SNR basado en varianza (señal vs residual) ────────────
  // FIX S-07: reemplaza la partición positivo/negativo por el
  // cociente varianza_señal / varianza_residual.
  double snr = computeVarianceSnr(samples.data(), hp.data(), n);
  state_.snr = snr;

  // ── SNR espectral (anti-spoof, ORIGINAL conservado) ──────
  double snr_spectral = computeSpectralSnr(hp.data(), n, sample_rate_hz);
  state_.snr_spectral = snr_spectral;

  // ── Peak counting ────────────────────────────────────────
  int peaks = countPeaks(hp.data(), n);
  state_.peak_count = peaks;

  if (peaks > 0) {
    double bpm = (static_cast<double>(peaks) / duration_sec) * 60.0;
    state_.bpm = std::clamp(bpm, 40.0, 220.0);
  }

  // ── Score combinado ──────────────────────────────────────
  // snr > 1 → señal supera al ruido; escalado conservador.
  double temporal_score = std::clamp((snr - 1.0) / 4.0, 0.0, 1.0);

  // Penalizar SNR espectral > 0.85 (señal demasiado perfecta = sintética)
  double spectral_penalty = 1.0;
  if (snr_spectral > 0.85) {
    spectral_penalty = 1.0 - (snr_spectral - 0.85) / 0.15;
    spectral_penalty = std::clamp(spectral_penalty, 0.0, 1.0);
  }

  // Bonus para SNR espectral en rango humano (0.25–0.75)
  double spectral_bonus = 1.0;
  if (snr_spectral >= 0.25 && snr_spectral <= 0.75) {
    spectral_bonus = 1.0 + 0.2 * (1.0 - std::abs(snr_spectral - 0.5) / 0.25);
  }

  double raw = temporal_score * spectral_penalty * spectral_bonus;
  state_.rppg_score = std::clamp(raw, 0.0, 1.0);
  state_.dirty = false;
}

void RPPGDetector::reset() {
  state_ = RPPGState{};
}

// FIX B-10: Bandpass real = paso-alto + paso-bajo encadenados.
// hp_window: ventana para eliminar tendencia lenta (frecuencias < HR_MIN_HZ)
// lp_window: ventana para eliminar ruido > HR_MAX_HZ
void RPPGDetector::bandpassFilter(const double* input, size_t n,
                                   double* output, int hp_window,
                                   int lp_window) {
  if (n == 0) return;
  if (lp_window < 1) lp_window = 1;

  // ── Paso 1: paso-alto (señal - media móvil lenta) ────────
  std::vector<double> hp(n);
  if (n < static_cast<size_t>(hp_window)) {
    std::copy(input, input + n, hp.data());
  } else {
    std::vector<double> smooth(n);
    for (size_t i = 0; i < n; i++) {
      double sum = 0.0;
      int cnt = 0;
      int start = static_cast<int>(i) - hp_window;
      int end   = static_cast<int>(i) + hp_window;
      if (start < 0) start = 0;
      if (end >= static_cast<int>(n)) end = static_cast<int>(n) - 1;
      for (int j = start; j <= end; j++) { sum += input[j]; cnt++; }
      smooth[i] = sum / cnt;
    }
    for (size_t i = 0; i < n; i++) hp[i] = input[i] - smooth[i];
  }

  // ── Paso 2: paso-bajo (media móvil corta) ────────────────
  for (size_t i = 0; i < n; i++) {
    double sum = 0.0;
    int cnt = 0;
    int start = static_cast<int>(i) - lp_window;
    if (start < 0) start = 0;
    for (int j = start; j <= static_cast<int>(i); j++) { sum += hp[j]; cnt++; }
    output[i] = sum / cnt;
  }
}

// FIX S-07: SNR basado en varianza real, no partición +/-.
// SNR = var(señal_filtrada) / var(señal_original - señal_filtrada)
double RPPGDetector::computeVarianceSnr(const double* raw, const double* filtered, size_t n) {
  if (n < 2) return 0.0;

  double mean_sig = 0.0, mean_res = 0.0;
  for (size_t i = 0; i < n; i++) {
    mean_sig += filtered[i];
    mean_res += (raw[i] - filtered[i]);
  }
  mean_sig /= n;
  mean_res /= n;

  double var_sig = 0.0, var_res = 0.0;
  for (size_t i = 0; i < n; i++) {
    double ds = filtered[i] - mean_sig;
    double dr = (raw[i] - filtered[i]) - mean_res;
    var_sig += ds * ds;
    var_res += dr * dr;
  }
  var_sig /= (n - 1);
  var_res /= (n - 1);

  return (var_res > 1e-12) ? (var_sig / var_res) : 0.0;
}

// Alias para compatibilidad con código existente que llame computeSnr
double RPPGDetector::computeSnr(const double* signal, size_t n) {
  // Mantener para compatibilidad: usar varianza como proxy de potencia
  if (n < 2) return 0.0;
  double mean = std::accumulate(signal, signal + n, 0.0) / n;
  double var  = 0.0;
  for (size_t i = 0; i < n; i++) { double d = signal[i] - mean; var += d * d; }
  var /= (n - 1);
  // Normalizar: SNR~1 es señal de calidad moderada
  return std::clamp(std::sqrt(var) * 10.0, 0.0, 10.0);
}

double RPPGDetector::computeSpectralSnr(const double* signal, size_t n,
                                         double sample_rate_hz) {
  if (n < 16 || sample_rate_hz <= 0.0) return 0.0;

  double total_energy = 0.0;
  for (size_t i = 0; i < n; i++) total_energy += signal[i] * signal[i];
  if (total_energy <= 0.0) return 0.0;

  double band_energy = 0.0;
  const int num_bins = 10;
  for (int i = 0; i < num_bins; i++) {
    double freq = RPPGState::HR_MIN_HZ +
        (RPPGState::HR_MAX_HZ - RPPGState::HR_MIN_HZ) * static_cast<double>(i) / (num_bins - 1);
    band_energy += goertzelEnergy(signal, n, freq, sample_rate_hz);
  }

  return std::clamp((band_energy / num_bins) / total_energy, 0.0, 1.0);
}

double RPPGDetector::goertzelEnergy(const double* signal, size_t n,
                                     double target_hz, double sample_rate_hz) {
  if (n == 0 || sample_rate_hz <= 0.0) return 0.0;
  double omega = 2.0 * M_PI * target_hz / sample_rate_hz;
  double coeff = 2.0 * std::cos(omega);
  double s0 = 0.0, s1 = 0.0, s2 = 0.0;
  for (size_t i = 0; i < n; i++) {
    s0 = signal[i] + coeff * s1 - s2;
    s2 = s1; s1 = s0;
  }
  return std::abs(s1 * s1 + s2 * s2 - coeff * s1 * s2);
}

int RPPGDetector::countPeaks(const double* signal, size_t n) {
  if (n < 3) return 0;
  int peaks = 0;
  for (size_t i = 1; i < n - 1; i++) {
    if (signal[i] > signal[i-1] && signal[i] > signal[i+1]
        && signal[i] > signal[i-1] + RPPGState::PEAK_THRESH) peaks++;
  }
  return peaks;
}

double RPPGDetector::computeMean(const double* data, size_t n) {
  if (n == 0) return 0.0;
  return std::accumulate(data, data + n, 0.0) / static_cast<double>(n);
}

} // namespace layer01
} // namespace htp
