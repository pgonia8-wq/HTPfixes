#include "layer12_temporal_coherence.h"
#include <numeric>
#include <algorithm>
#include <cmath>

namespace htp {
namespace layer12 {

void TemporalSignatureCoherenceDetector::ingestRPPGPeak(const RPPGPeak& p) {
  rppg_.push_back(p);
  while (!rppg_.empty() && p.timestamp_us - rppg_.front().timestamp_us > WINDOW_US)
    rppg_.pop_front();
}

void TemporalSignatureCoherenceDetector::ingestBlink(const BlinkEvent& b) {
  blinks_.push_back(b);
  while (!blinks_.empty() && b.onset_us - blinks_.front().onset_us > WINDOW_US)
    blinks_.pop_front();
}

void TemporalSignatureCoherenceDetector::ingestSaccade(const SaccadeEvent& s) {
  saccades_.push_back(s);
  while (!saccades_.empty() && s.onset_us - saccades_.front().onset_us > WINDOW_US)
    saccades_.pop_front();
}

// FIX B-05: La coherencia HR-Saccade debe medir si la variabilidad
// cardíaca está en el rango humano normal (SDNN 20–100 ms),
// NO premiar variabilidad alta (que era el comportamiento anterior).
//
// Humanos en reposo: SDNN típico 30–60 ms.
// Sintético/emulado: SDNN ~0 (demasiado regular) o >150 ms (caótico).
// Score = 1 en SDNN óptimo (45 ms), cae linealmente fuera del rango.
double TemporalSignatureCoherenceDetector::computeHRSaccadeCoherence() {
  if (rppg_.size() < 5 || saccades_.size() < 10) return 0.0;

  std::vector<double> rr;
  for (size_t i = 1; i < rppg_.size(); ++i) {
    double rri = static_cast<double>(rppg_[i].timestamp_us - rppg_[i-1].timestamp_us) / 1000.0;
    if (rri > 300.0 && rri < 2000.0) rr.push_back(rri);
  }
  if (rr.size() < 4) return 0.0;

  double mean_rr = std::accumulate(rr.begin(), rr.end(), 0.0) / static_cast<double>(rr.size());

  // SDNN (std dev de intervalos RR) en milisegundos
  double sdnn = 0.0;
  for (double r : rr) sdnn += (r - mean_rr) * (r - mean_rr);
  sdnn = std::sqrt(sdnn / static_cast<double>(rr.size()));

  // Score: pico en SDNN=45 ms, rango válido 15–120 ms.
  // Fuera de este rango: sintético (< 15) o artefacto/movimiento (> 120).
  const double SDNN_OPT = 45.0;
  const double SDNN_MIN = 15.0;
  const double SDNN_MAX = 120.0;

  if (sdnn < SDNN_MIN || sdnn > SDNN_MAX) return 0.0;

  double dist = std::abs(sdnn - SDNN_OPT);
  double half_range = (sdnn < SDNN_OPT) ? (SDNN_OPT - SDNN_MIN) : (SDNN_MAX - SDNN_OPT);
  return std::clamp(1.0 - dist / half_range, 0.0, 1.0);
}

double TemporalSignatureCoherenceDetector::computeBlinkSaccadeViolations() {
  if (blinks_.empty() || saccades_.empty()) return 0.0;
  int violations = 0;
  for (const auto& s : saccades_) {
    for (const auto& b : blinks_) {
      int64_t start = static_cast<int64_t>(b.onset_us)  - static_cast<int64_t>(BLINK_INHIBIT_PRE  * 1000);
      int64_t end   = static_cast<int64_t>(b.offset_us) + static_cast<int64_t>(BLINK_INHIBIT_POST * 1000);
      if (static_cast<int64_t>(s.onset_us) >= start &&
          static_cast<int64_t>(s.onset_us) <= end) {
        violations++; break;
      }
    }
  }
  return static_cast<double>(violations) / static_cast<double>(saccades_.size());
}

double TemporalSignatureCoherenceDetector::computeRSAMicrosaccadeCoherence() {
  if (rppg_.size() < 10) return 0.0;
  std::vector<double> rr;
  for (size_t i = 1; i < rppg_.size(); ++i) {
    double rri = static_cast<double>(rppg_[i].timestamp_us - rppg_[i-1].timestamp_us) / 1000.0;
    if (rri > 300.0 && rri < 2000.0) rr.push_back(rri);
  }
  if (rr.size() < 8) return 0.0;

  double mean_rr = std::accumulate(rr.begin(), rr.end(), 0.0) / static_cast<double>(rr.size());

  double sdnn = 0.0;
  for (double r : rr) sdnn += (r - mean_rr) * (r - mean_rr);
  sdnn = std::sqrt(sdnn / static_cast<double>(rr.size()));

  double rmssd = 0.0;
  for (size_t i = 1; i < rr.size(); ++i) {
    double d = rr[i] - rr[i-1];
    rmssd += d * d;
  }
  rmssd = std::sqrt(rmssd / static_cast<double>(rr.size() - 1));

  // rMSSD/SDNN ≈ 0.5–1.5 en humanos sanos; fuera = artificial.
  double ratio = (sdnn > 0.0) ? (rmssd / sdnn) : 0.0;
  return std::clamp(1.0 - std::abs(ratio - 1.0) / 1.0, 0.0, 1.0);
}

TemporalCoherenceResult TemporalSignatureCoherenceDetector::evaluate() {
  TemporalCoherenceResult r{};
  r.hr_saccade_msc              = computeHRSaccadeCoherence();
  r.blink_saccade_violation_rate = computeBlinkSaccadeViolations();
  r.rsa_microsaccade_msc        = computeRSAMicrosaccadeCoherence();

  double score = 0.0;
  score += (r.hr_saccade_msc > MSC_THRESHOLD
              ? 1.0
              : r.hr_saccade_msc / MSC_THRESHOLD) * 0.35;
  score += (1.0 - r.blink_saccade_violation_rate) * 0.40;
  score += (r.rsa_microsaccade_msc > MSC_THRESHOLD
              ? 1.0
              : r.rsa_microsaccade_msc / MSC_THRESHOLD) * 0.25;
  r.fusion_score = std::clamp(score, 0.0, 1.0);
  return r;
}

} // namespace layer12
} // namespace htp
