#include "layer11_biomechanical_coherence.h"
#include <numeric>
#include <algorithm>
#include <cmath>

namespace htp {
namespace layer11 {

void BiomechanicalCoherenceDetector::ingestGazePoint(const GazePoint& pt) {
  gaze_.push_back(pt);
  // FIX H-L12: pop_front en deque es O(1); prune en loop es O(n)
  // sobre el vector original. Migrado a deque en el header.
  while (!gaze_.empty() && pt.timestamp_us - gaze_.front().timestamp_us > WINDOW_US)
    gaze_.pop_front();
  detectSaccades();
}

void BiomechanicalCoherenceDetector::prune(uint64_t now) {
  while (!gaze_.empty() && now - gaze_.front().timestamp_us > WINDOW_US)
    gaze_.pop_front();
}

void BiomechanicalCoherenceDetector::detectSaccades() {
  if (gaze_.size() < 3) return;
  for (size_t i = 2; i < gaze_.size(); ++i) {
    const auto& p0 = gaze_[i-2], &p1 = gaze_[i-1], &p2 = gaze_[i];
    double dt1 = static_cast<double>(p1.timestamp_us - p0.timestamp_us) / 1000.0;
    double dt2 = static_cast<double>(p2.timestamp_us - p1.timestamp_us) / 1000.0;
    if (dt1 < 0.5 || dt2 < 0.5) continue;
    double dx1 = (p1.x - p0.x) * px_per_deg_x_, dy1 = (p1.y - p0.y) * px_per_deg_y_;
    double vel1 = std::sqrt(dx1*dx1 + dy1*dy1) / (dt1 / 1000.0);
    double dx2 = (p2.x - p1.x) * px_per_deg_x_, dy2 = (p2.y - p1.y) * px_per_deg_y_;
    double vel2 = std::sqrt(dx2*dx2 + dy2*dy2) / (dt2 / 1000.0);

    if (vel1 < SACCADE_THRESHOLD && vel2 >= SACCADE_THRESHOLD) {
      SaccadeEvent s{};
      s.onset_us = p1.timestamp_us;
      saccades_.push_back(s);
    }
    if (!saccades_.empty() && saccades_.back().offset_us == 0) {
      if (vel1 >= SACCADE_THRESHOLD && vel2 < FIXATION_THRESHOLD) {
        auto& s = saccades_.back();
        s.offset_us  = p1.timestamp_us;
        s.duration_ms = static_cast<double>(s.offset_us - s.onset_us) / 1000.0;
        computeSaccadeMetrics(s);
      }
    }
  }
  computeISI();
  // Purgar sacadas antiguas (deque, O(1) por elemento)
  while (!saccades_.empty() &&
         !gaze_.empty() &&
         saccades_.front().onset_us + WINDOW_US < gaze_.back().timestamp_us) {
    saccades_.pop_front();
  }
}

void BiomechanicalCoherenceDetector::computeSaccadeMetrics(SaccadeEvent& s) {
  double peakVel = 0.0, totalDisp = 0.0;
  for (size_t i = 1; i < gaze_.size(); ++i) {
    const auto& p0 = gaze_[i-1], &p1 = gaze_[i];
    if (p0.timestamp_us < s.onset_us || p1.timestamp_us > s.offset_us) continue;
    double dt = static_cast<double>(p1.timestamp_us - p0.timestamp_us) / 1000.0;
    if (dt < 0.1) continue;
    double dx = (p1.x - p0.x) * px_per_deg_x_, dy = (p1.y - p0.y) * px_per_deg_y_;
    double vel = std::sqrt(dx*dx + dy*dy) / (dt / 1000.0);
    if (vel > peakVel) peakVel = vel;
    totalDisp += std::sqrt(dx*dx + dy*dy);
  }
  s.peak_velocity = peakVel;
  s.amplitude_deg = totalDisp;
}

void BiomechanicalCoherenceDetector::computeISI() {
  isi_.clear();
  for (size_t i = 1; i < saccades_.size(); ++i) {
    if (saccades_[i-1].offset_us == 0) continue;
    double isi = static_cast<double>(saccades_[i].onset_us - saccades_[i-1].offset_us) / 1000.0;
    if (isi > 0.0 && isi < 5000.0) isi_.push_back(isi);
  }
}

bool BiomechanicalCoherenceDetector::verifyMainSequence(double& rmsError) {
  if (saccades_.empty()) { rmsError = 0.0; return false; }
  double sumSq = 0.0;
  int count = 0;
  for (const auto& s : saccades_) {
    if (s.amplitude_deg < 0.1 || s.peak_velocity < 1.0) continue;
    double predicted = MAIN_SEQUENCE_K * std::pow(s.amplitude_deg, MAIN_SEQUENCE_ALPHA);
    if (predicted < 1.0) continue;
    double err = (s.peak_velocity - predicted) / predicted;
    sumSq += err * err;
    count++;
  }
  if (count == 0) { rmsError = 0.0; return false; }
  rmsError = std::sqrt(sumSq / static_cast<double>(count));
  return rmsError < K_TOLERANCE;
}

bool BiomechanicalCoherenceDetector::verifyVelocityRange() {
  for (const auto& s : saccades_)
    if (s.peak_velocity < MIN_VEL || s.peak_velocity > MAX_VEL) return false;
  return !saccades_.empty();
}

bool BiomechanicalCoherenceDetector::verifyISIDistribution(double& ksStat) {
  if (isi_.size() < 20) { ksStat = 0.0; return false; }
  std::vector<double> sorted = isi_;
  std::sort(sorted.begin(), sorted.end());
  double maxDiff = 0.0;
  double nd = static_cast<double>(sorted.size());
  for (size_t i = 0; i < sorted.size(); ++i) {
    double ecdf = static_cast<double>(i + 1) / nd;
    double tcdf = 1.0 - std::exp(-sorted[i] / ISI_LAMBDA);
    double diff = std::abs(ecdf - tcdf);
    if (diff > maxDiff) maxDiff = diff;
  }
  ksStat = maxDiff;
  return maxDiff < KS_CRITICAL;
}

// FIX B-04: Implementación real de drift post-sacádico.
// Mide la estabilidad de la fijación en los DRIFT_WINDOW_MS ms
// posteriores al offset de cada sacada.
// Un humano real muestra micro-oscilaciones (std 0.1–1.5 px),
// un generador sintético muestra posición perfectamente fija (std ~0).
bool BiomechanicalCoherenceDetector::verifyPostSaccadicDrift(double& residual) {
  residual = 0.0;
  if (saccades_.empty() || gaze_.size() < 5) return false;

  const double DRIFT_WINDOW_MS = 150.0;
  const double DRIFT_MIN_STD   = 0.05;  // px — mínimo ruido humano
  const double DRIFT_MAX_STD   = 3.0;   // px — máximo antes de ser inestabilidad

  int checked = 0;
  double total_std = 0.0;

  for (const auto& s : saccades_) {
    if (s.offset_us == 0) continue;
    std::vector<double> post_x, post_y;
    for (const auto& g : gaze_) {
      double dt_ms = static_cast<double>(g.timestamp_us - s.offset_us) / 1000.0;
      if (dt_ms >= 0.0 && dt_ms <= DRIFT_WINDOW_MS) {
        post_x.push_back(g.x);
        post_y.push_back(g.y);
      }
    }
    if (post_x.size() < 3) continue;

    double mx = std::accumulate(post_x.begin(), post_x.end(), 0.0) / post_x.size();
    double my = std::accumulate(post_y.begin(), post_y.end(), 0.0) / post_y.size();
    double vx = 0.0, vy = 0.0;
    for (size_t i = 0; i < post_x.size(); ++i) {
      vx += (post_x[i]-mx)*(post_x[i]-mx);
      vy += (post_y[i]-my)*(post_y[i]-my);
    }
    double std_xy = std::sqrt((vx + vy) / static_cast<double>(post_x.size() - 1));
    total_std += std_xy;
    checked++;
  }

  if (checked == 0) return false;
  residual = total_std / static_cast<double>(checked);
  // Válido si el drift promedio está en rango biológico
  return (residual >= DRIFT_MIN_STD && residual <= DRIFT_MAX_STD);
}

CoherenceResult BiomechanicalCoherenceDetector::evaluate() {
  CoherenceResult r{};
  if (saccades_.size() < 10) { r.fusion_score = 0.0; return r; }
  r.main_sequence_valid    = verifyMainSequence(r.main_sequence_error);
  r.velocity_range_valid   = verifyVelocityRange();
  r.isi_distribution_valid = verifyISIDistribution(r.isi_ks_statistic);
  r.drift_valid            = verifyPostSaccadicDrift(r.drift_residual);

  double score = 0.0;
  if (r.main_sequence_valid)    score += 0.40;
  if (r.velocity_range_valid)   score += 0.20;
  if (r.isi_distribution_valid) score += 0.25;
  if (r.drift_valid)            score += 0.15;
  r.fusion_score = score;
  return r;
}

} // namespace layer11
} // namespace htp
