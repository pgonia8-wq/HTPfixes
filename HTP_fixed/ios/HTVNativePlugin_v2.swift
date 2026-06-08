import AVFoundation
import CryptoKit
import DeviceCheck
import Flutter
import UIKit
import QuartzCore  // FIX iOS-03: CACurrentMediaTime
import CoreMotion
import Security

// ═══════════════════════════════════════════════════════════
// HTVNativePlugin v2 — iOS (Swift)
// Adds: profileCamera, profileIMU, profileCPU, profileSecurity,
//       getDeviceMemoryInfo, verifySignature, generateSecureRandom,
//       getHardwareHash, captureIntentWindow,
//       verifyContinuousPresenceWithAttention
// ═══════════════════════════════════════════════════════════

public class HTVNativePlugin: NSObject, FlutterPlugin, AVCaptureVideoDataOutputSampleBufferDelegate {

    private var methodChannel: FlutterMethodChannel!
    private var eventChannel: FlutterEventChannel!
    private var eventSink: FlutterEventSink?

    // Camera
    private var captureSession: AVCaptureSession?
    private let videoOutput = AVCaptureVideoDataOutput()
    private let processingQueue = DispatchQueue(label: "htp.camera", qos: .userInteractive)
    private var frameCount = 0
    private var isCapturing = false

    // Signal buffers (fixed size, no dynamic growth)
    private var rBuf = [Float](repeating: 0, count: 360)
    private var gBuf = [Float](repeating: 0, count: 360)
    private var bBuf = [Float](repeating: 0, count: 360)
    private var lumaBuf = [Float](repeating: 0, count: 360)
    private var bxBuf = [Float](repeating: 0, count: 360)
    private var byBuf = [Float](repeating: 0, count: 360)
    private var tsBuf = [Int64](repeating: 0, count: 360)
    private var bufHead = 0
    private var bufCount = 0

    // IMU
    private let motionManager = CMMotionManager()
    private var gyroSamples = [Double]()
    private var accelSamples = [Double]()

    // Presence state (updated by camera loop)
    private var presenceLevel: Double = 0.0
    private var continuityConf: Double = 0.0
    private var currentChallengeId: String = ""

    // Pupil challenge flash tracking
    private var flashTimestampsMs = [Int64]()   // epoch ms when each flash fired
    private var flashBright       = [Bool]()    // true = bright, false = dark
    private var pupilResponseScore: Int = 0     // 0-100, updated per buildSnapshot

    // Totem key alias
    private let keyTag = "com.htp.totem.key.v5"

    public static func register(with registrar: FlutterPluginRegistrar) {
        let instance = HTVNativePlugin()
        let mc = FlutterMethodChannel(name: "htv_native/methods", binaryMessenger: registrar.messenger())
        let ec = FlutterEventChannel(name: "htv_native/frames", binaryMessenger: registrar.messenger())
        registrar.addMethodCallDelegate(instance, channel: mc)
        ec.setStreamHandler(instance)
        instance.methodChannel = mc
        instance.eventChannel = ec
    }

    public func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        switch call.method {
        // ── EXISTING ────────────────────────────────────────
        case "startCapture":           startCapture(result: result)
        case "stopCapture":            stopCapture(); result(nil)
        case "generateTotemKey":       generateTotemKey(result: result)
        case "signBiometricPayload":
            let a = call.arguments as? [String: Any]
            signPayload(payload: a?["payload"] as? String ?? "", result: result)
        case "getPublicKey":           result(getPublicKey())
        case "deleteTotemKey":         deleteTotemKey(); result(nil)
        case "hasEnrolledTotem":       result(hasTotemKey())
        case "verifySignature":
            let a = call.arguments as? [String: Any]
            verifyECDSASignature(
                publicKeyHex: a?["publicKey"] as? String ?? "",
                payload:      a?["payload"]   as? String ?? "",
                signatureHex: a?["signature"] as? String ?? "",
                result: result)
        case "generateSecureRandom":
            let a = call.arguments as? [String: Any]
            generateSecureRandom(bytes: a?["bytes"] as? Int ?? 32, result: result)

        // ── HARDWARE PROFILING ───────────────────────────────
        case "profileCamera":          profileCamera(result: result)
        case "profileIMU":
            let a = call.arguments as? [String: Any]
            profileIMU(durationMs: a?["duration_ms"] as? Int ?? 2000, result: result)
        case "profileCPU":             profileCPU(result: result)
        case "profileSecurity":        profileSecurity(result: result)
        case "getDeviceMemoryInfo":    getMemoryInfo(result: result)
        case "getHardwareHash":        result(computeHardwareHash())

        // ── AUTH ────────────────────────────────────────────
        case "captureIntentWindow":
            let a = call.arguments as? [String: Any]
            captureIntentWindow(actionPayloadHash: a?["action_payload_hash"] as? String ?? "", result: result)
        case "verifyContinuousPresenceWithAttention":
            let a = call.arguments as? [String: Any]
            verifyContinuousPresence(
                minPresence:   a?["min_presence"]   as? Double ?? 0.75,
                minContinuity: a?["min_continuity"] as? Double ?? 0.70,
                result: result)
        case "registerFlash":
            let a = call.arguments as? [String: Any]
            let bright = a?["bright"] as? Bool ?? true
            registerFlash(bright: bright)
            result(nil)
        case "getPlatform":            result("ios")

        default: result(FlutterMethodNotImplemented)
        }
    }

    // ════════════════════════════════════════════════════════
    // CAMERA CAPTURE — YUV kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange
    // ════════════════════════════════════════════════════════
    private func startCapture(result: @escaping FlutterResult) {
        isCapturing = true; frameCount = 0
        bufHead = 0; bufCount = 0

        captureSession = AVCaptureSession()
        captureSession!.sessionPreset = .vga640x480

        guard let device = AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .front),
              let input = try? AVCaptureDeviceInput(device: device) else {
            result(FlutterError(code: "NO_CAMERA", message: "Front camera unavailable", details: nil))
            return
        }

        // FIX D-02: el error de lockForConfiguration ya no se descarta silencioso.
        // Sin lock, los ajustes de frame rate no se aplican y la captura puede
        // operar a fps variables, afectando la calidad del SNR de rPPG.
        do {
            try device.lockForConfiguration()
            device.activeVideoMinFrameDuration = CMTimeMake(value: 1, timescale: 60)
            device.activeVideoMaxFrameDuration = CMTimeMake(value: 1, timescale: 30)
            device.unlockForConfiguration()
        } catch {
            // Continuar captura pero advertir — no es fatal, solo degrada fps control
            print("[HTP-WARN] Camera lock failed: \(error.localizedDescription). FPS may vary.")
        }

        captureSession!.addInput(input)
        videoOutput.videoSettings = [
            kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange
        ]
        videoOutput.setSampleBufferDelegate(self, queue: processingQueue)
        videoOutput.alwaysDiscardsLateVideoFrames = true
        captureSession!.addOutput(videoOutput)

        processingQueue.async { [weak self] in self?.captureSession?.startRunning() }
        // Return same Map shape as Android so Dart CameraProcessor can parse it uniformly.
        // iOS has no FlutterTexture bridge — texture_id is -1 (preview shown via EventChannel frames).
        result(["started": true, "camera": "front", "texture_id": -1])
    }

    private func stopCapture() {
        isCapturing = false
        captureSession?.stopRunning()
        captureSession = nil
        flashTimestampsMs.removeAll()
        flashBright.removeAll()
        pupilResponseScore = 0
    }

    // ── PUPIL CHALLENGE FLASH TRACKING ──────────────────────────
    // Records the epoch timestamp when a flash fires so buildSnapshot()
    // can correlate luma changes (photomotor reflex latency 150–500ms).
    // FIX iOS-03: usar CACurrentMediaTime() (reloj monotónico) en lugar de
    // Date().timeIntervalSince1970 (reloj de pared, ajustable por NTP/usuario).
    // Un atacante podría ajustar el reloj para desplazar la ventana de correlación
    // del reflejo pupilar y evadir la detección de respuesta fotomotora.
    //
    // CACurrentMediaTime() es equivalente a mach_absolute_time normalizado —
    // nunca retrocede y no es afectado por cambios de zona horaria o NTP.
    private var captureStartMonotonic: Double = CACurrentMediaTime()

    private func registerFlash(bright: Bool) {
        // Timestamp monotónico en ms desde el inicio de la sesión de captura
        let nowMs = Int64((CACurrentMediaTime() - captureStartMonotonic) * 1000)
        flashTimestampsMs.append(nowMs)
        flashBright.append(bright)
        if flashTimestampsMs.count > 12 {
            flashTimestampsMs.removeFirst()
            flashBright.removeFirst()
        }
    }

    // Correlates flash events with luma buffer. Returns 0-100.
    // Bright flash → face illuminated → luma increases > 3% in 150-650ms.
    // Dark  flash  → luma decreases < -2%.
    private func computePupilScore() -> Int {
        guard !flashTimestampsMs.isEmpty, bufCount >= 10 else { return 0 }
        let lumaVals = getChannel(lumaBuf, last: 120)
        let tsVals   = getTsChannel(last: 120)
        guard lumaVals.count == tsVals.count, lumaVals.count >= 10 else { return 0 }

        var confirmed = 0; var measurable = 0
        for fi in 0..<flashTimestampsMs.count {
            let flashMs = flashTimestampsMs[fi]
            let bright  = flashBright[fi]
            var baseline = [Double](); var response = [Double]()
            for i in 0..<lumaVals.count {
                let dt = tsVals[i] - flashMs
                if dt > -500 && dt < -50 { baseline.append(lumaVals[i]) }
                if dt >= 150 && dt <= 650 { response.append(lumaVals[i]) }
            }
            guard !baseline.isEmpty, !response.isEmpty else { continue }
            measurable += 1
            let bMean = baseline.reduce(0, +) / Double(baseline.count)
            let rMean = response.reduce(0, +) / Double(response.count)
            guard bMean > 0 else { continue }
            let changePct = (rMean - bMean) / bMean * 100
            let validResponse = bright ? (changePct > 3.0) : (changePct < -2.0)
            if validResponse { confirmed += 1 }
        }
        if measurable == 0 { return 0 }
        return Int(min(100.0, Double(confirmed) / Double(measurable) * 100))
    }

    public func captureOutput(_ output: AVCaptureOutput, didOutput sampleBuffer: CMSampleBuffer,
                               from connection: AVCaptureConnection) {
        guard isCapturing else { return }
        frameCount += 1
        // Process every 2nd frame for mid/high tier; adjust per config
        guard frameCount % 2 == 0 else { return }

        guard let pixelBuffer = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
        CVPixelBufferLockBaseAddress(pixelBuffer, .readOnly)
        defer { CVPixelBufferUnlockBaseAddress(pixelBuffer, .readOnly) }

        let w = CVPixelBufferGetWidth(pixelBuffer)
        let h = CVPixelBufferGetHeight(pixelBuffer)
        guard let yPlane  = CVPixelBufferGetBaseAddressOfPlane(pixelBuffer, 0),
              let uvPlane = CVPixelBufferGetBaseAddressOfPlane(pixelBuffer, 1) else { return }

        let yStride  = CVPixelBufferGetBytesPerRowOfPlane(pixelBuffer, 0)
        let uvStride = CVPixelBufferGetBytesPerRowOfPlane(pixelBuffer, 1)
        let yBytes  = yPlane.assumingMemoryBound(to: UInt8.self)
        let uvBytes = uvPlane.assumingMemoryBound(to: UInt8.self)

        let cx = w/2, cy = h/2
        let radius = Int(Float(min(w,h)) * 0.13)

        var rS: Float = 0, gS: Float = 0, bS: Float = 0
        var lumaS: Float = 0, bxS: Float = 0, byS: Float = 0
        var cnt = 0, bc = 0

        for y in stride(from: cy-radius, to: cy+radius, by: 2) {
            for x in stride(from: cx-radius, to: cx+radius, by: 2) {
                let dx = x-cx, dy = y-cy
                guard dx*dx+dy*dy < radius*radius, x >= 0, x < w, y >= 0, y < h else { continue }
                let yVal = Float(yBytes[y*yStride+x])
                let uvIdx = (y/2)*uvStride+(x/2)*2
                let cb = Float(uvBytes[uvIdx])-128
                let cr = Float(uvBytes[uvIdx+1])-128
                // FIX iOS-04: BT.601 full-range con rounding explícito antes del clamp.
                // El truncamiento sin .rounded() acumula error al promediar píxeles.
                let r = Float(max(0, min(255, Int((yVal + 1.40200 * cr).rounded()))))
                let g = Float(max(0, min(255, Int((yVal - 0.34414 * cb - 0.71414 * cr).rounded()))))
                let b = Float(max(0, min(255, Int((yVal + 1.77200 * cb).rounded()))))
                rS += r; gS += g; bS += b; lumaS += yVal; cnt += 1
                if yVal > 185 { bxS += Float(x); byS += Float(y); bc += 1 }
            }
        }
        guard cnt > 0 else { return }

        let idx = bufHead
        rBuf[idx]   = rS/Float(cnt)
        gBuf[idx]   = gS/Float(cnt)
        bBuf[idx]   = bS/Float(cnt)
        lumaBuf[idx]= lumaS/Float(cnt)
        bxBuf[idx]  = bc > 0 ? bxS/Float(bc) : 0
        byBuf[idx]  = bc > 0 ? byS/Float(bc) : 0
        // FIX iOS-03: monotónico en ms desde inicio de captura
        tsBuf[idx]  = Int64((CACurrentMediaTime() - captureStartMonotonic) * 1000)
        bufHead = (bufHead+1) % 360
        if bufCount < 360 { bufCount += 1 }

        // Update presence state
        updatePresenceState()

        // Emit every 5 frames
        if frameCount % 5 == 0 {
            let snap = buildSnapshot()
            DispatchQueue.main.async { [weak self] in self?.eventSink?(snap) }
        }
    }

    private func updatePresenceState() {
        // Presence: measured from rPPG signal quality
        let gSig = getChannel(gBuf, last: 60)
        let filtered = bandPass(gSig)
        let snrVal = snr(filtered)
        presenceLevel = min(snrVal * 0.15, 1.0)
        // Continuity: temporal consistency of signal
        let diffs = zip(gSig, gSig.dropFirst()).map { abs($1-$0) }
        let avgDiff = diffs.isEmpty ? 0.0 : diffs.reduce(0,+)/Double(diffs.count)
        continuityConf = avgDiff > 0.1 && avgDiff < 8 ? min(1.0, 1.0 - avgDiff/10.0) : 0.3
    }

    private func buildSnapshot() -> [String: Any] {
        let g60 = getChannel(gBuf, last: 60)
        let r60 = getChannel(rBuf, last: 60)
        let b60 = getChannel(bBuf, last: 60)
        let g90 = getChannel(gBuf, last: 90)
        let luma = getChannel(lumaBuf, last: 120)

        let filtered = bandPass(g90)
        let rppgSNR = snr(filtered)
        let rppgScore = Int(min(rppgSNR * 14, 100))
        let rVar = variance(r60), gVar = variance(g60), bVar = variance(b60)
        let tot = rVar+gVar+bVar
        // +tot/8 term removed: inconsistent scale with ratio term, inflates
        // score artificially on any high-movement frame regardless of organics.
        let spectro = tot > 0 ? Int(min((abs(rVar-bVar)+abs(gVar-bVar))/tot*100, 100)) : 0
        let bpm = Int(min(Double(countPeaks(filtered))/Double(g90.count/30)*60, 220))
        let blinkScore = computeBlinkScore(luma)

        // Saccade
        let sacDiffs = (0..<max(0, bufCount-1)).map { i -> Double in
            let a = (bufHead-bufCount+i+360)%360
            let b2 = (bufHead-bufCount+i+1+360)%360
            let dx = Double(bxBuf[a]-bxBuf[b2]), dy = Double(byBuf[a]-byBuf[b2])
            return sqrt(dx*dx+dy*dy)
        }
        let sacVar = variance(sacDiffs)
        // Multiplier raised 16→25: typical microsaccade variance 0.5-3 px²
        // gave scores of 9-22 with ×16 (systematic under-score). ×25 → 14-34.
        let saccadeScore = Int(min(log(1+sacVar)*25, 100))

        // Entropy
        let entropy = computeEntropy(g60)
        let adv = detectAdversarial(g: g60, r: r60, b: b60)

        let pupilScore = computePupilScore()
        let uniqueness = entropy["uniqueness"] as? Int ?? 0

        // FIX B-07: temporal y sensor derivados de métricas reales.
        // FIX B-08: fusion usa los 7 canales ponderados, no solo 3.
        let temporalScore = computeTemporalScore()
        let sensorScore   = computeSensorQualityScore()

        // Pesos calibrados para la fusión de 7 canales:
        //   rPPG (señal cardíaca) y saccade/blink (motor ocular) son
        //   los discriminadores más fuertes contra ataques sintéticos.
        let fusionWeighted = (
            Double(spectro)     * 0.10 +
            Double(rppgScore)   * 0.25 +
            Double(saccadeScore)* 0.20 +
            Double(blinkScore)  * 0.15 +
            Double(temporalScore) * 0.15 +
            Double(pupilScore)  * 0.10 +
            Double(uniqueness)  * 0.05
        )
        let fusionFinal = Int(min(fusionWeighted, 100.0))

        return [
            "ready": bufCount >= 15,
            "frames": frameCount,
            "elapsed": 0,
            "scores": [
                "rgb":     spectro,
                "rppg":    rppgScore,
                "saccade": saccadeScore,
                "blink":   blinkScore,
                "temporal": temporalScore,
                "pupil":   pupilScore,
                "entropy": uniqueness,
            ],
            "fusion": fusionFinal,
            "entropy": entropy,
            "adversarial": adv,
            "bpm": bpm,
            "rppgHistory": g60,
            "sensor": sensorScore
        ]
    }

    // ════════════════════════════════════════════════════════
    // HARDWARE PROFILING
    // ════════════════════════════════════════════════════════
    private func profileCamera(result: @escaping FlutterResult) {
        let discovery = AVCaptureDevice.DiscoverySession(
            deviceTypes: [.builtInWideAngleCamera, .builtInTelephotoCamera],
            mediaType: .video, position: .front)
        let device = discovery.devices.first

        var maxW = 0, maxH = 0, maxFPS = 30
        if let d = device {
            for fmt in d.formats {
                let dim = CMVideoFormatDescriptionGetDimensions(fmt.formatDescription)
                if Int(dim.width) > maxW { maxW = Int(dim.width); maxH = Int(dim.height) }
                for range in fmt.videoSupportedFrameRateRanges {
                    if Int(range.maxFrameRate) > maxFPS { maxFPS = Int(range.maxFrameRate) }
                }
            }
        }
        result([
            "max_resolution_w": maxW, "max_resolution_h": maxH,
            "sustained_fps": maxFPS, "sensor_size_mm": 0.0,
            "has_ois": true, "noise_floor_iso": 400,
            "rolling_shutter_ms": 0.0, "latency_ms": 33,
            "noise_profile": [Double]()
        ])
    }

    private func profileIMU(durationMs: Int, result: @escaping FlutterResult) {
        gyroSamples.removeAll(); accelSamples.removeAll()
        if motionManager.isGyroAvailable {
            motionManager.gyroUpdateInterval = 0.01
            motionManager.startGyroUpdates(to: .main) { [weak self] data, _ in
                guard let d = data else { return }
                // FIX S-04: capturar componentes 3D, no solo magnitud.
                // La magnitud descarta la información de eje necesaria para
                // detectar emuladores que inyectan señales isotrópicas.
                let x = d.rotationRate.x, y = d.rotationRate.y, z = d.rotationRate.z
                let mag = sqrt(x*x + y*y + z*z)
                if (self?.gyroSamples.count ?? 0) < 500 {
                    self?.gyroSamples.append(mag)
                    self?.gyroX.append(x); self?.gyroY.append(y); self?.gyroZ.append(z)
                }
            }
        }
        if motionManager.isAccelerometerAvailable {
            motionManager.accelerometerUpdateInterval = 0.01
            motionManager.startAccelerometerUpdates(to: .main) { [weak self] data, _ in
                guard let d = data else { return }
                let ax = d.acceleration.x, ay = d.acceleration.y, az = d.acceleration.z
                // Restar 1 g del eje Z (gravedad en reposo vertical)
                let mag = sqrt(ax*ax + ay*ay + az*az) - 1.0
                if (self?.accelSamples.count ?? 0) < 500 {
                    self?.accelSamples.append(mag)
                    self?.accelX.append(ax); self?.accelY.append(ay); self?.accelZ.append(az)
                }
            }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(durationMs)) { [weak self] in
            self?.motionManager.stopGyroUpdates()
            self?.motionManager.stopAccelerometerUpdates()
            let gn = self?.stdDev(self?.gyroSamples ?? []) ?? 0.001
            let an = self?.stdDev(self?.accelSamples ?? []) ?? 0.01
            let jitter = zip(self?.gyroSamples ?? [], (self?.gyroSamples ?? []).dropFirst())
                .map { abs($1-$0) }
            result([
                "gyro_noise_floor": gn, "gyro_max_drift": self?.gyroSamples.max() ?? 0,
                "accel_noise_floor": an, "accel_bias": 0.0, "thermal_variance": 0.0,
                "micro_jitter_mean": jitter.isEmpty ? 0 : jitter.reduce(0,+)/Double(jitter.count),
                "micro_jitter_var": self?.variance(jitter) ?? 0,
                "gyro_samples": Array(self?.gyroSamples.prefix(50) ?? []),
                "accel_samples": Array(self?.accelSamples.prefix(50) ?? []),
                "sample_rate_hz": 100
            ])
        }
    }

    private func profileCPU(result: @escaping FlutterResult) {
        let cores = ProcessInfo.processInfo.processorCount
        let ram = Int(ProcessInfo.processInfo.physicalMemory / 1024 / 1024)
        let aesBenchmark = benchmarkAES()
        // FIX S-03: has_dsp y has_npu marcados explícitamente como no verificables
        // desde la sandbox de la app. "true" era una suposición, no una medición.
        // max_clock_mhz y sustained_clock_mhz no son accesibles desde Swift sin
        // entitlements de kernel — se dejan en 0 con anotación.
        let hasANE = ProcessInfo.processInfo.processorCount >= 4  // heurística conservadora
        result([
            "architecture":        "arm64",
            "core_count":          cores,
            "max_clock_mhz":       0,       // no accesible desde sandbox
            "sustained_clock_mhz": 0,       // no accesible desde sandbox
            "ram_mb":              ram,
            "thermal_throttles":   ProcessInfo.processInfo.isLowPowerModeEnabled,
            "aes_benchmark_ops":   aesBenchmark,
            "has_dsp":             hasANE,   // heurística: >=4 cores = A-series con ANE
            "has_npu":             hasANE,   // no verificable directamente
            "values_are_estimated": true     // flag para que el servidor lo sepa
        ])
    }

    // FIX iOS-02: la iteración usaba SymmetricKey(size:.bits128) fresca
    // en cada vuelta (no reutilizaba la clave del setup) — benchmark inválido.
    // Corregido: misma clave pre-generada para todas las operaciones.
    private func benchmarkAES() -> Int {
        let key  = SymmetricKey(size: .bits128)
        let data = Data(repeating: 0xAB, count: 1024)
        let start = CACurrentMediaTime()
        var ops = 0
        while CACurrentMediaTime() - start < 0.1 {
            _ = try? AES.GCM.seal(data, using: key)   // misma clave reutilizada
            ops += 1
        }
        return ops * 10
    }

    private func profileSecurity(result: @escaping FlutterResult) {
        let isJailbroken = checkJailbroken()
        result([
            "has_tee": true,
            "has_strongbox": false,
            "has_secure_enclave": SecureEnclave.isAvailable,
            "bootloader_locked": true,
            "is_rooted": false,
            "is_jailbroken": isJailbroken,
            "has_google_play": false,
            "attestation_hash": "",
            "play_integrity_verdict": ""
        ])
    }

    // FIX iOS-01: Jailbreak detection multi-capa.
    // Solo paths de filesystem es bypasseable con bind-mount o SandboxFly.
    // Ahora incluye: canOpenURL, escritura fuera del sandbox, dyld images.
    private func checkJailbroken() -> Bool {
        // 1. Paths de Cydia/jailbreak tools (necesario pero no suficiente)
        let jbPaths = [
            "/Applications/Cydia.app", "/usr/sbin/sshd", "/bin/bash",
            "/usr/bin/ssh", "/private/var/lib/apt", "/usr/lib/libcycript.dylib",
            "/var/mobile/Library/SBSettings", "/private/etc/apt",
            "/Library/MobileSubstrate/MobileSubstrate.dylib"
        ]
        if jbPaths.contains(where: { FileManager.default.fileExists(atPath: $0) }) {
            return true
        }

        // 2. Intento de escritura fuera del sandbox (falla en dispositivos reales sin jailbreak)
        let testPath = "/private/jailbreak_test_\(Int.random(in: 100000...999999))"
        do {
            try "htp_jb_check".write(toFile: testPath, atomically: true, encoding: .utf8)
            try FileManager.default.removeItem(atPath: testPath)
            return true  // Si llega aquí, puede escribir fuera del sandbox
        } catch { /* esperado en dispositivo limpio */ }

        // 3. canOpenURL para esquemas de Cydia (requiere LSApplicationQueriesSchemes en Info.plist)
        if let url = URL(string: "cydia://package/com.example") {
            if UIApplication.shared.canOpenURL(url) { return true }
        }

        // 4. Verificar imágenes dyld cargadas — MobileSubstrate inyecta en el proceso
        for i in 0..<_dyld_image_count() {
            if let name = _dyld_get_image_name(i) {
                let s = String(cString: name)
                if s.contains("MobileSubstrate") || s.contains("cycript") ||
                   s.contains("substitute") || s.contains("libhooker") {
                    return true
                }
            }
        }
        return false
    }

    private func getMemoryInfo(result: @escaping FlutterResult) {
        let total = Int(ProcessInfo.processInfo.physicalMemory / 1024 / 1024)
        var info = mach_task_basic_info()
        var count = mach_msg_type_number_t(MemoryLayout<mach_task_basic_info>.size) / 4
        let _ = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: 1) {
                task_info(mach_task_self_, task_flavor_t(MACH_TASK_BASIC_INFO), $0, &count)
            }
        }
        let usedMB = Int(info.resident_size / 1024 / 1024)
        result(["physical_ram_mb": total, "available_ram_mb": max(0, total-usedMB),
                "low_memory": false, "threshold_mb": 200])
    }

    // FIX S-04: identifierForVendor se resetea al reinstalar la app —
    // no es estable a través del ciclo de vida del Totem.
    // Solución: generar un UUID aleatorio al primer uso y persistirlo
    // en Keychain (sobrevive reinstalaciones, no viaja entre dispositivos).
    private static let kDeviceUUIDKey = "htp.device.stable_uuid"

    private func getOrCreateStableDeviceUUID() -> String {
        // Intentar leer desde Keychain
        let query: [String: Any] = [
            kSecClass as String:       kSecClassGenericPassword,
            kSecAttrAccount as String: Self.kDeviceUUIDKey,
            kSecReturnData as String:  true,
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecSuccess,
           let data = result as? Data,
           let uuidStr = String(data: data, encoding: .utf8),
           uuidStr.count == 36 {
            return uuidStr
        }

        // No existe — generar y guardar
        let newUUID = UUID().uuidString
        let addQuery: [String: Any] = [
            kSecClass as String:            kSecClassGenericPassword,
            kSecAttrAccount as String:      Self.kDeviceUUIDKey,
            kSecValueData as String:        newUUID.data(using: .utf8)!,
            kSecAttrAccessible as String:   kSecAttrAccessibleAfterFirstUnlock,
        ]
        SecItemAdd(addQuery as CFDictionary, nil)
        return newUUID
    }

    private func computeHardwareHash() -> String {
        // FIX S-04: usar UUID estable en Keychain, no identifierForVendor
        let stableUUID = getOrCreateStableDeviceUUID()
        let components = [UIDevice.current.model, UIDevice.current.systemVersion, stableUUID]
        let data = components.joined(separator: "|").data(using: .utf8)!
        return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    // ════════════════════════════════════════════════════════
    // ECDSA P-256 VERIFICATION — CryptoKit
    // ════════════════════════════════════════════════════════
    private func verifyECDSASignature(publicKeyHex: String, payload: String,
                                       signatureHex: String, result: @escaping FlutterResult) {
        guard let sigData = Data(hexString: signatureHex) else { result(false); return }
        guard sigData.count == 64 else { result(false); return }
        let halfOrderHex = "7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0"
        let sHex = sigData.suffix(32).map { String(format: "%02x", $0) }.joined()
        guard let s = BigInt(sHex, radix: 16),
              let halfOrder = BigInt(halfOrderHex, radix: 16),
              s <= halfOrder else { result(false); return }
        guard let pubBytes = Data(hexString: publicKeyHex),
              pubBytes.count == 65, pubBytes.first == 0x04 else { result(false); return }
        guard let publicKey = try? P256.Signing.PublicKey(rawRepresentation: pubBytes),
              let signature = try? P256.Signing.ECDSASignature(rawRepresentation: sigData) else { result(false); return }
        let hash = SHA256.hash(data: Data(payload.utf8))
        result(publicKey.isValidSignature(signature, for: hash))
    }

    // ════════════════════════════════════════════════════════
    // SECURE ENCLAVE KEY MANAGEMENT
    // ════════════════════════════════════════════════════════
    private func generateTotemKey(result: @escaping FlutterResult) {
        deleteTotemKey()
        guard SecureEnclave.isAvailable else {
            // Fallback: Keychain-backed key
            generateKeychainKey(result: result); return
        }
        do {
            let key = try SecureEnclave.P256.Signing.PrivateKey(
                accessControl: SecAccessControlCreateWithFlags(nil,
                    kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .privateKeyUsage, nil)!)
            UserDefaults.standard.set(key.dataRepresentation, forKey: keyTag)
            result(["publicKey": key.publicKey.rawRepresentation.hexString,
                    "secureEnclave": true, "platform": "ios"])
        } catch {
            result(FlutterError(code: "KEY_GEN_ERROR", message: error.localizedDescription, details: nil))
        }
    }

    private func generateKeychainKey(result: @escaping FlutterResult) {
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: keyTag.data(using: .utf8)!
            ]
        ]
        var err: Unmanaged<CFError>?
        guard let privKey = SecKeyCreateRandomKey(attrs as CFDictionary, &err),
              let pubKey = SecKeyCopyPublicKey(privKey),
              let pubData = SecKeyCopyExternalRepresentation(pubKey, &err) as Data? else {
            result(FlutterError(code: "KEY_ERROR", message: "Keychain key failed", details: nil)); return
        }
        result(["publicKey": pubData.hexString, "secureEnclave": false, "platform": "ios"])
    }

    private func signPayload(payload: String, result: @escaping FlutterResult) {
        guard let keyData = UserDefaults.standard.data(forKey: keyTag) else {
            result(FlutterError(code: "NO_KEY", message: "No key enrolled", details: nil)); return
        }
        do {
            let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: keyData)
            let sig = try key.signature(for: Data(payload.utf8))
            result(sig.rawRepresentation.hexString)
        } catch {
            result(FlutterError(code: "SIGN_ERROR", message: error.localizedDescription, details: nil))
        }
    }

    private func getPublicKey() -> String? {
        guard let d = UserDefaults.standard.data(forKey: keyTag),
              let k = try? SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: d)
        else { return nil }
        return k.publicKey.rawRepresentation.hexString
    }

    private func hasTotemKey() -> Bool { UserDefaults.standard.data(forKey: keyTag) != nil }
    private func deleteTotemKey() { UserDefaults.standard.removeObject(forKey: keyTag) }

    // ════════════════════════════════════════════════════════
    // SECURE RANDOM
    // ════════════════════════════════════════════════════════
    private func generateSecureRandom(bytes: Int, result: FlutterResult) {
        guard bytes >= 1 && bytes <= 4096 else {
            result(FlutterError(code: "RANDOM_ERROR",
                message: "Bytes must be between 1 and 4096, got \(bytes)", details: nil))
            return
        }
        var buf = [UInt8](repeating: 0, count: bytes)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes, &buf)
        if status == errSecSuccess { result(buf.map { Int($0) }) }
        else { result(FlutterError(code: "RANDOM_ERROR", message: "SecRandom failed", details: nil)) }
    }

    // ════════════════════════════════════════════════════════
    // INTENT WINDOW
    // ════════════════════════════════════════════════════════
    private func captureIntentWindow(actionPayloadHash: String, result: FlutterResult) {
        let ts = Int64(CACurrentMediaTime() * 1000)  // FIX iOS-03: monotónico
        let bundleId = Bundle.main.bundleIdentifier ?? "unknown"
        let activityName = NSStringFromClass(type(of: self))
        let screenBounds = UIScreen.main.bounds
        let displayMetrics = "\(Int(screenBounds.width))x\(Int(screenBounds.height))@\(Int(UIScreen.main.scale))x"
        let uiHash = sha256Hex("\(bundleId)|\(activityName)|\(ts)")
        let contractHash = sha256Hex("HTP_INTENT_V1|\(actionPayloadHash)|\(ts)")
        let viewportHash = sha256Hex("viewport|\(displayMetrics)|\(bundleId)|\(ts)")
        result(["ui_hash": uiHash, "contract_hash": contractHash,
                "viewport_hash": viewportHash, "captured_at": ts])
    }

    // ════════════════════════════════════════════════════════
    // CONTINUOUS PRESENCE
    // ════════════════════════════════════════════════════════
    private func verifyContinuousPresence(minPresence: Double, minContinuity: Double,
                                           result: FlutterResult) {
        let passed = presenceLevel >= minPresence && continuityConf >= minContinuity
        result([
            "passed": passed,
            "reason": passed ? "ok" : "Presence \(String(format: "%.2f", presenceLevel)) or continuity \(String(format: "%.2f", continuityConf)) below threshold",
            "challenge_id": currentChallengeId,
            "presence_level": presenceLevel,
            "continuity_confidence": continuityConf
        ])
    }

    // ════════════════════════════════════════════════════════
    // SIGNAL MATH
    // ════════════════════════════════════════════════════════
    private func getChannel(_ buf: [Float], last n: Int) -> [Double] {
        let count = min(n, bufCount)
        return (0..<count).map { i in
            let idx = (bufHead - count + i + 360) % 360
            return Double(buf[idx])
        }
    }

    private func bandPass(_ signal: [Double], ws: Int = 4) -> [Double] {
        let smooth = signal.enumerated().map { i, _ -> Double in
            let sl = signal[max(0, i-ws)...i]
            return sl.reduce(0,+) / Double(sl.count)
        }
        return zip(signal, smooth).map { $0 - $1 }
    }

    private func snr(_ signal: [Double]) -> Double {
        let pos = signal.filter { $0 > 0 }; let neg = signal.filter { $0 < 0 }
        guard !pos.isEmpty, !neg.isEmpty else { return 0 }
        let sp = pos.map { $0*$0 }.reduce(0,+)/Double(pos.count)
        let np = neg.map { $0*$0 }.reduce(0,+)/Double(neg.count)
        return np > 0 ? sqrt(sp/np) : 0
    }

    private func getTsChannel(last n: Int) -> [Int64] {
        let count = min(n, bufCount)
        guard count > 0 else { return [] }
        var result = [Int64](repeating: 0, count: count)
        for i in 0..<count {
            let idx = (bufHead - count + i + 360) % 360
            result[i] = tsBuf[idx]
        }
        return result
    }

    private func variance(_ a: [Double]) -> Double {
        guard a.count > 1 else { return 0 }
        let m = a.reduce(0,+)/Double(a.count)
        return a.map { ($0-m)*($0-m) }.reduce(0,+)/Double(a.count)
    }

    private func stdDev(_ a: [Double]) -> Double { sqrt(variance(a)) }

    private func countPeaks(_ s: [Double]) -> Int {
        var n = 0
        for i in 1..<max(0, s.count-1) {
            if s[i] > s[i-1] && s[i] > s[i+1] && s[i] > s[i-1]+0.4 { n += 1 }
        }
        return n
    }

    private func computeBlinkScore(_ luma: [Double]) -> Int {
        guard luma.count >= 40 else { return 0 }
        let m = luma.reduce(0,+)/Double(luma.count)
        let sd = stdDev(luma)
        let threshold = m - sd*1.5
        var blinks = 0; var inBlink = false; var start = 0
        for (i, v) in luma.enumerated() {
            if !inBlink && v < threshold { inBlink = true; start = i }
            else if inBlink && v >= threshold {
                inBlink = false; let dur = i-start
                if dur > 2 && dur < 25 { blinks += 1 }
            }
        }
        // Continuous linear formula (no discontinuous +40 bonus at 1 blink).
        return min(blinks * 18, 100)
    }

    private func computeEntropy(_ g: [Double]) -> [String: Any] {
        func sh(_ vals: [Int]) -> Double {
            var counts = [Int: Int]()
            vals.forEach { counts[$0, default: 0] += 1 }
            let total = Double(vals.count)
            return -counts.values.reduce(0.0) { acc, c in
                let p = Double(c)/total; return acc + (p > 0 ? p*log2(p) : 0)
            }
        }
        let spectral  = Int(min(sh(g.map { Int($0/16) }) * 12, 99))
        let temporal  = Int(min(sh(zip(g,g.dropFirst()).map { Int(abs($1-$0)) }) * 18, 99))
        let uniqueness = Int(Double(spectral)*0.5 + Double(temporal)*0.5)
        return ["spectral": spectral, "temporal": temporal, "spatial": 0,
                "uniqueness": uniqueness, "verdict": uniqueness >= 70 ? "high" : uniqueness >= 45 ? "med" : "low"]
    }

    private func detectAdversarial(g: [Double], r: [Double], b: [Double]) -> [String: String] {
        guard g.count >= 10 else {
            return ["deepfake":"scanning","stream":"scanning","oled":"scanning",
                    "inject":"scanning","neural":"scanning","virtual":"scanning"]
        }
        let gVar = variance(g)
        let dVar = variance(zip(g,g.dropFirst()).map { $1-$0 })
        let noise = zip(g,g.dropFirst()).map { abs($1-$0) }.reduce(0,+)/Double(g.count)
        let rVar = variance(r), bVar = variance(b)

        // Virtual camera detection: real physical cameras show photon shot noise
        // (noise > 0.08) AND centroid micro-jitter from hand tremor.
        // OBS / virtual feeds are clean and static — fail both tests.
        let hasPhysicalNoise = noise > 0.08
        let sacDiffs: [Double] = (0..<max(0, bufCount-1)).map { i -> Double in
            let a  = (bufHead-bufCount+i+360)%360
            let b2 = (bufHead-bufCount+i+1+360)%360
            let dx = Double(bxBuf[a]-bxBuf[b2]), dy = Double(byBuf[a]-byBuf[b2])
            return dx*dx + dy*dy
        }
        let hasMicroJitter = sacDiffs.count > 5 && variance(sacDiffs) > 0.3
        let virtualResult: String
        if g.count < 30 {
            virtualResult = "scanning"
        } else if hasPhysicalNoise && hasMicroJitter {
            virtualResult = "ok"
        } else if noise < 0.03 {
            virtualResult = "fail"
        } else {
            virtualResult = "warn"
        }

        return [
            "deepfake": gVar > 6 ? "ok" : gVar > 2 ? "warn" : "fail",
            "stream":   dVar > 1.5 ? "ok" : "fail",
            "oled":     abs(rVar-bVar) > 4 ? "ok" : "fail",
            "inject":   noise > 0.4 ? "ok" : noise > 0.15 ? "warn" : "fail",
            "neural":   "scanning",
            "virtual":  virtualResult
        ]
    }

    private func sha256Hex(_ input: String) -> String {
        SHA256.hash(data: Data(input.utf8)).map { String(format: "%02x", $0) }.joined()
    }
}

// ─── EXTENSIONS ───────────────────────────────────────────────
extension FlutterStreamHandler where Self: HTVNativePlugin {
    public func onListen(withArguments arguments: Any?, eventSink events: @escaping FlutterEventSink) -> FlutterError? {
        eventSink = events; return nil
    }
    public func onCancel(withArguments arguments: Any?) -> FlutterError? {
        eventSink = nil; return nil
    }
}

extension HTVNativePlugin: FlutterStreamHandler {
    public func onListen(withArguments arguments: Any?, eventSink events: @escaping FlutterEventSink) -> FlutterError? {
        eventSink = events; return nil
    }
    public func onCancel(withArguments arguments: Any?) -> FlutterError? {
        eventSink = nil; return nil
    }
}

extension Data {
    var hexString: String { map { String(format: "%02x", $0) }.joined() }
    init?(hexString: String) {
        let pairs = stride(from: 0, to: hexString.count, by: 2).compactMap {
            UInt8(hexString[hexString.index(hexString.startIndex, offsetBy: $0)..<hexString.index(hexString.startIndex, offsetBy: min($0+2, hexString.count))], radix: 16)
        }
        guard pairs.count == hexString.count/2 else { return nil }
        self = Data(pairs)
    }
    // ─── TEMPORAL SCORE (FIX B-07) ───────────────────────────────
    // Mide la estabilidad temporal de la señal rPPG en los últimos 90 frames.
    // Score alto = variación consistent con ritmo cardíaco; bajo = artificial.
    private func computeTemporalScore() -> Int {
        let sig = getChannel(gBuf, last: 90)
        guard sig.count >= 15 else { return 0 }
        let filtered = bandPass(sig)
        let peaks = countPeaks(filtered)
        let duration = Double(sig.count) / 30.0  // asume ~30 fps
        guard duration > 0 else { return 0 }
        let rate = Double(peaks) / duration * 60.0  // ppm
        // Score pico en 60-100 ppm, cae fuera de rango 40-180
        if rate < 40 || rate > 180 { return 0 }
        let distance = abs(rate - 75.0)
        return Int(max(0, min(100, 100 - distance * 1.5)))
    }

    // ─── SENSOR QUALITY SCORE (FIX B-07) ─────────────────────────
    // Evalúa la calidad de la señal del sensor de imagen vía SNR.
    private func computeSensorQualityScore() -> Int {
        let sig = getChannel(gBuf, last: 60)
        guard sig.count >= 10 else { return 0 }
        let filtered = bandPass(sig)
        let snrVal = snr(filtered)
        // snrVal en rango 0-10; mapear a 0-100
        return Int(min(snrVal * 10.0, 100.0))
    }

    // ─── 3D IMU BUFFERS (FIX S-04) ───────────────────────────────
    private var gyroX  = [Double]()
    private var gyroY  = [Double]()
    private var gyroZ  = [Double]()
    private var accelX = [Double]()
    private var accelY = [Double]()
    private var accelZ = [Double]()

}
