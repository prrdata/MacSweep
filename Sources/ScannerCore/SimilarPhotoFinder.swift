import CoreGraphics
import Darwin
import Foundation
import ImageIO
import SafetyCore
import Vision

/// Perceptual similarity metadata for a single photo inside a `SimilarPhotoGroup`.
public struct SimilarPhotoItem: Identifiable, Sendable, Equatable {
    public let id: UUID
    public let scanItem: ScanItem
    public let pixelWidth: Int
    public let pixelHeight: Int
    /// Similarity percentage relative to the group's primary shot (0...100).
    public let similarityPercent: Int
    public let isSuggestedBest: Bool

    public var resolutionLabel: String {
        guard pixelWidth > 0 && pixelHeight > 0 else { return "Unknown res" }
        return "\(pixelWidth) × \(pixelHeight)"
    }

    public init(
        scanItem: ScanItem,
        pixelWidth: Int,
        pixelHeight: Int,
        similarityPercent: Int,
        isSuggestedBest: Bool
    ) {
        self.id = scanItem.id
        self.scanItem = scanItem
        self.pixelWidth = pixelWidth
        self.pixelHeight = pixelHeight
        self.similarityPercent = similarityPercent
        self.isSuggestedBest = isSuggestedBest
    }
}

/// Cluster of visually similar photos detected on-device via Apple Vision Neural Engine feature prints.
public struct SimilarPhotoGroup: Identifiable, Sendable, Equatable {
    public let id: String
    public let photos: [SimilarPhotoItem]
    public let averageSimilarityPercent: Int

    public var reclaimableBytes: UInt64 {
        let sorted = photos.map(\.scanItem.sizeBytes)
        guard sorted.count > 1 else { return 0 }
        return sorted.dropFirst().reduce(0, +)
    }

    public var formattedReclaimable: String {
        ByteCountFormatter.string(fromByteCount: Int64(min(reclaimableBytes, UInt64(Int64.max))), countStyle: .file)
    }

    public init(id: String, photos: [SimilarPhotoItem], averageSimilarityPercent: Int) {
        self.id = id
        self.photos = photos
        self.averageSimilarityPercent = averageSimilarityPercent
    }
}

public struct SimilarPhotoScanResult: Sendable, Equatable {
    public let groups: [SimilarPhotoGroup]
    public let diagnostics: [ScanDiagnostic]
    public let analyzedImageCount: Int

    public var totalReclaimableBytes: UInt64 {
        groups.reduce(0) { $0 + $1.reclaimableBytes }
    }

    public init(groups: [SimilarPhotoGroup], diagnostics: [ScanDiagnostic], analyzedImageCount: Int) {
        self.groups = groups
        self.diagnostics = diagnostics
        self.analyzedImageCount = analyzedImageCount
    }
}

/// On-device perceptual similar-photo finder powered by Apple's `Vision.framework`
/// (`VNGenerateImageFeaturePrintRequest` on Apple Silicon Neural Engine).
/// Strictly offline, never mutates `.photoslibrary` internals, and enforces Keep-One protection.
public struct SimilarPhotoFinder: Sendable {
    public let environment: ScanEnvironment
    public let safetyEngine: SafetyEngine
    public let maxImagesToAnalyze: Int

    public static let maxTraversalDepth: Int = 32
    public static let maxImageFileBytes: Int = 100 * 1024 * 1024
    public static let supportedExtensions: Set<String> = [
        "jpg", "jpeg", "png", "heic", "heif", "webp", "tiff", "tif",
    ]

    public init(
        environment: ScanEnvironment,
        safetyEngine: SafetyEngine,
        maxImagesToAnalyze: Int = 1_500
    ) {
        self.environment = environment
        self.safetyEngine = safetyEngine
        self.maxImagesToAnalyze = maxImagesToAnalyze
    }

    private struct AnalyzedImage {
        let path: String
        let allowedRoot: String
        let sizeBytes: UInt64
        let modifiedDate: Date
        let width: Int
        let height: Int
        let featurePrint: VNFeaturePrintObservation
    }

    public func scan() async throws -> SimilarPhotoScanResult {
        var candidates: [(path: String, root: String, size: UInt64, mtime: Date)] = []
        var diagnostics: [ScanDiagnostic] = []
        var seenPaths: Set<String> = []
        let normHome = PathCanonicalizer.normalizeExistingRoot(environment.homeDirectory.path)

        for rootURL in environment.photoScanRoots {
            try Task.checkCancellation()
            let normRoot: String
            switch ScanEnvironment.verifyDirectoryRootNoSymlink(at: rootURL.path, relativeTo: normHome) {
            case .directory(let verified):
                normRoot = verified
            case .symlinkBlocked(let blockedPath, let rawTarget):
                diagnostics.append(
                    ScanDiagnostic(
                        path: blockedPath,
                        severity: .warning,
                        message: "Refused to scan symlinked photo root (target: '\(rawTarget ?? "unknown")')"
                    )
                )
                continue
            case .permissionDenied(let deniedPath, let detail):
                diagnostics.append(ScanDiagnostic(path: deniedPath, severity: .permissionDenied, message: detail))
                continue
            case .missing, .notADirectory:
                continue
            }

            try collectImages(
                currentPath: normRoot,
                allowedRoot: normRoot,
                depth: 0,
                seenPaths: &seenPaths,
                into: &candidates,
                diagnostics: &diagnostics
            )
            if candidates.count >= maxImagesToAnalyze { break }
        }

        if candidates.count > maxImagesToAnalyze {
            candidates = Array(candidates.prefix(maxImagesToAnalyze))
            diagnostics.append(
                ScanDiagnostic(
                    path: environment.photoScanRoots.first?.path ?? "",
                    severity: .info,
                    message: "Analyzed first \(maxImagesToAnalyze) images to keep Neural Engine scan responsive"
                )
            )
        }

        var analyzed: [AnalyzedImage] = []
        analyzed.reserveCapacity(candidates.count)

        for cand in candidates {
            try Task.checkCancellation()
            let extracted: (featurePrint: VNFeaturePrintObservation, width: Int, height: Int)? = autoreleasepool {
                analyzeImageSafely(at: cand.path)
            }
            guard let extracted else { continue }
            analyzed.append(
                AnalyzedImage(
                    path: cand.path,
                    allowedRoot: cand.root,
                    sizeBytes: cand.size,
                    modifiedDate: cand.mtime,
                    width: extracted.width,
                    height: extracted.height,
                    featurePrint: extracted.featurePrint
                )
            )
        }

        // Greedy similarity clustering using VNFeaturePrintObservation distance (smaller = more similar).
        let threshold = environment.similarPhotoMaxDistance
        var visited = [Bool](repeating: false, count: analyzed.count)
        var groups: [SimilarPhotoGroup] = []

        for i in 0..<analyzed.count {
            try Task.checkCancellation()
            if visited[i] { continue }
            var clusterIndices: [(index: Int, distance: Float)] = [(i, 0.0)]

            for j in (i + 1)..<analyzed.count {
                if visited[j] { continue }
                var dist: Float = Float.greatestFiniteMagnitude
                do {
                    try analyzed[i].featurePrint.computeDistance(&dist, to: analyzed[j].featurePrint)
                    if dist <= threshold {
                        clusterIndices.append((j, dist))
                    }
                } catch {
                    continue
                }
            }

            guard clusterIndices.count >= 2 else { continue }
            for entry in clusterIndices {
                visited[entry.index] = true
            }

            // Rank best shot first: highest pixel count -> largest file size -> oldest original.
            let ranked = clusterIndices.sorted { lhs, rhs in
                let a = analyzed[lhs.index]
                let b = analyzed[rhs.index]
                let pixelsA = a.width * a.height
                let pixelsB = b.width * b.height
                if pixelsA != pixelsB { return pixelsA > pixelsB }
                if a.sizeBytes != b.sizeBytes { return a.sizeBytes > b.sizeBytes }
                return a.modifiedDate < b.modifiedDate
            }

            var photoItems: [SimilarPhotoItem] = []
            var simSum = 0

            for (pos, entry) in ranked.enumerated() {
                let img = analyzed[entry.index]
                let simPct = pos == 0
                    ? 100
                    : max(50, min(99, Int(round((1.0 - min(1.0, entry.distance / max(threshold * 2.0, 0.01))) * 100.0))))
                simSum += simPct

                let roleText = pos == 0
                    ? "Suggested Best Shot (\(img.width)×\(img.height)) — keep highest resolution copy"
                    : "Visually similar photo (~\(simPct)% match, \(img.width)×\(img.height)) — review before trashing"

                let scanItem = safetyEngine.classifyCandidate(
                    path: img.path,
                    allowedRoot: img.allowedRoot,
                    category: .similarPhoto,
                    defaultRisk: .review,
                    reason: roleText
                )
                photoItems.append(
                    SimilarPhotoItem(
                        scanItem: scanItem,
                        pixelWidth: img.width,
                        pixelHeight: img.height,
                        similarityPercent: simPct,
                        isSuggestedBest: pos == 0
                    )
                )
            }

            let avgSim = simSum / max(1, photoItems.count)
            groups.append(
                SimilarPhotoGroup(
                    id: photoItems[0].scanItem.path,
                    photos: photoItems,
                    averageSimilarityPercent: avgSim
                )
            )
        }

        groups.sort { $0.reclaimableBytes > $1.reclaimableBytes }
        return SimilarPhotoScanResult(
            groups: groups,
            diagnostics: diagnostics,
            analyzedImageCount: analyzed.count
        )
    }

    /// Safety guardrail ensuring at least one photo remains unselected in every similar-photo cluster (by UUID).
    public static func groupsViolatingKeepOneInvariant(
        selectedIDs: Set<UUID>,
        groups: [SimilarPhotoGroup]
    ) -> [SimilarPhotoGroup] {
        groups.filter { group in
            let ids = Set(group.photos.map(\.id))
            return !ids.isEmpty && ids.isSubset(of: selectedIDs)
        }
    }

    /// Safety guardrail ensuring at least one photo remains unselected in every similar-photo cluster (by canonical path).
    public static func groupsViolatingKeepOneByPath(
        selectedPaths: Set<String>,
        groups: [SimilarPhotoGroup]
    ) -> [SimilarPhotoGroup] {
        let selectedKeys = Set(selectedPaths.map { PathCanonicalizer.canonicalCompareKey($0) })
        return groups.filter { group in
            let groupKeys = Set(group.photos.map { PathCanonicalizer.canonicalCompareKey($0.scanItem.path) })
            return !groupKeys.isEmpty && groupKeys.isSubset(of: selectedKeys)
        }
    }

    /// Opens the image with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, verifies regular local file
    /// `<= 100 MB` via `fstat`, downsamples to max 512px via ImageIO, and computes the Vision feature print
    /// without decoding full-resolution multi-megapixel bitmaps into RAM.
    private func analyzeImageSafely(at path: String) -> (featurePrint: VNFeaturePrintObservation, width: Int, height: Int)? {
        guard let data = SafeFileReader.readRegularFile(at: path, maxBytes: Self.maxImageFileBytes),
              data.count >= 1_024
        else {
            return nil
        }

        guard let source = CGImageSourceCreateWithData(data as CFData, nil) else {
            return nil
        }

        let props = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any]
        let width = (props?[kCGImagePropertyPixelWidth] as? Int) ?? 0
        let height = (props?[kCGImagePropertyPixelHeight] as? Int) ?? 0

        let thumbOptions: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceThumbnailMaxPixelSize: 512,
            kCGImageSourceShouldCacheImmediately: false,
        ]
        guard let cgImage = CGImageSourceCreateThumbnailAtIndex(source, 0, thumbOptions as CFDictionary) else {
            return nil
        }

        let request = VNGenerateImageFeaturePrintRequest()
        let handler = VNImageRequestHandler(cgImage: cgImage, options: [:])
        do {
            try handler.perform([request])
            guard let fp = request.results?.first as? VNFeaturePrintObservation else {
                return nil
            }
            return (fp, width, height)
        } catch {
            return nil
        }
    }

    private func collectImages(
        currentPath: String,
        allowedRoot: String,
        depth: Int,
        seenPaths: inout Set<String>,
        into out: inout [(path: String, root: String, size: UInt64, mtime: Date)],
        diagnostics: inout [ScanDiagnostic]
    ) throws {
        try Task.checkCancellation()
        guard depth <= Self.maxTraversalDepth else { return }
        guard out.count < maxImagesToAnalyze else { return }

        switch FastDirectoryWalker.listDirectory(at: currentPath) {
        case .failure(let err):
            diagnostics.append(
                ScanDiagnostic(
                    path: currentPath,
                    severity: err.isPermissionDenied ? .permissionDenied : .warning,
                    message: err.description
                )
            )
            return
        case .success(let entries):
            for entry in entries {
                if out.count >= maxImagesToAnalyze { return }
                if entry.name.hasPrefix(".") || entry.isDataless || entry.entryType == .symlink { continue }
                let childPath = currentPath + "/" + entry.name
                if environment.isPathExcluded(name: entry.name, fullPath: childPath) { continue }

                if entry.entryType == .directory {
                    if ScanEnvironment.isOpaquePackageDirectory(name: entry.name) {
                        continue
                    }
                    try collectImages(
                        currentPath: childPath,
                        allowedRoot: allowedRoot,
                        depth: depth + 1,
                        seenPaths: &seenPaths,
                        into: &out,
                        diagnostics: &diagnostics
                    )
                } else if entry.entryType == .regularFile {
                    let ext = URL(fileURLWithPath: entry.name).pathExtension.lowercased()
                    guard Self.supportedExtensions.contains(ext),
                          entry.sizeBytes >= 1_024,
                          entry.sizeBytes <= UInt64(Self.maxImageFileBytes)
                    else { continue }
                    let compareKey = PathCanonicalizer.canonicalCompareKey(childPath)
                    guard seenPaths.insert(compareKey).inserted else { continue }
                    out.append((path: childPath, root: allowedRoot, size: entry.sizeBytes, mtime: entry.modifiedDate))
                }
            }
        }
    }
}
