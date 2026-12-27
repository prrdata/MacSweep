import AppKit
import ImageIO
import SwiftUI

/// Lightweight in-memory icon & image thumbnail cache backed by native macOS `NSWorkspace` and `ImageIO`.
/// Heavy ImageIO thumbnail decoding runs off `@MainActor` via `Task.detached` to prevent UI frame drops.
@MainActor
final class FileIconCache {
    static let shared = FileIconCache()

    private let iconCache = NSCache<NSString, NSImage>()
    private let thumbCache = NSCache<NSString, NSImage>()

    private init() {
        iconCache.countLimit = 400
        thumbCache.countLimit = 200
    }

    func icon(forPath path: String) -> NSImage {
        let key = path as NSString
        if let cached = iconCache.object(forKey: key) {
            return cached
        }
        let img = NSWorkspace.shared.icon(forFile: path)
        iconCache.setObject(img, forKey: key)
        return img
    }

    func cachedThumbnail(forPath path: String, maxPixelSize: Int = 180) -> NSImage? {
        thumbCache.object(forKey: "\(path)#\(maxPixelSize)" as NSString)
    }

    func storeThumbnail(_ image: NSImage, forPath path: String, maxPixelSize: Int = 180) {
        thumbCache.setObject(image, forKey: "\(path)#\(maxPixelSize)" as NSString)
    }

    nonisolated static func decodeThumbnailCGImage(at path: String, maxPixelSize: Int) -> CGImage? {
        let url = URL(fileURLWithPath: path)
        guard let src = CGImageSourceCreateWithURL(url as CFURL, nil) else { return nil }
        let opts: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceShouldCacheImmediately: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceThumbnailMaxPixelSize: maxPixelSize,
        ]
        return CGImageSourceCreateThumbnailAtIndex(src, 0, opts as CFDictionary)
    }
}

/// Renders the real macOS file or application bundle icon for any path.
struct FileIconView: View {
    let path: String
    var size: CGFloat = 24

    var body: some View {
        Image(nsImage: FileIconCache.shared.icon(forPath: path))
            .resizable()
            .interpolation(.high)
            .aspectRatio(contentMode: .fit)
            .frame(width: size, height: size)
            .accessibilityHidden(true)
    }
}

/// Renders a memory-efficient ImageIO thumbnail off the main thread for Similar Photos preview cards.
struct PhotoThumbnailView: View {
    let path: String
    var size: CGFloat = 96

    @State private var image: NSImage?

    var body: some View {
        Group {
            if let image {
                Image(nsImage: image)
                    .resizable()
                    .aspectRatio(contentMode: .fill)
            } else {
                ZStack {
                    Color.secondary.opacity(0.12)
                    Image(systemName: "photo")
                        .foregroundStyle(.secondary)
                }
            }
        }
        .frame(width: size, height: size)
        .clipShape(RoundedRectangle(cornerRadius: 8))
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .strokeBorder(CalmTheme.border, lineWidth: 1)
        )
        .task(id: path) {
            self.image = nil
            let maxPx = Int(size * 2)
            if let cached = FileIconCache.shared.cachedThumbnail(forPath: path, maxPixelSize: maxPx) {
                self.image = cached
                return
            }
            let targetPath = path
            let decodedCG = await Task.detached(priority: .userInitiated) {
                FileIconCache.decodeThumbnailCGImage(at: targetPath, maxPixelSize: maxPx)
            }.value
            guard !Task.isCancelled, let cg = decodedCG else { return }
            let nsImg = NSImage(cgImage: cg, size: NSSize(width: cg.width, height: cg.height))
            FileIconCache.shared.storeThumbnail(nsImg, forPath: targetPath, maxPixelSize: maxPx)
            self.image = nsImg
        }
    }
}
