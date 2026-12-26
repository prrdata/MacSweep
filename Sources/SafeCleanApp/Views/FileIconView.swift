import AppKit
import ImageIO
import SwiftUI

/// Lightweight in-memory icon & image thumbnail cache backed by native macOS `NSWorkspace` and `ImageIO`.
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

    func thumbnail(forPath path: String, maxPixelSize: Int = 180) -> NSImage? {
        let key = "\(path)#\(maxPixelSize)" as NSString
        if let cached = thumbCache.object(forKey: key) {
            return cached
        }
        let url = URL(fileURLWithPath: path)
        guard let src = CGImageSourceCreateWithURL(url as CFURL, nil) else { return nil }
        let opts: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceShouldCacheImmediately: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceThumbnailMaxPixelSize: maxPixelSize,
        ]
        guard let cg = CGImageSourceCreateThumbnailAtIndex(src, 0, opts as CFDictionary) else {
            return nil
        }
        let nsImg = NSImage(cgImage: cg, size: NSSize(width: cg.width, height: cg.height))
        thumbCache.setObject(nsImg, forKey: key)
        return nsImg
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
    }
}

/// Renders a memory-efficient ImageIO thumbnail for Similar Photos preview cards.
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
                .strokeBorder(.white.opacity(0.18), lineWidth: 1)
        )
        .task(id: path) {
            image = FileIconCache.shared.thumbnail(forPath: path, maxPixelSize: Int(size * 2))
        }
    }
}
