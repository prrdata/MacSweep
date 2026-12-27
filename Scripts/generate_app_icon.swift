#!/usr/bin/env swift
import AppKit
import Foundation

// Generates a crisp native macOS squircle AppIcon.icns for MacSweep using CoreGraphics + iconutil.

func renderIcon(pixelSize: Int) -> Data? {
    guard let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: pixelSize,
        pixelsHigh: pixelSize,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: 0,
        bitsPerPixel: 0
    ) else {
        return nil
    }
    rep.size = NSSize(width: pixelSize, height: pixelSize)

    guard let ctx = NSGraphicsContext(bitmapImageRep: rep) else { return nil }
    NSGraphicsContext.saveGraphicsState()
    defer { NSGraphicsContext.restoreGraphicsState() }
    NSGraphicsContext.current = ctx
    let cg = ctx.cgContext
    let s = CGFloat(pixelSize)

    // macOS HIG safe-area squircle padding (~9% margin)
    let inset = s * 0.08
    let cardRect = CGRect(x: inset, y: inset, width: s - 2 * inset, height: s - 2 * inset)
    let cornerRadius = cardRect.width * 0.225
    let squirclePath = CGPath(roundedRect: cardRect, cornerWidth: cornerRadius, cornerHeight: cornerRadius, transform: nil)

    // Deep indigo -> electric teal gradient background
    cg.saveGState()
    cg.addPath(squirclePath)
    cg.clip()
    let colorSpace = CGColorSpaceCreateDeviceRGB()
    let bgColors = [
        CGColor(red: 0.07, green: 0.13, blue: 0.34, alpha: 1.0),
        CGColor(red: 0.10, green: 0.36, blue: 0.56, alpha: 1.0),
        CGColor(red: 0.08, green: 0.64, blue: 0.62, alpha: 1.0),
    ] as CFArray
    if let grad = CGGradient(colorsSpace: colorSpace, colors: bgColors, locations: [0.0, 0.55, 1.0]) {
        cg.drawLinearGradient(
            grad,
            start: CGPoint(x: cardRect.minX, y: cardRect.maxY),
            end: CGPoint(x: cardRect.maxX, y: cardRect.minY),
            options: []
        )
    }

    // Subtle top luminous sheen
    let sheenColors = [
        CGColor(red: 1, green: 1, blue: 1, alpha: 0.20),
        CGColor(red: 1, green: 1, blue: 1, alpha: 0.0),
    ] as CFArray
    if let sheen = CGGradient(colorsSpace: colorSpace, colors: sheenColors, locations: [0.0, 1.0]) {
        cg.drawRadialGradient(
            sheen,
            startCenter: CGPoint(x: s * 0.35, y: s * 0.78),
            startRadius: 0,
            endCenter: CGPoint(x: s * 0.35, y: s * 0.78),
            endRadius: s * 0.55,
            options: []
        )
    }
    cg.restoreGState()

    // Crisp outer glass rim
    cg.saveGState()
    cg.addPath(squirclePath)
    cg.setStrokeColor(CGColor(red: 1, green: 1, blue: 1, alpha: 0.28))
    cg.setLineWidth(max(1.0, s * 0.012))
    cg.strokePath()
    cg.restoreGState()

    // Central Safety Shield emblem
    let shieldPath = CGMutablePath()
    let cx = s * 0.5
    let topY = s * 0.78
    let shoulderY = s * 0.70
    let midY = s * 0.45
    let botY = s * 0.21
    let halfW = s * 0.24

    shieldPath.move(to: CGPoint(x: cx, y: topY))
    shieldPath.addCurve(
        to: CGPoint(x: cx + halfW, y: shoulderY),
        control1: CGPoint(x: cx + halfW * 0.45, y: topY),
        control2: CGPoint(x: cx + halfW * 0.85, y: shoulderY + s * 0.04)
    )
    shieldPath.addLine(to: CGPoint(x: cx + halfW, y: midY))
    shieldPath.addCurve(
        to: CGPoint(x: cx, y: botY),
        control1: CGPoint(x: cx + halfW, y: s * 0.31),
        control2: CGPoint(x: cx + halfW * 0.35, y: botY + s * 0.03)
    )
    shieldPath.addCurve(
        to: CGPoint(x: cx - halfW, y: midY),
        control1: CGPoint(x: cx - halfW * 0.35, y: botY + s * 0.03),
        control2: CGPoint(x: cx - halfW, y: s * 0.31)
    )
    shieldPath.addLine(to: CGPoint(x: cx - halfW, y: shoulderY))
    shieldPath.addCurve(
        to: CGPoint(x: cx, y: topY),
        control1: CGPoint(x: cx - halfW * 0.85, y: shoulderY + s * 0.04),
        control2: CGPoint(x: cx - halfW * 0.45, y: topY)
    )
    shieldPath.closeSubpath()

    // Soft drop shadow + translucent white shield body
    cg.saveGState()
    cg.setShadow(offset: CGSize(width: 0, height: -s * 0.025), blur: s * 0.05, color: CGColor(red: 0, green: 0, blue: 0, alpha: 0.35))
    cg.addPath(shieldPath)
    cg.setFillColor(CGColor(red: 1, green: 1, blue: 1, alpha: 0.94))
    cg.fillPath()
    cg.restoreGState()

    // Checkmark + sparkle sweep inside shield
    cg.saveGState()
    let checkPath = CGMutablePath()
    checkPath.move(to: CGPoint(x: cx - s * 0.105, y: s * 0.50))
    checkPath.addLine(to: CGPoint(x: cx - s * 0.02, y: s * 0.41))
    checkPath.addLine(to: CGPoint(x: cx + s * 0.125, y: s * 0.585))
    cg.addPath(checkPath)
    cg.setStrokeColor(CGColor(red: 0.07, green: 0.42, blue: 0.56, alpha: 1.0))
    cg.setLineWidth(max(2.0, s * 0.055))
    cg.setLineCap(.round)
    cg.setLineJoin(.round)
    cg.strokePath()
    cg.restoreGState()

    // 4-point sparkle accent at top-right of shield
    func drawSparkle(center: CGPoint, radius: CGFloat) {
        let p = CGMutablePath()
        let inner = radius * 0.25
        p.move(to: CGPoint(x: center.x, y: center.y + radius))
        p.addQuadCurve(to: CGPoint(x: center.x + radius, y: center.y), control: CGPoint(x: center.x + inner, y: center.y + inner))
        p.addQuadCurve(to: CGPoint(x: center.x, y: center.y - radius), control: CGPoint(x: center.x + inner, y: center.y - inner))
        p.addQuadCurve(to: CGPoint(x: center.x - radius, y: center.y), control: CGPoint(x: center.x - inner, y: center.y - inner))
        p.addQuadCurve(to: CGPoint(x: center.x, y: center.y + radius), control: CGPoint(x: center.x - inner, y: center.y + inner))
        p.closeSubpath()
        cg.addPath(p)
        cg.setFillColor(CGColor(red: 0.65, green: 1.0, blue: 0.92, alpha: 0.96))
        cg.fillPath()
    }
    drawSparkle(center: CGPoint(x: s * 0.74, y: s * 0.76), radius: s * 0.075)
    drawSparkle(center: CGPoint(x: s * 0.26, y: s * 0.28), radius: s * 0.045)

    return rep.representation(using: .png, properties: [:])
}

func run() -> Int32 {
    let args = CommandLine.arguments
    let outputICNS = args.count > 1 ? args[1] : "Config/AppIcon.icns"

    let fm = FileManager.default
    let tempDir = fm.temporaryDirectory.appendingPathComponent("MacSweepIcon-\(UUID().uuidString)")
    let iconsetDir = tempDir.appendingPathComponent("AppIcon.iconset")
    defer { try? fm.removeItem(at: tempDir) }

    do {
        try fm.createDirectory(at: iconsetDir, withIntermediateDirectories: true)

        let specs: [(String, Int)] = [
            ("icon_16x16.png", 16),
            ("icon_16x16@2x.png", 32),
            ("icon_32x32.png", 32),
            ("icon_32x32@2x.png", 64),
            ("icon_128x128.png", 128),
            ("icon_128x128@2x.png", 256),
            ("icon_256x256.png", 256),
            ("icon_256x256@2x.png", 512),
            ("icon_512x512.png", 512),
            ("icon_512x512@2x.png", 1024),
        ]

        for (filename, size) in specs {
            guard let png = renderIcon(pixelSize: size) else {
                fputs("Failed rendering icon size \(size)\n", stderr)
                return 1
            }
            try png.write(to: iconsetDir.appendingPathComponent(filename))
        }

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
        proc.arguments = ["-c", "icns", iconsetDir.path, "-o", outputICNS]
        try proc.run()
        proc.waitUntilExit()

        if proc.terminationStatus != 0 {
            fputs("iconutil failed with exit code \(proc.terminationStatus)\n", stderr)
            return proc.terminationStatus
        }
        print("Generated \(outputICNS)")
        return 0
    } catch {
        fputs("Icon generation failed: \(error.localizedDescription)\n", stderr)
        return 1
    }
}

exit(run())
