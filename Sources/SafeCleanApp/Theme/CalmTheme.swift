import AppKit
import SwiftUI

/// Minimalist Apple-native design system for MacSweep.
/// Uses Apple's iOS/macOS typography (SF Pro + SF Pro Rounded + SF Mono),
/// Apple grouped surfaces (#F5F5F7 / #FFFFFF in Light, #161618 / #222225 in Dark),
/// and a calm, restrained low-saturation semantic color palette.
enum CalmTheme {
    // MARK: - Adaptive Color Helper

    private static func dynamicColor(
        light: (CGFloat, CGFloat, CGFloat),
        dark: (CGFloat, CGFloat, CGFloat)
    ) -> Color {
        Color(nsColor: NSColor(name: nil) { appearance in
            let match = appearance.bestMatch(from: [.darkAqua, .aqua])
            if match == .darkAqua {
                return NSColor(srgbRed: dark.0, green: dark.1, blue: dark.2, alpha: 1.0)
            }
            return NSColor(srgbRed: light.0, green: light.1, blue: light.2, alpha: 1.0)
        })
    }

    // MARK: - Apple-Style Calm Semantic Palette (Low-Glare, High-Legibility)

    /// Restrained Apple blue accent for primary actions, controls, and focus.
    static let accent = dynamicColor(
        light: (0.14, 0.45, 0.80), // Calm Apple Blue
        dark: (0.40, 0.68, 0.96)   // Soft Dark-Mode Apple Blue
    )

    /// Soft Apple sage-green for safe, verified, and healthy states.
    static let safe = dynamicColor(
        light: (0.18, 0.55, 0.36),
        dark: (0.38, 0.76, 0.54)
    )

    /// Soft warm amber for review items and gentle notices.
    static let caution = dynamicColor(
        light: (0.72, 0.46, 0.12),
        dark: (0.90, 0.68, 0.32)
    )

    /// Muted Apple coral-red for protected locks, breaches, and errors.
    static let alert = dynamicColor(
        light: (0.76, 0.25, 0.25),
        dark: (0.92, 0.44, 0.42)
    )

    /// Quiet neutral slate for non-urgent icons and metadata badges.
    static let muted = dynamicColor(
        light: (0.43, 0.45, 0.49),
        dark: (0.60, 0.62, 0.67)
    )

    // MARK: - Authentic Apple Grouped Surfaces (iOS Settings / macOS Sequoia Style)

    /// Grouped window canvas (#F5F5F7 light / #161618 dark).
    static let canvas = dynamicColor(
        light: (0.961, 0.961, 0.969),
        dark: (0.095, 0.098, 0.106)
    )

    /// Elevated grouped card surface (#FFFFFF light / #202125 dark).
    static let surface = dynamicColor(
        light: (1.0, 1.0, 1.0),
        dark: (0.137, 0.141, 0.153)
    )

    /// Subtle secondary surface for nested wells and callouts.
    static let heroSurface = dynamicColor(
        light: (0.976, 0.980, 0.988),
        dark: (0.155, 0.162, 0.180)
    )

    /// Whisper-thin Apple hairline border.
    static let border = Color.primary.opacity(0.07)

    // MARK: - iOS / Apple Typography Tokens (SF Pro & SF Pro Rounded)

    enum Typography {
        static let pageTitle = Font.system(size: 26, weight: .semibold, design: .rounded)
        static let heroMetric = Font.system(size: 34, weight: .semibold, design: .rounded)
        static let cardMetric = Font.system(size: 22, weight: .semibold, design: .rounded)
        static let sectionHeader = Font.system(size: 13, weight: .semibold, design: .default)
        static let rowTitle = Font.system(size: 13.5, weight: .medium, design: .default)
        static let body = Font.system(size: 13, weight: .regular, design: .default)
        static let caption = Font.system(size: 11.5, weight: .regular, design: .default)
        static let badge = Font.system(size: 10.5, weight: .medium, design: .rounded)
        static let mono = Font.system(size: 11.5, weight: .regular, design: .monospaced)
    }

    // MARK: - Soft Apple Storage Bar / Space Lens Tonal Palette (Zero Neon)

    static let treemapPalette: [Color] = [
        dynamicColor(light: (0.78, 0.85, 0.93), dark: (0.24, 0.34, 0.46)), // Mist Blue
        dynamicColor(light: (0.79, 0.88, 0.83), dark: (0.22, 0.36, 0.30)), // Soft Sage
        dynamicColor(light: (0.86, 0.84, 0.91), dark: (0.31, 0.29, 0.40)), // Soft Iris
        dynamicColor(light: (0.92, 0.86, 0.78), dark: (0.42, 0.35, 0.24)), // Warm Sand
        dynamicColor(light: (0.81, 0.88, 0.89), dark: (0.23, 0.36, 0.38)), // Pale Teal
        dynamicColor(light: (0.88, 0.87, 0.86), dark: (0.33, 0.32, 0.31)), // Warm Stone
    ]

    static func treemapColor(at index: Int) -> Color {
        treemapPalette[abs(index) % treemapPalette.count]
    }
}

// MARK: - Reusable Minimal Apple-Native Components

/// Clean Apple-style rounded card with subtle hairline border and soft elevation.
struct CalmCard<Content: View>: View {
    var padding: CGFloat = 16
    var surfaceColor: Color = CalmTheme.surface
    @ViewBuilder let content: () -> Content

    var body: some View {
        content()
            .padding(padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(surfaceColor, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .strokeBorder(CalmTheme.border, lineWidth: 0.75)
            )
    }
}

/// iOS Settings / macOS Sequoia grouped section with quiet header above a single clean card.
struct AppleGroupedSection<Content: View>: View {
    let title: String
    var trailingText: String? = nil
    @ViewBuilder let content: () -> Content

    var body: some View {
        VStack(alignment: .leading, spacing: 7) {
            HStack(alignment: .firstTextBaseline) {
                Text(title)
                    .font(CalmTheme.Typography.sectionHeader)
                    .foregroundStyle(.secondary)
                Spacer()
                if let trailingText {
                    Text(trailingText)
                        .font(CalmTheme.Typography.caption)
                        .foregroundStyle(.tertiary)
                }
            }
            .padding(.horizontal, 4)

            CalmCard(padding: 14) {
                content()
            }
        }
    }
}

/// Quiet soft-tinted pill badge (Apple iOS rounded pill aesthetic).
struct CalmBadge: View {
    let text: String
    var systemImage: String? = nil
    var tint: Color = CalmTheme.muted

    var body: some View {
        HStack(spacing: 4) {
            if let systemImage {
                Image(systemName: systemImage)
                    .font(.system(size: 10, weight: .medium))
            }
            Text(text)
                .font(CalmTheme.Typography.badge)
        }
        .foregroundStyle(tint)
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .background(tint.opacity(0.10), in: Capsule())
    }
}

/// Soft rounded-square SF Symbol container (Apple Settings / Passwords icon style).
struct AppleIconBadge: View {
    let systemImage: String
    var tint: Color = CalmTheme.accent
    var size: CGFloat = 28

    var body: some View {
        Image(systemName: systemImage)
            .font(.system(size: size * 0.48, weight: .medium))
            .foregroundStyle(tint)
            .frame(width: size, height: size)
            .background(tint.opacity(0.11), in: RoundedRectangle(cornerRadius: size * 0.27, style: .continuous))
            .accessibilityHidden(true)
    }
}

/// Minimal page header bar used across secondary views.
struct CalmPageHeader: View {
    let title: String
    var subtitle: String? = nil

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title)
                .font(.system(size: 18, weight: .semibold, design: .rounded))
                .foregroundStyle(.primary)
            if let subtitle, !subtitle.isEmpty {
                Text(subtitle)
                    .font(CalmTheme.Typography.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }
}
