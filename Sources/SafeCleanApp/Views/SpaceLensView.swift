import ScannerCore
import SwiftUI

struct SpaceLensView: View {
    @Bindable var viewModel: AppViewModel
    @State private var navigationStack: [SpaceNode] = []

    private var currentNode: SpaceNode? {
        navigationStack.last ?? viewModel.snapshot?.spaceLens.rootNode
    }

    var body: some View {
        VStack(spacing: 0) {
            headerBar
            Divider()

            if let node = currentNode {
                VStack(spacing: 0) {
                    if !node.children.isEmpty {
                        TreemapView(
                            nodes: Array(node.children.prefix(18)),
                            totalBytes: max(1, node.sizeBytes),
                            onSelect: { tapped in
                                if tapped.isDirectory && !tapped.children.isEmpty {
                                    navigationStack.append(tapped)
                                } else if !tapped.path.hasSuffix("__macsweep_other__") {
                                    viewModel.revealInFinder(path: tapped.path)
                                }
                            }
                        )
                        .frame(height: 250)
                        .padding(14)
                    }

                    Divider()

                    List(node.children) { child in
                        HStack(spacing: 12) {
                            if !child.path.hasSuffix("__macsweep_other__") {
                                FileIconView(path: child.path, size: 22)
                            } else {
                                Image(systemName: "ellipsis.circle")
                                    .foregroundStyle(.secondary)
                                    .frame(width: 22, height: 22)
                            }

                            VStack(alignment: .leading, spacing: 2) {
                                Text(child.name)
                                    .fontWeight(.medium)
                                if !child.path.hasSuffix("__macsweep_other__") {
                                    Text(child.path)
                                        .font(.caption2.monospaced())
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                }
                            }

                            Spacer()

                            let ratio = node.sizeBytes > 0
                                ? Double(child.sizeBytes) / Double(node.sizeBytes)
                                : 0
                            ProgressView(value: min(1.0, max(0.0, ratio)))
                                .frame(width: 90)
                                .tint(ratio > 0.4 ? .orange : .blue)

                            Text(String(format: "%.1f%%", ratio * 100))
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                                .frame(width: 48, alignment: .trailing)

                            Text(child.formattedSize)
                                .font(.callout.monospacedDigit())
                                .fontWeight(.semibold)
                                .frame(width: 84, alignment: .trailing)

                            if child.isDirectory && !child.children.isEmpty {
                                Button("Open") {
                                    navigationStack.append(child)
                                }
                                .controlSize(.small)
                            }

                            if !child.path.hasSuffix("__macsweep_other__") {
                                Button("Reveal") {
                                    viewModel.revealInFinder(path: child.path)
                                }
                                .controlSize(.small)
                            }
                        }
                        .padding(.vertical, 2)
                    }
                }
            } else {
                ContentUnavailableView {
                    Label("Explore Disk Space with Space Lens", systemImage: "square.grid.3x3.topleft.filled")
                } description: {
                    Text("Strictly read-only interactive treemap powered by getattrlistbulk(2). Never follows symlinks or triggers iCloud downloads.")
                } actions: {
                    Button("Analyze Space Lens") {
                        viewModel.scanModule(.spaceLens)
                    }
                    .buttonStyle(.borderedProminent)
                }
            }
        }
        .onChange(of: viewModel.snapshot?.scannedAt) { _, _ in
            navigationStack = []
        }
    }

    private var headerBar: some View {
        HStack(spacing: 8) {
            Label("Space Lens (Read-Only)", systemImage: "square.grid.3x3.topleft.filled")
                .font(.headline)
                .foregroundStyle(.blue)

            if let root = viewModel.snapshot?.spaceLens.rootNode {
                Divider().frame(height: 16)
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 4) {
                        Button(root.name) {
                            navigationStack = []
                        }
                        .buttonStyle(.link)

                        ForEach(Array(navigationStack.enumerated()), id: \.element.id) { idx, crumb in
                            Image(systemName: "chevron.right")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                            Button(crumb.name) {
                                navigationStack = Array(navigationStack.prefix(idx + 1))
                            }
                            .buttonStyle(.link)
                        }
                    }
                }
            }

            Spacer()

            if let node = currentNode {
                Text("\(node.formattedSize) • \(node.fileCount) files")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
            }

            if !navigationStack.isEmpty {
                Button {
                    navigationStack.removeLast()
                } label: {
                    Label("Up", systemImage: "arrow.up.left")
                }
                .controlSize(.small)
            }

            Button("Rescan") {
                viewModel.scanModule(.spaceLens)
            }
            .controlSize(.small)
            .disabled(viewModel.isScanning)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
    }
}

/// Clean recursive proportional slice-and-dice treemap rendered purely in SwiftUI.
private struct TreemapView: View {
    let nodes: [SpaceNode]
    let totalBytes: UInt64
    let onSelect: (SpaceNode) -> Void

    private static let palette: [Color] = [
        .blue, .indigo, .teal, .purple, .orange, .cyan, .mint, .pink,
    ]

    var body: some View {
        GeometryReader { geo in
            let rects = layout(nodes: nodes, in: CGRect(origin: .zero, size: geo.size), horizontal: geo.size.width >= geo.size.height)
            ZStack(alignment: .topLeading) {
                ForEach(Array(rects.enumerated()), id: \.element.node.id) { idx, entry in
                    let color = Self.palette[idx % Self.palette.count]
                    let r = entry.rect.insetBy(dx: 2, dy: 2)
                    if r.width > 4 && r.height > 4 {
                        Button {
                            onSelect(entry.node)
                        } label: {
                            ZStack(alignment: .topLeading) {
                                RoundedRectangle(cornerRadius: 6)
                                    .fill(color.gradient.opacity(0.82))
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 6)
                                            .strokeBorder(.white.opacity(0.25), lineWidth: 1)
                                    )
                                if r.width > 72 && r.height > 36 {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(entry.node.name)
                                            .font(.caption)
                                            .fontWeight(.semibold)
                                            .foregroundStyle(.white)
                                            .lineLimit(1)
                                        Text(entry.node.formattedSize)
                                            .font(.caption2.monospacedDigit())
                                            .foregroundStyle(.white.opacity(0.88))
                                    }
                                    .padding(6)
                                }
                            }
                        }
                        .buttonStyle(.plain)
                        .frame(width: r.width, height: r.height)
                        .offset(x: r.minX, y: r.minY)
                        .help("\(entry.node.name) — \(entry.node.formattedSize)")
                    }
                }
            }
        }
    }

    private struct LayoutTile {
        let node: SpaceNode
        let rect: CGRect
    }

    private func layout(nodes: [SpaceNode], in rect: CGRect, horizontal: Bool) -> [LayoutTile] {
        guard !nodes.isEmpty, rect.width > 1, rect.height > 1 else { return [] }
        if nodes.count == 1 {
            return [LayoutTile(node: nodes[0], rect: rect)]
        }

        let sum = nodes.reduce(UInt64(0)) { $0 + max(1, $1.sizeBytes) }
        guard sum > 0 else { return [] }

        // Split into two balanced halves by cumulative bytes for clean aspect ratios.
        let halfTarget = sum / 2
        var accum: UInt64 = 0
        var splitIndex = 1
        for (i, node) in nodes.enumerated() {
            accum += max(1, node.sizeBytes)
            if accum >= halfTarget {
                splitIndex = max(1, min(nodes.count - 1, i + 1))
                break
            }
        }

        let leftNodes = Array(nodes.prefix(splitIndex))
        let rightNodes = Array(nodes.dropFirst(splitIndex))
        let leftWeight = CGFloat(leftNodes.reduce(UInt64(0)) { $0 + max(1, $1.sizeBytes) }) / CGFloat(sum)

        let leftRect: CGRect
        let rightRect: CGRect
        if horizontal {
            let splitW = rect.width * leftWeight
            leftRect = CGRect(x: rect.minX, y: rect.minY, width: splitW, height: rect.height)
            rightRect = CGRect(x: rect.minX + splitW, y: rect.minY, width: rect.width - splitW, height: rect.height)
        } else {
            let splitH = rect.height * leftWeight
            leftRect = CGRect(x: rect.minX, y: rect.minY, width: rect.width, height: splitH)
            rightRect = CGRect(x: rect.minX, y: rect.minY + splitH, width: rect.width, height: rect.height - splitH)
        }

        return layout(nodes: leftNodes, in: leftRect, horizontal: leftRect.width >= leftRect.height)
            + layout(nodes: rightNodes, in: rightRect, horizontal: rightRect.width >= rightRect.height)
    }
}
