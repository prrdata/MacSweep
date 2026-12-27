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
            VolumeTargetPickerBar(viewModel: viewModel, section: .spaceLens)
            Divider()

            if let node = currentNode {
                ScrollView {
                    VStack(alignment: .leading, spacing: 16) {
                        if let root = viewModel.snapshot?.spaceLens.rootNode {
                            breadcrumbBar(root: root)
                        }

                        if !node.children.isEmpty {
                            CalmCard(padding: 12) {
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
                                .frame(height: 260)
                            }
                        }

                        if !node.children.isEmpty {
                            AppleGroupedSection(
                                title: "Storage Breakdown — \(node.name)",
                                trailingText: "\(node.children.count) item(s)"
                            ) {
                                LazyVStack(spacing: 0) {
                                    ForEach(Array(node.children.enumerated()), id: \.element.id) { idx, child in
                                        folderRow(child: child, index: idx, parentTotalBytes: node.sizeBytes)
                                        if idx < node.children.count - 1 {
                                            Divider()
                                                .padding(.leading, 40)
                                        }
                                    }
                                }
                            }
                        }
                    }
                    .padding(20)
                }
                .background(CalmTheme.canvas)
            } else {
                ContentUnavailableView {
                    Label(
                        viewModel.activeExternalVolume.map { "Explore \($0.name) with Space Lens" }
                            ?? "Explore Disk Space with Space Lens",
                        systemImage: "square.grid.3x3.topleft.filled"
                    )
                } description: {
                    if let vol = viewModel.activeExternalVolume {
                        Text("Strictly read-only interactive treemap of \(vol.name) powered by getattrlistbulk(2). Never modifies files, follows symlinks, or triggers iCloud downloads.")
                    } else {
                        Text("Strictly read-only interactive treemap powered by getattrlistbulk(2). Never follows symlinks or triggers iCloud downloads.")
                    }
                } actions: {
                    Button(viewModel.activeExternalVolume.map { "Scan \($0.name)" } ?? "Analyze Space Lens") {
                        viewModel.scanModule(.spaceLens)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(CalmTheme.accent)
                    .disabled(viewModel.isScanning)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(CalmTheme.canvas)
            }
        }
        .onChange(of: viewModel.snapshot?.scannedAt) { _, _ in
            navigationStack = []
        }
        .onChange(of: viewModel.snapshot?.spaceLens.rootNode?.path) { _, _ in
            navigationStack = []
        }
        .onChange(of: viewModel.activeExternalVolume?.mountURL) { _, _ in
            navigationStack = []
        }
    }

    private var headerSubtitle: String {
        if let vol = viewModel.activeExternalVolume {
            return "Read-only storage map for \(vol.name) via getattrlistbulk(2)"
        }
        return "Read-only APFS storage map via getattrlistbulk(2)"
    }

    private var headerBar: some View {
        HStack(spacing: 12) {
            AppleIconBadge(
                systemImage: "square.grid.3x3.topleft.filled",
                tint: CalmTheme.accent,
                size: 30
            )
            CalmPageHeader(
                title: "Space Lens",
                subtitle: headerSubtitle
            )

            Spacer()

            if let node = currentNode {
                CalmBadge(
                    text: "\(node.formattedSize) · \(node.fileCount) files",
                    tint: CalmTheme.muted
                )
            }

            if !navigationStack.isEmpty {
                Button {
                    navigationStack.removeLast()
                } label: {
                    Label("Up", systemImage: "arrow.up.left")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            Button("Rescan") {
                viewModel.scanModule(.spaceLens)
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(viewModel.isScanning)
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 12)
        .background(CalmTheme.surface)
    }

    private func breadcrumbBar(root: SpaceNode) -> some View {
        CalmCard(padding: 10, surfaceColor: CalmTheme.surface) {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 6) {
                    Image(systemName: viewModel.activeExternalVolume == nil ? "folder" : "externaldrive")
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(CalmTheme.muted)

                    Button {
                        navigationStack = []
                    } label: {
                        Text(root.name)
                            .font(CalmTheme.Typography.caption)
                            .fontWeight(navigationStack.isEmpty ? .semibold : .medium)
                            .foregroundStyle(navigationStack.isEmpty ? Color.primary : CalmTheme.accent)
                    }
                    .buttonStyle(.plain)

                    ForEach(Array(navigationStack.enumerated()), id: \.element.id) { idx, crumb in
                        let isCurrent = idx == navigationStack.count - 1
                        Image(systemName: "chevron.right")
                            .font(.system(size: 9, weight: .semibold))
                            .foregroundStyle(.tertiary)
                        Button {
                            navigationStack = Array(navigationStack.prefix(idx + 1))
                        } label: {
                            Text(crumb.name)
                                .font(CalmTheme.Typography.caption)
                                .fontWeight(isCurrent ? .semibold : .medium)
                                .foregroundStyle(isCurrent ? Color.primary : CalmTheme.accent)
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.horizontal, 4)
            }
        }
    }

    private func folderRow(child: SpaceNode, index: Int, parentTotalBytes: UInt64) -> some View {
        let isOtherBucket = child.path.hasSuffix("__macsweep_other__")
        let ratio = parentTotalBytes > 0
            ? Double(child.sizeBytes) / Double(parentTotalBytes)
            : 0

        return HStack(spacing: 12) {
            Circle()
                .fill(index < 18 ? CalmTheme.treemapColor(at: index) : CalmTheme.muted.opacity(0.3))
                .overlay(Circle().strokeBorder(CalmTheme.border, lineWidth: 0.5))
                .frame(width: 8, height: 8)

            if !isOtherBucket {
                FileIconView(path: child.path, size: 22)
            } else {
                Image(systemName: "ellipsis.circle")
                    .font(.system(size: 15, weight: .regular))
                    .foregroundStyle(CalmTheme.muted)
                    .frame(width: 22, height: 22)
            }

            VStack(alignment: .leading, spacing: 2) {
                Text(child.name)
                    .font(CalmTheme.Typography.rowTitle)
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                if !isOtherBucket {
                    Text(child.path)
                        .font(CalmTheme.Typography.mono)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }

            Spacer()

            ProgressView(value: min(1.0, max(0.0, ratio)))
                .frame(width: 86)
                .tint(ratio > 0.4 ? CalmTheme.caution : CalmTheme.accent)

            Text(String(format: "%.1f%%", ratio * 100))
                .font(CalmTheme.Typography.caption.monospacedDigit())
                .foregroundStyle(.secondary)
                .frame(width: 46, alignment: .trailing)

            Text(child.formattedSize)
                .font(CalmTheme.Typography.rowTitle.monospacedDigit())
                .foregroundStyle(.primary)
                .frame(width: 82, alignment: .trailing)

            if child.isDirectory && !child.children.isEmpty {
                Button("Open") {
                    navigationStack.append(child)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            if !isOtherBucket {
                Button("Reveal") {
                    viewModel.revealInFinder(path: child.path)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
        }
        .padding(.vertical, 8)
    }
}

/// Clean recursive proportional slice-and-dice treemap rendered purely in SwiftUI
/// using Apple Storage-inspired low-saturation tonal tiles.
private struct TreemapView: View {
    let nodes: [SpaceNode]
    let totalBytes: UInt64
    let onSelect: (SpaceNode) -> Void

    @State private var hoveredIndex: Int?

    var body: some View {
        GeometryReader { geo in
            let rects = layout(
                nodes: nodes,
                in: CGRect(origin: .zero, size: geo.size),
                horizontal: geo.size.width >= geo.size.height
            )
            ZStack(alignment: .topLeading) {
                ForEach(Array(rects.enumerated()), id: \.element.node.id) { idx, entry in
                    let color = CalmTheme.treemapColor(at: idx)
                    let isHovered = hoveredIndex == idx
                    let r = entry.rect.insetBy(dx: 1.5, dy: 1.5)
                    if r.width > 4 && r.height > 4 {
                        Button {
                            onSelect(entry.node)
                        } label: {
                            ZStack(alignment: .topLeading) {
                                RoundedRectangle(cornerRadius: 8, style: .continuous)
                                    .fill(color)
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                                            .strokeBorder(
                                                isHovered ? CalmTheme.accent.opacity(0.6) : CalmTheme.border,
                                                lineWidth: isHovered ? 1.25 : 0.75
                                            )
                                    )
                                if r.width > 72 && r.height > 36 {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(entry.node.name)
                                            .font(CalmTheme.Typography.caption)
                                            .fontWeight(.semibold)
                                            .foregroundStyle(.primary)
                                            .lineLimit(1)
                                        Text(entry.node.formattedSize)
                                            .font(CalmTheme.Typography.caption.monospacedDigit())
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                    }
                                    .padding(8)
                                }
                            }
                        }
                        .buttonStyle(.plain)
                        .frame(width: r.width, height: r.height)
                        .offset(x: r.minX, y: r.minY)
                        .onHover { hovering in
                            hoveredIndex = hovering ? idx : (hoveredIndex == idx ? nil : hoveredIndex)
                        }
                        .help("\(entry.node.name) — \(entry.node.formattedSize)")
                        .accessibilityLabel("\(entry.node.name), \(entry.node.formattedSize)")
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
