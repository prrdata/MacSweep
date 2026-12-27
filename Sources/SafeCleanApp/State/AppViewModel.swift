import AppKit
import Foundation
import Observation
import SafetyCore
import ScannerCore

public enum SidebarSection: String, CaseIterable, Identifiable, Sendable {
    case dashboard = "Smart Care"
    case systemJunk = "System Junk"
    case devAndAppCaches = "Dev & App Caches"
    case heavyStorage = "Heavy Storage"
    case orphanedLeftovers = "Orphaned Leftovers"
    case appUninstaller = "App Uninstaller"
    case spaceLens = "Space Lens"
    case duplicates = "Exact Duplicates"
    case similarPhotos = "Similar Photos"
    case largeOldFiles = "Large & Old Files"
    case passwordVault = "Password Vault"
    case securityAudit = "Security & Login"
    case maintenance = "Maintenance"
    case activityLog = "Activity & Undo Log"

    public var id: String { rawValue }

    public var systemImage: String {
        switch self {
        case .dashboard: return "shield.lefthalf.filled"
        case .systemJunk: return "sparkles"
        case .devAndAppCaches: return "hammer.circle"
        case .heavyStorage: return "externaldrive.badge.timemachine"
        case .orphanedLeftovers: return "tray.and.arrow.up"
        case .appUninstaller: return "shippingbox"
        case .spaceLens: return "square.grid.3x3.topleft.filled"
        case .duplicates: return "doc.on.doc"
        case .similarPhotos: return "photo.stack"
        case .largeOldFiles: return "doc.text.magnifyingglass"
        case .passwordVault: return "key.viewfinder"
        case .securityAudit: return "checkmark.shield"
        case .maintenance: return "wrench.and.screwdriver"
        case .activityLog: return "clock.arrow.circlepath"
        }
    }
}

public enum WorkspaceMode: Equatable, Sendable {
    case liveUserHome
    case sandboxDemo(rootURL: URL)

    public var isSandboxDemo: Bool {
        if case .sandboxDemo = self { return true }
        return false
    }

    public var badgeTitle: String {
        switch self {
        case .liveUserHome: return "Live Home (Dry-Run Default)"
        case .sandboxDemo: return "Safe Demo Sandbox (Temp Dir)"
        }
    }
}

@Observable
@MainActor
public final class AppViewModel {
    public var selectedSection: SidebarSection = .dashboard
    public var workspaceMode: WorkspaceMode = .liveUserHome

    // Opt-in scan configuration (Xcode destructive caches disabled by default)
    public var includeXcodeDerivedData: Bool = false
    public var includeXcodeArchives: Bool = false
    public var includeXcodeDeviceSupport: Bool = false
    public var largeFileMinMB: Double = 100
    public var oldFileMinDays: Int = 90
    public var duplicateMinMB: Double = 1
    public var excludedPatternsText: String = ScanEnvironment.defaultExcludedPatterns.joined(separator: ", ")

    // Scan results & selection state (nothing pre-selected by default)
    public var snapshot: FullScanSnapshot?
    public var scannedSections: Set<SidebarSection> = []
    public var systemHealth: SystemHealthSnapshot = SystemHealthInspector.capture()
    public var selectedItemIDs: Set<UUID> = []
    public var selectedAppID: String?

    // Opt-in external & secondary volumes (strictly never scanned automatically)
    public var mountedExternalVolumes: [ExternalVolume] = []
    public var selectedExternalVolumeID: String? = nil

    public var activeExternalVolume: ExternalVolume? {
        guard !workspaceMode.isSandboxDemo, let selectedExternalVolumeID else { return nil }
        return mountedExternalVolumes.first(where: { $0.id == selectedExternalVolumeID })
    }

    // Live streaming progress & per-module busy indicators
    public var isScanning: Bool = false
    public var activeScanModuleLabel: String = ""
    public var scanProgress: ScanProgressUpdate?
    public var isExecuting: Bool = false
    public var statusBanner: String?
    public var errorBanner: String?
    public var hasFullDiskAccess: Bool = false
    public var showDiagnosticsSheet: Bool = false

    // Maintenance console logs
    public var maintenanceLogs: [MaintenanceRunResult] = []
    public var runningMaintenanceTaskID: String?

    // Encrypted Password Vault & Watchtower state
    public let vaultViewModel = VaultViewModel()

    // Trash Watcher (opt-in)
    public var trashWatcherEnabled: Bool = false
    public var pendingTrashedAppNotice: TrashedAppNotice?
    private let trashWatcher = TrashWatcherService()

    // Dry-Run Preview Sheet state
    public var activePreviewReport: ExecutionReport?
    public var activePreviewItems: [ScanItem] = []
    public var lastExecutionReport: ExecutionReport?
    public var showPreviewSheet: Bool = false

    // Activity & Undo Log state
    public var auditRecords: [AuditRecord] = []
    public var restoredRecordIDs: Set<UUID> = []
    public var chainVerification: AuditChainVerification?

    private var scanTask: Task<Void, Never>?
    private var scanGeneration: UInt64 = 0
    private var activePreviewContext: (workspaceMode: WorkspaceMode, selectedExternalVolumeID: String?)?
    private var sandboxProcessInspector: StaticProcessInspector?
    private var activeSandboxRootURL: URL?
    private var terminateObserver: NSObjectProtocol?
    private var volumeObservers: [NSObjectProtocol] = []

    private static let externalStorageSections: Set<SidebarSection> = [
        .spaceLens, .duplicates, .similarPhotos, .largeOldFiles,
    ]
    private static let smartScanSections: Set<SidebarSection> = [
        .dashboard, .systemJunk, .devAndAppCaches, .heavyStorage, .orphanedLeftovers, .securityAudit,
    ]
    private static let fullScanSections: Set<SidebarSection> = [
        .dashboard, .systemJunk, .devAndAppCaches, .heavyStorage, .orphanedLeftovers,
        .appUninstaller, .spaceLens, .duplicates, .similarPhotos, .largeOldFiles, .securityAudit,
    ]

    public init() {
        let prefs = AppPreferences.load()
        self.includeXcodeDerivedData = prefs.includeXcodeDerivedData
        self.includeXcodeArchives = prefs.includeXcodeArchives
        self.includeXcodeDeviceSupport = prefs.includeXcodeDeviceSupport
        self.largeFileMinMB = prefs.largeFileMinMB
        self.oldFileMinDays = prefs.oldFileMinDays
        self.duplicateMinMB = prefs.duplicateMinMB
        self.excludedPatternsText = prefs.excludedPatternsText
        self.vaultViewModel.allowOnlineKAnonymity = prefs.allowOnlineKAnonymity

        refreshFullDiskAccessStatus()
        refreshSystemHealth()
        refreshMountedExternalVolumes()
        if prefs.trashWatcherEnabled {
            setTrashWatcherEnabled(true, persist: false)
        }
        Task { await refreshAuditLog() }

        let workspaceCenter = NSWorkspace.shared.notificationCenter
        let volumeNotificationNames: [NSNotification.Name] = [
            NSWorkspace.didMountNotification,
            NSWorkspace.didUnmountNotification,
            NSWorkspace.didRenameVolumeNotification,
        ]
        volumeObservers = volumeNotificationNames.map { name in
            workspaceCenter.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor [weak self] in
                    self?.refreshMountedExternalVolumes()
                }
            }
        }

        terminateObserver = NotificationCenter.default.addObserver(
            forName: NSApplication.willTerminateNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.performShutdownCleanup()
            }
        }
    }

    public func persistPreferences() {
        let prefs = AppPreferences(
            includeXcodeDerivedData: includeXcodeDerivedData,
            includeXcodeArchives: includeXcodeArchives,
            includeXcodeDeviceSupport: includeXcodeDeviceSupport,
            largeFileMinMB: largeFileMinMB,
            oldFileMinDays: oldFileMinDays,
            duplicateMinMB: duplicateMinMB,
            excludedPatternsText: excludedPatternsText,
            trashWatcherEnabled: trashWatcherEnabled,
            allowOnlineKAnonymity: vaultViewModel.allowOnlineKAnonymity
        )
        prefs.save()
    }

    public func resetPreferencesToDefaults() {
        let def = AppPreferences.defaults
        includeXcodeDerivedData = def.includeXcodeDerivedData
        includeXcodeArchives = def.includeXcodeArchives
        includeXcodeDeviceSupport = def.includeXcodeDeviceSupport
        largeFileMinMB = def.largeFileMinMB
        oldFileMinDays = def.oldFileMinDays
        duplicateMinMB = def.duplicateMinMB
        excludedPatternsText = def.excludedPatternsText
        vaultViewModel.allowOnlineKAnonymity = def.allowOnlineKAnonymity
        setTrashWatcherEnabled(def.trashWatcherEnabled)
        persistPreferences()
        statusBanner = "Preferences restored to safe defaults."
    }

    public func performShutdownCleanup() {
        scanTask?.cancel()
        trashWatcher.stop()
        cleanupActiveSandboxDirectory()
        vaultViewModel.cleanupForTermination()
        if let terminateObserver {
            NotificationCenter.default.removeObserver(terminateObserver)
            self.terminateObserver = nil
        }
        let workspaceCenter = NSWorkspace.shared.notificationCenter
        for observer in volumeObservers {
            workspaceCenter.removeObserver(observer)
        }
        volumeObservers.removeAll()
    }

    private func cleanupActiveSandboxDirectory() {
        if let sandboxURL = activeSandboxRootURL {
            try? FileManager.default.removeItem(at: sandboxURL)
            activeSandboxRootURL = nil
        }
    }

    public func refreshSystemHealth() {
        systemHealth = SystemHealthInspector.capture()
    }

    public func refreshMountedExternalVolumes() {
        let discovered = ExternalVolumeInspector.discoverMountedVolumes()
        mountedExternalVolumes = discovered
        if let selectedID = selectedExternalVolumeID,
           !discovered.contains(where: { $0.id == selectedID }) {
            selectedExternalVolumeID = nil
            selectedItemIDs.removeAll()
            clearExternalStorageSlices()
            if activePreviewContext?.selectedExternalVolumeID == selectedID {
                activePreviewItems = []
                activePreviewContext = nil
                showPreviewSheet = false
            }
            statusBanner = "Selected external drive was ejected — switched back to Macintosh HD."
        }
    }

    public func selectExternalVolume(_ volume: ExternalVolume?, andScan section: SidebarSection? = nil) {
        guard !isExecuting else { return }
        let targetID = workspaceMode.isSandboxDemo ? nil : volume?.id
        if selectedExternalVolumeID != targetID {
            cancelScan()
            selectedExternalVolumeID = targetID
            selectedItemIDs.removeAll()
            clearExternalStorageSlices()
            activePreviewItems = []
            activePreviewContext = nil
            showPreviewSheet = false
        }
        if let section {
            selectedSection = section
            scanModule(section)
        }
    }

    private func clearExternalStorageSlices() {
        scannedSections.subtract(Self.externalStorageSections)
        guard var snap = snapshot else { return }
        snap.spaceLens = SpaceLensResult(rootNode: nil, diagnostics: [])
        snap.duplicates = DuplicateScanResult(groups: [], diagnostics: [], scannedFileCount: 0)
        snap.similarPhotos = SimilarPhotoScanResult(groups: [], diagnostics: [], analyzedImageCount: 0)
        snap.largeOldFiles = LargeOldIndexResult(items: [], diagnostics: [], scannedFileCount: 0, excludedCount: 0)
        self.snapshot = snap
    }

    public func setTrashWatcherEnabled(_ enabled: Bool, persist: Bool = true) {
        if enabled {
            let started = trashWatcher.start { [weak self] notice in
                guard let self else { return }
                self.pendingTrashedAppNotice = notice
                self.statusBanner = "Detected '\(notice.appName).app' moved to Trash — click 'Scan Orphaned Leftovers' to review any remaining ~/Library files."
            }
            if started {
                trashWatcherEnabled = true
            } else {
                trashWatcherEnabled = false
                errorBanner = "Could not monitor ~/.Trash — grant Full Disk Access in System Settings > Privacy & Security, then try enabling the Trash Watcher again."
                persistPreferences()
                return
            }
        } else {
            trashWatcherEnabled = false
            trashWatcher.stop()
        }
        if persist {
            persistPreferences()
        }
    }

    private static func clampedMegabytesToBytes(_ valueMB: Double, fallbackMB: Double) -> UInt64 {
        let clamped = valueMB.isFinite ? min(max(valueMB, 1), 1_048_576) : fallbackMB
        return UInt64(clamped.rounded(.down)) * 1_048_576
    }

    public var currentEnvironment: ScanEnvironment {
        let excluded = excludedPatternsText
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        let clampedOldDays = min(max(oldFileMinDays, 1), 36_500)

        switch workspaceMode {
        case .liveUserHome:
            var env = ScanEnvironment.liveDefault(
                includeXcodeDerivedData: includeXcodeDerivedData,
                includeXcodeArchives: includeXcodeArchives
            )
            env.includeXcodeDeviceSupport = includeXcodeDeviceSupport
            env.largeFileMinSizeBytes = Self.clampedMegabytesToBytes(
                largeFileMinMB,
                fallbackMB: AppPreferences.defaults.largeFileMinMB
            )
            env.oldFileMinAgeDays = clampedOldDays
            env.duplicateMinSizeBytes = Self.clampedMegabytesToBytes(
                duplicateMinMB,
                fallbackMB: AppPreferences.defaults.duplicateMinMB
            )
            env.excludedPathPatterns = excluded
            env.readOnlyExternalRoots = mountedExternalVolumes
                .filter { !$0.canSafelyMoveToTrash }
                .map(\.mountURL)
            if let vol = activeExternalVolume, vol.canSafelyMoveToTrash {
                env.authorizedExternalTrashRoots = [vol.mountURL]
            }
            return env

        case .sandboxDemo(let rootURL):
            var env = ScanEnvironment.synthetic(
                root: rootURL,
                includeXcodeDerivedData: includeXcodeDerivedData,
                includeXcodeArchives: includeXcodeArchives,
                includeXcodeDeviceSupport: includeXcodeDeviceSupport,
                largeFileMinSizeBytes: 1_048_576,
                oldFileMinAgeDays: clampedOldDays,
                duplicateMinSizeBytes: 1024
            )
            env.excludedPathPatterns = excluded
            return env
        }
    }

    public func storageScanEnvironment() -> ScanEnvironment {
        if let vol = activeExternalVolume {
            return currentEnvironment.scopedToExternalVolume(vol)
        }
        return currentEnvironment
    }

    public func makeSafetyEngine() -> SafetyEngine {
        makeSafetyEngine(for: currentEnvironment)
    }

    public func makeSafetyEngine(for env: ScanEnvironment) -> SafetyEngine {
        let auditLogger = AuditLogger(auditDirectory: env.auditLogDirectory)

        switch workspaceMode {
        case .liveUserHome:
            let blocklist = env.makeHardBlocklist(
                sipProvider: POSIXSIPStatusProvider(),
                processInspector: WorkspaceProcessInspector()
            )
            return SafetyEngine(
                blocklist: blocklist,
                trashMover: SystemTrashMover(),
                auditLogger: auditLogger
            )

        case .sandboxDemo(let rootURL):
            let inspector = sandboxProcessInspector ?? StaticProcessInspector()
            let blocklist = env.makeHardBlocklist(
                sipProvider: POSIXSIPStatusProvider(),
                processInspector: inspector
            )
            let trashURL = rootURL.appendingPathComponent(".SyntheticTrash")
            return SafetyEngine(
                blocklist: blocklist,
                trashMover: SyntheticTrashMover(trashDirectory: trashURL),
                auditLogger: auditLogger
            )
        }
    }

    public func makeUndoService() -> UndoService {
        let engine = makeSafetyEngine()
        return UndoService(
            auditLogger: engine.auditLogger,
            blocklist: engine.blocklist,
            symlinkGuard: engine.symlinkGuard,
            hasher: engine.hasher,
            trashMover: engine.trashMover
        )
    }

    public func refreshFullDiskAccessStatus() {
        let probePath = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Safari").path
        hasFullDiskAccess = POSIXInspector.isPathReadable(probePath)
    }

    // MARK: - Fast Streaming Smart Scan & Independent Per-Module Scans

    /// Fast Smart Care sweep (runs fast cleanup + heavy storage + security modules with live progress,
    /// without stalling on full-home Space Lens or Vision photo clustering).
    public func startSmartScan() {
        runCoordinatedScan(fullAllModules: false)
    }

    /// Runs all 12 modules including Space Lens, Duplicates, Apps, and Neural Engine Similar Photos.
    public func startFullScan() {
        runCoordinatedScan(fullAllModules: true)
    }

    private func runCoordinatedScan(fullAllModules: Bool) {
        scanTask?.cancel()
        scanGeneration &+= 1
        let generation = scanGeneration

        isScanning = true
        errorBanner = nil
        activeScanModuleLabel = fullAllModules ? "Full Sweep" : "Smart Care"
        scanProgress = ScanProgressUpdate(moduleName: "Starting...", completedModules: 0, totalModules: fullAllModules ? 12 : 7, discoveredBytes: 0)
        refreshSystemHealth()

        let env = currentEnvironment
        let engine = makeSafetyEngine()
        let existing = snapshot ?? .empty

        scanTask = Task { [weak self] in
            guard let self else { return }
            do {
                let coordinator = ScanCoordinator(environment: env, safetyEngine: engine)
                let result: FullScanSnapshot
                if fullAllModules {
                    result = try await coordinator.runFullScan { update in
                        Task { @MainActor [weak self] in
                            guard let self, self.scanGeneration == generation else { return }
                            self.scanProgress = update
                            self.activeScanModuleLabel = update.moduleName
                        }
                    }
                } else {
                    result = try await coordinator.runSmartScan(existing: existing) { update in
                        Task { @MainActor [weak self] in
                            guard let self, self.scanGeneration == generation else { return }
                            self.scanProgress = update
                            self.activeScanModuleLabel = update.moduleName
                        }
                    }
                }
                guard !Task.isCancelled, self.scanGeneration == generation else { return }
                self.snapshot = result
                self.scannedSections.formUnion(fullAllModules ? Self.fullScanSections : Self.smartScanSections)
                self.selectedItemIDs = []
                if self.selectedAppID == nil || !result.appUninstaller.apps.contains(where: { $0.id == self.selectedAppID }) {
                    self.selectedAppID = result.appUninstaller.apps.first?.id
                }
                let formatted = ByteCountFormatter.string(
                    fromByteCount: Int64(min(result.totalReclaimableEstimateBytes, UInt64(Int64.max))),
                    countStyle: .file
                )
                self.statusBanner = "\(fullAllModules ? "Full" : "Smart Care") scan finished — \(formatted) reclaimable found (\(result.securityAudit.suspiciousCount) security review item(s))."
            } catch is CancellationError {
                guard self.scanGeneration == generation else { return }
                self.statusBanner = "Scan cancelled."
            } catch {
                guard self.scanGeneration == generation else { return }
                self.errorBanner = "Scan error: \(error.localizedDescription)"
            }
            guard self.scanGeneration == generation else { return }
            self.isScanning = false
            self.scanProgress = nil
            self.activeScanModuleLabel = ""
            await self.refreshAuditLog()
        }
    }

    /// Scans only the currently visible module so users never wait for unrelated heavy scans.
    public func scanModule(_ section: SidebarSection) {
        scanTask?.cancel()
        scanGeneration &+= 1
        let generation = scanGeneration

        isScanning = true
        errorBanner = nil
        scanProgress = nil

        let isStorageSection = Self.externalStorageSections.contains(section)
        let targetExternalVolume = isStorageSection ? activeExternalVolume : nil
        activeScanModuleLabel = targetExternalVolume.map { "\(section.rawValue) (\($0.name))" } ?? section.rawValue

        let env = isStorageSection ? storageScanEnvironment() : currentEnvironment
        let engine = makeSafetyEngine(for: env)

        scanTask = Task { [weak self] in
            guard let self else { return }
            do {
                let coordinator = ScanCoordinator(environment: env, safetyEngine: engine)
                switch section {
                case .dashboard:
                    let smart = try await coordinator.runSmartScan(existing: self.snapshot ?? .empty) { update in
                        Task { @MainActor [weak self] in
                            guard let self, self.scanGeneration == generation else { return }
                            self.scanProgress = update
                            self.activeScanModuleLabel = update.moduleName
                        }
                    }
                    guard !Task.isCancelled, self.scanGeneration == generation else { return }
                    var merged = self.snapshot ?? .empty
                    merged.systemJunk = smart.systemJunk
                    merged.developerCaches = smart.developerCaches
                    merged.appSafeCaches = smart.appSafeCaches
                    merged.heavyStorage = smart.heavyStorage
                    merged.orphanedLeftovers = smart.orphanedLeftovers
                    merged.loginItems = smart.loginItems
                    merged.securityAudit = smart.securityAudit
                    merged.scannedAt = Date()
                    self.snapshot = merged
                    self.scannedSections.formUnion(Self.smartScanSections)
                case .systemJunk:
                    let res = try await coordinator.scanSystemJunk()
                    guard !Task.isCancelled, self.scanGeneration == generation else { return }
                    var merged = self.snapshot ?? .empty
                    merged.systemJunk = res
                    merged.scannedAt = Date()
                    self.snapshot = merged
                    self.scannedSections.insert(.systemJunk)
                case .devAndAppCaches:
                    async let dev = coordinator.scanDeveloperCaches()
                    async let app = coordinator.scanAppSafeCaches()
                    let (devRes, appRes) = try await (dev, app)
                    guard !Task.isCancelled, self.scanGeneration == generation else { return }
                    var merged = self.snapshot ?? .empty
                    merged.developerCaches = devRes
                    merged.appSafeCaches = appRes
                    merged.scannedAt = Date()
                    self.snapshot = merged
                    self.scannedSections.insert(.devAndAppCaches)
                case .heavyStorage:
                    let res = try await coordinator.scanHeavyStorage()
                    guard !Task.isCancelled, self.scanGeneration == generation else { return }
                    var merged = self.snapshot ?? .empty
                    merged.heavyStorage = res
                    merged.scannedAt = Date()
                    self.snapshot = merged
                    self.scannedSections.insert(.heavyStorage)
                case .orphanedLeftovers:
                    let res = try await coordinator.scanOrphanedLeftovers()
                    guard !Task.isCancelled, self.scanGeneration == generation else { return }
                    var merged = self.snapshot ?? .empty
                    merged.orphanedLeftovers = res
                    merged.scannedAt = Date()
                    self.snapshot = merged
                    self.scannedSections.insert(.orphanedLeftovers)
                case .appUninstaller:
                    let res = try await coordinator.scanApplications()
                    guard !Task.isCancelled, self.scanGeneration == generation else { return }
                    var merged = self.snapshot ?? .empty
                    merged.appUninstaller = res
                    merged.scannedAt = Date()
                    self.snapshot = merged
                    self.scannedSections.insert(.appUninstaller)
                    if self.selectedAppID == nil || !res.apps.contains(where: { $0.id == self.selectedAppID }) {
                        self.selectedAppID = res.apps.first?.id
                    }
                case .spaceLens:
                    let res = try await coordinator.scanSpaceLens()
                    guard !Task.isCancelled, self.scanGeneration == generation else { return }
                    var merged = self.snapshot ?? .empty
                    merged.spaceLens = res
                    merged.scannedAt = Date()
                    self.snapshot = merged
                    self.scannedSections.insert(.spaceLens)
                case .duplicates:
                    let res = try await coordinator.scanDuplicates()
                    guard !Task.isCancelled, self.scanGeneration == generation else { return }
                    var merged = self.snapshot ?? .empty
                    merged.duplicates = res
                    merged.scannedAt = Date()
                    self.snapshot = merged
                    self.scannedSections.insert(.duplicates)
                case .similarPhotos:
                    let res = try await coordinator.scanSimilarPhotos()
                    guard !Task.isCancelled, self.scanGeneration == generation else { return }
                    var merged = self.snapshot ?? .empty
                    merged.similarPhotos = res
                    merged.scannedAt = Date()
                    self.snapshot = merged
                    self.scannedSections.insert(.similarPhotos)
                case .largeOldFiles:
                    let res = try await coordinator.scanLargeOldFiles()
                    guard !Task.isCancelled, self.scanGeneration == generation else { return }
                    var merged = self.snapshot ?? .empty
                    merged.largeOldFiles = res
                    merged.scannedAt = Date()
                    self.snapshot = merged
                    self.scannedSections.insert(.largeOldFiles)
                case .securityAudit:
                    async let login = coordinator.scanLoginItems()
                    async let sec = coordinator.scanSecurityAudit()
                    let (loginRes, secRes) = try await (login, sec)
                    guard !Task.isCancelled, self.scanGeneration == generation else { return }
                    var merged = self.snapshot ?? .empty
                    merged.loginItems = loginRes
                    merged.securityAudit = secRes
                    merged.scannedAt = Date()
                    self.snapshot = merged
                    self.scannedSections.insert(.securityAudit)
                case .passwordVault:
                    await self.vaultViewModel.refreshVaultStatus()
                case .maintenance, .activityLog:
                    await self.refreshAuditLog()
                }
                guard !Task.isCancelled, self.scanGeneration == generation else { return }
                self.selectedItemIDs.formIntersection(Set(self.allSelectableItems.map(\.id)))
                if let targetExternalVolume {
                    self.statusBanner = "\(section.rawValue) scan complete on \(targetExternalVolume.name)."
                } else {
                    self.statusBanner = "\(section.rawValue) scan complete."
                }
            } catch is CancellationError {
                guard self.scanGeneration == generation else { return }
                self.statusBanner = "\(section.rawValue) scan cancelled."
            } catch {
                guard self.scanGeneration == generation else { return }
                self.errorBanner = "\(section.rawValue) scan failed: \(error.localizedDescription)"
            }
            guard self.scanGeneration == generation else { return }
            self.isScanning = false
            self.scanProgress = nil
            self.activeScanModuleLabel = ""
        }
    }

    public func cancelScan() {
        scanGeneration &+= 1
        scanTask?.cancel()
        scanTask = nil
        isScanning = false
        scanProgress = nil
        activeScanModuleLabel = ""
    }

    // MARK: - Graceful App Quit & App Reset

    /// Sends a graceful `terminate()` (equivalent to Cmd+Q) to a running app locking a cache/bundle,
    /// then refreshes the current module so the user can clean cleanly without force-killing.
    public func quitRunningApp(bundleIdentifier: String) {
        if workspaceMode.isSandboxDemo {
            // In Demo Sandbox, simulate quitting the mocked app cleanly!
            let remaining = (sandboxProcessInspector?.runningApplications() ?? []).filter {
                $0.bundleIdentifier?.caseInsensitiveCompare(bundleIdentifier) != .orderedSame
            }
            sandboxProcessInspector?.setRunningApplications(remaining)
            statusBanner = "Simulated quitting '\(bundleIdentifier)' in Demo Sandbox — refreshing module..."
            scanModule(selectedSection)
            return
        }

        let running = NSRunningApplication.runningApplications(withBundleIdentifier: bundleIdentifier)
        guard !running.isEmpty else {
            statusBanner = "'\(bundleIdentifier)' is no longer running — refreshing..."
            scanModule(selectedSection)
            return
        }
        for app in running {
            app.terminate()
        }
        statusBanner = "Sent graceful Quit signal to '\(bundleIdentifier)'. Re-scanning in 1.5s..."
        let targetMode = workspaceMode
        let targetSection = selectedSection
        let generation = scanGeneration
        Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(1500))
            guard let self,
                  !self.isScanning,
                  !self.isExecuting,
                  self.workspaceMode == targetMode,
                  self.selectedSection == targetSection,
                  self.scanGeneration == generation
            else { return }
            self.scanModule(targetSection)
        }
    }

    /// Selects ONLY the app's associated Library state/caches/preferences while keeping the `.app` bundle unchecked.
    public func selectAppReset(for group: InstalledAppGroup) {
        selectedItemIDs.remove(group.appItem.id)
        for assoc in group.associatedItems where assoc.isSelectableForTrash {
            selectedItemIDs.insert(assoc.id)
        }
        statusBanner = "Queued \(group.associatedItems.filter(\.isSelectableForTrash).count) state/cache item(s) to Reset '\(group.displayName)' (app bundle kept intact)."
    }

    // MARK: - Selection Helpers

    public var allSelectableItems: [ScanItem] {
        guard let snapshot else { return [] }
        let items: [ScanItem] =
            snapshot.systemJunk.items
            + snapshot.developerCaches.items
            + snapshot.appSafeCaches.items
            + snapshot.heavyStorage.items
            + snapshot.orphanedLeftovers.items
            + snapshot.appUninstaller.apps.flatMap(\.allItems)
            + snapshot.duplicates.groups.flatMap(\.items)
            + snapshot.similarPhotos.groups.flatMap { $0.photos.map(\.scanItem) }
            + snapshot.loginItems.entries.map(\.scanItem)
            + snapshot.securityAudit.items.compactMap(\.scanItem)
        return items.filter(\.isSelectableForTrash)
    }

    public var selectedItems: [ScanItem] {
        var lookup: [UUID: ScanItem] = [:]
        for item in allSelectableItems {
            lookup[item.id] = item
        }
        return selectedItemIDs.compactMap { lookup[$0] }
    }

    public var selectedTotalBytes: UInt64 {
        selectedItems.reduce(0) { $0 + $1.sizeBytes }
    }

    public func isSelected(_ item: ScanItem) -> Bool {
        selectedItemIDs.contains(item.id)
    }

    private func keepOneViolationMessage(for candidateItems: [ScanItem]) -> String? {
        let dupGroups = snapshot?.duplicates.groups ?? []
        let photoGroups = snapshot?.similarPhotos.groups ?? []
        guard !dupGroups.isEmpty || !photoGroups.isEmpty else { return nil }

        let candidateIDs = Set(candidateItems.map(\.id))
        let candidatePaths = Set(candidateItems.map(\.path))

        if !dupGroups.isEmpty {
            if !DuplicateFileFinder.groupsViolatingKeepOneInvariant(selectedIDs: candidateIDs, groups: dupGroups).isEmpty
                || !DuplicateFileFinder.groupsViolatingKeepOneByPath(selectedPaths: candidatePaths, groups: dupGroups).isEmpty
            {
                return "Keep-One Guardrail: at least one copy in each duplicate group must remain unselected."
            }
        }

        if !photoGroups.isEmpty {
            if !SimilarPhotoFinder.groupsViolatingKeepOneInvariant(selectedIDs: candidateIDs, groups: photoGroups).isEmpty
                || !SimilarPhotoFinder.groupsViolatingKeepOneByPath(selectedPaths: candidatePaths, groups: photoGroups).isEmpty
            {
                return "Keep-One Guardrail: at least one photo in each similar-photo cluster must remain unselected."
            }
        }

        return nil
    }

    public func toggleSelection(for item: ScanItem) {
        guard item.isSelectableForTrash else { return }
        if selectedItemIDs.contains(item.id) {
            selectedItemIDs.remove(item.id)
            return
        }

        let candidateItems = selectedItems + [item]
        if let violation = keepOneViolationMessage(for: candidateItems) {
            errorBanner = violation
            return
        }

        selectedItemIDs.insert(item.id)
    }

    public func selectSafeJunkOnly() {
        guard let snapshot else { return }
        var runningItems = selectedItems
        for item in snapshot.systemJunk.items where item.isSelectableForTrash && item.riskBadge == .safe {
            if selectedItemIDs.contains(item.id) { continue }
            if keepOneViolationMessage(for: runningItems + [item]) == nil {
                selectedItemIDs.insert(item.id)
                runningItems.append(item)
            }
        }
    }

    public func selectSafeDevAndAppCaches() {
        guard let snapshot else { return }
        var runningItems = selectedItems
        for item in (snapshot.developerCaches.items + snapshot.appSafeCaches.items)
            where item.isSelectableForTrash && item.riskBadge == .safe {
            if selectedItemIDs.contains(item.id) { continue }
            if keepOneViolationMessage(for: runningItems + [item]) == nil {
                selectedItemIDs.insert(item.id)
                runningItems.append(item)
            }
        }
    }

    public func selectDuplicateCopiesKeepingOldest() {
        guard let groups = snapshot?.duplicates.groups else { return }
        let itemsByPathKey = Dictionary(grouping: allSelectableItems) {
            PathCanonicalizer.canonicalCompareKey($0.path)
        }
        for group in groups {
            guard let keeper = group.items.first else { continue }
            selectedItemIDs.remove(keeper.id)
            let keeperKey = PathCanonicalizer.canonicalCompareKey(keeper.path)
            for samePathItem in itemsByPathKey[keeperKey] ?? [] {
                selectedItemIDs.remove(samePathItem.id)
            }
        }
        var runningItems = selectedItems
        for group in groups {
            for extra in group.items.dropFirst() where extra.isSelectableForTrash {
                if selectedItemIDs.contains(extra.id) { continue }
                if keepOneViolationMessage(for: runningItems + [extra]) == nil {
                    selectedItemIDs.insert(extra.id)
                    runningItems.append(extra)
                }
            }
        }
    }

    public func selectSimilarPhotosKeepingBest() {
        guard let groups = snapshot?.similarPhotos.groups else { return }
        let itemsByPathKey = Dictionary(grouping: allSelectableItems) {
            PathCanonicalizer.canonicalCompareKey($0.path)
        }
        for group in groups {
            guard let keeper = group.photos.first(where: \.isSuggestedBest) ?? group.photos.first else { continue }
            selectedItemIDs.remove(keeper.id)
            let keeperKey = PathCanonicalizer.canonicalCompareKey(keeper.scanItem.path)
            for samePathItem in itemsByPathKey[keeperKey] ?? [] {
                selectedItemIDs.remove(samePathItem.id)
            }
        }
        var runningItems = selectedItems
        for group in groups {
            guard let keeper = group.photos.first(where: \.isSuggestedBest) ?? group.photos.first else { continue }
            for photo in group.photos where photo.id != keeper.id && photo.scanItem.isSelectableForTrash {
                if selectedItemIDs.contains(photo.id) { continue }
                if keepOneViolationMessage(for: runningItems + [photo.scanItem]) == nil {
                    selectedItemIDs.insert(photo.id)
                    runningItems.append(photo.scanItem)
                }
            }
        }
    }

    public func clearSelection() {
        selectedItemIDs.removeAll()
    }

    // MARK: - Dry-Run Preview & Trash Execution (with Instant In-Place Patching)

    public func runDryRunPreview(for items: [ScanItem]? = nil) {
        guard !isExecuting else { return }
        let rawTargets = items ?? selectedItems
        var seenPathKeys: Set<String> = []
        var targets: [ScanItem] = []
        targets.reserveCapacity(rawTargets.count)
        for item in rawTargets {
            let key = PathCanonicalizer.canonicalCompareKey(item.path)
            if seenPathKeys.insert(key).inserted {
                targets.append(item)
            }
        }
        guard !targets.isEmpty else {
            statusBanner = "Select at least one non-protected item first."
            return
        }

        if let violation = keepOneViolationMessage(for: targets) {
            errorBanner = violation
            return
        }

        isExecuting = true
        errorBanner = nil
        lastExecutionReport = nil
        let previewMode = workspaceMode
        let previewVolumeID = selectedExternalVolumeID
        let engine = makeSafetyEngine()

        Task {
            defer { self.isExecuting = false }
            let report = await engine.execute(items: targets, mode: .dryRun)
            guard self.workspaceMode == previewMode,
                  self.selectedExternalVolumeID == previewVolumeID
            else {
                return
            }
            self.activePreviewItems = targets
            self.activePreviewContext = (workspaceMode: previewMode, selectedExternalVolumeID: previewVolumeID)
            self.activePreviewReport = report
            self.showPreviewSheet = true
            await self.refreshAuditLog()
        }
    }

    public func confirmMoveToTrashFromPreview() {
        guard !isExecuting, lastExecutionReport == nil, !activePreviewItems.isEmpty else { return }

        guard let ctx = activePreviewContext,
              ctx.workspaceMode == workspaceMode,
              ctx.selectedExternalVolumeID == selectedExternalVolumeID
        else {
            errorBanner = "Workspace or target drive changed since Dry-Run Preview — please run a fresh Dry-Run Preview."
            activePreviewItems = []
            activePreviewContext = nil
            showPreviewSheet = false
            return
        }

        if let violation = keepOneViolationMessage(for: activePreviewItems) {
            errorBanner = violation
            return
        }

        isExecuting = true
        errorBanner = nil

        let itemsToMove = activePreviewItems
        activePreviewItems = []
        activePreviewContext = nil
        let engine = makeSafetyEngine()

        Task {
            defer { self.isExecuting = false }
            let report = await engine.execute(items: itemsToMove, mode: .trash)
            self.lastExecutionReport = report

            // Remove only moved items from selection (both UUID and canonical path matches) so failed items stay inspectable.
            let movedIDs = Set(
                report.results
                    .filter { $0.status == .movedToTrash }
                    .map(\.item.id)
            )
            let movedPaths = Set(
                report.results
                    .filter { $0.status == .movedToTrash }
                    .map(\.item.path)
            )
            let movedPathKeys = Set(movedPaths.map { PathCanonicalizer.canonicalCompareKey($0) })
            self.selectedItemIDs.subtract(movedIDs)
            if !movedPathKeys.isEmpty {
                let matchingIDs = Set(
                    self.allSelectableItems
                        .filter { movedPathKeys.contains(PathCanonicalizer.canonicalCompareKey($0.path)) }
                        .map(\.id)
                )
                self.selectedItemIDs.subtract(matchingIDs)
            }

            // Patch in-memory snapshot immediately (zero sluggish full-disk rescan!).
            if !movedPaths.isEmpty {
                self.snapshot = self.snapshot?.removingTrashedPaths(movedPaths)
            }

            if !report.auditWarnings.isEmpty {
                self.errorBanner = "Audit warning: \(report.auditWarnings.joined(separator: "; "))"
            }

            self.refreshSystemHealth()
            if !self.workspaceMode.isSandboxDemo {
                self.refreshMountedExternalVolumes()
            }
            self.statusBanner = "Moved \(report.trashedCount) item(s) to Trash (\(report.blockedCount) blocked, \(report.failedCount) failed). Undo available in Activity Log."
            await self.refreshAuditLog()
        }
    }

    // MARK: - Maintenance Runner

    public func runMaintenanceTask(_ task: MaintenanceTask) {
        if task.requiresAdminCopyOnly {
            copyToPasteboard(task.commandPreview)
            statusBanner = "Copied admin command to clipboard — paste in Terminal to run explicitly."
            return
        }
        guard runningMaintenanceTaskID == nil else { return }
        runningMaintenanceTaskID = task.id
        Task {
            let res = await MaintenanceService.runUserTask(task)
            self.maintenanceLogs.insert(res, at: 0)
            self.runningMaintenanceTaskID = nil
            self.statusBanner = res.succeeded
                ? "Maintenance '\(task.title)' finished cleanly."
                : "Maintenance '\(task.title)' exited with code \(res.exitCode)."
        }
    }

    // MARK: - Audit Log & Verified Undo (Single + Batch Session)

    public func refreshAuditLog() async {
        let logger = AuditLogger(auditDirectory: currentEnvironment.auditLogDirectory)
        do {
            let all = try await logger.loadAllRecords()
            let restored = try await logger.restoredSourceRecordIDs()
            let verification = try await logger.verifyChainIntegrity()
            self.auditRecords = all.sorted { $0.timestamp > $1.timestamp }
            self.restoredRecordIDs = restored
            self.chainVerification = verification
        } catch {
            self.errorBanner = "Failed reading audit log: \(error.localizedDescription)"
        }
    }

    public var latestRestorableSessionID: UUID? {
        auditRecords.first(where: {
            $0.outcome == .movedToTrash && $0.trashPath != nil && !restoredRecordIDs.contains($0.id)
        })?.sessionID
    }

    public func restoreRecord(_ record: AuditRecord) {
        guard !isExecuting else { return }
        isExecuting = true
        errorBanner = nil
        let undoService = makeUndoService()

        Task {
            defer { self.isExecuting = false }
            do {
                let restored = try await undoService.restore(recordID: record.id)
                self.statusBanner = "Restored \(URL(fileURLWithPath: restored.originalPath).lastPathComponent) after SHA-256 verification."
                await self.refreshAuditLog()
                self.refreshSystemHealth()
            } catch {
                self.errorBanner = "Undo failed: \(error)"
            }
        }
    }

    public func restoreSession(_ sessionID: UUID) {
        guard !isExecuting else { return }
        isExecuting = true
        errorBanner = nil
        let undoService = makeUndoService()

        Task {
            defer { self.isExecuting = false }
            do {
                let report = try await undoService.restoreSession(sessionID: sessionID)
                if report.failures.isEmpty {
                    self.statusBanner = "Session Undo restored \(report.restoredRecords.count) item(s) after SHA-256 verification."
                } else {
                    self.errorBanner = "Session Undo restored \(report.restoredRecords.count) item(s) with \(report.failures.count) failure(s)."
                }
                await self.refreshAuditLog()
                self.refreshSystemHealth()
            } catch {
                self.errorBanner = "Session Undo failed: \(error)"
            }
        }
    }

    // MARK: - Safe Temp-Dir Demo Sandbox (Off-Main-Thread Creation + Automatic Cleanup)

    public func switchToSandboxDemo() {
        guard !isExecuting else { return }
        cancelScan()
        showPreviewSheet = false
        activePreviewItems = []
        activePreviewReport = nil
        activePreviewContext = nil
        lastExecutionReport = nil
        selectedAppID = nil
        scannedSections = []
        selectedItemIDs = []
        snapshot = nil
        cleanupActiveSandboxDirectory()
        selectedExternalVolumeID = nil

        scanGeneration &+= 1
        let generation = scanGeneration
        isScanning = true
        activeScanModuleLabel = "Preparing Demo Sandbox"
        errorBanner = nil

        Task {
            do {
                let demoRoot = try await Task.detached(priority: .userInitiated) {
                    try Self.buildSandboxDemoFixtureOnDisk()
                }.value

                guard self.scanGeneration == generation else {
                    try? FileManager.default.removeItem(at: demoRoot)
                    return
                }

                self.activeSandboxRootURL = demoRoot
                self.sandboxProcessInspector = StaticProcessInspector(apps: [
                    RunningAppInfo(bundleIdentifier: "com.tinyspeck.slackmacgap", bundlePath: "/Applications/Slack.app", localizedName: "Slack")
                ])
                self.workspaceMode = .sandboxDemo(rootURL: demoRoot)
                self.selectedExternalVolumeID = nil
                self.snapshot = nil
                self.scannedSections = []
                self.selectedItemIDs = []
                self.selectedAppID = nil
                self.isScanning = false
                self.statusBanner = "Launched Safe Demo Sandbox (\(demoRoot.lastPathComponent)). Slack is simulated as running — test Quit-to-Unlock, Vision Similar Photos, Space Lens, Heavy Storage, Dry-Run, and Undo safely."
                self.startFullScan()
            } catch {
                guard self.scanGeneration == generation else { return }
                self.isScanning = false
                self.activeScanModuleLabel = ""
                self.errorBanner = "Failed creating demo sandbox: \(error.localizedDescription)"
            }
        }
    }

    private nonisolated static func buildSandboxDemoFixtureOnDisk() throws -> URL {
        let demoRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("MacSweepDemo-\(UUID().uuidString)")
        let home = demoRoot.appendingPathComponent("Home")
        let apps = demoRoot.appendingPathComponent("Applications")
        let sysDaemons = demoRoot.appendingPathComponent("SystemLaunchDaemons")
        let fm = FileManager.default

        let dirs = [
            apps,
            sysDaemons,
            home.appendingPathComponent("Applications"),
            home.appendingPathComponent("Downloads"),
            home.appendingPathComponent("Documents"),
            home.appendingPathComponent("Pictures"),
            home.appendingPathComponent("Library/Caches/com.demo.staleapp"),
            home.appendingPathComponent("Library/Caches/com.apple.bird"),
            home.appendingPathComponent("Library/Caches/Homebrew/downloads"),
            home.appendingPathComponent("Library/Caches/Google/Chrome/Default/Cache"),
            home.appendingPathComponent("Library/Caches/pip/wheels"),
            home.appendingPathComponent(".npm/_cacache"),
            home.appendingPathComponent("Library/Logs"),
            home.appendingPathComponent("Library/Mail Downloads"),
            home.appendingPathComponent("Library/Application Support/MobileSync/Backup/00008130-DEMO"),
            home.appendingPathComponent("Library/Application Support/com.demo.DemoTool"),
            home.appendingPathComponent("Library/Application Support/com.deleted.LegacySuite"),
            home.appendingPathComponent("Library/Application Support/Slack/Cache"),
            home.appendingPathComponent("Library/Application Support/Slack/Local Storage"),
            home.appendingPathComponent("Library/Application Support/Code/Code Cache"),
            home.appendingPathComponent("Library/Application Support/Google/Chrome/Default/Extensions/demoext/1.0.0"),
            home.appendingPathComponent("Library/Application Support/StandalonePack/fr.lproj"),
            home.appendingPathComponent("Library/Preferences"),
            home.appendingPathComponent("Library/Containers/com.demo.DemoTool"),
            home.appendingPathComponent("Library/LaunchAgents"),
            home.appendingPathComponent("Library/Developer/Xcode/DerivedData/DemoProject-123"),
            home.appendingPathComponent("Library/Developer/Xcode/Archives/2026-01-01"),
            demoRoot.appendingPathComponent("OutsideSecret"),
            demoRoot.appendingPathComponent(".SyntheticTrash"),
            demoRoot.appendingPathComponent(".audit"),
        ]
        for d in dirs {
            try fm.createDirectory(at: d, withIntermediateDirectories: true)
        }

        let oldDate = Date().addingTimeInterval(-45 * 86_400)
        let veryOldDate = Date().addingTimeInterval(-140 * 86_400)

        let cacheFile = home.appendingPathComponent("Library/Caches/com.demo.staleapp/blob.dat")
        try Data(repeating: 0x42, count: 65_536).write(to: cacheFile)
        try fm.setAttributes([.modificationDate: oldDate], ofItemAtPath: cacheFile.path)
        try fm.setAttributes([.modificationDate: oldDate], ofItemAtPath: cacheFile.deletingLastPathComponent().path)

        try Data("apple-protected".utf8).write(to: home.appendingPathComponent("Library/Caches/com.apple.bird/sync.db"))

        try Data(repeating: 0x11, count: 1_500_000).write(to: home.appendingPathComponent("Library/Caches/Homebrew/downloads/bottle.tar.gz"))
        try Data(repeating: 0x22, count: 900_000).write(to: home.appendingPathComponent(".npm/_cacache/content.bin"))
        try Data("//registry/:_authToken=DO_NOT_TOUCH".utf8).write(to: home.appendingPathComponent(".npm/.npmrc"))
        try Data(repeating: 0x33, count: 600_000).write(to: home.appendingPathComponent("Library/Caches/pip/wheels/pkg.whl"))
        try Data(repeating: 0x44, count: 1_200_000).write(to: home.appendingPathComponent("Library/Caches/Google/Chrome/Default/Cache/f_001"))
        try Data(repeating: 0x55, count: 800_000).write(to: home.appendingPathComponent("Library/Application Support/Slack/Cache/data_0"))
        try Data("SLACK_AUTH_SESSION".utf8).write(to: home.appendingPathComponent("Library/Application Support/Slack/Local Storage/session.ldb"))
        try Data(repeating: 0x66, count: 500_000).write(to: home.appendingPathComponent("Library/Application Support/Code/Code Cache/js.bin"))

        let backupDir = home.appendingPathComponent("Library/Application Support/MobileSync/Backup/00008130-DEMO")
        let backupInfo: [String: Any] = [
            "Device Name": "Demo iPhone 16 Pro",
            "Product Version": "18.2",
            "Last Backup Date": oldDate,
        ]
        try PropertyListSerialization.data(fromPropertyList: backupInfo, format: .xml, options: 0)
            .write(to: backupDir.appendingPathComponent("Info.plist"))
        try Data(repeating: 0x99, count: 2_500_000).write(to: backupDir.appendingPathComponent("BackupData.bin"))
        try Data(repeating: 0x88, count: 400_000).write(to: home.appendingPathComponent("Library/Mail Downloads/Quarterly-Deck.pdf"))

        let orphanDir = home.appendingPathComponent("Library/Application Support/com.deleted.LegacySuite")
        try Data(repeating: 0x77, count: 350_000).write(to: orphanDir.appendingPathComponent("legacy.db"))
        try fm.setAttributes([.modificationDate: oldDate], ofItemAtPath: orphanDir.path)

        let oldLog = home.appendingPathComponent("Library/Logs/demo-old.log")
        try Data("Old diagnostic log\n".utf8).write(to: oldLog)
        try fm.setAttributes([.modificationDate: oldDate], ofItemAtPath: oldLog.path)

        try Data("SECRET".utf8).write(to: demoRoot.appendingPathComponent("OutsideSecret/do-not-delete.txt"))
        try fm.createSymbolicLink(
            atPath: home.appendingPathComponent("Library/Caches/broken-local-link").path,
            withDestinationPath: "./missing-cache-target"
        )
        try fm.createSymbolicLink(
            atPath: home.appendingPathComponent("Library/Caches/blocked-escape-link").path,
            withDestinationPath: demoRoot.appendingPathComponent("OutsideSecret/do-not-delete.txt").path
        )

        try Data("\"hi\"=\"bonjour\";\n".utf8).write(
            to: home.appendingPathComponent("Library/Application Support/StandalonePack/fr.lproj/Localizable.strings")
        )
        try Data(repeating: 0x58, count: 131_072).write(
            to: home.appendingPathComponent("Library/Developer/Xcode/DerivedData/DemoProject-123/index.dat")
        )

        let appContents = apps.appendingPathComponent("DemoTool.app/Contents")
        try fm.createDirectory(at: appContents.appendingPathComponent("MacOS"), withIntermediateDirectories: true)
        let plist: [String: Any] = [
            "CFBundleIdentifier": "com.demo.DemoTool",
            "CFBundleDisplayName": "DemoTool",
            "CFBundleShortVersionString": "4.3.0",
        ]
        try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
            .write(to: appContents.appendingPathComponent("Info.plist"))
        try Data("#!/bin/sh\n".utf8).write(to: appContents.appendingPathComponent("MacOS/DemoTool"))
        try Data("app-support".utf8).write(to: home.appendingPathComponent("Library/Application Support/com.demo.DemoTool/config.json"))
        try Data("<plist/>".utf8).write(to: home.appendingPathComponent("Library/Preferences/com.demo.DemoTool.plist"))

        let bigArchive = home.appendingPathComponent("Downloads/old-demo-installer.dmg")
        try Data(repeating: 0x7A, count: 2 * 1_048_576).write(to: bigArchive)
        try fm.setAttributes([.modificationDate: veryOldDate], ofItemAtPath: bigArchive.path)

        let dupOrig = home.appendingPathComponent("Documents/presentation-final.pdf")
        let dupCopy = home.appendingPathComponent("Downloads/presentation-final (copy).pdf")
        let dupPayload = Data(repeating: 0xAB, count: 450_000)
        try dupPayload.write(to: dupOrig)
        try dupPayload.write(to: dupCopy)
        try fm.setAttributes([.modificationDate: oldDate], ofItemAtPath: dupOrig.path)

        try renderDemoSunsetPNG(to: home.appendingPathComponent("Pictures/beach_sunset_original.png"), width: 320, height: 240)
        try renderDemoSunsetPNG(to: home.appendingPathComponent("Pictures/beach_sunset_burst2.png"), width: 280, height: 210)

        let orphanAgent: [String: Any] = [
            "Label": "com.deleted.LegacyUpdater",
            "ProgramArguments": ["/Applications/DeletedLegacy.app/Contents/MacOS/Updater"],
            "RunAtLoad": true,
        ]
        try PropertyListSerialization.data(fromPropertyList: orphanAgent, format: .xml, options: 0)
            .write(to: home.appendingPathComponent("Library/LaunchAgents/com.deleted.LegacyUpdater.plist"))

        let sysDaemon: [String: Any] = [
            "Label": "com.apple.demo.ReadOnlySystemDaemon",
            "ProgramArguments": ["/bin/ls"],
            "KeepAlive": true,
        ]
        try PropertyListSerialization.data(fromPropertyList: sysDaemon, format: .xml, options: 0)
            .write(to: sysDaemons.appendingPathComponent("com.apple.demo.ReadOnlySystemDaemon.plist"))

        let extManifest = """
        {"name":"Demo Broad Extension","version":"1.0.0","permissions":["tabs","<all_urls>"]}
        """
        try Data(extManifest.utf8).write(
            to: home.appendingPathComponent("Library/Application Support/Google/Chrome/Default/Extensions/demoext/1.0.0/manifest.json")
        )

        return demoRoot
    }

    private nonisolated static func renderDemoSunsetPNG(to url: URL, width: Int, height: Int) throws {
        guard let rep = NSBitmapImageRep(
            bitmapDataPlanes: nil,
            pixelsWide: width,
            pixelsHigh: height,
            bitsPerSample: 8,
            samplesPerPixel: 4,
            hasAlpha: true,
            isPlanar: false,
            colorSpaceName: .deviceRGB,
            bytesPerRow: 0,
            bitsPerPixel: 0
        ), let ctx = NSGraphicsContext(bitmapImageRep: rep) else {
            return
        }
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = ctx
        let cg = ctx.cgContext
        let w = CGFloat(width), h = CGFloat(height)
        let cs = CGColorSpaceCreateDeviceRGB()
        let colors = [
            CGColor(red: 0.96, green: 0.40, blue: 0.16, alpha: 1.0),
            CGColor(red: 0.16, green: 0.12, blue: 0.44, alpha: 1.0),
        ] as CFArray
        if let grad = CGGradient(colorsSpace: cs, colors: colors, locations: [0.0, 1.0]) {
            cg.drawLinearGradient(grad, start: CGPoint(x: 0, y: 0), end: CGPoint(x: 0, y: h), options: [])
        }
        cg.setFillColor(CGColor(red: 1.0, green: 0.92, blue: 0.42, alpha: 1.0))
        cg.fillEllipse(in: CGRect(x: w * 0.36, y: h * 0.42, width: w * 0.28, height: h * 0.34))
        cg.setFillColor(CGColor(red: 0.08, green: 0.07, blue: 0.18, alpha: 1.0))
        cg.fill(CGRect(x: 0, y: 0, width: w, height: h * 0.34))
        NSGraphicsContext.restoreGraphicsState()
        if let data = rep.representation(using: .png, properties: [:]) {
            try data.write(to: url)
        }
    }

    public func switchToLiveUserHome() {
        guard !isExecuting else { return }
        cancelScan()
        showPreviewSheet = false
        activePreviewItems = []
        activePreviewReport = nil
        activePreviewContext = nil
        lastExecutionReport = nil
        cleanupActiveSandboxDirectory()
        self.sandboxProcessInspector = nil
        self.workspaceMode = .liveUserHome
        self.selectedExternalVolumeID = nil
        self.snapshot = nil
        self.scannedSections = []
        self.selectedItemIDs = []
        self.selectedAppID = nil
        self.refreshMountedExternalVolumes()
        self.statusBanner = "Switched to Live Home mode and cleaned up temporary Demo Sandbox files."
        Task { await refreshAuditLog() }
    }

    // MARK: - Finder Helpers

    public func revealInFinder(path: String) {
        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
    }

    public func copyToPasteboard(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }

    public func openFullDiskAccessSettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles") {
            NSWorkspace.shared.open(url)
        }
    }
}
