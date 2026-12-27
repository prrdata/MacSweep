import Darwin
import Foundation
import IOKit.ps

/// Strictly local, zero-network macOS hardware, battery & APFS volume storage snapshot.
public struct SystemHealthSnapshot: Sendable, Equatable {
    public let totalDiskBytes: UInt64
    public let availableDiskBytes: UInt64
    public let importantAvailableDiskBytes: UInt64
    public let physicalMemoryBytes: UInt64
    public let activeMemoryBytes: UInt64
    public let processorCount: Int
    public let osVersionString: String
    public let batteryPercent: Int?
    public let isCharging: Bool
    public let thermalStateLabel: String

    public var usedDiskBytes: UInt64 {
        totalDiskBytes >= availableDiskBytes ? (totalDiskBytes - availableDiskBytes) : 0
    }

    public var purgeableEstimateBytes: UInt64 {
        importantAvailableDiskBytes > availableDiskBytes ? (importantAvailableDiskBytes - availableDiskBytes) : 0
    }

    public var diskUsedFraction: Double {
        guard totalDiskBytes > 0 else { return 0 }
        return min(1.0, max(0.0, Double(usedDiskBytes) / Double(totalDiskBytes)))
    }

    public var memoryUsedFraction: Double {
        guard physicalMemoryBytes > 0 else { return 0 }
        return min(1.0, max(0.0, Double(activeMemoryBytes) / Double(physicalMemoryBytes)))
    }

    public init(
        totalDiskBytes: UInt64,
        availableDiskBytes: UInt64,
        importantAvailableDiskBytes: UInt64,
        physicalMemoryBytes: UInt64,
        activeMemoryBytes: UInt64,
        processorCount: Int,
        osVersionString: String,
        batteryPercent: Int? = nil,
        isCharging: Bool = false,
        thermalStateLabel: String = "Nominal"
    ) {
        self.totalDiskBytes = totalDiskBytes
        self.availableDiskBytes = availableDiskBytes
        self.importantAvailableDiskBytes = importantAvailableDiskBytes
        self.physicalMemoryBytes = physicalMemoryBytes
        self.activeMemoryBytes = activeMemoryBytes
        self.processorCount = processorCount
        self.osVersionString = osVersionString
        self.batteryPercent = batteryPercent
        self.isCharging = isCharging
        self.thermalStateLabel = thermalStateLabel
    }
}

public enum SystemHealthInspector {
    public static func capture(volumeURL: URL = URL(fileURLWithPath: "/")) -> SystemHealthSnapshot {
        let keys: Set<URLResourceKey> = [
            .volumeTotalCapacityKey,
            .volumeAvailableCapacityKey,
            .volumeAvailableCapacityForImportantUsageKey,
        ]
        let values = try? volumeURL.resourceValues(forKeys: keys)
        let totalDisk = UInt64(max(0, values?.volumeTotalCapacity ?? 0))
        let availDisk = UInt64(max(0, values?.volumeAvailableCapacity ?? 0))
        let importantAvail = UInt64(max(0, values?.volumeAvailableCapacityForImportantUsage ?? Int64(availDisk)))

        let physicalMem = ProcessInfo.processInfo.physicalMemory
        let activeMem = readUsedMemoryBytes() ?? 0
        let cpuCount = ProcessInfo.processInfo.processorCount
        let osVersion = ProcessInfo.processInfo.operatingSystemVersionString
        let battery = readBatteryStatus()

        let thermal: String = switch ProcessInfo.processInfo.thermalState {
        case .nominal: "Nominal"
        case .fair: "Fair"
        case .serious: "Warm"
        case .critical: "Throttled"
        @unknown default: "Nominal"
        }

        return SystemHealthSnapshot(
            totalDiskBytes: totalDisk,
            availableDiskBytes: availDisk,
            importantAvailableDiskBytes: importantAvail,
            physicalMemoryBytes: physicalMem,
            activeMemoryBytes: activeMem,
            processorCount: cpuCount,
            osVersionString: osVersion,
            batteryPercent: battery.percent,
            isCharging: battery.isCharging,
            thermalStateLabel: thermal
        )
    }

    private static func readUsedMemoryBytes() -> UInt64? {
        var pageSize: vm_size_t = 0
        let hostPort = mach_host_self()
        defer { mach_port_deallocate(mach_task_self_, hostPort) }
        guard host_page_size(hostPort, &pageSize) == KERN_SUCCESS else { return nil }

        var stats = vm_statistics64_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<vm_statistics64_data_t>.stride / MemoryLayout<integer_t>.stride)
        let rc = withUnsafeMutablePointer(to: &stats) { ptr in
            ptr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { intPtr in
                host_statistics64(hostPort, HOST_VM_INFO64, intPtr, &count)
            }
        }
        guard rc == KERN_SUCCESS else { return nil }
        let usedPages = UInt64(stats.active_count) + UInt64(stats.wire_count) + UInt64(stats.compressor_page_count)
        return usedPages * UInt64(pageSize)
    }

    private static func readBatteryStatus() -> (percent: Int?, isCharging: Bool) {
        guard let blob = IOPSCopyPowerSourcesInfo()?.takeRetainedValue(),
              let list = IOPSCopyPowerSourcesList(blob)?.takeRetainedValue() as? [CFTypeRef]
        else {
            return (nil, false)
        }

        for ps in list {
            guard let desc = IOPSGetPowerSourceDescription(blob, ps)?.takeUnretainedValue() as? [String: Any] else {
                continue
            }
            if let current = desc[kIOPSCurrentCapacityKey as String] as? Int,
               let maxCap = desc[kIOPSMaxCapacityKey as String] as? Int,
               maxCap > 0
            {
                let pct = Int(round((Double(current) / Double(maxCap)) * 100.0))
                let charging = (desc[kIOPSIsChargingKey as String] as? Bool) ?? false
                return (pct, charging)
            }
        }
        return (nil, false)
    }
}
