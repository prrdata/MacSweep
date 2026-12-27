import Darwin
import Foundation

/// Summary of an explicit user-selected password CSV import operation.
public struct CSVImportReport: Sendable, Equatable {
    public let detectedFormat: ImportSourceFormat
    public let items: [VaultItem]
    public let skippedRowCount: Int
    public let warnings: [String]

    public init(
        detectedFormat: ImportSourceFormat,
        items: [VaultItem],
        skippedRowCount: Int,
        warnings: [String]
    ) {
        self.detectedFormat = detectedFormat
        self.items = items
        self.skippedRowCount = skippedRowCount
        self.warnings = warnings
    }
}

/// Strictly explicit, user-selected CSV importer supporting Chrome/Brave/Edge,
/// Apple Passwords, 1Password, and Bitwarden CSV exports.
///
/// Security invariant: This importer ONLY reads explicit CSV data or user-chosen CSV file URLs.
/// It NEVER accesses browser SQLite databases (such as Chrome's `Login Data`) or system Keychains.
public enum PasswordCSVImporter {
    private static let maxImportFileBytes = 20 * 1024 * 1024 // 20 MB hard cap
    private static let maxRowCount = 50_000
    private static let maxColumnsPerRow = 64
    private static let maxFieldBytes = 64 * 1024 // 64 KB per field
    private static let maxWarnings = 500
    private static let sqliteMagicHeader = Data("SQLite format 3\0".utf8)

    /// Imports credentials from an explicit user-selected CSV file URL using safe non-mmap
    /// POSIX file I/O (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, `S_IFREG`, bounded read)
    /// and zeroizes the raw plaintext CSV byte buffer via `memset_s` immediately after parsing.
    public static func importFile(
        at url: URL,
        format: ImportSourceFormat = .autoDetect
    ) throws -> CSVImportReport {
        guard url.isFileURL else {
            throw VaultError.invalidImportFormat(detail: "Import URL must be a local file path")
        }

        let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else {
            let err = errno
            if err == ELOOP {
                throw VaultError.invalidImportFormat(detail: "Symbolic links are not permitted for CSV import")
            }
            if err == EISDIR {
                throw VaultError.invalidImportFormat(detail: "Selected path is not a regular CSV file")
            }
            throw VaultError.storageIOFailure(
                detail: "Unable to open selected CSV file: \(String(cString: Darwin.strerror(err)))"
            )
        }
        defer { _ = Darwin.close(fd) }

        var st = stat()
        guard Darwin.fstat(fd, &st) == 0 else {
            throw VaultError.storageIOFailure(
                detail: "Unable to inspect selected CSV file: \(String(cString: Darwin.strerror(errno)))"
            )
        }
        guard (st.st_mode & S_IFMT) == S_IFREG else {
            throw VaultError.invalidImportFormat(detail: "Selected path is not a regular CSV file")
        }
        guard st.st_size >= 0 && st.st_size <= Int64(maxImportFileBytes) else {
            throw VaultError.invalidImportFormat(
                detail: "CSV file exceeds maximum supported size (\(maxImportFileBytes / (1024 * 1024)) MB)"
            )
        }

        var rawData = Data()
        rawData.reserveCapacity(Int(st.st_size))
        defer { zeroize(&rawData) }

        var chunk = [UInt8](repeating: 0, count: 65_536)
        defer {
            chunk.withUnsafeMutableBytes { buf in
                if let base = buf.baseAddress, buf.count > 0 {
                    _ = Darwin.memset_s(base, buf.count, 0, buf.count)
                }
            }
        }

        while true {
            let bytesRead = chunk.withUnsafeMutableBytes { buf -> Int in
                guard let base = buf.baseAddress else { return -1 }
                return Darwin.read(fd, base, buf.count)
            }
            if bytesRead < 0 {
                if errno == EINTR { continue }
                throw VaultError.storageIOFailure(
                    detail: "Unable to read selected CSV file: \(String(cString: Darwin.strerror(errno)))"
                )
            }
            if bytesRead == 0 {
                break
            }
            if rawData.count + bytesRead > maxImportFileBytes {
                throw VaultError.invalidImportFormat(
                    detail: "CSV file exceeds maximum supported size (\(maxImportFileBytes / (1024 * 1024)) MB)"
                )
            }
            rawData.append(contentsOf: chunk[0..<bytesRead])
        }

        return try parse(csvData: rawData, format: format)
    }

    /// Parses raw CSV bytes into normalized, deduplicated `VaultItem` entries.
    public static func parse(
        csvData: Data,
        format: ImportSourceFormat = .autoDetect
    ) throws -> CSVImportReport {
        guard !csvData.isEmpty else {
            throw VaultError.invalidImportFormat(detail: "CSV data is empty")
        }
        guard csvData.count <= maxImportFileBytes else {
            throw VaultError.invalidImportFormat(
                detail: "CSV file exceeds maximum supported size (\(maxImportFileBytes / (1024 * 1024)) MB)"
            )
        }

        if csvData.starts(with: sqliteMagicHeader) {
            throw VaultError.invalidImportFormat(
                detail: "SQLite database files are not supported; export a CSV file explicitly from your browser or password manager"
            )
        }

        let decodedText = try decodeCSVText(from: csvData)
        let cleanedText = stripUTF8BOM(decodedText)

        guard !cleanedText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw VaultError.invalidImportFormat(detail: "CSV file contains no data")
        }

        let rows = try parseRFC4180Rows(cleanedText)
        guard let rawHeaderRow = rows.first, !rawHeaderRow.isEmpty else {
            throw VaultError.invalidImportFormat(detail: "CSV header row is missing")
        }

        let expectedColumnCount = rawHeaderRow.count
        let trimmedHeaders = rawHeaderRow.map {
            sanitizeMetadataField(stripUTF8BOM($0), allowNewlines: false)
                .trimmingCharacters(in: .whitespacesAndNewlines)
        }
        let normalizedHeaders = trimmedHeaders.map { $0.lowercased() }

        let detectedFormat = try resolveFormat(
            requested: format,
            rawHeaders: trimmedHeaders,
            normalizedHeaders: normalizedHeaders
        )

        let columnMap = try resolveColumnIndices(
            format: detectedFormat,
            normalizedHeaders: normalizedHeaders
        )

        var warnings: [String] = []
        var omittedWarningCount = 0
        func appendWarning(_ message: String) {
            if warnings.count < maxWarnings {
                warnings.append(message)
            } else {
                omittedWarningCount += 1
            }
        }

        var skippedRowCount = 0
        var items: [VaultItem] = []
        var dedupIndexByKey: [DeduplicationKey: Int] = [:]

        let importTimestamp = Date()

        for rowOffset in 1..<rows.count {
            let row = rows[rowOffset]
            let humanRowNumber = rowOffset + 1

            // Ignore completely blank trailing or separator lines.
            if row.allSatisfy({ $0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }) {
                continue
            }

            if row.count != expectedColumnCount {
                appendWarning(
                    "Row \(humanRowNumber): Column count mismatch (expected \(expectedColumnCount), found \(row.count))"
                )
            }

            // Bitwarden exports include cards, notes, and identities alongside logins.
            if detectedFormat == .bitwarden, let typeIndex = columnMap.typeIndex {
                let rawType = sanitizeMetadataField(value(at: typeIndex, in: row), allowNewlines: false)
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                    .lowercased()
                if !rawType.isEmpty && rawType != "login" {
                    skippedRowCount += 1
                    appendWarning("Row \(humanRowNumber): Skipped non-login Bitwarden item (type: \(rawType))")
                    continue
                }
            }

            // Preserve password bytes verbatim (never trim leading/trailing spaces or strip characters).
            let password = value(at: columnMap.passwordIndex, in: row)
            if password.isEmpty {
                skippedRowCount += 1
                appendWarning("Row \(humanRowNumber): Skipped row with empty password")
                continue
            }

            let rawURL = sanitizeMetadataField(
                columnMap.urlIndex.map { value(at: $0, in: row) } ?? "",
                allowNewlines: true
            )
            let cleanedURL = sanitizeMetadataField(extractPrimaryURL(from: rawURL), allowNewlines: false)
            let extraURLNotes = extractExtraURLsNote(from: rawURL, primary: cleanedURL)
                .map { sanitizeMetadataField($0, allowNewlines: false) }

            let username = sanitizeMetadataField(
                columnMap.usernameIndex.map { value(at: $0, in: row) } ?? "",
                allowNewlines: false
            ).trimmingCharacters(in: .whitespacesAndNewlines)

            var notes = sanitizeMetadataField(
                columnMap.notesIndex.map { value(at: $0, in: row) } ?? "",
                allowNewlines: true
            )
            if let extraURLNotes {
                notes = mergeNotes(existing: notes, incoming: extraURLNotes)
            }

            let rawOTP = sanitizeMetadataField(
                columnMap.otpIndex.map { value(at: $0, in: row) } ?? "",
                allowNewlines: false
            ).trimmingCharacters(in: .whitespacesAndNewlines)
            let otpAuthURI: String? = rawOTP.isEmpty ? nil : rawOTP

            let rawTitle = sanitizeMetadataField(
                columnMap.titleIndex.map { value(at: $0, in: row) } ?? "",
                allowNewlines: false
            ).trimmingCharacters(in: .whitespacesAndNewlines)

            let tempItem = VaultItem(
                title: rawTitle,
                urlString: cleanedURL,
                username: username,
                password: password,
                notes: notes,
                otpAuthURI: otpAuthURI,
                sourceLabel: detectedFormat.rawValue,
                createdAt: importTimestamp,
                updatedAt: importTimestamp,
                passwordLastChangedAt: importTimestamp
            )

            let finalTitle: String
            if !rawTitle.isEmpty {
                finalTitle = rawTitle
            } else if let domain = tempItem.normalizedDomain {
                finalTitle = domain
            } else {
                finalTitle = "Imported Credential"
            }

            let item = VaultItem(
                id: tempItem.id,
                title: finalTitle,
                urlString: cleanedURL,
                username: username,
                password: password,
                notes: notes,
                otpAuthURI: otpAuthURI,
                sourceLabel: detectedFormat.rawValue,
                createdAt: importTimestamp,
                updatedAt: importTimestamp,
                passwordLastChangedAt: importTimestamp
            )

            let domainKey = item.normalizedDomain
                ?? (cleanedURL.isEmpty ? "title:\(finalTitle.lowercased())" : "url:\(cleanedURL.lowercased())")
            let dedupKey = DeduplicationKey(
                normalizedDomain: domainKey,
                username: username,
                password: password
            )

            if let existingIndex = dedupIndexByKey[dedupKey] {
                var existing = items[existingIndex]

                // Preserve OTP URI if the duplicate carries one and the original did not.
                if (existing.otpAuthURI?.isEmpty ?? true), let incomingOTP = item.otpAuthURI {
                    existing.otpAuthURI = incomingOTP
                }

                // Preserve notes from both rows without duplicating identical text.
                existing.notes = mergeNotes(existing: existing.notes, incoming: item.notes)

                // Upgrade generic title if duplicate provides a concrete one.
                if existing.title == "Imported Credential" && item.title != "Imported Credential" {
                    existing.title = item.title
                }

                items[existingIndex] = existing
                skippedRowCount += 1
                let safeLabel = item.normalizedDomain ?? item.title
                appendWarning("Row \(humanRowNumber): Deduplicated duplicate credential for \(safeLabel)")
            } else {
                dedupIndexByKey[dedupKey] = items.count
                items.append(item)
            }
        }

        if omittedWarningCount > 0 {
            let notice = "Additional warnings truncated (\(omittedWarningCount + 1) omitted; limit \(maxWarnings))"
            if warnings.count >= maxWarnings {
                warnings[maxWarnings - 1] = notice
            } else {
                warnings.append("Additional warnings truncated (\(omittedWarningCount) omitted; limit \(maxWarnings))")
            }
        }

        return CSVImportReport(
            detectedFormat: detectedFormat,
            items: items,
            skippedRowCount: skippedRowCount,
            warnings: warnings
        )
    }

    // MARK: - Column & Format Detection

    private struct ColumnMap {
        let titleIndex: Int?
        let urlIndex: Int?
        let usernameIndex: Int?
        let passwordIndex: Int
        let notesIndex: Int?
        let otpIndex: Int?
        let typeIndex: Int?
    }

    private struct DeduplicationKey: Hashable {
        let normalizedDomain: String
        let username: String
        let password: String
    }

    private static func resolveFormat(
        requested: ImportSourceFormat,
        rawHeaders: [String],
        normalizedHeaders: [String]
    ) throws -> ImportSourceFormat {
        if requested != .autoDetect {
            return requested
        }

        let headerSet = Set(normalizedHeaders)

        // 1. Bitwarden: distinct `login_*` columns
        if headerSet.contains("login_password") || (headerSet.contains("type") && headerSet.contains("login_uri")) {
            return .bitwarden
        }

        // 2. 1Password: `Website`, mixed-case `Url`, or 1Password-specific metadata columns
        let hasPasswordCol = headerSet.contains("password")
        if hasPasswordCol && (
            headerSet.contains("website")
            || rawHeaders.contains("Url")
            || headerSet.contains("one-time password")
            || headerSet.contains("archived")
            || headerSet.contains("tags")
        ) {
            return .onePassword
        }

        // 3. Apple Passwords: `Title,URL,Username,Password,Notes,OTPAuth`
        if hasPasswordCol && headerSet.contains("title") && (headerSet.contains("url") || headerSet.contains("otpauth")) {
            return .applePasswords
        }

        // 4. Chrome / Brave / Edge: `name,url,username,password[,note]`
        if hasPasswordCol && headerSet.contains("name") && headerSet.contains("url") {
            return .chrome
        }

        // 5. Fallback heuristic for minimal custom CSVs that still contain a password column
        if hasPasswordCol {
            if headerSet.contains("title") {
                return .applePasswords
            }
            return .chrome
        }

        throw VaultError.invalidImportFormat(
            detail: "Unrecognized CSV headers and missing required password column"
        )
    }

    private static func resolveColumnIndices(
        format: ImportSourceFormat,
        normalizedHeaders: [String]
    ) throws -> ColumnMap {
        func firstIndex(matching candidates: [String]) -> Int? {
            for candidate in candidates {
                if let idx = normalizedHeaders.firstIndex(of: candidate) {
                    return idx
                }
            }
            return nil
        }

        switch format {
        case .bitwarden:
            guard let passwordIndex = firstIndex(matching: ["login_password"]) else {
                throw VaultError.invalidImportFormat(
                    detail: "Bitwarden CSV is missing required 'login_password' column"
                )
            }
            return ColumnMap(
                titleIndex: firstIndex(matching: ["name", "title"]),
                urlIndex: firstIndex(matching: ["login_uri", "url", "uri"]),
                usernameIndex: firstIndex(matching: ["login_username", "username"]),
                passwordIndex: passwordIndex,
                notesIndex: firstIndex(matching: ["notes", "note"]),
                otpIndex: firstIndex(matching: ["login_totp", "otpauth", "totp"]),
                typeIndex: firstIndex(matching: ["type"])
            )

        case .onePassword:
            guard let passwordIndex = firstIndex(matching: ["password"]) else {
                throw VaultError.invalidImportFormat(
                    detail: "1Password CSV is missing required 'Password' column"
                )
            }
            return ColumnMap(
                titleIndex: firstIndex(matching: ["title", "name"]),
                urlIndex: firstIndex(matching: ["website", "url", "uri"]),
                usernameIndex: firstIndex(matching: ["username", "login", "email"]),
                passwordIndex: passwordIndex,
                notesIndex: firstIndex(matching: ["notes", "note"]),
                otpIndex: firstIndex(matching: ["otpauth", "one-time password", "totp", "otp"]),
                typeIndex: nil
            )

        case .applePasswords:
            guard let passwordIndex = firstIndex(matching: ["password"]) else {
                throw VaultError.invalidImportFormat(
                    detail: "Apple Passwords CSV is missing required 'Password' column"
                )
            }
            return ColumnMap(
                titleIndex: firstIndex(matching: ["title", "name"]),
                urlIndex: firstIndex(matching: ["url", "website", "uri"]),
                usernameIndex: firstIndex(matching: ["username", "user"]),
                passwordIndex: passwordIndex,
                notesIndex: firstIndex(matching: ["notes", "note"]),
                otpIndex: firstIndex(matching: ["otpauth", "totp", "otp"]),
                typeIndex: nil
            )

        case .chrome, .autoDetect:
            guard let passwordIndex = firstIndex(matching: ["password", "login_password"]) else {
                throw VaultError.invalidImportFormat(
                    detail: "CSV is missing required 'password' column"
                )
            }
            return ColumnMap(
                titleIndex: firstIndex(matching: ["name", "title"]),
                urlIndex: firstIndex(matching: ["url", "website", "login_uri", "uri"]),
                usernameIndex: firstIndex(matching: ["username", "login_username", "user"]),
                passwordIndex: passwordIndex,
                notesIndex: firstIndex(matching: ["note", "notes"]),
                otpIndex: firstIndex(matching: ["otpauth", "login_totp", "one-time password", "totp"]),
                typeIndex: firstIndex(matching: ["type"])
            )
        }
    }

    // MARK: - RFC-4180 CSV Parser

    private static func decodeCSVText(from data: Data) throws -> String {
        if let utf8 = String(data: data, encoding: .utf8) {
            return utf8
        }
        // Support UTF-16 exports produced by some spreadsheet tools if BOM is present.
        if data.count >= 2 {
            let b0 = data[data.startIndex]
            let b1 = data[data.index(after: data.startIndex)]
            if (b0 == 0xFF && b1 == 0xFE) || (b0 == 0xFE && b1 == 0xFF),
               let utf16 = String(data: data, encoding: .utf16) {
                return utf16
            }
        }
        throw VaultError.invalidImportFormat(detail: "CSV file is not valid UTF-8 text")
    }

    private static func stripUTF8BOM(_ string: String) -> String {
        if string.unicodeScalars.first == "\u{FEFF}" {
            return String(string.unicodeScalars.dropFirst())
        }
        return string
    }

    /// Strict streaming RFC-4180 parser iterating directly over `text.unicodeScalars` by index
    /// (zero giant scalar-array allocation), enforcing hard caps on rows (50,000), columns/row (64),
    /// and field byte length (64 KB), while supporting quoted fields, embedded commas, escaped quotes
    /// (`""`), and embedded newlines inside quotes.
    private static func parseRFC4180Rows(_ text: String) throws -> [[String]] {
        let scalars = text.unicodeScalars
        let end = scalars.endIndex
        var rows: [[String]] = []
        var currentRow: [String] = []
        var currentField = String.UnicodeScalarView()
        var currentFieldUTF8Bytes = 0

        func appendScalarToField(_ scalar: UnicodeScalar) throws {
            currentFieldUTF8Bytes += scalar.utf8.count
            guard currentFieldUTF8Bytes <= maxFieldBytes else {
                throw VaultError.invalidImportFormat(
                    detail: "CSV field exceeds maximum allowed size (\(maxFieldBytes / 1024) KB)"
                )
            }
            currentField.append(scalar)
        }

        func commitField() throws {
            guard currentRow.count < maxColumnsPerRow else {
                throw VaultError.invalidImportFormat(
                    detail: "CSV row exceeds maximum allowed column count (\(maxColumnsPerRow))"
                )
            }
            currentRow.append(String(currentField))
            currentField = String.UnicodeScalarView()
            currentFieldUTF8Bytes = 0
        }

        func commitRow() throws {
            guard rows.count < maxRowCount else {
                throw VaultError.invalidImportFormat(
                    detail: "CSV exceeds maximum allowed row count (\(maxRowCount))"
                )
            }
            rows.append(currentRow)
            currentRow = []
        }

        var index = scalars.startIndex
        var inQuotes = false
        var atFieldStart = true
        var justClosedQuote = false

        while index < end {
            let scalar = scalars[index]
            let nextIndex = scalars.index(after: index)

            if inQuotes {
                if scalar == "\"" {
                    if nextIndex < end && scalars[nextIndex] == "\"" {
                        // Escaped double quote inside quoted field.
                        try appendScalarToField("\"")
                        index = scalars.index(after: nextIndex)
                    } else {
                        // Closing quote.
                        inQuotes = false
                        justClosedQuote = true
                        index = nextIndex
                    }
                } else {
                    try appendScalarToField(scalar)
                    index = nextIndex
                }
            } else {
                if justClosedQuote {
                    if scalar == "," {
                        try commitField()
                        atFieldStart = true
                        justClosedQuote = false
                        index = nextIndex
                        continue
                    } else if scalar == "\r" {
                        try commitField()
                        try commitRow()
                        atFieldStart = true
                        justClosedQuote = false
                        if nextIndex < end && scalars[nextIndex] == "\n" {
                            index = scalars.index(after: nextIndex)
                        } else {
                            index = nextIndex
                        }
                        continue
                    } else if scalar == "\n" {
                        try commitField()
                        try commitRow()
                        atFieldStart = true
                        justClosedQuote = false
                        index = nextIndex
                        continue
                    } else if scalar == " " || scalar == "\t" {
                        // Tolerate stray horizontal whitespace between closing quote and delimiter.
                        index = nextIndex
                        continue
                    } else {
                        throw VaultError.invalidImportFormat(
                            detail: "Unexpected character after closing quote in CSV"
                        )
                    }
                }

                if atFieldStart && scalar == "\"" {
                    inQuotes = true
                    atFieldStart = false
                    index = nextIndex
                } else if scalar == "," {
                    try commitField()
                    atFieldStart = true
                    index = nextIndex
                } else if scalar == "\r" {
                    try commitField()
                    try commitRow()
                    atFieldStart = true
                    if nextIndex < end && scalars[nextIndex] == "\n" {
                        index = scalars.index(after: nextIndex)
                    } else {
                        index = nextIndex
                    }
                } else if scalar == "\n" {
                    try commitField()
                    try commitRow()
                    atFieldStart = true
                    index = nextIndex
                } else {
                    try appendScalarToField(scalar)
                    atFieldStart = false
                    index = nextIndex
                }
            }
        }

        if inQuotes {
            throw VaultError.invalidImportFormat(detail: "Unterminated quoted field in CSV")
        }

        if !currentField.isEmpty || !currentRow.isEmpty || !atFieldStart {
            try commitField()
            try commitRow()
        }

        return rows
    }

    // MARK: - Field Helpers & Sanitization

    /// Strips NUL, C0/C1 control characters, DEL, and Unicode BiDi override/isolate control scalars
    /// from display/metadata fields while leaving passwords untouched elsewhere.
    private static func sanitizeMetadataField(_ value: String, allowNewlines: Bool) -> String {
        guard !value.isEmpty else { return value }
        var cleaned = String.UnicodeScalarView()
        cleaned.reserveCapacity(value.unicodeScalars.count)
        for scalar in value.unicodeScalars {
            let v = scalar.value
            if v == 0x00 || v == 0x7F || (v >= 0x80 && v <= 0x9F) {
                continue
            }
            if v < 0x20 {
                if allowNewlines && (v == 0x0A || v == 0x0D || v == 0x09) {
                    cleaned.append(scalar)
                }
                continue
            }
            // Strip Unicode BiDi control characters (ALM, LRM, RLM, LRE..RLO, LRI..PDI).
            if v == 0x061C
                || v == 0x200E
                || v == 0x200F
                || (v >= 0x202A && v <= 0x202E)
                || (v >= 0x2066 && v <= 0x2069)
            {
                continue
            }
            cleaned.append(scalar)
        }
        return String(cleaned)
    }

    private static func zeroize(_ data: inout Data) {
        guard !data.isEmpty else { return }
        data.withUnsafeMutableBytes { buf in
            if let base = buf.baseAddress, buf.count > 0 {
                _ = Darwin.memset_s(base, buf.count, 0, buf.count)
            }
        }
    }

    private static func value(at index: Int, in row: [String]) -> String {
        guard index >= 0 && index < row.count else { return "" }
        return row[index]
    }

    private static func extractPrimaryURL(from rawURL: String) -> String {
        let lines = rawURL
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        return lines.first ?? ""
    }

    private static func extractExtraURLsNote(from rawURL: String, primary: String) -> String? {
        let lines = rawURL
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty && $0 != primary }
        guard !lines.isEmpty else { return nil }
        return "Additional URLs: " + lines.joined(separator: ", ")
    }

    private static func mergeNotes(existing: String, incoming: String) -> String {
        let trimmedExisting = existing.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedIncoming = incoming.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmedIncoming.isEmpty { return existing }
        if trimmedExisting.isEmpty { return incoming }
        if existing.contains(trimmedIncoming) { return existing }
        return existing + "\n" + incoming
    }
}
