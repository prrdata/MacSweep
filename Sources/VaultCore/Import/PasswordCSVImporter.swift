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
    private static let maxImportFileBytes = 50 * 1024 * 1024 // 50 MB safety cap
    private static let sqliteMagicHeader = Data("SQLite format 3\0".utf8)

    /// Imports credentials from an explicit user-selected CSV file URL.
    public static func importFile(
        at url: URL,
        format: ImportSourceFormat = .autoDetect
    ) throws -> CSVImportReport {
        guard url.isFileURL else {
            throw VaultError.invalidImportFormat(detail: "Import URL must be a local file path")
        }

        let resourceValues: URLResourceValues
        do {
            resourceValues = try url.resourceValues(forKeys: [.isRegularFileKey, .isDirectoryKey, .fileSizeKey])
        } catch {
            throw VaultError.storageIOFailure(detail: "Unable to inspect selected CSV file: \(error.localizedDescription)")
        }

        if resourceValues.isDirectory == true || resourceValues.isRegularFile == false {
            throw VaultError.invalidImportFormat(detail: "Selected path is not a regular CSV file")
        }

        if let fileSize = resourceValues.fileSize, fileSize > maxImportFileBytes {
            throw VaultError.invalidImportFormat(
                detail: "CSV file exceeds maximum supported size (\(maxImportFileBytes / (1024 * 1024)) MB)"
            )
        }

        let data: Data
        do {
            data = try Data(contentsOf: url, options: [.mappedIfSafe])
        } catch {
            throw VaultError.storageIOFailure(detail: "Unable to read selected CSV file: \(error.localizedDescription)")
        }

        return try parse(csvData: data, format: format)
    }

    /// Parses raw CSV bytes into normalized, deduplicated `VaultItem` entries.
    public static func parse(
        csvData: Data,
        format: ImportSourceFormat = .autoDetect
    ) throws -> CSVImportReport {
        guard !csvData.isEmpty else {
            throw VaultError.invalidImportFormat(detail: "CSV data is empty")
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

        let trimmedHeaders = rawHeaderRow.map {
            stripUTF8BOM($0).trimmingCharacters(in: .whitespacesAndNewlines)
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

            // Bitwarden exports include cards, notes, and identities alongside logins.
            if detectedFormat == .bitwarden, let typeIndex = columnMap.typeIndex {
                let rawType = value(at: typeIndex, in: row)
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                    .lowercased()
                if !rawType.isEmpty && rawType != "login" {
                    skippedRowCount += 1
                    warnings.append("Row \(humanRowNumber): Skipped non-login Bitwarden item (type: \(rawType))")
                    continue
                }
            }

            // Preserve password bytes verbatim (never trim leading/trailing spaces).
            let password = value(at: columnMap.passwordIndex, in: row)
            if password.isEmpty {
                skippedRowCount += 1
                warnings.append("Row \(humanRowNumber): Skipped row with empty password")
                continue
            }

            let rawURL = columnMap.urlIndex.map { value(at: $0, in: row) } ?? ""
            let cleanedURL = extractPrimaryURL(from: rawURL)
            let extraURLNotes = extractExtraURLsNote(from: rawURL, primary: cleanedURL)

            let username = (columnMap.usernameIndex.map { value(at: $0, in: row) } ?? "")
                .trimmingCharacters(in: .whitespacesAndNewlines)

            var notes = columnMap.notesIndex.map { value(at: $0, in: row) } ?? ""
            if let extraURLNotes {
                notes = mergeNotes(existing: notes, incoming: extraURLNotes)
            }

            let rawOTP = (columnMap.otpIndex.map { value(at: $0, in: row) } ?? "")
                .trimmingCharacters(in: .whitespacesAndNewlines)
            let otpAuthURI: String? = rawOTP.isEmpty ? nil : rawOTP

            let rawTitle = (columnMap.titleIndex.map { value(at: $0, in: row) } ?? "")
                .trimmingCharacters(in: .whitespacesAndNewlines)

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
                warnings.append("Row \(humanRowNumber): Deduplicated duplicate credential for \(safeLabel)")
            } else {
                dedupIndexByKey[dedupKey] = items.count
                items.append(item)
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

    /// Strict RFC-4180 parser operating on Unicode scalars so CRLF pairs are handled
    /// unambiguously, supporting quoted fields, embedded commas, escaped quotes (`""`),
    /// and embedded newlines inside quotes.
    private static func parseRFC4180Rows(_ text: String) throws -> [[String]] {
        let scalars = Array(text.unicodeScalars)
        var rows: [[String]] = []
        var currentRow: [String] = []
        var currentField = String.UnicodeScalarView()

        var index = 0
        var inQuotes = false
        var atFieldStart = true
        var justClosedQuote = false

        while index < scalars.count {
            let scalar = scalars[index]

            if inQuotes {
                if scalar == "\"" {
                    if index + 1 < scalars.count && scalars[index + 1] == "\"" {
                        // Escaped double quote inside quoted field.
                        currentField.append("\"")
                        index += 2
                    } else {
                        // Closing quote.
                        inQuotes = false
                        justClosedQuote = true
                        index += 1
                    }
                } else {
                    currentField.append(scalar)
                    index += 1
                }
            } else {
                if justClosedQuote {
                    if scalar == "," {
                        currentRow.append(String(currentField))
                        currentField = String.UnicodeScalarView()
                        atFieldStart = true
                        justClosedQuote = false
                        index += 1
                        continue
                    } else if scalar == "\r" {
                        currentRow.append(String(currentField))
                        rows.append(currentRow)
                        currentRow = []
                        currentField = String.UnicodeScalarView()
                        atFieldStart = true
                        justClosedQuote = false
                        if index + 1 < scalars.count && scalars[index + 1] == "\n" {
                            index += 2
                        } else {
                            index += 1
                        }
                        continue
                    } else if scalar == "\n" {
                        currentRow.append(String(currentField))
                        rows.append(currentRow)
                        currentRow = []
                        currentField = String.UnicodeScalarView()
                        atFieldStart = true
                        justClosedQuote = false
                        index += 1
                        continue
                    } else if scalar == " " || scalar == "\t" {
                        // Tolerate stray horizontal whitespace between closing quote and delimiter.
                        index += 1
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
                    index += 1
                } else if scalar == "," {
                    currentRow.append(String(currentField))
                    currentField = String.UnicodeScalarView()
                    atFieldStart = true
                    index += 1
                } else if scalar == "\r" {
                    currentRow.append(String(currentField))
                    rows.append(currentRow)
                    currentRow = []
                    currentField = String.UnicodeScalarView()
                    atFieldStart = true
                    if index + 1 < scalars.count && scalars[index + 1] == "\n" {
                        index += 2
                    } else {
                        index += 1
                    }
                } else if scalar == "\n" {
                    currentRow.append(String(currentField))
                    rows.append(currentRow)
                    currentRow = []
                    currentField = String.UnicodeScalarView()
                    atFieldStart = true
                    index += 1
                } else {
                    currentField.append(scalar)
                    atFieldStart = false
                    index += 1
                }
            }
        }

        if inQuotes {
            throw VaultError.invalidImportFormat(detail: "Unterminated quoted field in CSV")
        }

        if !currentField.isEmpty || !currentRow.isEmpty || !atFieldStart {
            currentRow.append(String(currentField))
            rows.append(currentRow)
        }

        return rows
    }

    // MARK: - Field Helpers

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
