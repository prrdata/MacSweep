import Foundation

/// 100% offline password strength, pattern, and entropy analyzer.
///
/// Security invariant: Operates strictly locally in memory and never logs plaintext passwords
/// in warnings, descriptions, or diagnostics.
public enum PasswordStrengthAnalyzer {
    /// Assumed offline fast-hash GPU cracking rate (10 billion guesses per second).
    private static let offlineGuessesPerSecond: Double = 10_000_000_000.0
    /// Maximum prefix length scanned by expensive pattern detectors to prevent CPU amplification on huge passwords.
    private static let maxPatternScanLength = 256

    /// Curated offline dictionary of 200+ widely breached passwords (normalized lowercase).
    private static let commonBreachedPasswords: Set<String> = [
        "123456", "123456789", "12345678", "12345", "1234567", "1234567890", "1234",
        "123123", "123321", "111111", "000000", "222222", "333333", "444444", "555555",
        "666666", "777777", "888888", "999999", "654321", "987654321", "54321",
        "11111111", "00000000", "12341234", "121212", "112233", "102030", "0987654321",
        "159753", "789456", "789456123", "147258", "147258369", "2580", "123654",
        "password", "password1", "password12", "password123", "password1234", "password!",
        "passw0rd", "p@ssw0rd", "p@ssword", "pass123", "pass1234", "passwd", "pass",
        "qwerty", "qwerty123", "qwerty1", "qwertyuiop", "qwert", "qwert123", "qwe123",
        "1q2w3e", "1q2w3e4r", "1q2w3e4r5t", "1qaz2wsx", "qazwsx", "zaq12wsx",
        "asdfgh", "asdfghjkl", "asdf1234", "asdf", "zxcvbn", "zxcvbnm", "zxcv1234",
        "abc123", "abcd1234", "abcdef", "abcdefg", "abcdefgh", "a1b2c3", "a1b2c3d4",
        "admin", "admin123", "admin1", "admin1234", "administrator", "root", "toor",
        "superuser", "sysadmin", "guest", "user", "test", "test123", "testing", "demo",
        "default", "changeme", "changeit", "temp123", "temporary", "secret", "secret123",
        "letmein", "letmein1", "letmein123", "welcome", "welcome1", "welcome123",
        "iloveyou", "iloveyou1", "loveyou", "lovely", "lover", "princess", "angel",
        "sunshine", "rainbow", "butterfly", "flower", "flowers", "flower123",
        "monkey", "monkey123", "dragon", "dragon123", "baseball", "football", "soccer",
        "basketball", "hockey", "tennis", "golf", "batman", "superman", "spiderman",
        "starwars", "pokemon", "minecraft", "naruto", "matrix", "shadow", "master",
        "trustno1", "freedom", "whatever", "mustang", "michael", "charlie", "thomas",
        "robert", "jennifer", "jessica", "ashley", "daniel", "matthew", "andrew",
        "joshua", "jordan", "amanda", "nicole", "michelle", "melissa", "anthony",
        "david", "james", "john", "alex", "chris", "sarah", "hannah", "emily",
        "killer", "hunter", "buster", "ranger", "scooter", "ginger", "pepper",
        "cookie", "chocolate", "coffee", "banana", "apple", "orange", "cherry",
        "summer", "winter", "spring", "autumn", "january", "february", "december",
        "monday", "friday", "sunday", "hello", "hello123", "heythere", "goodbye",
        "access", "login", "signin", "security", "secure", "private", "personal",
        "account", "backup", "system", "server", "network", "wireless", "internet",
        "computer", "macbook", "iphone", "apple123", "google", "amazon", "facebook",
        "twitter", "instagram", "netflix", "spotify", "paypal", "github", "oracle",
        "cisco", "ubuntu", "linux", "windows", "office", "company", "business",
        "money", "dollar", "bitcoin", "crypto", "bank", "credit", "finance",
        "america", "london", "paris", "newyork", "california", "texas", "chicago",
        "qwerty12", "123qwe", "123abc", "abc12345", "aaa111", "0000", "1111",
        "2020", "2021", "2022", "2023", "2024", "2025", "2026",
        "passw0rd1", "p@ssw0rd1", "p@55w0rd", "pa$$word", "pa$$w0rd", "admin@123",
        "welcome@123", "password@123", "qwerty@123", "iloveyou123", "football1",
        "baseball1", "dragon1", "monkey1", "sunshine1", "shadow1", "master1",
        "soccer1", "hockey1", "batman1", "superman1", "starwars1", "letmein!"
    ]

    /// Number of curated offline breached passwords embedded in the analyzer.
    public static var embeddedBreachedListCount: Int {
        commonBreachedPasswords.count
    }

    private static let keyboardRows: [String] = [
        "`1234567890-=",
        "~!@#$%^&*()_+",
        "qwertyuiop[]\\",
        "asdfghjkl;'",
        "zxcvbnm,./",
        "1qaz",
        "2wsx",
        "3edc",
        "4rfv",
        "5tgb",
        "6yhn",
        "7ujm",
        "8ik,",
        "9ol.",
        "0p;/",
        "qazwsxedc",
        "rfvtgbyhn",
        "ujmik,ol."
    ]

    /// Precomputed forward and reverse keyboard walk tracks to avoid repeated allocations per analysis.
    private static let keyboardTracks: [[Character]] = keyboardRows.flatMap { row in
        let forward = Array(row)
        let reverse = Array(row.reversed())
        return [forward, reverse]
    }

    /// Evaluates password strength, entropy, pattern weaknesses, and estimated GPU crack time strictly offline.
    public static func analyze(_ password: String) -> PasswordStrengthReport {
        if password.isEmpty {
            return PasswordStrengthReport(
                entropyBits: 0.0,
                level: .critical,
                estimatedCrackTime: "Instant",
                warnings: ["Password is empty."],
                isCommonBreachedWord: false
            )
        }

        let length = password.count
        let isBreached = isCommonlyBreached(password)
        let poolSize = effectiveCharacterPoolSize(for: password)
        let bitsPerChar = log2(Double(max(poolSize, 2)))
        let rawCombinatorialBits = Double(length) * bitsPerChar

        let shannonBits = computeShannonTotalBits(for: password)
        let uniqueCharCount = Set(password).count

        let repeatedExcess = repeatedCharacterExcessCount(in: password)
        let repeatedPeriod = detectRepeatingPatternPeriod(in: password)
        let hasRepeats = repeatedExcess > 0 || repeatedPeriod != nil

        let keyboardWalkChars = maxKeyboardWalkLength(in: password)
        let hasKeyboardWalk = keyboardWalkChars >= 4

        let sequentialRunChars = maxSequentialRunLength(in: password)
        let hasSequentialRun = sequentialRunChars >= 4

        let yearOrDateChars = detectedYearOrDateLength(in: password)
        let hasYearOrDate = yearOrDateChars > 0

        // Start from combinatorial entropy and deduct structural/pattern penalties.
        var entropyBits = rawCombinatorialBits

        if let period = repeatedPeriod {
            let effectiveLen = Double(period) + 1.0
            entropyBits = min(entropyBits, effectiveLen * bitsPerChar)
        } else if repeatedExcess > 0 {
            entropyBits -= Double(repeatedExcess) * bitsPerChar * 0.90
        }

        let walkPenalty = hasKeyboardWalk
            ? max(14.0, Double(keyboardWalkChars - 2) * bitsPerChar * 0.78)
            : 0.0
        let seqPenalty = hasSequentialRun
            ? max(14.0, Double(sequentialRunChars - 2) * bitsPerChar * 0.78)
            : 0.0
        // Combine overlapping walk + sequence penalties without double-subtracting identical numeric runs.
        if walkPenalty > 0 && seqPenalty > 0 {
            entropyBits -= max(walkPenalty, seqPenalty) + min(walkPenalty, seqPenalty) * 0.25
        } else {
            entropyBits -= (walkPenalty + seqPenalty)
        }

        if hasYearOrDate {
            // A 4-digit year carries roughly ~7 bits (e.g. ~120 realistic years), not 4 * log2(pool).
            let rawDateBits = Double(yearOrDateChars) * bitsPerChar
            let realisticDateBits = yearOrDateChars >= 6 ? 12.0 : 7.0
            entropyBits -= max(0.0, rawDateBits - realisticDateBits)
        }

        // Guard against low character diversity (e.g., long alternating strings).
        if length >= 6 && uniqueCharCount <= max(2, length / 3) {
            let diversityBound = Double(uniqueCharCount) * bitsPerChar + shannonBits * 0.5
            entropyBits = min(entropyBits, diversityBound)
        }

        if isBreached {
            entropyBits = min(entropyBits, 10.0)
        }

        entropyBits = max(0.0, (entropyBits * 10.0).rounded() / 10.0)

        let level = classifyLevel(
            entropyBits: entropyBits,
            length: length,
            isCommonBreachedWord: isBreached
        )

        let crackTime = isBreached
            ? "Instant"
            : formatEstimatedCrackTime(entropyBits: entropyBits)

        var warnings: [String] = []
        if isBreached {
            warnings.append("Matches a commonly breached password or simple l33t variation.")
        }
        if length < 12 {
            warnings.append("Short length (\(length) characters); aim for at least 14–16 characters.")
        }
        if hasKeyboardWalk {
            warnings.append("Contains a predictable keyboard walk sequence.")
        }
        if hasRepeats {
            warnings.append("Contains repeated characters or a repeating pattern.")
        }
        if hasSequentialRun {
            warnings.append("Contains a sequential alphabetical or numerical run.")
        }
        if hasYearOrDate {
            warnings.append("Contains a predictable year or date pattern.")
        }
        if countCharacterClasses(in: password) <= 1 && length < 20 {
            warnings.append("Uses only one character type; mix uppercase, lowercase, digits, and symbols or use a multi-word passphrase.")
        }

        return PasswordStrengthReport(
            entropyBits: entropyBits,
            level: level,
            estimatedCrackTime: crackTime,
            warnings: warnings,
            isCommonBreachedWord: isBreached
        )
    }

    /// Checks whether a password matches the curated offline breached list either directly,
    /// under l33t-speak substitutions (`@->a`, `0->o`, `1->i/l`, `3->e`, `$->s`, etc.),
    /// or with a short trailing numeric/symbol suffix (e.g., `P@ssw0rd2024!`).
    public static func isCommonlyBreached(_ password: String) -> Bool {
        guard password.count <= 64 else { return false }
        let lower = password.lowercased()
        if commonBreachedPasswords.contains(lower) {
            return true
        }

        let leetI = normalizeLeet(lower, oneReplacement: "i")
        if commonBreachedPasswords.contains(leetI) {
            return true
        }

        let leetL = normalizeLeet(lower, oneReplacement: "l")
        if commonBreachedPasswords.contains(leetL) {
            return true
        }

        // Check common breached word + short trailing digits/symbols (e.g., `Password2024!`, `qwerty!`).
        if lower.count <= 20 {
            let stripped = stripTrailingDigitsAndSymbols(lower)
            let suffixLength = lower.count - stripped.count
            if stripped.count >= 4 && suffixLength >= 1 && suffixLength <= 6 {
                if commonBreachedPasswords.contains(stripped) {
                    return true
                }
                if commonBreachedPasswords.contains(normalizeLeet(stripped, oneReplacement: "i")) {
                    return true
                }
                if commonBreachedPasswords.contains(normalizeLeet(stripped, oneReplacement: "l")) {
                    return true
                }
            }
        }

        return false
    }

    // MARK: - Internal Analysis Helpers

    private static func normalizeLeet(_ input: String, oneReplacement: Character) -> String {
        var result = ""
        result.reserveCapacity(input.count)
        for ch in input {
            switch ch {
            case "@", "4": result.append("a")
            case "0": result.append("o")
            case "1": result.append(oneReplacement)
            case "!": result.append("i")
            case "3": result.append("e")
            case "$", "5": result.append("s")
            case "7": result.append("t")
            default: result.append(ch)
            }
        }
        return result
    }

    private static func stripTrailingDigitsAndSymbols(_ input: String) -> String {
        var scalars = Array(input.unicodeScalars)
        while let last = scalars.last {
            let isDigit = last.value >= 0x30 && last.value <= 0x39
            let isSymbol = (last.value >= 0x21 && last.value <= 0x2F)
                || (last.value >= 0x3A && last.value <= 0x40)
                || (last.value >= 0x5B && last.value <= 0x60)
                || (last.value >= 0x7B && last.value <= 0x7E)
            // Keep `@` / `$` / `!` inside words only stop once we hit an ASCII letter; trailing symbols strip.
            if isDigit || isSymbol {
                scalars.removeLast()
            } else {
                break
            }
        }
        return String(String.UnicodeScalarView(scalars))
    }

    private static func effectiveCharacterPoolSize(for password: String) -> Int {
        var hasLower = false
        var hasUpper = false
        var hasDigit = false
        var hasASCIISymbol = false
        var hasNonASCII = false

        for scalar in password.unicodeScalars {
            let v = scalar.value
            if v >= 0x61 && v <= 0x7A {
                hasLower = true
            } else if v >= 0x41 && v <= 0x5A {
                hasUpper = true
            } else if v >= 0x30 && v <= 0x39 {
                hasDigit = true
            } else if v >= 0x20 && v <= 0x7E {
                hasASCIISymbol = true
            } else {
                hasNonASCII = true
            }
        }

        var pool = 0
        if hasLower { pool += 26 }
        if hasUpper { pool += 26 }
        if hasDigit { pool += 10 }
        if hasASCIISymbol { pool += 33 }
        if hasNonASCII { pool += 64 }
        return max(pool, 1)
    }

    private static func countCharacterClasses(in password: String) -> Int {
        var hasLower = false
        var hasUpper = false
        var hasDigit = false
        var hasSymbol = false

        for scalar in password.unicodeScalars {
            let v = scalar.value
            if v >= 0x61 && v <= 0x7A { hasLower = true }
            else if v >= 0x41 && v <= 0x5A { hasUpper = true }
            else if v >= 0x30 && v <= 0x39 { hasDigit = true }
            else { hasSymbol = true }
        }

        return (hasLower ? 1 : 0) + (hasUpper ? 1 : 0) + (hasDigit ? 1 : 0) + (hasSymbol ? 1 : 0)
    }

    private static func computeShannonTotalBits(for password: String) -> Double {
        let total = Double(password.count)
        guard total > 0 else { return 0.0 }

        var counts: [Character: Int] = [:]
        for ch in password {
            counts[ch, default: 0] += 1
        }

        var bitsPerChar = 0.0
        for count in counts.values {
            let probability = Double(count) / total
            bitsPerChar -= probability * log2(probability)
        }
        return total * bitsPerChar
    }

    /// Counts characters in consecutive identical runs of length >= 3 beyond the first character of each run.
    private static func repeatedCharacterExcessCount(in password: String) -> Int {
        var excess = 0
        var runLength = 0
        var previous: Character?

        for ch in password {
            if ch == previous {
                runLength += 1
            } else {
                if runLength >= 3 {
                    excess += (runLength - 1)
                }
                previous = ch
                runLength = 1
            }
        }
        if runLength >= 3 {
            excess += (runLength - 1)
        }
        return excess
    }

    /// Detects if the password (bounded to the first `maxPatternScanLength` characters)
    /// is a repetition of a short 1...4 character pattern.
    private static func detectRepeatingPatternPeriod(in password: String) -> Int? {
        let bounded = password.prefix(maxPatternScanLength)
        let chars = Array(bounded.lowercased())
        let n = chars.count
        guard n >= 6 else { return nil }

        let maxPeriod = min(4, n / 2)
        for period in 1...maxPeriod {
            var matchesAll = true
            for i in period..<n {
                if chars[i] != chars[i % period] {
                    matchesAll = false
                    break
                }
            }
            if matchesAll {
                return period
            }
        }
        return nil
    }

    /// Returns the maximum length of any contiguous keyboard walk (forward or reverse) found
    /// within the first `maxPatternScanLength` characters of the password.
    private static func maxKeyboardWalkLength(in password: String) -> Int {
        let passChars = Array(password.prefix(maxPatternScanLength).lowercased())
        guard passChars.count >= 4 else { return 0 }

        var best = 0
        for trackChars in keyboardTracks {
            var prev = Array(repeating: 0, count: trackChars.count + 1)
            var curr = Array(repeating: 0, count: trackChars.count + 1)
            for i in 1...passChars.count {
                let pChar = passChars[i - 1]
                for j in 1...trackChars.count {
                    if pChar == trackChars[j - 1] {
                        let length = prev[j - 1] + 1
                        curr[j] = length
                        if length > best {
                            best = length
                        }
                    } else {
                        curr[j] = 0
                    }
                }
                swap(&prev, &curr)
            }
        }
        return best
    }

    /// Returns the maximum length of any ascending or descending ASCII alphanumeric sequential run
    /// within the first `maxPatternScanLength` characters of the password.
    private static func maxSequentialRunLength(in password: String) -> Int {
        let scalars = Array(password.prefix(maxPatternScanLength).lowercased().unicodeScalars)
        guard scalars.count >= 4 else { return 0 }

        func isASCIIAlphaNum(_ s: UnicodeScalar) -> Bool {
            (s.value >= 0x30 && s.value <= 0x39) || (s.value >= 0x61 && s.value <= 0x7A)
        }

        func isSameClass(_ a: UnicodeScalar, _ b: UnicodeScalar) -> Bool {
            let aDigit = a.value >= 0x30 && a.value <= 0x39
            let bDigit = b.value >= 0x30 && b.value <= 0x39
            let aLetter = a.value >= 0x61 && a.value <= 0x7A
            let bLetter = b.value >= 0x61 && b.value <= 0x7A
            return (aDigit && bDigit) || (aLetter && bLetter)
        }

        var best = 1
        var currentRun = 1
        var currentDirection = 0 // +1 ascending, -1 descending

        for i in 1..<scalars.count {
            let prev = scalars[i - 1]
            let curr = scalars[i]

            if isASCIIAlphaNum(prev) && isASCIIAlphaNum(curr) && isSameClass(prev, curr) {
                let diff = Int(curr.value) - Int(prev.value)
                if diff == 1 || diff == -1 {
                    if currentDirection == diff {
                        currentRun += 1
                    } else {
                        currentDirection = diff
                        currentRun = 2
                    }
                    if currentRun > best {
                        best = currentRun
                    }
                    continue
                }
            }

            currentDirection = 0
            currentRun = 1
        }

        return best
    }

    /// Detects trailing year (`1900...2099`) or 8-digit calendar date patterns (`YYYYMMDD` / `MMDDYYYY` / `DDMMYYYY`).
    private static func detectedYearOrDateLength(in password: String) -> Int {
        // Ignore pure short strings handled elsewhere, and scan trailing digit groups (allowing 1-2 trailing symbols).
        let scalars = Array(password.unicodeScalars)
        var end = scalars.count
        var trailingSymbolCount = 0
        while end > 0 && trailingSymbolCount < 2 {
            let v = scalars[end - 1].value
            let isSymbol = (v >= 0x21 && v <= 0x2F)
                || (v >= 0x3A && v <= 0x40)
                || (v >= 0x5B && v <= 0x60)
                || (v >= 0x7B && v <= 0x7E)
            if isSymbol {
                end -= 1
                trailingSymbolCount += 1
            } else {
                break
            }
        }

        var start = end
        while start > 0 && scalars[start - 1].value >= 0x30 && scalars[start - 1].value <= 0x39 {
            start -= 1
        }

        let digitCount = end - start
        if digitCount == 4 {
            let yearStr = String(String.UnicodeScalarView(scalars[start..<end]))
            if let year = Int(yearStr), year >= 1900 && year <= 2099 {
                return 4
            }
        } else if digitCount == 8 {
            let dateStr = String(String.UnicodeScalarView(scalars[start..<end]))
            let first4 = Int(dateStr.prefix(4)) ?? 0
            let last4 = Int(dateStr.suffix(4)) ?? 0
            if (first4 >= 1900 && first4 <= 2099) || (last4 >= 1900 && last4 <= 2099) {
                return 8
            }
        } else if digitCount == 6 {
            let dateStr = String(String.UnicodeScalarView(scalars[start..<end]))
            let first2 = Int(dateStr.prefix(2)) ?? 0
            let mid2 = Int(dateStr.dropFirst(2).prefix(2)) ?? 0
            if (first2 >= 1 && first2 <= 12 && mid2 >= 1 && mid2 <= 31)
                || (first2 >= 1 && first2 <= 31 && mid2 >= 1 && mid2 <= 12) {
                return 6
            }
        }

        return 0
    }

    private static func classifyLevel(
        entropyBits: Double,
        length: Int,
        isCommonBreachedWord: Bool
    ) -> PasswordStrengthLevel {
        if isCommonBreachedWord || entropyBits < 28.0 || length < 6 {
            return .critical
        }
        if entropyBits < 45.0 || length < 8 {
            return .weak
        }
        if entropyBits < 65.0 || length < 10 {
            return .fair
        }
        if entropyBits < 85.0 || length < 12 {
            return .strong
        }
        return .excellent
    }

    private static func formatEstimatedCrackTime(entropyBits: Double) -> String {
        if entropyBits <= 1.0 {
            return "Instant"
        }
        if entropyBits >= 100.0 {
            return "Trillions of years+"
        }

        // Expected average guesses = 0.5 * 2^entropyBits = 2^(entropyBits - 1)
        let averageGuesses = pow(2.0, entropyBits - 1.0)
        let seconds = averageGuesses / offlineGuessesPerSecond

        if !seconds.isFinite {
            return "Trillions of years+"
        }
        if seconds < 0.001 {
            return "Instant"
        }
        if seconds < 1.0 {
            return "< 1 second"
        }
        if seconds < 60.0 {
            let value = max(1, Int(seconds))
            return value == 1 ? "1 second" : "\(value) seconds"
        }
        if seconds < 3600.0 {
            let value = max(1, Int(seconds / 60.0))
            return value == 1 ? "1 minute" : "\(value) minutes"
        }
        if seconds < 86_400.0 {
            let value = max(1, Int(seconds / 3600.0))
            return value == 1 ? "1 hour" : "\(value) hours"
        }
        if seconds < 86_400.0 * 30.0 {
            let value = max(1, Int(seconds / 86_400.0))
            return value == 1 ? "1 day" : "\(value) days"
        }

        let secondsPerYear = 86_400.0 * 365.25
        if seconds < secondsPerYear {
            let value = max(1, Int(seconds / (86_400.0 * 30.0)))
            return value == 1 ? "1 month" : "\(value) months"
        }

        let years = seconds / secondsPerYear
        if years < 1_000.0 {
            let value = max(1, Int(years))
            return value == 1 ? "1 year" : "\(value) years"
        }
        if years < 1_000_000.0 {
            let value = max(1, Int(years / 1_000.0))
            return "\(value) thousand years"
        }
        if years < 1_000_000_000.0 {
            let value = max(1, Int(years / 1_000_000.0))
            return "\(value) million years"
        }
        if years < 1_000_000_000_000.0 {
            let value = max(1, Int(years / 1_000_000_000.0))
            return "\(value) billion years"
        }
        return "Trillions of years+"
    }
}
