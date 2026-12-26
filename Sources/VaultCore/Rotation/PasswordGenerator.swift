import Foundation
import Security

/// Options controlling cryptographically secure random password generation.
public struct PasswordGenerationOptions: Sendable, Equatable {
    public var length: Int
    public var includeUppercase: Bool
    public var includeLowercase: Bool
    public var includeDigits: Bool
    public var includeSymbols: Bool
    public var excludeAmbiguous: Bool

    public init(
        length: Int = 24,
        includeUppercase: Bool = true,
        includeLowercase: Bool = true,
        includeDigits: Bool = true,
        includeSymbols: Bool = true,
        excludeAmbiguous: Bool = true
    ) {
        self.length = length
        self.includeUppercase = includeUppercase
        self.includeLowercase = includeLowercase
        self.includeDigits = includeDigits
        self.includeSymbols = includeSymbols
        self.excludeAmbiguous = excludeAmbiguous
    }
}

/// Cryptographically secure password and Diceware-style passphrase generator backed exclusively
/// by `SecRandomCopyBytes` with rejection sampling (zero modulo bias).
public enum PasswordGenerator {
    private static let uppercaseAll: [Character] = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
    private static let uppercaseUnambiguous: [Character] = Array("ABCDEFGHJKLMNPQRSTUVWXYZ") // Excludes O, I

    private static let lowercaseAll: [Character] = Array("abcdefghijklmnopqrstuvwxyz")
    private static let lowercaseUnambiguous: [Character] = Array("abcdefghijkmnopqrstuvwxyz") // Excludes l

    private static let digitsAll: [Character] = Array("0123456789")
    private static let digitsUnambiguous: [Character] = Array("23456789") // Excludes 0, 1

    private static let symbolsAll: [Character] = Array("!@#$%^&*()-_=+[]{}|;:,.<>?")
    private static let symbolsUnambiguous: [Character] = Array("!@#$%^&*()-_=+[]{}:;,.<>?") // Excludes |

    /// Curated embedded wordlist of 330 distinct, high-clarity, EFF-style English words
    /// chosen for memorability, distinct prefixes, and straightforward spelling.
    private static let passphraseWordlist: [String] = [
        // A (20)
        "acorn", "admiral", "agate", "albatross", "alder", "almond", "alpaca", "amber",
        "anchor", "anvil", "apricot", "archway", "argon", "armada", "aroma", "aspen",
        "atlas", "atrium", "aurora", "avocado",
        // B (20)
        "badger", "bakery", "balcony", "bamboo", "banjo", "banyan", "barley", "barrel",
        "basalt", "basket", "beacon", "beaver", "belfry", "bison", "blizzard", "blossom",
        "bonfire", "boulder", "bramble", "breeze",
        // C (20)
        "cabin", "cactus", "cadence", "caldera", "camel", "canopy", "canyon", "caramel",
        "caravan", "cardinal", "cascade", "cashew", "cavern", "cedar", "chalet", "chariot",
        "cinder", "citadel", "clover", "compass",
        // D (16)
        "daffodil", "dagger", "dahlia", "dandelion", "daybreak", "delta", "desert", "diamond",
        "dolphin", "domino", "dragonfly", "driftwood", "drizzle", "drummer", "dune", "dynamo",
        // E (12)
        "eagle", "eclipse", "edifice", "egret", "elder", "ember", "emerald", "emperor",
        "enclave", "equinox", "ermine", "estuary",
        // F (16)
        "falcon", "fathom", "feather", "fennel", "ferret", "festival", "fiddle", "firefly",
        "fjord", "flamingo", "flannel", "flint", "flounder", "forest", "fortress", "fountain",
        // G (16)
        "galaxy", "galleon", "garden", "garnet", "gazelle", "geyser", "ginger", "glacier",
        "glimmer", "gondola", "granite", "gravel", "griffin", "grotto", "grove", "guitar",
        // H (16)
        "halcyon", "hammock", "harbor", "harmony", "harvest", "hawthorn", "hazelnut", "heather",
        "hedgehog", "helmet", "hemlock", "herald", "heron", "hickory", "horizon", "hummingbird",
        // I (10)
        "ibex", "iceberg", "iguana", "impala", "indigo", "inkwell", "inlet", "island",
        "isthmus", "ivory",
        // J (10)
        "jackal", "jadeite", "jaguar", "jasmine", "jasper", "javelina", "jigsaw", "juniper",
        "jubilee", "junction",
        // K (10)
        "kayak", "kestrel", "kettle", "keystone", "kilogram", "kimono", "kindling", "kingdom",
        "kingfisher", "knapsack",
        // L (16)
        "labyrinth", "lagoon", "lantern", "larch", "larkspur", "lattice", "laurel", "lavender",
        "lemur", "leopard", "lichen", "lighthouse", "lilac", "limestone", "linden", "lynx",
        // M (16)
        "macaw", "magnet", "magnolia", "mahogany", "mallard", "mammoth", "mandolin", "mango",
        "mantis", "maple", "marble", "marigold", "mariner", "marmot", "meadow", "meteor",
        // N (10)
        "narwhal", "nautilus", "nebula", "nectar", "nettle", "newt", "nimbus", "nomad",
        "northstar", "nutmeg",
        // O (12)
        "oakwood", "oasis", "obelisk", "obsidian", "ocelot", "ochre", "octave", "olive",
        "onyx", "opossum", "orchard", "osprey",
        // P (16)
        "paddle", "pagoda", "paladin", "palmetto", "panther", "papaya", "papyrus", "parapet",
        "parasol", "parcel", "parsley", "pebble", "pelican", "pendulum", "penguin", "peony",
        // Q (6)
        "quadrant", "quail", "quarry", "quartz", "quasar", "quiver",
        // R (16)
        "raccoon", "radiant", "radish", "rafter", "raindrop", "ramble", "rampart", "raptor",
        "ravine", "redwood", "reef", "reindeer", "relic", "rhubarb", "rivulet", "rosemary",
        // S (18)
        "saffron", "saguaro", "sailboat", "salamander", "salmon", "sandbar", "sapphire", "sardine",
        "satchel", "savanna", "sawmill", "scarab", "schooner", "scorpion", "sequoia", "sherbet",
        "skylark", "solstice",
        // T (16)
        "tamarind", "tanager", "tapestry", "tarmac", "tarragon", "teacup", "tempest", "terrace",
        "thicket", "thistle", "thunder", "timber", "topaz", "tornado", "toucan", "trident",
        // U (6)
        "ukulele", "umbrella", "unison", "upland", "urchin", "utopia",
        // V (10)
        "valiant", "valley", "vanguard", "vanilla", "velvet", "veranda", "verbena", "vesper",
        "vibrant", "voyager",
        // W (12)
        "wagtail", "walnut", "walrus", "wanderer", "warbler", "waterfall", "waypoint", "whirlpool",
        "whisper", "wildflower", "willow", "wisteria",
        // Y-Z (10)
        "yarrow", "yonder", "yucca", "zealot", "zebra", "zenith", "zephyr", "zinnia",
        "zircon", "zodiac"
    ]

    /// Count of distinct words available in the embedded passphrase dictionary.
    public static var wordlistCount: Int {
        passphraseWordlist.count
    }

    /// Generates a cryptographically secure random password using `SecRandomCopyBytes`
    /// with rejection sampling, guaranteeing at least one character from every enabled class
    /// and unbiased Fisher-Yates shuffling.
    public static func generatePassword(
        options: PasswordGenerationOptions = PasswordGenerationOptions()
    ) throws -> String {
        var enabledClasses: [[Character]] = []

        if options.includeUppercase {
            enabledClasses.append(options.excludeAmbiguous ? uppercaseUnambiguous : uppercaseAll)
        }
        if options.includeLowercase {
            enabledClasses.append(options.excludeAmbiguous ? lowercaseUnambiguous : lowercaseAll)
        }
        if options.includeDigits {
            enabledClasses.append(options.excludeAmbiguous ? digitsUnambiguous : digitsAll)
        }
        if options.includeSymbols {
            enabledClasses.append(options.excludeAmbiguous ? symbolsUnambiguous : symbolsAll)
        }

        guard !enabledClasses.isEmpty else {
            throw VaultError.cryptoFailure(
                detail: "Password generation requires at least one enabled character class"
            )
        }

        guard options.length >= enabledClasses.count else {
            throw VaultError.cryptoFailure(
                detail: "Password length (\(options.length)) must be at least the number of enabled character classes (\(enabledClasses.count))"
            )
        }

        guard options.length <= 1024 else {
            throw VaultError.cryptoFailure(
                detail: "Password length (\(options.length)) exceeds maximum supported length (1024)"
            )
        }

        var characters: [Character] = []
        characters.reserveCapacity(options.length)

        // Guarantee at least one character from each enabled character class.
        for characterClass in enabledClasses {
            let idx = try secureRandomIndex(upperBound: characterClass.count)
            characters.append(characterClass[idx])
        }

        // Fill the remaining slots uniformly from the combined character pool.
        let combinedPool: [Character] = enabledClasses.flatMap { $0 }
        let remainingCount = options.length - characters.count
        for _ in 0..<remainingCount {
            let idx = try secureRandomIndex(upperBound: combinedPool.count)
            characters.append(combinedPool[idx])
        }

        // Unbiased Fisher-Yates shuffle so guaranteed class positions leak zero structure.
        try fisherYatesShuffle(&characters)

        return String(characters)
    }

    /// Generates a cryptographically secure Diceware-style passphrase using unbiased CSPRNG
    /// selection from the embedded high-clarity wordlist.
    public static func generatePassphrase(
        wordCount: Int = 6,
        separator: String = "-",
        capitalize: Bool = true,
        includeDigit: Bool = true
    ) throws -> String {
        guard wordCount >= 1 && wordCount <= 32 else {
            throw VaultError.cryptoFailure(
                detail: "Passphrase word count (\(wordCount)) must be between 1 and 32"
            )
        }

        var selectedWords: [String] = []
        selectedWords.reserveCapacity(wordCount)

        for _ in 0..<wordCount {
            let index = try secureRandomIndex(upperBound: passphraseWordlist.count)
            var word = passphraseWordlist[index]
            if capitalize, let first = word.first {
                word = first.uppercased() + word.dropFirst()
            }
            selectedWords.append(word)
        }

        if includeDigit {
            let targetWordIndex = try secureRandomIndex(upperBound: wordCount)
            let digit = try secureRandomIndex(upperBound: 10)
            selectedWords[targetWordIndex].append(String(digit))
        }

        return selectedWords.joined(separator: separator)
    }

    // MARK: - Unbiased CSPRNG Primitives (`SecRandomCopyBytes` + Rejection Sampling)

    private static func secureRandomUInt32() throws -> UInt32 {
        var value: UInt32 = 0
        let status = withUnsafeMutableBytes(of: &value) { rawBuffer in
            guard let baseAddress = rawBuffer.baseAddress else {
                return errSecParam
            }
            return SecRandomCopyBytes(kSecRandomDefault, rawBuffer.count, baseAddress)
        }
        guard status == errSecSuccess else {
            throw VaultError.cryptoFailure(
                detail: "SecRandomCopyBytes failed with OSStatus \(status)"
            )
        }
        return value
    }

    /// Returns a cryptographically uniform random index in `0 ..< upperBound`
    /// using rejection sampling over 32-bit `SecRandomCopyBytes` output (zero modulo bias).
    internal static func secureRandomIndex(upperBound: Int) throws -> Int {
        guard upperBound > 0 && upperBound <= Int(UInt32.max) else {
            throw VaultError.cryptoFailure(detail: "Invalid CSPRNG upperBound: \(upperBound)")
        }
        if upperBound == 1 {
            return 0
        }

        let bound = UInt64(upperBound)
        let fullRange: UInt64 = UInt64(UInt32.max) + 1 // 2^32
        let maxUnbiasedExclusive = fullRange - (fullRange % bound)

        while true {
            let sample = UInt64(try secureRandomUInt32())
            if sample < maxUnbiasedExclusive {
                return Int(sample % bound)
            }
        }
    }

    private static func fisherYatesShuffle<T>(_ array: inout [T]) throws {
        guard array.count > 1 else { return }
        for i in stride(from: array.count - 1, through: 1, by: -1) {
            let j = try secureRandomIndex(upperBound: i + 1)
            if i != j {
                array.swapAt(i, j)
            }
        }
    }
}
