//
//  NormalizationTests.swift
//  CryptomatorCryptoLibTests
//
//  Created by Tobias Hagemann on 28.12.26.
//  Copyright © 2026 Skymatic GmbH. All rights reserved.
//

import Testing
@testable import CryptomatorCryptoLib

struct NormalizationTests {
	/// expected values from Java's `Normalizer`
	static let vectors = [
		("", ""),
		("e\u{301}", "\u{E9}"),
		("\u{E9}", "\u{E9}"),
		("\u{10041}\u{308}", "\u{10041}\u{308}"),
		("\u{10415}\u{308}", "\u{10415}\u{308}"),
		("\u{11099}\u{110BA}", "\u{1109A}"),
		("\u{F40}\u{316}\u{F73}", "\u{F40}\u{F71}\u{F72}\u{316}")
	]

	@Test(arguments: vectors) func `normalize to NFC`(string: String, normalized: String) {
		// Compares scalars, because canonically equivalent strings are equal.
		#expect(Array(string.nfcNormalized().unicodeScalars) == Array(normalized.unicodeScalars))
	}
}
