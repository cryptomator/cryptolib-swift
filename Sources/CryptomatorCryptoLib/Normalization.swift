//
//  Normalization.swift
//  CryptomatorCryptoLib
//
//  Created by Tobias Hagemann on 28.12.26.
//  Copyright © 2026 Skymatic GmbH. All rights reserved.
//

import Foundation

public extension String {
	/**
	 Returns the string in Unicode Normalization Form C (NFC), the form in which `Cryptor` encrypts filenames.

	 Use it instead of `precomposedStringWithCanonicalMapping` for anything that has to match an encrypted filename, e.g., a cache key. Foundation's mapping is wrong for some strings. For example, it turns `"\u{10041}\u{308}"` into `"\u{C4}"`, and it doesn't reorder U+0F73, U+0F75 and U+0F81 after another combining mark.

	 - Returns: The same form as Java's `Normalizer`, which Cryptomator's desktop app applies to filenames.
	 */
	func nfcNormalized() -> String {
		return applyingTransform(StringTransform("Any-NFC"), reverse: false) ?? precomposedStringWithCanonicalMapping
	}
}
