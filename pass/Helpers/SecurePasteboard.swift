//
//  SecurePasteboard.swift
//  pass
//
//  Created by Yishi Lin on 2017/7/27.
//  Copyright © 2017 Bob Sun. All rights reserved.
//

import UIKit

import passKit

/// Copies secrets to this device's clipboard only, for a limited time (see `Utils.copySecretToPasteboard`).
class SecurePasteboard {
    static let shared = SecurePasteboard()

    func copy(textToCopy: String?, expirationTime: Double = Utils.secretPasteboardLifetime) {
        let text = textToCopy ?? ""
        guard expirationTime > 0 else {
            UIPasteboard.general.setItems([["public.utf8-plain-text": text]], options: [.localOnly: true])
            return
        }
        Utils.copySecretToPasteboard(text, lifetime: expirationTime)
    }
}
