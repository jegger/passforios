//
//  PasswordTableViewCell.swift
//  pass
//
//  Created by Sun, Mingshen on 12/31/20.
//  Copyright © 2020 Bob Sun. All rights reserved.
//

import passKit

class PasswordTableViewCell: UITableViewCell {
    func configure(with entry: PasswordTableEntry) {
        let font = entry.isDir
            ? UIFont.systemFont(ofSize: UIFont.preferredFont(forTextStyle: .body).pointSize, weight: .medium)
            : UIFont.preferredFont(forTextStyle: .body)
        textLabel?.attributedText = Self.title(entry.title, font: font, unsynced: entry.passwordEntity.hasUnsyncedChanges)
        textLabel?.adjustsFontForContentSizeCategory = true
        accessibilityValue = entry.passwordEntity.hasUnsyncedChanges ? "NotSyncedYet".localize() : nil

        accessoryType = .none
        detailTextLabel?.textColor = UIColor.lightGray
        detailTextLabel?.font = UIFont.preferredFont(forTextStyle: .footnote)
        detailTextLabel?.adjustsFontForContentSizeCategory = true
        detailTextLabel?.text = entry.categoryText

        if entry.isDir {
            accessoryType = .disclosureIndicator
            detailTextLabel?.font = UIFont.preferredFont(forTextStyle: .body)
            detailTextLabel?.text = "\(entry.passwordEntity.children.count)"
        }
    }

    /// The title, followed by a blue dot when there are changes not pushed yet (in a folder: inside it).
    private static func title(_ title: String, font: UIFont, unsynced: Bool) -> NSAttributedString {
        let text = NSMutableAttributedString(string: title, attributes: [.font: font, .foregroundColor: UIColor.label])
        if unsynced {
            text.append(NSAttributedString(string: "  ●", attributes: [
                .font: UIFont.systemFont(ofSize: font.pointSize * 0.6),
                .foregroundColor: UIColor.systemBlue,
                .baselineOffset: font.pointSize * 0.15,
            ]))
        }
        return text
    }
}
