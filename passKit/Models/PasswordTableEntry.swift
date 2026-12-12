//
//  PasswordTableEntry.swift
//  passKit
//
//  Created by Yishi Lin on 2020/2/23.
//  Copyright © 2020 Bob Sun. All rights reserved.
//

import Foundation

public class PasswordTableEntry: NSObject {
    public let passwordEntity: PasswordEntity
    @objc public let title: String
    public let isDir: Bool
    public let isSynced: Bool
    public let categoryText: String

    public init(_ entity: PasswordEntity) {
        self.passwordEntity = entity
        self.title = entity.name
        self.isDir = entity.isDir
        self.isSynced = entity.isSynced
        self.categoryText = entity.dirText
    }

    /// How well the entry fits what was typed in the search field, lower is better, nil if it does not.
    public func searchRank(for searchText: String) -> Int? {
        Self.searchRank(name: title, nameWithCategory: passwordEntity.nameWithDir, searchText: searchText)
    }

    /// A search needs every word typed (split at whitespace) somewhere in the entry's name or folders,
    /// ignoring case and accents. Entries whose name is the search come first (0), then names starting
    /// with it (1), names containing it (2), names containing every word (3), and the rest, where some
    /// word is only found in a folder (4).
    public static func searchRank(name: String, nameWithCategory: String, searchText: String) -> Int? {
        let words = searchText.split(whereSeparator: \.isWhitespace).map { fold(String($0)) }
        guard !words.isEmpty else {
            return nil
        }
        let path = fold(nameWithCategory)
        guard words.allSatisfy({ path.contains($0) }) else {
            return nil
        }
        let name = fold(name)
        let query = words.joined(separator: " ")
        if name == query {
            return 0
        }
        if name.hasPrefix(query) {
            return 1
        }
        if name.contains(query) {
            return 2
        }
        return words.allSatisfy { name.contains($0) } ? 3 : 4
    }

    /// The entries that fit the search, best first, then by path.
    public static func searchResults(in entries: [PasswordTableEntry], for searchText: String) -> [PasswordTableEntry] {
        let ranked: [(entry: PasswordTableEntry, rank: Int)] = entries.compactMap { entry in
            guard let rank = entry.searchRank(for: searchText) else {
                return nil
            }
            return (entry, rank)
        }
        return ranked.sorted { lhs, rhs in
            if lhs.rank != rhs.rank {
                return lhs.rank < rhs.rank
            }
            let left = lhs.entry.passwordEntity.nameWithDir
            return left.localizedStandardCompare(rhs.entry.passwordEntity.nameWithDir) == .orderedAscending
        }
        .map(\.entry)
    }

    private static func fold(_ text: String) -> String {
        text.folding(options: [.caseInsensitive, .diacriticInsensitive, .widthInsensitive], locale: nil)
    }

    /// Loose matching, meant for finding an entry by a website's host (AutoFill suggestions).
    public func matches(_ searchText: String) -> Bool {
        Self.match(nameWithCategory: passwordEntity.nameWithDir, searchText: searchText)
    }

    public static func match(nameWithCategory: String, searchText: String) -> Bool {
        let titleSplit = nameWithCategory.split { !($0.isLetter || $0.isNumber || $0 == ".") }
        for str in titleSplit {
            if str.localizedCaseInsensitiveContains(searchText) {
                return true
            }
            if searchText.localizedCaseInsensitiveContains(str) {
                return true
            }
        }

        return false
    }
}
