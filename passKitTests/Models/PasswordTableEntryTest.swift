//
//  PasswordTableEntryTest.swift
//  passKitTests
//
//  Created by Yishi Lin on 2020/2/23.
//  Copyright © 2020 Bob Sun. All rights reserved.
//

import XCTest

@testable import passKit

final class PasswordTableEntryTest: XCTestCase {
    func testExample() {
        let nameWithCategoryList = [
            "github",
            "github.com",
            "www.github.com",
            "personal/github",
            "personal/github.com",
            "personal/www.github.com",
            "github/personal",
            "github.com/personal",
            "www.github.com/personal",
            "github (personal)",
        ]
        let searchTextList1 = [
            "github.com",
            "www.github.com",
        ]
        let searchTextList2 = [
            "xx.com",
            "www.xx.com",
        ]

        for nameWithCategory in nameWithCategoryList {
            for searchText in searchTextList1 {
                XCTAssertTrue(PasswordTableEntry.match(nameWithCategory: nameWithCategory, searchText: searchText))
            }
            for searchText in searchTextList2 {
                XCTAssertFalse(PasswordTableEntry.match(nameWithCategory: nameWithCategory, searchText: searchText))
            }
        }
    }

    private func rank(_ path: String, _ search: String) -> Int? {
        PasswordTableEntry.searchRank(name: (path as NSString).lastPathComponent, nameWithCategory: path, searchText: search)
    }

    func testSearchNeedsEveryWord() {
        XCTAssertNotNil(rank("websites/foo.com/jegger", "foo jegger"))
        XCTAssertNotNil(rank("websites/foo.com/jegger", "jegger   WEBSITES"))
        XCTAssertNil(rank("websites/foo.com/jegger", "foo bar"))
        XCTAssertNil(rank("websites/foo.com/jegger", "   "))
    }

    func testSearchIgnoresCaseAndAccents() {
        XCTAssertNotNil(rank("bank/Zürcher Kantonalbank", "zurcher"))
        XCTAssertNotNil(rank("bank/zurcher", "ZÜRCHER"))
    }

    func testSearchRanksNameMatchesBeforeFolderMatches() {
        XCTAssertEqual(rank("mail/github", "github"), 0)
        XCTAssertEqual(rank("mail/github.com", "github"), 1)
        XCTAssertEqual(rank("mail/www.github.com", "github"), 2)
        XCTAssertEqual(rank("mail/github work", "work github"), 3)
        XCTAssertEqual(rank("github/personal", "github"), 4)
        XCTAssertEqual(rank("github/personal", "github personal"), 4)
    }
}
