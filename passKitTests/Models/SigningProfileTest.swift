//
//  SigningProfileTest.swift
//  passKitTests
//

import XCTest

@testable import passKit

final class SigningProfileTest: XCTestCase {
    private let plist = """
    <?xml version="1.0" encoding="UTF-8"?>
    <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
    <plist version="1.0">
    <dict>
        <key>ExpirationDate</key>
        <date>2027-12-11T19:34:04Z</date>
        <key>Name</key>
        <string>iOS Team Provisioning Profile: example</string>
        <key>TeamName</key>
        <string>Example Team</string>
    </dict>
    </plist>
    """

    /// A profile is a CMS envelope around the property list: binary bytes before and after it.
    private var profile: Data {
        Data([0x30, 0x82, 0x2F, 0x00, 0x06, 0x09]) + Data(plist.utf8) + Data([0xA0, 0x82, 0x03, 0x00])
    }

    func testReadsExpirationFromProfile() throws {
        let parsed = try XCTUnwrap(SigningProfile.parse(profile: profile))
        XCTAssertEqual(parsed.expirationDate, ISO8601DateFormatter().date(from: "2027-12-11T19:34:04Z"))
        XCTAssertEqual(parsed.teamName, "Example Team")
        XCTAssertEqual(parsed.name, "iOS Team Provisioning Profile: example")
    }

    func testNoProfile() {
        XCTAssertNil(SigningProfile.parse(profile: Data("not a profile".utf8)))
        XCTAssertNil(SigningProfile.embedded(in: Bundle(for: Self.self)))
    }

    func testDaysLeftAndSoon() throws {
        let parsed = try XCTUnwrap(SigningProfile.parse(profile: profile))
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = try XCTUnwrap(TimeZone(identifier: "UTC"))
        let formatter = ISO8601DateFormatter()
        let yearBefore = try XCTUnwrap(formatter.date(from: "2026-12-11T10:00:00Z"))
        let monthBefore = try XCTUnwrap(formatter.date(from: "2027-11-11T10:00:00Z"))
        let dayAfter = try XCTUnwrap(formatter.date(from: "2027-12-12T10:00:00Z"))

        XCTAssertEqual(parsed.daysLeft(from: yearBefore, calendar: calendar), 365)
        XCTAssertEqual(parsed.daysLeft(from: monthBefore, calendar: calendar), 30)
        XCTAssertEqual(parsed.daysLeft(from: dayAfter, calendar: calendar), -1)
        XCTAssertFalse(parsed.isExpiringSoon(from: yearBefore))
        XCTAssertTrue(parsed.isExpiringSoon(from: monthBefore))
    }
}
