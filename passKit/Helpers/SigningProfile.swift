//
//  SigningProfile.swift
//  passKit
//
//  The provisioning profile the app was installed with. A self-installed app stops opening when it
//  expires, so the app says when that will be.
//

import Foundation

public struct SigningProfile: Equatable {
    public let name: String
    public let teamName: String
    public let expirationDate: Date

    public init(name: String, teamName: String, expirationDate: Date) {
        self.name = name
        self.teamName = teamName
        self.expirationDate = expirationDate
    }

    /// The profile embedded in `bundle`, or nil when there is none (Simulator, App Store).
    public static func embedded(in bundle: Bundle = .main) -> Self? {
        guard let url = bundle.url(forResource: "embedded", withExtension: "mobileprovision"),
              let data = try? Data(contentsOf: url) else {
            return nil
        }
        return parse(profile: data)
    }

    /// Reads the property list a provisioning profile carries inside its CMS signature.
    static func parse(profile data: Data) -> Self? {
        guard let start = data.range(of: Data("<?xml".utf8)),
              let end = data.range(of: Data("</plist>".utf8), in: start.lowerBound ..< data.endIndex),
              let plist = try? PropertyListSerialization.propertyList(from: data[start.lowerBound ..< end.upperBound], format: nil) as? [String: Any],
              let expirationDate = plist["ExpirationDate"] as? Date else {
            return nil
        }
        return Self(name: plist["Name"] as? String ?? "", teamName: plist["TeamName"] as? String ?? "", expirationDate: expirationDate)
    }

    /// Whole days from `date` until the profile expires; negative once it has.
    public func daysLeft(from date: Date = Date(), calendar: Calendar = .current) -> Int {
        calendar.dateComponents([.day], from: calendar.startOfDay(for: date), to: calendar.startOfDay(for: expirationDate)).day ?? 0
    }

    /// Time to install a new build.
    public func isExpiringSoon(from date: Date = Date()) -> Bool {
        daysLeft(from: date) <= 30
    }
}
