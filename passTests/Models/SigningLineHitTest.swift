import XCTest

import passKit
@testable import Pass

/// The line above the search bar lies under views of the navigation bar that take its touches, so
/// taps on it are caught at the navigation controller and matched against its frame.
final class SigningLineHitTest: XCTestCase {
    @available(iOS 26.0, *)
    func testTapOnExpiryLineIsRecognized() throws {
        let storyboard = UIStoryboard(name: "Main", bundle: Bundle(for: PasswordNavigationViewController.self))
        let list = storyboard.instantiateViewController(withIdentifier: "passwordNavigation") as! PasswordNavigationViewController
        list.signingProfile = SigningProfile(name: "x", teamName: "Team", expirationDate: Date().addingTimeInterval(200 * 86400))
        let nav = UINavigationController(rootViewController: list)
        nav.navigationBar.prefersLargeTitles = true
        let window = UIWindow(frame: UIScreen.main.bounds)
        window.rootViewController = nav
        window.makeKeyAndVisible()
        RunLoop.main.run(until: Date().addingTimeInterval(1.5))
        list.updateLargeSubtitle()
        window.layoutIfNeeded()
        RunLoop.main.run(until: Date().addingTimeInterval(1))

        let line = try XCTUnwrap(list.navigationItem.largeSubtitleView)
        let frame = line.convert(line.bounds, to: nil)
        XCTAssertGreaterThan(frame.width, 0)
        XCTAssertTrue(list.signingLineHit(at: CGPoint(x: frame.maxX - 8, y: frame.midY)))
        XCTAssertTrue(list.signingLineHit(at: CGPoint(x: frame.minX + 20, y: frame.midY)))
        XCTAssertFalse(list.signingLineHit(at: CGPoint(x: frame.midX, y: frame.maxY + 60)))
        XCTAssertFalse(list.signingLineHit(at: CGPoint(x: frame.midX, y: frame.minY - 60)))
        XCTAssertTrue(nav.view.gestureRecognizers?.contains { $0 is UITapGestureRecognizer } ?? false)
    }
}
