//
//  QuietSync.swift
//  pass
//
//  Pulls, and pushes local commits, when the app is opened, without blocking the screen and without
//  asking for anything: only credentials already stored are used (a key generated on the iPhone has
//  its empty passphrase stored). If anything is missing or fails, the error is reported to the caller
//  and nothing else happens; a pull to refresh still does the interactive sync.
//

import Foundation
import passKit

final class QuietSync {
    static let shared = QuietSync()

    /// At most one quiet sync in this interval.
    static let minimumInterval: TimeInterval = 5 * 60

    private(set) var isRunning = false
    private var lastAttempt: Date?

    /// Whether a sync is useful and allowed now: a repository is set up, none is running, the last
    /// quiet one was long enough ago.
    func isDue(now: Date = Date()) -> Bool {
        guard !isRunning, PasswordStore.shared.repositoryExists() else {
            return false
        }
        guard let lastAttempt else {
            return true
        }
        return now.timeIntervalSince(lastAttempt) >= Self.minimumInterval
    }

    /// Marks a sync as running for the interactive sync too, so that the two never overlap.
    func begin() -> Bool {
        guard !isRunning else {
            return false
        }
        isRunning = true
        return true
    }

    func end() {
        isRunning = false
    }

    /// Runs a sync if one is due. `onStart` and `completion` are called on the main queue.
    func runIfDue(onStart: @escaping () -> Void, completion: @escaping (Error?) -> Void) {
        guard isDue(), begin() else {
            return
        }
        lastAttempt = Date()
        onStart()
        let credential = GitCredential.from(
            authenticationMethod: Defaults.gitAuthenticationMethod,
            userName: Defaults.gitUsername,
            keyStore: AppKeychain.shared
        )
        DispatchQueue.global(qos: .utility).async {
            var syncError: Error?
            do {
                // No password provider: a missing credential fails instead of asking.
                try PasswordStore.shared.pullRepository(options: credential.getCredentialOptions()) { _, _ in }
                if PasswordStore.shared.numberOfLocalCommits > 0 {
                    try PasswordStore.shared.pushRepository(options: credential.getCredentialOptions()) { _, _, _, _ in }
                }
            } catch {
                syncError = error
            }
            DispatchQueue.main.async {
                self.end()
                if syncError == nil {
                    NotificationCenter.default.post(name: .passwordStoreSyncSucceeded, object: nil)
                }
                completion(syncError)
            }
        }
    }
}
