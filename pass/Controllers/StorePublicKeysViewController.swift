//
//  StorePublicKeysViewController.swift
//  pass
//
//  Lists the public keys found in the password store's `.public-keys/` directory and imports the ones
//  the store's `.gpg-id` names, but only after the user has compared their fingerprints.
//

import passKit
import SVProgressHUD
import UIKit

final class StorePublicKeysViewController: UITableViewController {
    private enum Section {
        case toImport, notListed, missing, unreadable
    }

    private let report: StorePublicKeys.Report
    private let onImported: () -> Void
    private var sections: [Section] = []

    init(report: StorePublicKeys.Report, onImported: @escaping () -> Void) {
        self.report = report
        self.onImported = onImported
        super.init(style: .insetGrouped)
    }

    @available(*, unavailable)
    required init?(coder _: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    /// Reads the store's keys and presents the review screen from `presenter`.
    static func present(from presenter: UIViewController, onImported: @escaping () -> Void = {}) {
        let report: StorePublicKeys.Report
        do {
            report = try StorePublicKeys.read(storeURL: PasswordStore.shared.storeURL)
        } catch StorePublicKeys.ReadError.noPublicKeysDirectory {
            Utils.alert(title: "Error".localize(), message: "StoreHasNoPublicKeys.".localize(), controller: presenter)
            return
        } catch StorePublicKeys.ReadError.noGPGIDFile {
            Utils.alert(title: "Error".localize(), message: "NoProperPassRepo.".localize(), controller: presenter)
            return
        } catch {
            Utils.alert(title: "Error".localize(), message: error.localizedDescription, controller: presenter)
            return
        }
        let viewController = Self(report: report, onImported: onImported)
        presenter.present(UINavigationController(rootViewController: viewController), animated: true)
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "StorePublicKeysTitle".localize()
        sections = [
            report.listedKeys.isEmpty ? nil : .toImport,
            report.unlistedKeys.isEmpty ? nil : .notListed,
            report.missingRecipients.isEmpty ? nil : .missing,
            report.unreadableFiles.isEmpty ? nil : .unreadable,
        ].compactMap(\.self)
        navigationItem.leftBarButtonItem = UIBarButtonItem(barButtonSystemItem: .cancel, target: self, action: #selector(cancel))
        let importButton = UIBarButtonItem(title: "Import".localize(), style: .done, target: self, action: #selector(confirmImport))
        importButton.isEnabled = !report.listedKeys.isEmpty
        navigationItem.rightBarButtonItem = importButton
    }

    override func numberOfSections(in _: UITableView) -> Int {
        sections.count
    }

    override func tableView(_: UITableView, numberOfRowsInSection section: Int) -> Int {
        switch sections[section] {
        case .toImport:
            return report.listedKeys.count
        case .notListed:
            return report.unlistedKeys.count
        case .missing:
            return report.missingRecipients.count
        case .unreadable:
            return report.unreadableFiles.count
        }
    }

    override func tableView(_: UITableView, titleForHeaderInSection section: Int) -> String? {
        switch sections[section] {
        case .toImport:
            return "StoreKeysToImport".localize()
        case .notListed:
            return "StoreKeysNotInGpgId".localize()
        case .missing:
            return "StoreKeysMissing".localize()
        case .unreadable:
            return "StoreKeysUnreadable".localize()
        }
    }

    override func tableView(_: UITableView, titleForFooterInSection section: Int) -> String? {
        switch sections[section] {
        case .toImport:
            return "StoreKeysVerifyFingerprints.".localize()
        case .notListed:
            return "StoreKeysNotInGpgIdExplanation.".localize()
        case .missing:
            return "StoreKeysMissingExplanation.".localize()
        case .unreadable:
            return nil
        }
    }

    override func tableView(_: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = UITableViewCell(style: .subtitle, reuseIdentifier: nil)
        cell.selectionStyle = .none
        cell.textLabel?.numberOfLines = 0
        cell.detailTextLabel?.numberOfLines = 0
        switch sections[indexPath.section] {
        case .toImport:
            configure(cell, with: report.listedKeys[indexPath.row])
        case .notListed:
            configure(cell, with: report.unlistedKeys[indexPath.row])
            cell.textLabel?.textColor = .systemRed
        case .missing:
            cell.textLabel?.text = report.missingRecipients[indexPath.row]
            cell.textLabel?.font = .monospacedSystemFont(ofSize: UIFont.labelFontSize, weight: .regular)
            cell.textLabel?.textColor = .systemOrange
        case .unreadable:
            cell.textLabel?.text = report.unreadableFiles[indexPath.row]
        }
        return cell
    }

    private func configure(_ cell: UITableViewCell, with candidate: StorePublicKeys.Candidate) {
        cell.textLabel?.text = candidate.userIDs.first ?? candidate.fileName
        cell.detailTextLabel?.text = candidate.formattedFingerprint
        cell.detailTextLabel?.font = .monospacedSystemFont(ofSize: UIFont.smallSystemFontSize + 1, weight: .regular)
    }

    @objc
    private func cancel() {
        dismiss(animated: true)
    }

    @objc
    private func confirmImport() {
        let alert = UIAlertController(
            title: "StoreKeysConfirmTitle".localize(),
            message: "StoreKeysConfirmMessage.".localize(report.listedKeys.count),
            preferredStyle: .alert
        )
        alert.addAction(
            UIAlertAction(title: "Import".localize(), style: .default) { _ in
                self.importKeys()
            }
        )
        alert.addAction(UIAlertAction.cancel())
        present(alert, animated: true)
    }

    private func importKeys() {
        do {
            // Public keys only: decryption happens on the hardware token.
            AppKeychain.shared.removeAllContent(withPrefix: Globals.pgpKeyPassphrase)
            try KeyFileManager.PublicPGP.importKey(from: report.armoredKeysToImport)
            try KeyFileManager.PrivatePGP.importKey(from: "")
            Defaults.isYubiKeyEnabled = true
            Defaults.pgpKeySource = .passwordStore
            try PGPAgent.shared.initKeys()
        } catch {
            Utils.alert(title: "Error".localize(), message: error.localizedDescription, controller: self)
            return
        }
        SVProgressHUD.showSuccess(withStatus: "Imported".localize())
        SVProgressHUD.dismiss(withDelay: 1)
        dismiss(animated: true) {
            self.onImported()
        }
    }
}
