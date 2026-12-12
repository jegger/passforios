//
//  PGPKeysViewController.swift
//  pass
//
//  The PGP key settings: how this iPhone decrypts, which recipients (.gpg-id) new entries are encrypted
//  to and whether their public keys are here, and the ways to import or remove keys.
//

import passKit
import UIKit
import YubiKit

final class PGPKeysViewController: UITableViewController {
    private enum Section {
        case decrypt, recipients, otherKeys, actions
    }

    private enum Action {
        case updateFromStore, importKey, removeAll
    }

    /// Owns the import screens (storyboard segues) and the key removal.
    private weak var settings: SettingsTableViewController?
    private let keychain = AppKeychain.shared
    private var overview = PGPKeyOverview.make(armoredPublicKeys: nil, gpgIDFileContent: nil)
    private var sections: [Section] = []
    private var actions: [Action] = []

    init(settings: SettingsTableViewController) {
        self.settings = settings
        super.init(style: .insetGrouped)
    }

    @available(*, unavailable)
    required init?(coder _: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "PgpKeys".localize()
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        reload()
    }

    private var hasPrivateKey: Bool {
        let privateKey: String? = keychain.get(for: PGPKey.PRIVATE.getKeychainKey())
        return !(privateKey?.trimmed.isEmpty ?? true)
    }

    private var hasStoredKeys: Bool {
        keychain.contains(key: PGPKey.PUBLIC.getKeychainKey()) || keychain.contains(key: PGPKey.PRIVATE.getKeychainKey())
    }

    private func reload() {
        overview = PGPKeyOverview.make(
            armoredPublicKeys: keychain.get(for: PGPKey.PUBLIC.getKeychainKey()),
            storeURL: PasswordStore.shared.storeURL
        )
        sections = [.decrypt, .recipients] + (overview.otherKeys.isEmpty ? [] : [.otherKeys]) + [.actions]
        actions = (StorePublicKeys.isAvailable(in: PasswordStore.shared.storeURL) ? [.updateFromStore] : [])
            + [.importKey]
            + (hasStoredKeys ? [.removeAll] : [])
        tableView.reloadData()
        settings?.setPGPKeyTableViewCellDetailText()
    }

    // MARK: - Table

    override func numberOfSections(in _: UITableView) -> Int {
        sections.count
    }

    override func tableView(_: UITableView, numberOfRowsInSection section: Int) -> Int {
        switch sections[section] {
        case .decrypt: return 2
        case .recipients: return max(overview.recipients?.count ?? 0, 1)
        case .otherKeys: return overview.otherKeys.count
        case .actions: return actions.count
        }
    }

    override func tableView(_: UITableView, titleForHeaderInSection section: Int) -> String? {
        switch sections[section] {
        case .decrypt: return "PgpDecryptWith".localize()
        case .recipients: return "PgpRecipients".localize()
        case .otherKeys: return "PgpOtherKeys".localize()
        case .actions: return nil
        }
    }

    override func tableView(_: UITableView, titleForFooterInSection section: Int) -> String? {
        switch sections[section] {
        case .decrypt:
            if Defaults.isYubiKeyEnabled {
                return "PgpDecryptWithTokenFooter.".localize()
            }
            return hasPrivateKey ? "PgpDecryptWithLocalKeyFooter.".localize() : "PgpNoPrivateKeyFooter.".localize()
        case .recipients:
            guard overview.recipients != nil else {
                return "PgpNoGPGIDFooter.".localize()
            }
            if !overview.missingRecipients.isEmpty {
                return "PgpRecipientsMissingFooter.".localize()
            }
            return "PgpRecipientsFooter.".localize()
        case .otherKeys:
            return "PgpOtherKeysFooter.".localize()
        case .actions:
            return nil
        }
    }

    override func tableView(_: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = UITableViewCell(style: .subtitle, reuseIdentifier: nil)
        let content = Content(cell: cell)
        switch sections[indexPath.section] {
        case .decrypt:
            let isToken = indexPath.row == 0
            content.text = (isToken ? "PgpDecryptWithToken" : "PgpDecryptWithLocalKey").localize()
            cell.accessoryType = isToken == Defaults.isYubiKeyEnabled ? .checkmark : .none
            if isToken, !YubiKitDeviceCapabilities.supportsISO7816NFCTags {
                content.secondaryText = "PgpNFCNotSupported".localize()
            }
        case .recipients:
            guard let recipients = overview.recipients, !recipients.isEmpty else {
                content.text = "PgpNoRecipients".localize()
                content.textColor = .secondaryLabel
                cell.selectionStyle = .none
                break
            }
            let recipient = recipients[indexPath.row]
            if let key = recipient.key {
                configure(content, for: key)
                content.image = UIImage(systemName: "checkmark.circle.fill")
                content.imageTint = .systemGreen
            } else {
                content.text = recipient.entry
                content.secondaryText = "PgpRecipientKeyMissing".localize()
                content.image = UIImage(systemName: "exclamationmark.triangle.fill")
                content.imageTint = .systemOrange
            }
        case .otherKeys:
            configure(content, for: overview.otherKeys[indexPath.row])
            content.image = UIImage(systemName: "key")
            content.imageTint = .secondaryLabel
        case .actions:
            switch actions[indexPath.row] {
            case .updateFromStore:
                content.text = "PgpUpdateFromPasswordStore".localize()
                content.textColor = .systemBlue
            case .importKey:
                content.text = "PgpImportKey".localize()
                content.textColor = .systemBlue
            case .removeAll:
                content.text = "RemovePgpKeys".localize()
                content.textColor = .systemRed
            }
        }
        return cell
    }

    private func configure(_ content: Content, for key: PGPKeyOverview.Key) {
        content.text = key.userIDs.first ?? key.formattedLongKeyID
        content.secondaryText = key.formattedLongKeyID
        content.cell.detailTextLabel?.font = .monospacedSystemFont(ofSize: UIFont.preferredFont(forTextStyle: .footnote).pointSize, weight: .regular)
    }

    /// Fills a subtitle cell (the app still supports iOS 13, before content configurations).
    private final class Content {
        let cell: UITableViewCell

        init(cell: UITableViewCell) {
            self.cell = cell
            cell.textLabel?.numberOfLines = 0
            cell.detailTextLabel?.numberOfLines = 0
            cell.detailTextLabel?.textColor = .secondaryLabel
        }

        var text: String? {
            get { cell.textLabel?.text }
            set { cell.textLabel?.text = newValue }
        }

        var secondaryText: String? {
            get { cell.detailTextLabel?.text }
            set { cell.detailTextLabel?.text = newValue }
        }

        var textColor: UIColor? {
            get { cell.textLabel?.textColor }
            set { cell.textLabel?.textColor = newValue }
        }

        var image: UIImage? {
            get { cell.imageView?.image }
            set { cell.imageView?.image = newValue }
        }

        var imageTint: UIColor? {
            get { cell.imageView?.tintColor }
            set { cell.imageView?.tintColor = newValue }
        }
    }

    override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)
        switch sections[indexPath.section] {
        case .decrypt:
            Defaults.isYubiKeyEnabled = indexPath.row == 0
            reload()
        case .recipients:
            guard let recipient = overview.recipients?[safe: indexPath.row] else {
                return
            }
            if let key = recipient.key {
                showDetails(of: key, entry: recipient.entry)
            } else {
                Utils.alert(title: recipient.entry, message: "PgpRecipientKeyMissingExplanation.".localize(), controller: self)
            }
        case .otherKeys:
            showDetails(of: overview.otherKeys[indexPath.row], entry: nil)
        case .actions:
            perform(actions[indexPath.row], from: tableView.cellForRow(at: indexPath))
        }
    }

    /// The full fingerprint, to compare with `gpg --fingerprint` on another computer.
    private func showDetails(of key: PGPKeyOverview.Key, entry: String?) {
        var lines = key.userIDs
        lines.append("")
        lines.append("PgpFingerprint".localize())
        lines.append(key.formattedFingerprint)
        if let entry {
            lines.append("")
            lines.append("PgpGPGIDEntry".localize(entry))
        }
        Utils.alert(title: "PgpKey".localize(), message: lines.joined(separator: "\n"), controller: self)
    }

    private func perform(_ action: Action, from cell: UITableViewCell?) {
        switch action {
        case .updateFromStore:
            StorePublicKeysViewController.present(from: self) { [weak self] in
                self?.reload()
            }
        case .importKey:
            settings?.showPGPKeyImportSheet(from: self, sourceView: cell ?? view)
        case .removeAll:
            let alert = UIAlertController.removeConfirmationAlert(title: "RemovePgpKeys".localize(), message: "RemovePgpKeysExplanation.".localize()) { _ in
                self.settings?.removePGPKeys()
                self.reload()
            }
            present(alert, animated: true)
        }
    }
}

private extension Array {
    subscript(safe index: Int) -> Element? {
        indices.contains(index) ? self[index] : nil
    }
}
