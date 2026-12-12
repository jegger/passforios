//
//  GitRepositorySettingsTableViewController.swift
//  pass
//
//  Created by Mingshen Sun on 21/1/2017.
//  Copyright © 2017 Bob Sun. All rights reserved.
//

import passKit
import SVProgressHUD
import UIKit

class GitRepositorySettingsTableViewController: UITableViewController, PasswordAlertPresenter {
    // MARK: - View Outlet

    @IBOutlet var gitURLTextField: UITextField!
    @IBOutlet var usernameTextField: UITextField!
    @IBOutlet var branchNameTextField: UITextField!
    @IBOutlet var authSSHKeyCell: UITableViewCell!
    @IBOutlet var authPasswordCell: UITableViewCell!
    @IBOutlet var gitURLCell: UITableViewCell!

    // MARK: - Properties

    private var sshLabel: UILabel?
    private let passwordStore = PasswordStore.shared
    private let keychain = AppKeychain.shared
    private var gitCredential: GitCredential {
        GitCredential.from(
            authenticationMethod: Defaults.gitAuthenticationMethod,
            userName: Defaults.gitUsername,
            keyStore: keychain
        )
    }

    private var gitAuthenticationMethod: GitAuthenticationMethod {
        get { Defaults.gitAuthenticationMethod }
        set {
            Defaults.gitAuthenticationMethod = newValue
            updateAuthenticationMethodCheckView(for: newValue)
        }
    }

    private var gitURL: URL {
        get { Defaults.gitURL }
        set { Defaults.gitURL = newValue }
    }

    private var gitBranchName: String {
        get { Defaults.gitBranchName }
        set { Defaults.gitBranchName = newValue }
    }

    private var gitUsername: String {
        get { Defaults.gitUsername }
        set { Defaults.gitUsername = newValue }
    }

    // MARK: - View Controller Lifecycle

    override func viewDidLoad() {
        super.viewDidLoad()
        gitURLTextField.text = gitURL.absoluteString
        usernameTextField.text = gitUsername
        branchNameTextField.text = gitBranchName
        sshLabel = authSSHKeyCell.subviews[0].subviews[0] as? UILabel
        authSSHKeyCell.accessoryType = .detailButton
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        updateSSHKeyCell()
        updateAuthenticationMethodCheckView(for: gitAuthenticationMethod)
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        view.endEditing(true)
    }

    // MARK: - UITableViewController Override

    override func tableView(_ tableView: UITableView, accessoryButtonTappedForRowWith indexPath: IndexPath) {
        let cell = tableView.cellForRow(at: indexPath)
        if cell == authSSHKeyCell {
            showSSHKeyActionSheet()
        } else if cell == gitURLCell {
            showGitURLFormatHelp()
        }
    }

    override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        let cell = tableView.cellForRow(at: indexPath)
        if cell == authPasswordCell {
            gitAuthenticationMethod = .password
        } else if cell == authSSHKeyCell {
            if hasSSHKey {
                gitAuthenticationMethod = .key
            } else {
                showSSHKeySetupSheet(title: "SetUpSshKey".localize())
            }
        }
        tableView.deselectRow(at: indexPath, animated: true)
    }

    override func tableView(_: UITableView, heightForRowAt _: IndexPath) -> CGFloat {
        UITableView.automaticDimension
    }

    override func tableView(_: UITableView, estimatedHeightForRowAt _: IndexPath) -> CGFloat {
        UITableView.automaticDimension
    }

    // MARK: - Segue Handlers

    @IBAction
    private func save(_: Any) {
        guard let gitURLTextFieldText = gitURLTextField.text, let gitURL = URL(string: gitURLTextFieldText.trimmed) else {
            Utils.alert(title: "CannotSave".localize(), message: "SetGitRepositoryUrl".localize(), controller: self)
            return
        }

        guard let branchName = branchNameTextField.text?.trimmed, !branchName.isEmpty else {
            Utils.alert(title: "CannotSave".localize(), message: "SpecifyBranchName.".localize(), controller: self)
            return
        }

        if let scheme = gitURL.scheme {
            switch scheme {
            case "http", "https", "ssh":
                if gitURL.user == nil, usernameTextField.text == nil {
                    Utils.alert(title: "CannotSave".localize(), message: "CannotFindUsername.".localize(), controller: self)
                    return
                }
                if let urlUsername = gitURL.user, let textFieldUsername = usernameTextField.text, urlUsername != textFieldUsername.trimmed {
                    Utils.alert(title: "CannotSave".localize(), message: "CheckEnteredUsername.".localize(), controller: self)
                    return
                }
            case "file":
                break
            default:
                Utils.alert(title: "CannotSave".localize(), message: "Protocol is not supported", controller: self)
                return
            }
        }

        let username = (gitURL.user ?? usernameTextField.text ?? "git").trimmed

        if passwordStore.repositoryExists() {
            let overwriteAlert: UIAlertController = {
                let alert = UIAlertController(title: "Overwrite?".localize(), message: "OperationWillOverwriteData.".localize(), preferredStyle: .alert)
                alert.addAction(
                    UIAlertAction(title: "Overwrite".localize(), style: .destructive) { _ in
                        self.cloneAndSegueIfSuccess(url: gitURL, branch: branchName, username: username)
                    }
                )
                alert.addAction(UIAlertAction.cancel())
                return alert
            }()
            present(overwriteAlert, animated: true)
        } else {
            cloneAndSegueIfSuccess(url: gitURL, branch: branchName, username: username)
        }
    }

    private func cloneAndSegueIfSuccess(url: URL, branch: String, username: String) {
        gitURL = url
        gitBranchName = branch
        gitUsername = username

        // Remember git credential password/passphrase temporarily, ask whether users want this after a successful clone.
        Defaults.isRememberGitCredentialPassphraseOn = true
        // swiftlint:disable:next closure_body_length
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                let transferProgressBlock: (UnsafePointer<git_transfer_progress>, UnsafeMutablePointer<ObjCBool>) -> Void = { git_transfer_progress, _ in
                    let gitTransferProgress = git_transfer_progress.pointee
                    let progress = Float(gitTransferProgress.received_objects) / Float(gitTransferProgress.total_objects)
                    SVProgressHUD.showProgress(progress, status: "Cloning Remote Repository")
                }

                let checkoutProgressBlock: (String, UInt, UInt) -> Void = { _, completedSteps, totalSteps in
                    let progress = Float(completedSteps) / Float(totalSteps)
                    SVProgressHUD.showProgress(progress, status: "CheckingOutBranch".localize(self.gitBranchName))
                }

                let options = self.gitCredential.getCredentialOptions(passwordProvider: self.present)

                try self.passwordStore.cloneRepository(
                    remoteRepoURL: self.gitURL,
                    branchName: self.gitBranchName,
                    options: options,
                    transferProgressBlock: transferProgressBlock,
                    checkoutProgressBlock: checkoutProgressBlock
                )

                let gpgIDFile = self.passwordStore.storeURL.appendingPathComponent(".gpg-id").path
                guard FileManager.default.fileExists(atPath: gpgIDFile) else {
                    self.passwordStore.eraseStoreData()
                    SVProgressHUD.dismiss {
                        DispatchQueue.main.async {
                            Utils.alert(title: "Error".localize(), message: "NoProperPassRepo.".localize(), controller: self)
                        }
                    }
                    return
                }

                SVProgressHUD.dismiss {
                    self.savePassphraseAndSegue()
                }
            } catch {
                SVProgressHUD.dismiss {
                    self.passwordStore.eraseStoreData()
                    let error = error as NSError
                    var message = error.localizedDescription
                    if let underlyingError = error.userInfo[NSUnderlyingErrorKey] as? NSError {
                        message = "\(message)\n\("UnderlyingError".localize(underlyingError.localizedDescription))"
                    }
                    DispatchQueue.main.async {
                        Utils.alert(title: "Error".localize(), message: message, controller: self)
                    }
                }
            }
        }
    }

    private func savePassphraseAndSegue() {
        let savePassphraseAlert = UIAlertController(
            title: "Done".localize(),
            message: "WantToSaveGitCredential?".localize(),
            preferredStyle: .alert
        )
        savePassphraseAlert.addAction(
            UIAlertAction(title: "No".localize(), style: .default) { _ in
                Defaults.isRememberGitCredentialPassphraseOn = false
                self.passwordStore.gitPassword = nil
                // A key generated on this iPhone has no passphrase; keep the empty one so git never asks.
                self.passwordStore.gitSSHPrivateKeyPassphrase = Defaults.gitSSHKeySource == .generated ? "" : nil
                self.performSegue(withIdentifier: "saveGitServerSettingSegue", sender: self)
            }
        )
        savePassphraseAlert.addAction(
            UIAlertAction(title: "Yes".localize(), style: .destructive) { _ in
                Defaults.isRememberGitCredentialPassphraseOn = true
                self.performSegue(withIdentifier: "saveGitServerSettingSegue", sender: self)
            }
        )
        DispatchQueue.main.async {
            self.present(savePassphraseAlert, animated: true)
        }
    }

    @IBAction
    private func importSSHKey(segue: UIStoryboardSegue) {
        guard let sourceController = segue.source as? KeyImporter, sourceController.isReadyToUse() else {
            return
        }
        importSSHKey(using: sourceController)
    }

    private func importSSHKey(using keyImporter: KeyImporter) {
        DispatchQueue.global(qos: .userInitiated).async { [unowned self] in
            do {
                try keyImporter.importKeys()
                DispatchQueue.main.async {
                    SVProgressHUD.showSuccess(withStatus: "Imported".localize())
                    SVProgressHUD.dismiss(withDelay: 1)
                    Defaults.gitSSHKeySource = type(of: keyImporter).keySource
                    self.keychain.removeContent(for: SSHKeyGenerator.publicKeyKeychainKey)
                    self.gitAuthenticationMethod = .key
                    self.updateSSHKeyCell()
                }
            } catch {
                DispatchQueue.main.async {
                    Utils.alert(title: "Error".localize(), message: error.localizedDescription, controller: self)
                }
            }
        }
    }

    // MARK: - SSH Key Generated on This iPhone

    private var hasSSHKey: Bool {
        keychain.contains(key: SSHKey.PRIVATE.getKeychainKey())
    }

    /// The public key of a key generated here, or worked out from an imported OpenSSH Ed25519 key.
    private var storedSSHPublicKey: String? {
        if let publicKey: String = keychain.get(for: SSHKeyGenerator.publicKeyKeychainKey) {
            return publicKey
        }
        guard let privateKey: String = keychain.get(for: SSHKey.PRIVATE.getKeychainKey()) else {
            return nil
        }
        return try? SSHKeyGenerator.publicKeyLine(fromPrivateKey: privateKey)
    }

    private var sshKeySourceDescription: String {
        switch Defaults.gitSSHKeySource {
        case .generated: return "SshKeySourceGenerated".localize()
        case .url: return "SshKeySourceURL".localize()
        case .armor: return "SshKeySourceArmor".localize()
        case .file: return "SshKeySourceFile".localize()
        case .itunes: return "SshKeySourceFileSharing".localize()
        case .none, .passwordStore: return "SshKeySourceImported".localize()
        }
    }

    /// What the SSH key row and the key's menu say about the key: type, fingerprint, comment and origin.
    /// The row shortens the fingerprint; the menu shows it whole, so it can be compared with `ssh-keygen -l`.
    private func sshKeyDetails(full: Bool) -> String {
        guard hasSSHKey else {
            return "SshKeyNotSetUp".localize()
        }
        var lines: [String] = []
        if let publicKey = storedSSHPublicKey, let info = SSHKeyGenerator.info(ofPublicKeyLine: publicKey) {
            let fingerprint = full ? info.fingerprint : String(info.fingerprint.prefix(17)) + "…"
            lines.append("\(info.type) \(fingerprint)")
            if full, !info.comment.isEmpty {
                lines.append(info.comment)
            }
        }
        lines.append(sshKeySourceDescription)
        return lines.joined(separator: "\n")
    }

    private func updateSSHKeyCell() {
        let text = NSMutableAttributedString(
            string: "SshKey".localize(),
            attributes: [.font: UIFont.preferredFont(forTextStyle: .body), .foregroundColor: UIColor.label]
        )
        text.append(NSAttributedString(
            string: "\n" + sshKeyDetails(full: false),
            attributes: [.font: UIFont.preferredFont(forTextStyle: .footnote), .foregroundColor: UIColor.secondaryLabel]
        ))
        sshLabel?.numberOfLines = 0
        sshLabel?.attributedText = text
        // Grey out the ssh option if no key is present.
        sshLabel?.alpha = hasSSHKey ? 1 : 0.5
        tableView.beginUpdates()
        tableView.endUpdates()
    }

    private func generateSSHKey() {
        guard keychain.contains(key: SSHKey.PRIVATE.getKeychainKey()) else {
            createAndStoreSSHKey()
            return
        }
        let alert = UIAlertController(
            title: "ReplaceSshKey?".localize(),
            message: "ReplaceSshKeyExplanation.".localize(),
            preferredStyle: .alert
        )
        alert.addAction(
            UIAlertAction(title: "Replace".localize(), style: .destructive) { _ in
                self.createAndStoreSSHKey()
            }
        )
        alert.addAction(UIAlertAction.cancel())
        present(alert, animated: true)
    }

    private func createAndStoreSSHKey() {
        let pair = SSHKeyGenerator.generate()
        passwordStore.removeGitSSHKeys()
        keychain.add(string: pair.privateKey, for: SSHKey.PRIVATE.getKeychainKey())
        keychain.add(string: pair.publicKey, for: SSHKeyGenerator.publicKeyKeychainKey)
        // The key has no passphrase; store the empty one so git does not ask for it.
        passwordStore.gitSSHPrivateKeyPassphrase = ""
        Defaults.gitSSHKeySource = .generated
        gitAuthenticationMethod = .key
        updateSSHKeyCell()

        let alert = UIAlertController(
            title: "SshKeyGenerated".localize(),
            message: "SshKeyGeneratedExplanation.".localize(pair.publicKey),
            preferredStyle: .alert
        )
        alert.addAction(
            UIAlertAction(title: "ShareSshPublicKey".localize(), style: .default) { _ in
                self.shareSSHPublicKey()
            }
        )
        alert.addAction(
            UIAlertAction(title: "CopySshPublicKey".localize(), style: .default) { _ in
                self.copySSHPublicKey()
            }
        )
        alert.addAction(UIAlertAction(title: "Done".localize(), style: .cancel))
        present(alert, animated: true)
    }

    private func shareSSHPublicKey() {
        guard let publicKey = storedSSHPublicKey else {
            return
        }
        let activity = UIActivityViewController(activityItems: [publicKey + "\n"], applicationActivities: nil)
        activity.popoverPresentationController?.sourceView = authSSHKeyCell
        activity.popoverPresentationController?.sourceRect = authSSHKeyCell.bounds
        present(activity, animated: true)
    }

    private func copySSHPublicKey() {
        guard let publicKey = storedSSHPublicKey else {
            return
        }
        UIPasteboard.general.string = publicKey
        SVProgressHUD.showSuccess(withStatus: "SshPublicKeyCopied".localize())
        SVProgressHUD.dismiss(withDelay: 1)
    }

    // MARK: - Helper Functions

    /// With a key set up, the menu is about that key; without one, it offers the ways to set one up.
    private func showSSHKeyActionSheet() {
        guard hasSSHKey else {
            showSSHKeySetupSheet(title: "SetUpSshKey".localize())
            return
        }
        let menu = UIAlertController(title: "CurrentSshKey".localize(), message: sshKeyDetails(full: true), preferredStyle: .actionSheet)
        if gitAuthenticationMethod != .key {
            menu.addAction(
                UIAlertAction(title: "UseThisSshKey".localize(), style: .default) { _ in
                    self.gitAuthenticationMethod = .key
                }
            )
        }
        if storedSSHPublicKey != nil {
            menu.addAction(
                UIAlertAction(title: "ShareSshPublicKey".localize(), style: .default) { _ in
                    self.shareSSHPublicKey()
                }
            )
            menu.addAction(
                UIAlertAction(title: "CopySshPublicKey".localize(), style: .default) { _ in
                    self.copySSHPublicKey()
                }
            )
        }
        menu.addAction(
            UIAlertAction(title: "ReplaceSshKeyMenu".localize(), style: .default) { _ in
                self.showSSHKeySetupSheet(title: "ReplaceSshKeyMenuTitle".localize())
            }
        )
        menu.addAction(
            UIAlertAction(title: "RemoveSshKey".localize(), style: .destructive) { _ in
                let alert = UIAlertController.removeConfirmationAlert(title: "RemoveSshKey".localize(), message: "RemoveSshKeyExplanation.".localize()) { _ in
                    self.passwordStore.removeGitSSHKeys()
                    self.gitAuthenticationMethod = .password
                    self.updateSSHKeyCell()
                }
                self.present(alert, animated: true, completion: nil)
            }
        )
        menu.addAction(UIAlertAction.cancel())
        menu.popoverPresentationController?.sourceView = authSSHKeyCell
        menu.popoverPresentationController?.sourceRect = authSSHKeyCell.bounds
        present(menu, animated: true)
    }

    private func showSSHKeySetupSheet(title: String) {
        let optionMenu = UIAlertController(title: title, message: nil, preferredStyle: .actionSheet)
        optionMenu.addAction(
            UIAlertAction(title: "GenerateSshKeyOnDevice".localize(), style: .default) { _ in
                self.generateSSHKey()
            }
        )
        optionMenu.addAction(
            UIAlertAction(title: SSHKeyURLImportTableViewController.menuLabel, style: .default) { _ in
                self.performSegue(withIdentifier: "setGitSSHKeyByURLSegue", sender: self)
            }
        )
        optionMenu.addAction(
            UIAlertAction(title: SSHKeyArmorImportTableViewController.menuLabel, style: .default) { _ in
                self.performSegue(withIdentifier: "setGitSSHKeyByArmorSegue", sender: self)
            }
        )
        optionMenu.addAction(
            UIAlertAction(title: SSHKeyFileImportTableViewController.menuLabel, style: .default) { _ in
                self.performSegue(withIdentifier: "setGitSSHKeyByFileSegue", sender: self)
            }
        )

        if isReadyToUse() {
            optionMenu.addAction(
                UIAlertAction(title: "\(Self.menuLabel) (\("Import".localize()))", style: .default) { _ in
                    self.importSSHKey(using: self)
                }
            )
        } else {
            optionMenu.addAction(
                UIAlertAction(title: "\(Self.menuLabel) (\("Tips".localize()))", style: .default) { _ in
                    let title = "Tips".localize()
                    let message = "SshCopyPrivateKeyToPass.".localize()
                    Utils.alert(title: title, message: message, controller: self)
                }
            )
        }

        optionMenu.addAction(UIAlertAction.cancel())
        optionMenu.popoverPresentationController?.sourceView = authSSHKeyCell
        optionMenu.popoverPresentationController?.sourceRect = authSSHKeyCell.bounds
        present(optionMenu, animated: true)
    }

    private func updateAuthenticationMethodCheckView(for method: GitAuthenticationMethod) {
        let passwordCheckView = authPasswordCell.viewWithTag(1001)
        let sshKeyCheckView = authSSHKeyCell.viewWithTag(1001)

        switch method {
        case .password:
            passwordCheckView?.isHidden = false
            sshKeyCheckView?.isHidden = true
        case .key:
            passwordCheckView?.isHidden = true
            sshKeyCheckView?.isHidden = false
        }
    }

    private func showGitURLFormatHelp() {
        let message = """
        https://example.com[:port]/project.git
        ssh://[user@]server[:port]/project.git
        [user@]server:project.git (no scheme)
        """
        Utils.alert(title: "Git URL Format", message: message, controller: self)
    }
}

extension GitRepositorySettingsTableViewController: KeyImporter {
    static let keySource = KeySource.itunes
    static let label = "ITunesFileSharing".localize()

    func isReadyToUse() -> Bool {
        KeyFileManager.PrivateSSH.doesKeyFileExist()
    }

    func importKeys() throws {
        try KeyFileManager.PrivateSSH.importKeyFromFileSharing()
    }
}
