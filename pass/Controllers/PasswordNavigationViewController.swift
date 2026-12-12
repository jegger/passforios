//
//  PasswordNavigationViewController.swift
//  pass
//
//  Created by Mingshen Sun on 17/1/2021.
//  Copyright © 2021 Bob Sun. All rights reserved.
//

import passKit
import SVProgressHUD
import UIKit
import UserNotifications

extension UIStoryboard {
    static var passwordNavigationViewController: PasswordNavigationViewController {
        UIStoryboard(name: "Main", bundle: nil).instantiateViewController(withIdentifier: "passwordNavigation") as! PasswordNavigationViewController
    }
}

class PasswordNavigationViewController: UIViewController {
    @IBOutlet var tableView: UITableView!

    var dataSource: PasswordNavigationDataSource?
    var parentPasswordEntity: PasswordEntity? {
        didSet {
            parentPath = parentPasswordEntity?.path
        }
    }

    // preserve parent path so it can be reloaded even if the parentPasswordEntity is deleted during the update process
    private var parentPath: String?

    var viewingUnsyncedPasswords = false
    var tapTabBarTime: TimeInterval = 0
    var searchText: String?

    lazy var passwordManager = PasswordManager(viewController: self)

    lazy var searchController: UISearchController = {
        let uiSearchController = UISearchController(searchResultsController: nil)
        uiSearchController.searchBar.isTranslucent = true
        uiSearchController.obscuresBackgroundDuringPresentation = false
        uiSearchController.searchBar.sizeToFit()
        uiSearchController.searchBar.returnKeyType = .done
        uiSearchController.searchBar.searchTextField.clearButtonMode = .whileEditing
        return uiSearchController
    }()

    lazy var searchBar: UISearchBar = self.searchController.searchBar

    lazy var refreshControl: UIRefreshControl = {
        let refreshControl = UIRefreshControl()
        refreshControl.addTarget(self, action: #selector(handleRefreshControl), for: .valueChanged)
        return refreshControl
    }()

    lazy var addPasswordUIBarButtonItem: UIBarButtonItem = {
        var addPasswordUIBarButtonItem = UIBarButtonItem()
        let addPasswordButton = UIButton(type: .system)
        let plusImage = UIImage(systemName: "plus.circle", withConfiguration: UIImage.SymbolConfiguration(weight: .regular))
        addPasswordButton.setImage(plusImage, for: .normal)
        addPasswordButton.addTarget(self, action: #selector(addPasswordAction), for: .touchDown)
        addPasswordUIBarButtonItem.customView = addPasswordButton
        return addPasswordUIBarButtonItem
    }()

    lazy var gestureRecognizer: UILongPressGestureRecognizer = {
        let recognizer = UILongPressGestureRecognizer(target: self, action: #selector(longPressAction))
        recognizer.minimumPressDuration = 0.6
        return recognizer
    }()

    override func viewDidLoad() {
        super.viewDidLoad()
        searchBar.delegate = self
        configureTableView(in: parentPasswordEntity)
        configureNotification()
        configureSearchBar()
        configureNavigationBar()
        requestNotificationPermission()
    }

    private func requestNotificationPermission() {
        // Ask for permission to receive notifications
        let notificationCenter = UNUserNotificationCenter.current()
        let permissionOptions = UNAuthorizationOptions(arrayLiteral: .alert)
        notificationCenter.requestAuthorization(options: permissionOptions) { _, _ in }

        // Register notification action
        let copyAction = UNNotificationAction(
            identifier: Globals.otpNotificationCopyAction,
            title: "CopyToPasteboard".localize(),
            options: UNNotificationActionOptions(rawValue: 0)
        )
        let otpCategory = UNNotificationCategory(
            identifier: Globals.otpNotificationCategory,
            actions: [copyAction],
            intentIdentifiers: [],
            hiddenPreviewsBodyPlaceholder: "",
            options: []
        )
        notificationCenter.setNotificationCategories([otpCategory])
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        tabBarController?.delegate = self
        configureNavigationItem()
        configureTabBarItem()
        configureNavigationBar()
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        if let text = searchText, !text.isEmpty {
            DispatchQueue.main.async {
                self.searchBar.text = text
                self.searchController.isActive = true
                self.searchBar.becomeFirstResponder()
            }
        }
        syncQuietlyIfDue()
    }

    private func configureSearchBar() {
        if Defaults.isShowFolderOn {
            searchBar.scopeButtonTitles = SearchBarScope.allCases.map(\.localizedName)
        } else {
            searchBar.scopeButtonTitles = nil
        }
    }

    private func configureTableView(in dir: PasswordEntity?) {
        configureTableViewDataSource(in: dir, isShowFolder: Defaults.isShowFolderOn)
        tableView.addGestureRecognizer(gestureRecognizer)
        tableView.delegate = self
        tableView.layoutIfNeeded()
        tableView.contentInset.top = 8
        let atribbutedTitle = "LastSynced".localize() + ": \(PasswordStore.shared.lastSyncedTimeString)"
        refreshControl.attributedTitle = NSAttributedString(string: atribbutedTitle)
        tableView.refreshControl = refreshControl
    }

    private func configureTableViewDataSource(in dir: PasswordEntity?, isShowFolder: Bool) {
        var passwordTableEntries: [PasswordTableEntry]
        if isShowFolder {
            passwordTableEntries = PasswordStore.shared.fetchPasswordEntityCoreData(parent: dir).compactMap { PasswordTableEntry($0) }
        } else {
            passwordTableEntries = PasswordStore.shared.fetchPasswordEntityCoreData(withDir: false).compactMap { PasswordTableEntry($0) }
        }
        dataSource = PasswordNavigationDataSource(entries: passwordTableEntries)
        tableView.dataSource = dataSource
    }

    private func configureTabBarItem() {
        guard let tabBarItem = navigationController?.tabBarItem else {
            return
        }
        if #available(iOS 15.0, *) {
            tabBarItem.scrollEdgeAppearance = tabBarItem.standardAppearance
        }

        let numberOfLocalCommits = PasswordStore.shared.numberOfLocalCommits
        if numberOfLocalCommits != 0 {
            tabBarItem.badgeValue = "\(numberOfLocalCommits)"
        } else {
            tabBarItem.badgeValue = nil
        }
    }

    private func configureNavigationItem() {
        if isRootViewController() {
            navigationItem.largeTitleDisplayMode = .automatic
            navigationItem.title = "PasswordStore".localize()
        } else {
            navigationItem.largeTitleDisplayMode = .never
            navigationItem.title = parentPasswordEntity?.name
        }
        if viewingUnsyncedPasswords {
            navigationItem.title = "Unsynced"
        }

        navigationItem.hidesSearchBarWhenScrolling = false
        navigationItem.rightBarButtonItem = addPasswordUIBarButtonItem
        navigationItem.searchController = searchController
        if #available(iOS 26.0, *) {
            updateLargeSubtitle()
        }
    }

    private func configureNavigationBar() {
        guard let navigationBar = navigationController?.navigationBar else {
            return
        }

        guard PasswordStore.shared.numberOfLocalCommits != 0 else {
            return
        }

        let tapNavigationBarGestureRecognizer = UITapGestureRecognizer(target: self, action: #selector(didTapNavigationBar))
        tapNavigationBarGestureRecognizer.cancelsTouchesInView = false
        navigationBar.addGestureRecognizer(tapNavigationBarGestureRecognizer)
    }

    private func isRootViewController() -> Bool {
        navigationController?.viewControllers.count == 1
    }

    private func configureNotification() {
        let notificationCenter = NotificationCenter.default
        // Reset the data table if some password (maybe another one) has been updated.
        notificationCenter.addObserver(self, selector: #selector(actOnPossiblePasswordStoreUpdate), name: .passwordStoreUpdated, object: nil)
        // Reset the data table if the disaply settings have been changed.
        notificationCenter.addObserver(self, selector: #selector(actOnReloadTableViewRelatedNotification), name: .passwordDisplaySettingChanged, object: nil)
        // Search entrypoint for home screen quick action.
        notificationCenter.addObserver(self, selector: #selector(actOnSearchNotification), name: .passwordSearch, object: nil)
        // A Siri shortcut can change the state of the app in the background. Hence, reload when opening the app.
        notificationCenter.addObserver(self, selector: #selector(actOnPossiblePasswordStoreUpdate), name: UIApplication.willEnterForegroundNotification, object: nil)
        // Sync with remote done.
        notificationCenter.addObserver(self, selector: #selector(actOnPasswordStoreSyncSucceeded), name: .passwordStoreSyncSucceeded, object: nil)
        // Sync quietly whenever the app comes back.
        notificationCenter.addObserver(self, selector: #selector(syncQuietlyIfDue), name: UIApplication.didBecomeActiveNotification, object: nil)
    }

    /// Pulls (and pushes local commits) without blocking the list; only the root list does it, and
    /// only says how it went in the title's subtitle.
    @objc
    func syncQuietlyIfDue() {
        guard isRootViewController(), viewIfLoaded?.window != nil else {
            return
        }
        QuietSync.shared.runIfDue(
            onStart: { [weak self] in
                self?.showSyncStatus("SyncingQuietly".localize())
            },
            completion: { [weak self] error in
                guard let self else {
                    return
                }
                if error == nil {
                    showSyncStatus(nil)
                } else {
                    // Kept until the next sync; pull to refresh shows the full error.
                    showSyncStatus("QuietSyncFailed".localize())
                }
                configureTabBarItem()
            }
        )
    }

    private func showSyncStatus(_ status: String?) {
        syncStatus = status
        if #available(iOS 26.0, *) {
            navigationItem.subtitle = status
            updateLargeSubtitle()
        } else {
            navigationItem.prompt = status
        }
    }

    // MARK: - Signing Profile Expiry

    private var syncStatus: String?
    var signingProfile = SigningProfile.embedded()

    /// Above the search bar of the root list: until when this installation opens, with an info button.
    /// A running or failed quiet sync takes the line's text for as long as it has something to say.
    @available(iOS 26.0, *)
    func updateLargeSubtitle() {
        guard isRootViewController(), let signingProfile else {
            navigationItem.largeSubtitleView = nil
            return
        }
        let text: String
        var color = UIColor.secondaryLabel
        if let syncStatus {
            text = syncStatus
        } else {
            let date = DateFormatter.localizedString(from: signingProfile.expirationDate, dateStyle: .medium, timeStyle: .none)
            let soon = signingProfile.isExpiringSoon()
            text = (soon ? "AppReinstallBefore" : "AppValidUntil").localize(date)
            color = soon ? .systemOrange : .secondaryLabel
        }
        // The line lies under the navigation bar's own views, which take every touch on it, so the button
        // never sees one: `didTapSigningLine` catches taps there instead. The button only draws.
        var configuration = UIButton.Configuration.plain()
        configuration.contentInsets = .zero
        configuration.titleLineBreakMode = .byTruncatingTail
        configuration.attributedTitle = AttributedString(text, attributes: AttributeContainer([
            .font: UIFont.preferredFont(forTextStyle: .subheadline),
            .foregroundColor: color,
        ]))
        configuration.image = UIImage(systemName: "info.circle")
        configuration.preferredSymbolConfigurationForImage = UIImage.SymbolConfiguration(textStyle: .subheadline)
        configuration.imagePlacement = .trailing
        configuration.imagePadding = 6
        let button = UIButton(configuration: configuration)
        button.contentHorizontalAlignment = .leading
        button.accessibilityLabel = text
        button.accessibilityHint = "AppSigningTitle".localize()
        button.sizeToFit()
        navigationItem.largeSubtitleView = button
        installSigningLineTap()
    }

    private var signingLineTap: UITapGestureRecognizer?

    @available(iOS 26.0, *)
    private func installSigningLineTap() {
        guard signingLineTap == nil, let container = navigationController?.view else {
            return
        }
        let tap = UITapGestureRecognizer(target: self, action: #selector(didTapSigningLine(_:)))
        tap.cancelsTouchesInView = false
        container.addGestureRecognizer(tap)
        signingLineTap = tap
    }

    @objc
    private func didTapSigningLine(_ tap: UITapGestureRecognizer) {
        guard #available(iOS 26.0, *), signingLineHit(at: tap.location(in: nil)) else {
            return
        }
        showSigningProfileDetails()
    }

    /// Whether a point in window coordinates lies on the line above the search bar, with some room
    /// above and below for a finger.
    @available(iOS 26.0, *)
    func signingLineHit(at point: CGPoint) -> Bool {
        guard isRootViewController(), presentedViewController == nil, !searchController.isActive,
              let line = navigationItem.largeSubtitleView, line.window != nil, !line.isHidden, line.alpha > 0.01 else {
            return false
        }
        return line.convert(line.bounds, to: nil).insetBy(dx: -8, dy: -8).contains(point)
    }

    private func showSigningProfileDetails() {
        guard let signingProfile else {
            return
        }
        let date = DateFormatter.localizedString(from: signingProfile.expirationDate, dateStyle: .long, timeStyle: .short)
        let message = String(format: "AppSigningDetails.".localize(), date, signingProfile.daysLeft(), signingProfile.teamName)
        Utils.alert(title: "AppSigningTitle".localize(), message: message, controller: self)
    }

    @objc
    func addPasswordAction(_: Any?) {
        if shouldPerformSegue(withIdentifier: "addPasswordSegue", sender: self) {
            performSegue(withIdentifier: "addPasswordSegue", sender: self)
        }
    }

    @objc
    func didTapNavigationBar(_ sender: UITapGestureRecognizer) {
        let location = sender.location(in: navigationController?.navigationBar)
        let hitView = navigationController?.navigationBar.hitTest(location, with: nil)
        guard String(describing: hitView).contains("UINavigationBarContentView") else {
            return
        }

        let alertController = UIAlertController(title: nil, message: nil, preferredStyle: .actionSheet)
        let allAction = UIAlertAction(title: "All Passwords", style: .default) { _ in
            self.configureTableView(in: self.parentPasswordEntity)
            self.tableView.reloadData()
            self.viewingUnsyncedPasswords = false
            self.configureNavigationItem()
        }
        let unsyncedAction = UIAlertAction(title: "Unsynced Passwords", style: .default) { _ in
            self.dataSource?.showUnsyncedTableEntries()
            self.tableView.reloadData()
            self.viewingUnsyncedPasswords = true
            self.configureNavigationItem()
        }
        let cancelAction = UIAlertAction.cancel()

        alertController.addAction(allAction)
        alertController.addAction(unsyncedAction)
        alertController.addAction(cancelAction)

        present(alertController, animated: true)
    }

    @objc
    func longPressAction(_ gesture: UILongPressGestureRecognizer) {
        if gesture.state == UIGestureRecognizer.State.began {
            let touchPoint = gesture.location(in: tableView)
            if let indexPath = tableView.indexPathForRow(at: touchPoint) {
                guard let dataSource else {
                    return
                }
                let passwordTableEntry = dataSource.getPasswordTableEntry(at: indexPath)
                if passwordTableEntry.isDir {
                    return
                }
                passwordManager.providePasswordPasteboard(with: passwordTableEntry.passwordEntity.path)
            }
        }
    }

    @objc
    func actOnSearchNotification() {
        searchBar.becomeFirstResponder()
    }

    @objc
    func handleRefreshControl() {
        syncPasswords()
        DispatchQueue.main.async {
            self.refreshControl.endRefreshing()
        }
    }
}

extension PasswordNavigationViewController: UITableViewDelegate {
    func tableView(_: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)
        guard let dataSource else {
            return
        }
        let entry = dataSource.getPasswordTableEntry(at: indexPath)
        if entry.isDir {
            showDir(in: entry)
        } else {
            showPasswordDetail(at: entry)
        }
        searchController.isActive = false
    }

    /// Swipe left on an entry to delete it. Deleting needs no decryption, so no key or token is asked for;
    /// a confirmation is. Folders are not offered: they go away with their last entry.
    func tableView(_ tableView: UITableView, trailingSwipeActionsConfigurationForRowAt indexPath: IndexPath) -> UISwipeActionsConfiguration? {
        guard let entry = dataSource?.getPasswordTableEntry(at: indexPath), !entry.isDir else {
            return nil
        }
        let delete = UIContextualAction(style: .destructive, title: "Delete".localize()) { [weak self] _, _, completion in
            self?.confirmDeletion(of: entry, sourceView: tableView.cellForRow(at: indexPath) ?? tableView, completion: completion)
        }
        delete.image = UIImage(systemName: "trash")
        let configuration = UISwipeActionsConfiguration(actions: [delete])
        // A full swipe only opens the action; deleting always takes the confirmation.
        configuration.performsFirstActionWithFullSwipe = false
        return configuration
    }

    private func confirmDeletion(of entry: PasswordTableEntry, sourceView: UIView, completion: @escaping (Bool) -> Void) {
        let name = entry.categoryText.isEmpty ? entry.title : "\(entry.categoryText) > \(entry.title)"
        let alert = UIAlertController(
            title: "DeletePassword?".localize(),
            message: "DeletePasswordFromList.".localize(name),
            preferredStyle: .actionSheet
        )
        alert.addAction(
            UIAlertAction(title: "Delete".localize(), style: .destructive) { [weak self] _ in
                do {
                    try PasswordStore.shared.delete(passwordEntity: entry.passwordEntity)
                    completion(true)
                } catch {
                    completion(false)
                    if let self {
                        Utils.alert(title: "Error".localize(), message: error.localizedDescription, controller: self)
                    }
                }
            }
        )
        alert.addAction(UIAlertAction(title: "Cancel".localize(), style: .cancel) { _ in
            completion(false)
        })
        alert.popoverPresentationController?.sourceView = sourceView
        alert.popoverPresentationController?.sourceRect = sourceView.bounds
        (presentedViewController ?? self).present(alert, animated: true)
    }

    func showDir(in entry: PasswordTableEntry) {
        let passwordNavigationViewController = UIStoryboard.passwordNavigationViewController
        passwordNavigationViewController.parentPasswordEntity = entry.passwordEntity
        navigationController?.pushViewController(passwordNavigationViewController, animated: true)
    }

    func showPasswordDetail(at entry: PasswordTableEntry) {
        let segueIdentifier = "showPasswordDetail"
        let sender = entry.passwordEntity
        if shouldPerformSegue(withIdentifier: segueIdentifier, sender: sender) {
            performSegue(withIdentifier: segueIdentifier, sender: sender)
        }
    }

    func tableView(_: UITableView, estimatedHeightForRowAt _: IndexPath) -> CGFloat {
        UITableView.automaticDimension
    }

    func tableView(_: UITableView, heightForRowAt _: IndexPath) -> CGFloat {
        UITableView.automaticDimension
    }

    func tableView(_: UITableView, heightForHeaderInSection _: Int) -> CGFloat {
        UITableView.automaticDimension
    }

    func tableView(_: UITableView, estimatedHeightForHeaderInSection _: Int) -> CGFloat {
        UITableView.automaticDimension
    }
}

extension PasswordNavigationViewController {
    override func prepare(for segue: UIStoryboardSegue, sender: Any?) {
        if segue.identifier == "showPasswordDetail" {
            if let viewController = segue.destination as? PasswordDetailTableViewController {
                viewController.passwordEntity = sender as? PasswordEntity
            }
        } else if segue.identifier == "addPasswordSegue" {
            if let navController = segue.destination as? UINavigationController,
               let viewController = navController.topViewController as? AddPasswordTableViewController,
               let path = parentPasswordEntity?.path {
                viewController.defaultDirPrefix = "\(path)/"
            }
        }
    }

    override func shouldPerformSegue(withIdentifier identifier: String, sender _: Any?) -> Bool {
        if identifier == "showPasswordDetail" {
            guard Defaults.isYubiKeyEnabled || PGPAgent.shared.isPrepared else {
                Utils.alert(title: "CannotShowPassword".localize(), message: "PgpKeyNotSet.".localize(), controller: self)
                return false
            }
        } else if identifier == "addPasswordSegue" {
            guard PGPAgent.shared.isPrepared, PasswordStore.shared.gitRepository != nil else {
                Utils.alert(title: "CannotAddPassword".localize(), message: "MakeSurePgpAndGitProperlySet.".localize(), controller: self)
                return false
            }
        }
        return true
    }

    @IBAction
    private func cancelAddPassword(segue _: UIStoryboardSegue) {}

    @IBAction
    private func cancelEditPassword(segue _: UIStoryboardSegue) {}

    @IBAction
    private func saveEditPassword(segue _: UIStoryboardSegue) {}

    @IBAction
    private func saveAddPassword(segue: UIStoryboardSegue) {
        if let controller = segue.source as? AddPasswordTableViewController {
            passwordManager.addPassword(with: controller.password!)
        }
    }
}

extension PasswordNavigationViewController {
    @objc
    func actOnReloadTableViewRelatedNotification() {
        DispatchQueue.main.async {
            self.navigationController?.popToRootViewController(animated: true)
            self.resetViews()
        }
    }

    @objc
    func actOnPossiblePasswordStoreUpdate() {
        DispatchQueue.main.async {
            if let path = self.parentPath {
                // reload parent because all PasswordEntities are re-created on PasswordStore update
                self.parentPasswordEntity = PasswordStore.shared.fetchPasswordEntity(with: path)

                // pop to the root controller if the parent does not exist anymore
                if self.parentPasswordEntity == nil {
                    self.navigationController?.popToRootViewController(animated: true)
                }
            }

            self.resetViews()
        }
    }

    @objc
    func actOnPasswordStoreSyncSucceeded() {
        DispatchQueue.main.async {
            self.configureTabBarItem()
        }
    }

    func resetViews() {
        configureTableView(in: parentPasswordEntity)
        tableView.layoutIfNeeded()
        tableView.reloadData()
        configureNavigationItem()
        configureTabBarItem()
        configureNavigationBar()
        configureSearchBar()
    }
}

extension PasswordNavigationViewController: UISearchBarDelegate {
    func search(matching text: String) {
        searchText = text
        dataSource?.showTableEntries(matching: text)
        tableView.reloadData()
    }

    func activateSearch(_ selectedScope: Int?) {
        if selectedScope == SearchBarScope.all.rawValue {
            configureTableViewDataSource(in: nil, isShowFolder: false)
        } else {
            configureTableViewDataSource(in: parentPasswordEntity, isShowFolder: true)
        }
        dataSource?.isSearchActive = true
        tableView.reloadData()
    }

    func searchBar(_ searchBar: UISearchBar, selectedScopeButtonIndexDidChange selectedScope: Int) {
        activateSearch(selectedScope)
        search(matching: searchBar.text ?? "")
    }

    func searchBarTextDidBeginEditing(_ searchBar: UISearchBar) {
        if Defaults.searchDefault == .all {
            searchBar.selectedScopeButtonIndex = SearchBarScope.all.rawValue
        } else {
            searchBar.selectedScopeButtonIndex = SearchBarScope.current.rawValue
        }
        activateSearch(searchBar.selectedScopeButtonIndex)
        search(matching: searchBar.text ?? "")
    }

    func searchBar(_: UISearchBar, textDidChange searchText: String) {
        search(matching: searchText)
    }

    func searchBarSearchButtonClicked(_ searchBar: UISearchBar) {
        searchBar.resignFirstResponder()
    }

    func searchBarCancelButtonClicked(_: UISearchBar) {
        cancelSearch()
    }

    func cancelSearch() {
        configureTableView(in: parentPasswordEntity)
        dataSource?.isSearchActive = false
        searchText = nil
        tableView.reloadData()
    }
}

extension PasswordNavigationViewController: UITabBarControllerDelegate {
    func tabBarController(_: UITabBarController, didSelect viewController: UIViewController) {
        if viewController == navigationController {
            let currentTime = Date().timeIntervalSince1970
            let duration = currentTime - tapTabBarTime
            tapTabBarTime = currentTime
            if duration < 0.35, tableView.numberOfSections > 0 {
                let topIndexPath = IndexPath(row: 0, section: 0)
                tableView.scrollToRow(at: topIndexPath, at: .bottom, animated: true)
                tapTabBarTime = 0
            }
        }
    }
}

extension PasswordNavigationViewController: PasswordAlertPresenter {
    private func syncPasswords() {
        guard QuietSync.shared.begin() else {
            // A quiet sync is running; its result shows up in the list.
            return
        }
        showSyncStatus(nil)
        guard PasswordStore.shared.repositoryExists() else {
            QuietSync.shared.end()
            DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(800)) {
                Utils.alert(title: "Error".localize(), message: "NoPasswordStore.".localize(), controller: self, completion: nil)
            }
            return
        }
        SVProgressHUD.setDefaultMaskType(.black)
        SVProgressHUD.setDefaultStyle(.light)
        SVProgressHUD.show(withStatus: "SyncingPasswordStore".localize())
        let keychain = AppKeychain.shared
        var gitCredential: GitCredential {
            GitCredential.from(
                authenticationMethod: Defaults.gitAuthenticationMethod,
                userName: Defaults.gitUsername,
                keyStore: keychain
            )
        }
        DispatchQueue.global(qos: .userInitiated).async { [unowned self] in
            defer {
                DispatchQueue.main.async {
                    QuietSync.shared.end()
                }
            }
            do {
                let pullOptions = gitCredential.getCredentialOptions(passwordProvider: present)
                try PasswordStore.shared.pullRepository(options: pullOptions) { git_transfer_progress, _ in
                    DispatchQueue.main.async {
                        SVProgressHUD.showProgress(Float(git_transfer_progress.pointee.received_objects) / Float(git_transfer_progress.pointee.total_objects), status: "PullingFromRemoteRepository".localize())
                    }
                }
                if PasswordStore.shared.numberOfLocalCommits > 0 {
                    let pushOptions = gitCredential.getCredentialOptions(passwordProvider: present)
                    try PasswordStore.shared.pushRepository(options: pushOptions) { current, total, _, _ in
                        DispatchQueue.main.async {
                            SVProgressHUD.showProgress(Float(current) / Float(total), status: "PushingToRemoteRepository".localize())
                        }
                    }
                }
                DispatchQueue.main.async {
                    NotificationCenter.default.post(name: .passwordStoreSyncSucceeded, object: nil)
                    SVProgressHUD.showSuccess(withStatus: "Done".localize())
                    SVProgressHUD.dismiss(withDelay: 1)
                }
            } catch let error as NSError {
                gitCredential.delete()
                DispatchQueue.main.async {
                    SVProgressHUD.dismiss()
                    var message = error.localizedDescription
                    if let underlyingError = error.userInfo[NSUnderlyingErrorKey] as? NSError {
                        message = message | "UnderlyingError".localize(underlyingError.localizedDescription)
                        if underlyingError.localizedDescription.contains("WrongPassphrase".localize()) {
                            message = message | "RecoverySuggestion.".localize()
                        }
                    }
                    if let mergeConflictFiles = error.userInfo[GTPullMergeConflictedFiles] as? NSArray {
                        let mergeConflictFilesString = mergeConflictFiles.componentsJoined(by: ", ")
                        message = message | "MergeConflictError".localize(mergeConflictFilesString)
                    }
                    DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(800)) {
                        Utils.alert(title: "Error".localize(), message: message, controller: self, completion: nil)
                    }
                }
            }
        }
    }
}
