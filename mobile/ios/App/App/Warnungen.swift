import BackgroundTasks
import Capacitor
import JavaScriptCore
import UIKit
import UserNotifications

/// Prüft im Hintergrund, ob Lücken in den ausgewählten Produkten neu angegriffen werden.
/// Lädt eine für alle Geräte gleiche Datei und vergleicht sie auf dem Gerät mit der Auswahl (check.js).
enum Pruefer {
    static let aufgabe = "io.github.squaredp.itsicherheitsradar.pruefung"
    static let quelle = URL(string: "https://raw.githubusercontent.com/SquaredP/it-sicherheitsradar/data/alert.json")!
    /// Ziel einer angetippten Mitteilung, bis die Oberfläche es abholt
    @MainActor static var ziel: String?

    private static let speicher = UserDefaults.standard
    static var bekannt: [String]? {
        get { speicher.stringArray(forKey: "warnungen.bekannt") }
        set { speicher.set(newValue, forKey: "warnungen.bekannt") }
    }
    static var konten: Int {
        get { speicher.integer(forKey: "warnungen.konten") }
        set { speicher.set(newValue, forKey: "warnungen.konten") }
    }
    static var zuletzt: Date? {
        get { speicher.object(forKey: "warnungen.zuletzt") as? Date }
        set { speicher.set(newValue, forKey: "warnungen.zuletzt") }
    }

    struct Mitteilung: Decodable { let id, ziel, titel, text: String }
    struct Ergebnis: Decodable { let mitteilungen: [Mitteilung]; let anzahl: Int; let bekannt: [String] }
    struct Fehler: LocalizedError { let errorDescription: String? }

    /// Muss vor dem Ende des App-Starts laufen
    static func registrieren() {
        BGTaskScheduler.shared.register(forTaskWithIdentifier: aufgabe, using: nil) { task in
            planen()
            let arbeit = Task {
                let ok = (try? await pruefen()) != nil
                task.setTaskCompleted(success: ok)
            }
            task.expirationHandler = { arbeit.cancel() }
        }
        NotificationCenter.default.addObserver(forName: UIApplication.didEnterBackgroundNotification, object: nil, queue: .main) { _ in planen() }
    }

    /// Frühestens in 30 Minuten; den tatsächlichen Zeitpunkt bestimmt iOS
    static func planen() {
        let anfrage = BGAppRefreshTaskRequest(identifier: aufgabe)
        anfrage.earliestBeginDate = Date(timeIntervalSinceNow: 30 * 60)
        try? BGTaskScheduler.shared.submit(anfrage)
    }

    @discardableResult
    static func pruefen() async throws -> Ergebnis {
        var anfrage = URLRequest(url: quelle, cachePolicy: .reloadRevalidatingCacheData, timeoutInterval: 20)
        anfrage.setValue("application/json", forHTTPHeaderField: "Accept")
        let (daten, antwort) = try await URLSession.shared.data(for: anfrage)
        guard (antwort as? HTTPURLResponse)?.statusCode == 200, let text = String(data: daten, encoding: .utf8) else {
            throw Fehler(errorDescription: "Daten nicht erreichbar")
        }
        // Auswahl und Markierungen, die native.js in der App sichert
        let auswahl = speicher.string(forKey: "CapacitorStorage.sr") ?? "{}"
        // Beim allerersten Mal nichts melden, nur den Stand merken
        let erstesMal = bekannt == nil
        let merkliste = String(data: try JSONEncoder().encode(bekannt ?? []), encoding: .utf8) ?? "[]"
        let ergebnis = try auswerten(text, auswahl, merkliste)
        try Task.checkCancellation()

        let zentrale = UNUserNotificationCenter.current()
        if !erstesMal {
            for m in ergebnis.mitteilungen {
                let inhalt = UNMutableNotificationContent()
                inhalt.title = m.titel
                inhalt.body = m.text
                inhalt.sound = .default
                inhalt.userInfo = ["ziel": m.ziel]
                try await zentrale.add(UNNotificationRequest(identifier: m.id, content: inhalt, trigger: nil))
            }
        }
        bekannt = ergebnis.bekannt
        zuletzt = Date()
        try? await zentrale.setBadgeCount(ergebnis.anzahl + konten)
        return ergebnis
    }

    private static func auswerten(_ meldungen: String, _ auswahl: String, _ merkliste: String) throws -> Ergebnis {
        guard let pfad = Bundle.main.url(forResource: "check", withExtension: "js", subdirectory: "public"),
              let js = JSContext() else { throw Fehler(errorDescription: "check.js fehlt") }
        js.evaluateScript(try String(contentsOf: pfad, encoding: .utf8))
        let wert = js.objectForKeyedSubscript("pruefung")?.call(withArguments: [meldungen, auswahl, merkliste])
        if let fehler = js.exception { throw Fehler(errorDescription: fehler.toString()) }
        guard let antwort = wert?.toString()?.data(using: .utf8) else { throw Fehler(errorDescription: "Keine Antwort") }
        return try JSONDecoder().decode(Ergebnis.self, from: antwort)
    }
}

/// Verbindung zur Oberfläche (window.Capacitor.Plugins.Warnungen)
@objc(WarnungenPlugin)
public class WarnungenPlugin: CAPPlugin, CAPBridgedPlugin {
    public let identifier = "WarnungenPlugin"
    public let jsName = "Warnungen"
    public let pluginMethods: [CAPPluginMethod] = [
        CAPPluginMethod(name: "status", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "erlauben", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "stand", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "ziel", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "einstellungen", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "testlauf", returnType: CAPPluginReturnPromise)
    ]

    override public func load() {
        NotificationCenter.default.addObserver(forName: .mitteilungGetippt, object: nil, queue: .main) { [weak self] _ in
            self?.bridge?.webView?.evaluateJavaScript("window.SR_ZIEL && window.SR_ZIEL(); null")
        }
    }

    @objc func status(_ call: CAPPluginCall) {
        Task { @MainActor in
            let e = await UNUserNotificationCenter.current().notificationSettings()
            let erlaubnis: String
            switch e.authorizationStatus {
            case .authorized, .provisional, .ephemeral: erlaubnis = "erlaubt"
            case .denied: erlaubnis = "verweigert"
            default: erlaubnis = "offen"
            }
            var antwort: [String: Any] = ["erlaubnis": erlaubnis, "hintergrund": UIApplication.shared.backgroundRefreshStatus == .available]
            if let z = Pruefer.zuletzt { antwort["zuletzt"] = ISO8601DateFormatter().string(from: z) }
            call.resolve(antwort)
        }
    }

    @objc func erlauben(_ call: CAPPluginCall) {
        var optionen: UNAuthorizationOptions = [.alert, .badge, .sound]
        #if DEBUG
        if call.getBool("ohneFrage") == true { optionen.insert(.provisional) } // für den Test im Simulator
        #endif
        let gewuenscht = optionen
        Task {
            do {
                let ok = try await UNUserNotificationCenter.current().requestAuthorization(options: gewuenscht)
                if ok { Pruefer.planen() }
                call.resolve(["erlaubt": ok])
            } catch { call.reject(error.localizedDescription) }
        }
    }

    /// Die Oberfläche zeigt den aktuellen Stand: Zahl setzen, Gezeigtes merken, erledigte Mitteilungen entfernen
    @objc func stand(_ call: CAPPluginCall) {
        let ids = (call.getArray("ids") ?? []).compactMap { $0 as? String }
        Pruefer.konten = call.getInt("konten") ?? 0
        Pruefer.bekannt = Array(Set((Pruefer.bekannt ?? []) + ids))
        let anzahl = call.getInt("anzahl") ?? 0
        Task { @MainActor in
            let zentrale = UNUserNotificationCenter.current()
            try? await zentrale.setBadgeCount(anzahl)
            if UIApplication.shared.applicationState == .active { zentrale.removeAllDeliveredNotifications() }
            call.resolve()
        }
    }

    @objc func ziel(_ call: CAPPluginCall) {
        Task { @MainActor in
            call.resolve(Pruefer.ziel.map { ["ziel": $0] } ?? [:])
            Pruefer.ziel = nil
        }
    }

    @objc func einstellungen(_ call: CAPPluginCall) {
        Task { @MainActor in
            if let url = URL(string: UIApplication.openSettingsURLString) { await UIApplication.shared.open(url) }
            call.resolve()
        }
    }

    /// Nur im Testbau: vergisst Meldungen, prüft wie im Hintergrund und nennt die zugestellten Mitteilungen
    @objc func testlauf(_ call: CAPPluginCall) {
        #if DEBUG
        let vergessen = Set((call.getArray("vergessen") ?? []).compactMap { $0 as? String })
        Task {
            do {
                Pruefer.bekannt = (Pruefer.bekannt ?? []).filter { !vergessen.contains($0) }
                let e = try await Pruefer.pruefen()
                try await Task.sleep(nanoseconds: 1_500_000_000)
                let da = await UNUserNotificationCenter.current().deliveredNotifications()
                call.resolve(["anzahl": e.anzahl, "gemeldet": e.mitteilungen.map { "\($0.titel) | \($0.text) | \($0.ziel)" }, "zugestellt": da.map { $0.request.content.title }])
            } catch { call.reject(error.localizedDescription) }
        }
        #else
        call.unavailable()
        #endif
    }
}

extension Notification.Name { static let mitteilungGetippt = Notification.Name("SRMitteilungGetippt") }

/// Oberfläche mit eigenem Plugin
class RadarViewController: CAPBridgeViewController {
    override func capacitorDidLoad() { bridge?.registerPluginInstance(WarnungenPlugin()) }
}
