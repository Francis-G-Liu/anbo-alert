import Foundation

actor SSEClient {
    private var task: Task<Void, Never>?
    private var lastEventID: Int64 = 0

    func start(
        api: APIClient,
        initialLastEventID: Int64 = 0,
        onEvent: @escaping @Sendable (SSEEvent) async -> Void,
        onConnectionChange: @escaping @Sendable (Bool) async -> Void
    ) {
        stop()
        self.lastEventID = initialLastEventID

        task = Task {
            var backoffSec: Double = 1.5
            while !Task.isCancelled {
                let creds = await api.currentCredentials()
                guard let token = creds.token, !token.isEmpty else {
                    await onConnectionChange(false)
                    return
                }
                let urlStr = "\(creds.baseURL)/api/v1/events/stream?last_event_id=\(self.lastEventID)"
                guard let url = URL(string: urlStr) else { return }

                var req = URLRequest(url: url)
                req.timeoutInterval = 300
                req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
                req.setValue("text/event-stream", forHTTPHeaderField: "Accept")

                do {
                    let (bytes, response) = try await URLSession.shared.bytes(for: req)
                    guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
                        await onConnectionChange(false)
                        try? await Task.sleep(for: .seconds(backoffSec))
                        backoffSec = min(backoffSec * 1.6, 20)
                        continue
                    }

                    backoffSec = 1.5
                    await onConnectionChange(true)

                    var eventData = ""
                    for try await line in bytes.lines {
                        if Task.isCancelled { break }
                        if line.hasPrefix("data:") {
                            let part = line.dropFirst(5).trimmingCharacters(in: .whitespaces)
                            eventData += eventData.isEmpty ? part : "\n" + part
                        } else if line.isEmpty && !eventData.isEmpty {
                            if let data = eventData.data(using: .utf8),
                               let ev = try? AnboJSON.makeDecoder().decode(SSEEvent.self, from: data) {
                                if ev.id > self.lastEventID { self.lastEventID = ev.id }
                                await onEvent(ev)
                            }
                            eventData = ""
                        }
                    }
                } catch {
                    await onConnectionChange(false)
                }

                if Task.isCancelled { break }
                try? await Task.sleep(for: .seconds(backoffSec))
                backoffSec = min(backoffSec * 1.6, 20)
            }
            await onConnectionChange(false)
        }
    }

    func stop() {
        task?.cancel()
        task = nil
    }
}
