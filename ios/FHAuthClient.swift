import Foundation
import Security

struct FHUser: Decodable, Identifiable {
    let id: UUID
    let firstName: String?
    let lastName: String?
    let email: String?
    let emailVerified: Bool
    let avatarUrl: String?
    let createdAt: Date
    let updatedAt: Date
}

enum FHAuthError: LocalizedError {
    case invalidResponse
    case server(status: Int, message: String)
    case keychain(OSStatus)
    case sessionChangeInProgress

    var errorDescription: String? {
        switch self {
        case .invalidResponse:
            return "Сервер вернул неожиданный ответ."
        case let .server(_, message):
            return message
        case let .keychain(status):
            return "Не удалось получить доступ к Keychain (код \(status))."
        case .sessionChangeInProgress:
            return "Дождитесь окончания текущей операции с аккаунтом."
        }
    }
}

@MainActor
final class FHAuthClient {
    private let baseURL: URL
    private let session: URLSession
    private let keychain: SessionKeychain

    init(baseURL: URL, session: URLSession = .shared) {
        self.baseURL = baseURL
        self.session = session
        self.keychain = SessionKeychain(
            service: (Bundle.main.bundleIdentifier ?? "FH") + ".auth",
            account: baseURL.absoluteString
        )
    }

    private var isChangingSession = false

    func register(
        email: String,
        password: String,
        firstName: String? = nil,
        lastName: String? = nil
    ) async throws -> FHUser {
        try await authenticate(
            "register",
            payload: AuthRequest(
                email: email, password: password, firstName: firstName, lastName: lastName
            )
        )
    }

    func login(email: String, password: String) async throws -> FHUser {
        try await authenticate("login", payload: AuthRequest(email: email, password: password))
    }

    func currentUser() async throws -> FHUser? {
        guard let token = try keychain.read() else { return nil }
        do {
            let data = try await send("me", method: "GET", token: token)
            guard try keychain.read() == token else { return nil }
            return try decode(FHUser.self, from: data)
        } catch FHAuthError.server(status: 401, message: _) {
            if try keychain.read() == token {
                try keychain.remove()
            }
            return nil
        }
    }

    func logout() async throws {
        guard !isChangingSession else { throw FHAuthError.sessionChangeInProgress }
        isChangingSession = true
        defer { isChangingSession = false }

        guard let token = try keychain.read() else { return }
        do {
            _ = try await send("logout", method: "POST", token: token)
        } catch FHAuthError.server(status: 401, message: _) {
            // The server no longer accepts this token.
        }
        try keychain.remove()
    }

    private func authenticate(_ path: String, payload: AuthRequest) async throws -> FHUser {
        guard !isChangingSession else { throw FHAuthError.sessionChangeInProgress }
        isChangingSession = true
        defer { isChangingSession = false }

        let encoder = JSONEncoder()
        encoder.keyEncodingStrategy = .convertToSnakeCase
        let data = try await send(path, method: "POST", body: encoder.encode(payload))
        let auth = try decode(AuthResponse.self, from: data)
        try keychain.save(auth.token)
        return auth.user
    }

    private func decode<Value: Decodable>(_ type: Value.Type, from data: Data) throws -> Value {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        decoder.dateDecodingStrategy = .iso8601
        return try decoder.decode(type, from: data)
    }

    private func send(
        _ path: String, method: String, body: Data? = nil, token: String? = nil
    ) async throws -> Data {
        let url = baseURL.appendingPathComponent("auth").appendingPathComponent(path)
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if let body {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = body
        }
        if let token {
            request.setValue("Bearer " + token, forHTTPHeaderField: "Authorization")
        }

        let (data, response) = try await session.data(for: request)
        guard let response = response as? HTTPURLResponse else { throw FHAuthError.invalidResponse }
        guard (200..<300).contains(response.statusCode) else {
            let message = (try? decode(ServerError.self, from: data))?.detail
                ?? (response.statusCode == 422
                    ? "Проверьте почту, пароль и имя."
                    : "Ошибка сервера (код \(response.statusCode)).")
            throw FHAuthError.server(status: response.statusCode, message: message)
        }
        return data
    }
}

private struct AuthRequest: Encodable {
    let email: String
    let password: String
    var firstName: String? = nil
    var lastName: String? = nil
}

private struct AuthResponse: Decodable {
    let token: String
    let user: FHUser
}

private struct ServerError: Decodable {
    let detail: String
}

private struct SessionKeychain {
    let service: String
    let account: String

    private var query: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
    }

    func read() throws -> String? {
        var lookup = query
        lookup[kSecReturnData as String] = true
        lookup[kSecMatchLimit as String] = kSecMatchLimitOne

        var result: CFTypeRef?
        let status = SecItemCopyMatching(lookup as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw FHAuthError.keychain(status) }
        guard let data = result as? Data, let token = String(data: data, encoding: .utf8) else {
            throw FHAuthError.keychain(errSecDecode)
        }
        return token
    }

    func save(_ token: String) throws {
        let values: [String: Any] = [
            kSecValueData as String: Data(token.utf8),
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]
        let status = SecItemUpdate(query as CFDictionary, values as CFDictionary)
        if status == errSecItemNotFound {
            let item = query.merging(values) { _, new in new }
            let addStatus = SecItemAdd(item as CFDictionary, nil)
            guard addStatus == errSecSuccess else { throw FHAuthError.keychain(addStatus) }
        } else if status != errSecSuccess {
            throw FHAuthError.keychain(status)
        }
    }

    func remove() throws {
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw FHAuthError.keychain(status)
        }
    }
}
