# FHserver

API регистрации и сессий для iPhone на FastAPI и SQLAlchemy.

## Запуск на Mac

Понадобится Python 3.11 или новее. Выполни команды в папке `FHserver`.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --reload
```

Документация API доступна по адресу <http://127.0.0.1:8000/docs>. При первом запуске сервер создаст `fhserver.sqlite3` в папке проекта. Переменная окружения `DATABASE_URL` позволяет указать другой адрес базы.

## API

| Метод | Путь | Что делает |
| --- | --- | --- |
| POST | `/auth/register` | Создаёт аккаунт и возвращает профиль и токен. Код `201`. |
| POST | `/auth/login` | Входит по email и паролю, выдаёт новый токен. Код `200`. |
| GET | `/auth/me` | Возвращает профиль по токену. Код `200`. |
| POST | `/auth/logout` | Отзывает переданный токен. Код `204`. |

Для регистрации отправь JSON с `email`, `password` и, при желании, `first_name` и `last_name`.

```json
{
  "email": "masha@example.com",
  "password": "a-long-demo-password",
  "first_name": "Маша"
}
```

Пароль при регистрации должен содержать от 12 до 128 символов. Email приводится к нижнему регистру, повторная регистрация даёт `409`. Вход принимает только `email` и `password`. Таблица `users` повторяет поля и их обязательность на картинке. Для этого способа регистрации email и пароль обязательны на уровне API. Поле `email_verified` создаётся со значением `false`. Подтверждение по почте и восстановление пароля в этот вариант не входят.

Регистрация и вход возвращают `token`, `expires_at` и `user`. Для профиля и выхода отправляй заголовок `Authorization: Bearer <token>`. Токен действует 30 дней. Каждому входу соответствует своя сессия, поэтому выход на одном устройстве отзовёт только его токен. Сервер хранит хеши токенов, а пароли хеширует с помощью scrypt. [Параметры scrypt в OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#scrypt)

## Подключение в Xcode

1. Добавь [FHAuthClient.swift](ios/FHAuthClient.swift) в таргет приложения.
2. Создай один экземпляр `FHAuthClient` в модели приложения или экрана. Для симулятора можно начать с `http://localhost:8000`.
3. Вызывай `register` из формы регистрации, а `login` из формы входа. Оба метода возвращают профиль и сохраняют токен в Keychain.
4. При запуске вызывай `currentUser()`. Если вернулся профиль, открывай приложение. Если вернулся `nil`, показывай экран входа или регистрации. При сетевой ошибке покажи возможность повторить попытку. Токен при такой ошибке сохраняется.
5. Для кнопки «Выйти» вызови `logout()`. После успешного ответа клиент удалит токен из Keychain. [Хранение секретов в Keychain](https://developer.apple.com/documentation/security/restricting-keychain-item-accessibility)

```swift
// Например, в @MainActor-модели экрана.
let auth = FHAuthClient(baseURL: URL(string: "http://localhost:8000")!)

// В обработчике регистрации.
let user = try await auth.register(email: email, password: password, firstName: firstName)

// При следующем запуске.
let restoredUser = try await auth.currentUser()
```

### Проверка на iPhone

Подключи Mac и iPhone к одной Wi‑Fi сети. Запусти сервер с `python -m uvicorn app.main:app --host 0.0.0.0 --reload` и замени `localhost` в приложении на локальное имя Mac, например `http://my-mac.local:8000`. Имя видно в **Системные настройки → Основные → Общий доступ**. Для Debug-сборки добавь в настройки таргета или `Info.plist` ключ `NSLocalNetworkUsageDescription` с пояснением и `NSAppTransportSecurity → NSAllowsLocalNetworking = YES`. На iPhone разреши доступ к локальной сети при запросе системы. [Локальная сеть в iOS](https://developer.apple.com/documentation/technotes/tn3179-understanding-local-network-privacy), [Настройка ATS для локальной сети](https://developer.apple.com/documentation/bundleresources/information-property-list/nsapptransportsecurity/nsallowslocalnetworking)

Для сервера в интернете укажи в приложении HTTPS-адрес и настрой ограничение частоты запросов на регистрацию и вход на стороне прокси.
