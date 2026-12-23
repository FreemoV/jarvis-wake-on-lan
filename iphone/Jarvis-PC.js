// Scriptable: replace the example URL with your own Wake Worker URL.
const BASE = "https://YOUR-WAKE-WORKER.YOUR-SUBDOMAIN.workers.dev";
const KEY = "jarvis-wake:" + BASE;
async function alert(title, message) {
  const a = new Alert(); a.title = title; a.message = message;
  a.addAction("OK"); await a.presentAlert();
}
async function configure() {
  if (Keychain.contains(KEY)) return true;
  const a = new Alert(); a.title = "Подключить ПК";
  a.message = "Введите телефонный токен из generate.py phone. Не ROUTER_HASH и не PHONE_HASH.";
  a.addSecureTextField("Токен"); a.addAction("Сохранить"); a.addCancelAction("Отмена");
  if (await a.presentAlert() < 0) return false;
  const token = a.textFieldValue(0).trim();
  if (!/^[a-f0-9]{64}$/.test(token)) { await alert("Ошибка","Нужны 64 символа токена."); return false; }
  Keychain.set(KEY, token); return true;
}
async function call(path) {
  const r = new Request(BASE + path); r.method = "POST"; r.timeoutInterval = 15;
  r.headers = { Authorization: "Bearer " + Keychain.get(KEY) };
  r.redirectHandler = () => null;
  const result = await r.loadJSON();
  return { code: r.response.statusCode, result };
}
async function main() {
  if (config.runsInWidget) {
    const widget = new ListWidget(); widget.backgroundColor = new Color("#151219");
    widget.url = URLScheme.forRunningScript();
    widget.addSpacer(); const p = widget.addText("⏻"); p.font = Font.systemFont(40); p.textColor = new Color("#A78BFA"); p.centerAlignText();
    const t = widget.addText("Включить ПК"); t.font = Font.semiboldSystemFont(12); t.textColor = Color.white(); t.centerAlignText(); widget.addSpacer();
    Script.setWidget(widget); return;
  }
  if (BASE.includes("YOUR-")) { await alert("Настройка","Укажите адрес собственного Worker в BASE."); return; }
  if (!await configure()) return;
  try {
    const pre = await call("/wake");
    const messages = { pending: "Команда поставлена в очередь. Роутер обычно получит её за 30 секунд.", sent: "Magic Packet отправлен. Загрузка ПК не подтверждена.", reachable: "Роутер получил ответ ПК.", router_offline: "Роутер не опрашивает сервер. Проверьте агент.", unauthorized: "Ключ не соответствует PHONE_HASH.", failed: "Не удалось отправить пакет.", expired: "Команда просрочена.", unavailable: "Сервис недоступен." };
    await alert("Jarvis", messages[pre.result.status] || "Ответ сервера: " + pre.code);
  } catch(e) { await alert("Ошибка связи","Проверьте HTTPS-адрес Worker и интернет."); }
}
await main(); Script.complete();
