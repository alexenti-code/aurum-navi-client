#!/usr/bin/env python3
"""lk_step.py - шаг в личном кабинете через браузер агента, для любого адреса.

Одно средство вместо набора разовых скриптов под каждый кабинет. Адрес не
вписан: он приходит аргументом. Работает через демон WebbridgeA (wb.py).

    lk_step.py open URL [--wait С]      - открыть адрес, напечатать адрес и заголовок
    lk_step.py text [--max Ч]           - текст открытой страницы
    lk_step.py links [--filter РЕ]      - ссылки с подписями
    lk_step.py find [--filter РЕ]       - элементы, с которыми можно работать:
                                          селектор, подпись, тип, координаты
    lk_step.py click СЕЛЕКТОР           - щелчок по селектору
    lk_step.py click --text "Подпись"   - щелчок по точной подписи (одно совпадение)
    lk_step.py click --xy "X,Y"         - щелчок по координатам (настоящее нажатие)
    lk_step.py click … --dry            - только показать, по чему был бы щелчок
    lk_step.py fill СЕЛЕКТОР --value З  - заполнить поле
    lk_step.py fill СЕЛЕКТОР --keychain rodnik/имя
                                        - заполнить значением из Связки ключей
    lk_step.py fill … --enter           - после заполнения нажать Enter
    lk_step.py keys "текст"             - ввод с клавиатуры (enter, tab - служебные)
    lk_step.py shot [--out ФАЙЛ]        - снимок экрана в PNG
    lk_step.py state                    - что открыто, есть ли признаки входа
    lk_step.py close                    - закрыть вкладку этой сессии (--session ИМЯ)
    lk_step.py begin --label ИМЯ [--purpose ...] - явно начать сессию действий (уведомление)

Общие параметры: --session ИМЯ (одна вкладка и одна сессия уведомлений на имя),
                 --grant ID (мандат разрешения из wb_actions.py).
Все команды с tabId идут в свою вкладку и не зависят от чужой активной вкладки.

Значения полей не печатаются: ни введённые, ни прочитанные. Пароль из Связки
передаётся внутри процесса Python напрямую в демон и не попадает в аргументы командной строки (ps).
"""
import base64
import json
import os
import re
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
WB = os.path.join(ROOT, "wb.py")


# ── связь с демоном ───────────────────────────────────────────────────

STATE_DIR = os.environ.get("AURUM_LK_STATE_DIR") or os.path.expanduser("~/WebbridgeA/state/lk-tabs")
CURRENT_TAB_ID = None
SESSION_OPTS = {}
TAB_AWARE = {
    "fill", "sendKeys", "click", "mouseClick", "screenshot", "web_readText",
    "evaluate", "snapshot", "closeTab", "hover", "select_option", "set_checked",
    "upload", "dialog",
}


def _session_key(opts=None):
    opts = opts or SESSION_OPTS or {}
    return str(opts.get("session") or os.environ.get("WEBBRIDGE_SESSION_LABEL") or "default")


def _state_file(opts=None):
    key = _session_key(opts)
    safe = "".join(c if (c.isalnum() or c in "-_") else "_" for c in key)[:80]
    return os.path.join(STATE_DIR, safe + ".json")


def _load_tab(opts=None):
    try:
        with open(_state_file(opts), encoding="utf-8") as _f:
            d = json.load(_f)
        return int(d["tabId"]) if d.get("tabId") is not None else None
    except Exception:
        return None


def _save_tab(tab_id, url=""):
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    try:
        os.chmod(STATE_DIR, 0o700)
    except OSError:
        pass
    fd = os.open(_state_file(), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"tabId": tab_id, "url": url}, f)
        f.flush()
        os.fsync(f.fileno())
    global CURRENT_TAB_ID
    CURRENT_TAB_ID = int(tab_id) if tab_id is not None else None


def _clear_tab():
    try:
        os.remove(_state_file())
    except OSError:
        pass
    global CURRENT_TAB_ID
    CURRENT_TAB_ID = None


# По умолчанию — штатный wb.py этого каталога (поведение web-tools неизменно).
# Пакет клиента Aurum Navi передаёт путь своего транспорта через AURUM_LK_WB_MODULE,
# чтобы пользовался тот же самый код lk_step.py поверх своего моста-расширения.
_WB_MODULE_PATH = os.environ.get("AURUM_LK_WB_MODULE", "")
if _WB_MODULE_PATH:
    import importlib.util
    _spec = importlib.util.spec_from_file_location("aurum_lk_wb_transport", _WB_MODULE_PATH)
    wb_client = importlib.util.module_from_spec(_spec)
    sys.modules["aurum_lk_wb_transport"] = wb_client
    _spec.loader.exec_module(wb_client)
else:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import wb as wb_client  # noqa: E402


def wb(name, args=None, timeout=120, inject_tab=True, retry_polite=True):
    """Вызов демона внутри текущего процесса (без подпроцесса и без секретов в argv)."""
    args = dict(args or {})
    if inject_tab and CURRENT_TAB_ID is not None and name in TAB_AWARE and "tabId" not in args:
        args["tabId"] = CURRENT_TAB_ID
    meta = {"pid": os.getpid(), "ppid": os.getppid()}
    label = (SESSION_OPTS or {}).get("session") or os.environ.get("WEBBRIDGE_SESSION_LABEL")
    grant = (SESSION_OPTS or {}).get("grant") or os.environ.get("WEBBRIDGE_GRANT")
    if label:
        meta["label"] = str(label)
    if grant:
        meta["grant"] = str(grant)
    t = wb_client.token()
    for attempt in range(2 if retry_polite else 1):
        try:
            out = wb_client.call(name, args, t, meta=meta, timeout=timeout)
        except Exception as e:
            return {"error": str(e)[:400]}
        err = out.get("error") or (out.get("data", {}) or {}).get("error") if isinstance(out, dict) else ""
        if attempt == 0 and retry_polite and err and "politeness:" in str(err):
            m_wait = re.search(r"через\s+(\d+)\s*с", str(err))
            if m_wait:
                wait_s = int(m_wait.group(1))
                if 0 <= wait_s <= 15:
                    time.sleep(wait_s + 0.3)
                    continue
        return out


def ev(code, timeout=120):
    res = wb("evaluate", {"code": code, "readOnly": True}, timeout)
    if res.get("error"):
        return res
    return res.get("data") or {}


def ev_value(code, timeout=120):
    """Значение выражения; при отказе - None и текст причины."""
    d = ev(code, timeout)
    if "error" in d:
        return None, d["error"]
    return d.get("value"), None


def page_wait(seconds):
    if seconds and seconds > 0:
        time.sleep(seconds)


# ── общий снимок элементов страницы ───────────────────────────────────

JS_SELECTOR = r"""
function sel(el) {
  if (!el || el.nodeType !== 1) return "";
  function own(e) {
    if (e.id && /^[A-Za-z][\w\-]*$/.test(e.id)) return "#" + e.id;
    if (e.id) return e.tagName.toLowerCase() + '[id="' + e.id + '"]';
    // Встречаются оба написания: data-testid и data-test-id (форма входа Cloud.ru).
    var d = e.getAttribute('data-testid');
    if (d) return e.tagName.toLowerCase() + '[data-testid="' + d + '"]';
    var d2 = e.getAttribute('data-test-id');
    if (d2) return e.tagName.toLowerCase() + '[data-test-id="' + d2 + '"]';
    return "";
  }
  var self = own(el);
  if (self) return self;
  var parts = [], cur = el;
  while (cur && cur.nodeType === 1 && cur !== document.body) {
    var tag = cur.tagName.toLowerCase();
    var idx = 1, sib = cur;
    while ((sib = sib.previousElementSibling)) if (sib.tagName === cur.tagName) idx++;
    parts.unshift(tag + ":nth-of-type(" + idx + ")");
    var parentOwn = cur.parentElement ? own(cur.parentElement) : "";
    if (parentOwn) return parentOwn + " > " + parts.join(" > ");
    if (parts.length >= 4) return "";   // глубже - путь нечитаем, работать по подписи
    cur = cur.parentElement;
  }
  return parts.length ? "body > " + parts.join(" > ") : "";
}
"""

JS_FIND = JS_SELECTOR + r"""
(function(){
  var want = %(filter)s;
  var out = [];
  var all = document.querySelectorAll(
    'input, textarea, select, button, a, [role=button], [role=tab], [role=menuitem], [contenteditable=true]');
  for (var i = 0; i < all.length; i++) {
    var el = all[i];
    var r = el.getBoundingClientRect();
    if (r.width === 0 && r.height === 0) continue;
    var tag = el.tagName.toLowerCase();
    var type = (el.getAttribute('type') || '').toLowerCase();
    if (tag === 'input' && type === 'hidden') continue;
    var label = (el.innerText || el.value || el.getAttribute('aria-label')
                 || el.getAttribute('placeholder') || el.getAttribute('title') || '')
                .replace(/\s+/g, ' ').trim();
    // значение поля пароля не раскрываем никогда
    if (type === 'password') label = '';
    if (want && label.toLowerCase().indexOf(want.toLowerCase()) < 0
        && (el.id || '').toLowerCase().indexOf(want.toLowerCase()) < 0
        && (el.getAttribute('name') || '').toLowerCase().indexOf(want.toLowerCase()) < 0
        && (el.getAttribute('data-testid') || '').toLowerCase().indexOf(want.toLowerCase()) < 0
        && (el.getAttribute('data-test-id') || '').toLowerCase().indexOf(want.toLowerCase()) < 0) continue;
    out.push({
      tag: tag, type: type,
      id: el.id || '', name: el.getAttribute('name') || '',
      label: label.slice(0, 70),
      x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2),
      w: Math.round(r.width), h: Math.round(r.height),
      off: r.top < 0 || r.bottom > (window.innerHeight || 0),
      sel: sel(el)
    });
    if (out.length >= %(limit)d) break;
  }
  return JSON.stringify({url: location.href, title: document.title,
                         total: all.length, items: out});
})()
"""

JS_LINKS = JS_SELECTOR + r"""
(function(){
  var want = %(filter)s;
  var seen = {}, out = [];
  var as = document.querySelectorAll('a');
  for (var i = 0; i < as.length; i++) {
    var a = as[i], h = a.href || '';
    if (!h || h.indexOf('javascript:') === 0 || seen[h]) continue;
    var t = (a.innerText || '').replace(/\s+/g, ' ').trim();
    if (want && t.toLowerCase().indexOf(want.toLowerCase()) < 0
        && h.toLowerCase().indexOf(want.toLowerCase()) < 0) continue;
    seen[h] = 1;
    out.push({text: t.slice(0, 80), href: h, sel: sel(a)});
    if (out.length >= %(limit)d) break;
  }
  return JSON.stringify(out);
})()
"""


def js_str(value):
    return json.dumps(value, ensure_ascii=False)


# ── команды ───────────────────────────────────────────────────────────

def cmd_open(args, opts):
    global CURRENT_TAB_ID
    if not args:
        print("укажите адрес: lk_step.py open URL")
        return 2
    url = args[0]
    if opts.get("newtab") or CURRENT_TAB_ID is None:
        body = {"url": url, "newTab": True}
    else:
        # По умолчанию переиспользуем вкладку этой сессии: она не множится и адресована по tabId.
        body = {"url": url, "tabId": CURRENT_TAB_ID}
    res = wb("navigate", body, inject_tab=False)
    data = res.get("data") if isinstance(res.get("data"), dict) else {}
    err = res.get("error") or data.get("error")
    if err:
        # Если старая вкладка закрыта вручную — один раз открываем новую с тем же именем сессии.
        if "tabId" in body and ("не найдена" in str(err) or "not found" in str(err).lower()):
            res = wb("navigate", {"url": url, "newTab": True}, inject_tab=False)
            data = res.get("data") if isinstance(res.get("data"), dict) else {}
            err = res.get("error") or data.get("error")
        if err:
            print("не открылось:", err)
            return 1
    tid = data.get("tabId")
    if tid is not None:
        _save_tab(tid)
    else:
        CURRENT_TAB_ID = CURRENT_TAB_ID if body.get("tabId") else None
    page_wait(opts.get("wait", 4))
    value, verr = ev_value("JSON.stringify({url: location.href, title: document.title})")
    if verr:
        print("открыто, но прочитать не удалось:", verr)
        return 1
    d = json.loads(value or "{}")
    print("tabId:    ", CURRENT_TAB_ID or data.get("tabId") or "")
    print("адрес:    ", d.get("url"))
    print("заголовок:", d.get("title"))
    return 0


def cmd_close(args, opts):
    global CURRENT_TAB_ID
    tid = CURRENT_TAB_ID
    if tid is None:
        print("у этой сессии нет записанной вкладки (--session ИМЯ)")
        return 1
    res = wb("closeTab", {"tabId": tid}, inject_tab=False)
    if res.get("error"):
        print("вкладка не закрыта:", res["error"])
        return 1
    _clear_tab()
    print("вкладка закрыта:", tid)
    return 0


def cmd_begin(args, opts):
    label = opts.get("label") or _session_key(opts)
    grant = opts.get("grant") or ""
    purpose = opts.get("purpose") or ""
    body = {"label": label, "purpose": purpose}
    if grant:
        body["grant"] = grant
    res = wb("action_begin", body, inject_tab=False)
    if res.get("error"):
        print("сессия не начата:", res["error"])
        return 1
    print(json.dumps(res, ensure_ascii=False))
    return 0


def cmd_text(args, opts):
    res = wb("web_readText", {"maxChars": opts.get("max", 20000)})
    if res.get("error"):
        print("не прочитано:", res["error"])
        return 1
    d = res.get("data") or {}
    print("адрес:", d.get("url"))
    print("заголовок:", d.get("title"))
    print("---")
    print(d.get("text") or "")
    return 0


def cmd_links(args, opts):
    code = JS_LINKS % {"filter": js_str(opts.get("filter") or ""),
                       "limit": opts.get("limit", 120)}
    value, err = ev_value(code)
    if err:
        print("не прочитано:", err)
        return 1
    items = json.loads(value or "[]")
    print("ссылок:", len(items))
    for it in items:
        print("\n  %s\n     %s" % (it["text"] or "(без подписи)", it["href"]))
        if it["sel"]:
            print("     селектор: %s" % it["sel"])
        else:
            print("     селектор не строится - работать по подписи: --text")
    return 0


def describe(it):
    bits = [it["tag"]]
    if it["type"]:
        bits.append("[" + it["type"] + "]")
    head = "".join(bits)
    extra = []
    if it["id"]:
        extra.append("#" + it["id"])
    if it["name"]:
        extra.append("name=" + it["name"])
    return "%-16s %-45s %s" % (head, (it["label"] or "")[:45], " ".join(extra))


def cmd_find(args, opts):
    code = JS_FIND % {"filter": js_str(opts.get("filter") or ""),
                      "limit": opts.get("limit", 200)}
    value, err = ev_value(code)
    if err:
        print("не прочитано:", err)
        return 1
    d = json.loads(value or "{}")
    print("адрес:", d.get("url"))
    print("заголовок:", d.get("title"))
    print("всего элементов:", d.get("total"))
    print("---")
    for i, it in enumerate(d.get("items") or [], 1):
        print("%2d) %s  x=%d y=%d%s" % (i, describe(it), it["x"], it["y"],
                                        "  (вне экрана)" if it["off"] else ""))
        if it["sel"]:
            print("     селектор: %s" % it["sel"])
        else:
            print("     селектор не строится - работать по подписи: --text")
    return 0


def resolve_by_text(text):
    """Найти элемент по точной подписи. Больше одного - не выбирать."""
    code = JS_FIND % {"filter": js_str(text), "limit": 200}
    value, err = ev_value(code)
    if err:
        return None, err
    d = json.loads(value or "{}")
    exact = [it for it in (d.get("items") or []) if it["label"].strip() == text.strip()]
    if not exact:
        near = [it for it in (d.get("items") or []) if text.strip() in it["label"]]
        if len(near) == 1:
            return near[0], None
        if near:
            return None, ("точного совпадения нет; похожих %d: %s"
                          % (len(near), "; ".join(x["label"][:40] for x in near[:6])))
        return None, "элемент с подписью %r не найден" % text
    if len(exact) > 1:
        return None, ("подпись %r у %d элементов - уточните селектором: %s"
                      % (text, len(exact), " | ".join(x["sel"] for x in exact[:3])))
    return exact[0], None


def mouse_at(x, y, dry=False):
    """Настоящее нажатие мышью в точке: находим элемент и бьём по нему."""
    if dry:
        code = ("(() => { const el = document.elementFromPoint(%d,%d);"
                " if (!el) return ''; return el.tagName.toLowerCase() + ' ' +"
                " (el.innerText||el.value||'').replace(/\\s+/g,' ').trim().slice(0,60); })()"
                % (x, y))
        value, err = ev_value(code)
        if err:
            return 1, "не проверено: " + err
        if not value:
            return 1, "в точке %d,%d элемента нет" % (x, y)
        return 0, "был бы щелчок по %d,%d: %s" % (x, y, value)
    code = ("(() => { const el = document.elementFromPoint(%d,%d);"
            " if (!el) return ''; %s"
            " return sel(el); })()" % (x, y, JS_SELECTOR))
    selector, err = ev_value(code)
    if err:
        return 1, "не проверено: " + err
    if not selector:
        return 1, "в точке %d,%d нечего нажимать" % (x, y)
    res = wb("mouseClick", {"selector": selector})
    if res.get("error"):
        return 1, "нажатие не прошло: " + res["error"]
    d = res.get("data") or {}
    return 0, "нажатие в %d,%d (элемент %s)" % (x, y, selector)


def do_click(selector, dry=False):
    if selector.startswith("point:"):
        x, y = [int(v) for v in selector[6:].split(",")]
        return mouse_at(x, y, dry)
    if dry:
        value, err = ev_value(
            "(() => { const el = document.querySelector(%s); if (!el) return null;"
            " const t = el.tagName.toLowerCase();"
            " return JSON.stringify({tag: t, label: (el.innerText||el.value||'').replace(/\\s+/g,' ').trim().slice(0,70)});"
            " })()" % js_str(selector))
        if err:
            return 1, "не проверено: " + err
        if not value:
            return 1, "элемента нет: " + selector
        return 0, "был бы щелчок: " + value
    res = wb("click", {"selector": selector})
    if res.get("error"):
        return 1, "щелчок не прошёл: " + res["error"]
    d = res.get("data") or {}
    return 0, "щелчок: %s %s" % (d.get("tag") or "", (d.get("text") or "")[:60])


def cmd_click(args, opts):
    dry = opts.get("dry", False)
    if opts.get("xy"):
        try:
            x, y = [int(v.strip()) for v in str(opts["xy"]).split(",")]
        except ValueError:
            print('координаты задаются как --xy "X,Y"')
            return 2
        if dry:
            print("был бы щелчок по точке %d,%d" % (x, y))
            return 0
        # Настоящее нажатие по координатам: сначала находим элемент в точке,
        # затем mouseClick бьёт по его середине событиями мыши, а не el.click().
        code = ("(() => { const el = document.elementFromPoint(%d,%d);"
                " if (!el) return ''; %s"
                " return sel(el); })()" % (x, y, JS_SELECTOR))
        selector, err = ev_value(code)
        if err:
            print("не проверено:", err)
            return 1
        if not selector:
            print("в точке %d,%d элемента нет" % (x, y))
            return 1
        res = wb("mouseClick", {"selector": selector})
        if res.get("error"):
            print("щелчок не прошёл:", res["error"])
            return 1
        print("щелчок по %d,%d (элемент %s)" % (x, y, selector))
        return 0

    selector = opts.get("selector")
    if not selector and opts.get("text"):
        it, err = resolve_by_text(opts["text"])
        if err:
            print("не найдено:", err)
            return 1
        selector = it["sel"]
        print("совпадение:", describe(it), "x=%d y=%d" % (it["x"], it["y"]))
        if not selector:
            selector = "point:%d,%d" % (it["x"], it["y"])
    if not selector and args:
        selector = args[0]
    if not selector:
        print("укажите селектор, --text или --xy")
        return 2
    if opts.get("confirm"):
        code, msg = do_click(selector, dry=True)
        print(msg)
        if code:
            return code
        print("для нажатия повторите команду с --yes")
        return 0
    code, msg = do_click(selector, dry)
    print(msg)
    return code


def keychain_value(tag):
    r = subprocess.run(["security", "find-generic-password", "-s", tag, "-w"],
                       capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        return None
    return r.stdout.rstrip("\n")


def cmd_fill(args, opts):
    if not args:
        print("укажите селектор: lk_step.py fill СЕЛЕКТОР --value ЗНАЧЕНИЕ | --keychain TAG")
        return 2
    selector = args[0]
    value = opts.get("value")
    if value is not None:
        sys.stderr.write("примечание: --value виден в командной строке (ps); для секретов безопаснее --keychain\n")
    if opts.get("keychain"):
        value = keychain_value(opts["keychain"])
        if value is None:
            print("в Связке нет записи:", opts["keychain"])
            return 1
    if value is None:
        print("нужно --value или --keychain")
        return 2
    res = wb("fill", {"selector": selector, "value": value})
    if res.get("error"):
        print("не заполнено:", res["error"])
        return 1
    print("заполнено: %s (значение %d символов, не печатается)" % (selector, len(value)))
    print("поле на странице:",
          ev_value("(() => { const el = document.querySelector(%s);"
                   " if (!el) return 'нет такого поля';"
                   " return el.type || el.tagName.toLowerCase(); })()" % js_str(selector))[0])
    if opts.get("enter"):
        res = wb("sendKeys", {"keys": "enter"})
        if res.get("error"):
            print("Enter не прошёл:", res["error"])
            return 1
        print("Enter нажат")
    return 0


def cmd_keys(args, opts):
    if not args:
        print('укажите, что ввести: lk_step.py keys "текст"')
        return 2
    res = wb("sendKeys", {"keys": " ".join(args)})
    if res.get("error"):
        print("ввод не прошёл:", res["error"])
        return 1
    d = res.get("data") or {}
    print("введено токенов:", d.get("dispatched"))
    return 0


def cmd_shot(args, opts):
    res = wb("screenshot", {"format": "png"})
    if res.get("error"):
        print("снимок не получен:", res["error"])
        return 1
    d = res.get("data") or {}
    b64 = d.get("data")
    if not b64:
        print("снимок пуст")
        return 1
    out = os.path.expanduser(opts.get("out") or os.path.join(
        os.environ.get("TMPDIR", "/tmp"), "lk_step_%d.png" % int(time.time())))
    with open(out, "wb") as f:
        f.write(base64.b64decode(b64))
    print("сохранено: %s (%d байт)" % (out, os.path.getsize(out)))
    return 0


def cmd_state(args, opts):
    code = ("JSON.stringify({url: location.href, title: document.title,"
            "pw: document.querySelectorAll('input[type=password]').length,"
            "forms: document.forms.length})")
    value, err = ev_value(code)
    if err:
        print("состояние не прочитано:", err)
        return 1
    d = json.loads(value or "{}")
    print("адрес:        ", d.get("url"))
    print("заголовок:    ", d.get("title"))
    print("полей пароля: ", d.get("pw"))
    print("форм:         ", d.get("forms"))
    print("вердикт:      ", "ВХОДА НЕТ - есть поле пароля" if d.get("pw") else "поля пароля нет")
    return 0 if not d.get("pw") else 1


COMMANDS = {
    "open": cmd_open,
    "text": cmd_text,
    "links": cmd_links,
    "find": cmd_find,
    "click": cmd_click,
    "fill": cmd_fill,
    "keys": cmd_keys,
    "shot": cmd_shot,
    "state": cmd_state,
    "close": cmd_close,
    "begin": cmd_begin,
}

# параметры, у которых есть значение
VALUED = {"--wait", "--max", "--filter", "--limit", "--value", "--keychain",
          "--out", "--text", "--xy", "--selector", "--session", "--grant", "--purpose", "--label"}
# переключатели без значения
FLAGS = {"--dry", "--enter", "--newtab", "--confirm", "--yes"}


def parse(argv):
    """Разобрать аргументы: позиционные, --параметр значение, --флаг."""
    pos, opts = [], {}
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in FLAGS:
            opts[a[2:].replace("-", "_")] = True
            i += 1
        elif a in VALUED:
            if i + 1 >= len(argv):
                print("параметр %s требует значения" % a, file=sys.stderr); raise SystemExit(2)
            key = a[2:].replace("-", "_")
            val = argv[i + 1]
            try:
                val = int(val)
            except ValueError:
                pass
            opts[key] = val
            i += 2
        elif a.startswith("--"):
            print("неизвестный параметр: " + a, file=sys.stderr); raise SystemExit(2)
        else:
            pos.append(a)
            i += 1
    return pos, opts


def main():
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help", "help"):
        print(__doc__)
        return 0 if len(sys.argv) > 1 else 2
    cmd = sys.argv[1]
    fn = COMMANDS.get(cmd)
    if not fn:
        print("неизвестная команда: %s" % cmd)
        print("доступны:", ", ".join(COMMANDS))
        return 2
    global CURRENT_TAB_ID, SESSION_OPTS
    args, opts = parse(sys.argv[2:])
    SESSION_OPTS = opts
    CURRENT_TAB_ID = _load_tab(opts)
    return fn(args, opts)


if __name__ == "__main__":
    sys.exit(main())
