"""Owner-facing Telegram copy. Internal lane/CAS words stay off the home path."""

from __future__ import annotations

import os
import re
from datetime import datetime, timezone
from typing import Any

from fleet_marshal.events import LANE_NAME_RE
from fleet_marshal.investigator import ASTRA_INVESTIGATE, LEGACY_MODELS, MODEL_ID, dynamic_models_enabled, model_family
from fleet_marshal.lanes import lane_target
from fleet_marshal.util import NAME_RE, READ_ONLY_MODES, SOURCE_AGENTS, TARGET_AGENTS, WRITE_MODES


TERMINAL = {"completed", "failed", "cancelled"}
WORKING = {"preflighting", "claimed", "running"}
DECISION = {"prepared", "awaiting_approval"}
ALWAYS_NOTIFY = {
    "needs_approval",
    "question",
    "completed",
    "failed",
    "cancelled",
}
_INLINE_CONTROLS = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]")


def tr(en: str, ru: str, /, **values: Any) -> str:
    template = ru if os.environ.get("BOT_LANG", "en").strip().lower() == "ru" else en
    return template.format(**values) if values else template


def inline_text(value: str) -> str:
    """Keep interpolated text on one line in Telegram's plain-text messages."""
    return _INLINE_CONTROLS.sub(lambda match: match[0].encode("unicode_escape").decode("ascii"), value)


def lane_name(value: Any) -> str | None:
    return value if isinstance(value, str) and LANE_NAME_RE.fullmatch(value) else None


def _route_identity(value: Any, agents: tuple[str, ...]) -> tuple[str, str] | None:
    if not isinstance(value, str):
        return None
    agent, _, host = value.partition("@")
    return (agent, host) if agent in agents and NAME_RE.fullmatch(host) else None


def target_identity(task: dict[str, Any]) -> tuple[str, str] | None:
    return _route_identity(task.get("target"), TARGET_AGENTS)


def approval_route_error(task: dict[str, Any]) -> str | None:
    target = task.get("target")
    source = task.get("source")
    if (
        lane_name(task.get("lane")) is None
        or (target is not None and target_identity(task) is None)
        or (source is not None and _route_identity(source, SOURCE_AGENTS) is None)
    ):
        return tr(
            "The task's routing details are invalid. Approval is unavailable.",
            "В данных маршрута задачи ошибка. Одобрение недоступно.",
        )
    if task.get("mode") == "dot" and not (
        isinstance(task.get("dot_message"), str) and task["dot_message"].strip()
    ):
        return tr(
            "The message to Dot is missing. Approval is unavailable.",
            "Текст сообщения Dot недоступен. Одобрение недоступно.",
        )
    return None


def needs_decision(task: dict[str, Any]) -> bool:
    """Владельцу есть что решать только пока задача ждёт его одобрения.

    Агентские задачи (`alink codex …` из сессии Claude) приходят в `prepared`
    уже с run_authorization и ждут лишь проверки цели — runner сам переводит их
    в очередь. Карточка «Запустить задачу?» для них ложь: кнопка «Запустить»
    делает approve, а протокол принимает approve только из awaiting_approval.
    """
    status = str(task.get("status") or "")
    if status == "awaiting_approval":
        return True
    return status == "prepared" and task.get("mode") != "dot" and not task.get("run_authorization")

_GROK = re.compile(r"grok", re.IGNORECASE)


def is_grok(task: dict[str, Any]) -> bool:
    blob = " ".join(
        str(task.get(key) or "")
        for key in ("lane", "target", "requested_provider", "actual_provider", "requested_lane")
    )
    return bool(_GROK.search(blob))


def visible_tasks(tasks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [task for task in tasks if not is_grok(task)]


def display_title(task: dict[str, Any]) -> str:
    title = str(task.get("display_title") or "").strip()
    return title or str(task.get("repo") or tr("task", "задача"))


def executor_label(task: dict[str, Any]) -> str:
    if task.get("mode") == "dot":
        return "Dot"
    provider, host = target_identity(task) or (task.get("actual_provider"), "")
    lane = lane_name(task.get("lane"))
    recorded_target = lane_target(lane) if lane else None
    if provider == "claude":
        name = "Claude"
    elif provider == "codex":
        receipt = (task.get("target_preflight") or {}).get("receipt") or {}
        model = task.get("model") or receipt.get("model")
        known_id = isinstance(model, str) and MODEL_ID.fullmatch(model)
        family = model_family(model) if known_id else None
        if not dynamic_models_enabled():
            name = {
                "gpt-6.3-astra": "Astra 6.3", "gpt-6.2-astra": "Astra 6.2", "gpt-6-astra": "Astra",
                "gpt-6.2-sol": "Sol 6.2", "gpt-6.1-sol": "Sol 6.1", "gpt-6-sol": "Sol 6",
                "gpt-5.6-sol": "Sol 5.6", "gpt-6.1-terra": "Terra 6.1", "gpt-5.6-terra": "Terra",
                "gpt-6-luna": "Luna 6", "gpt-5.6-luna": "Luna",
            }.get(model, "Codex") if known_id else "Codex"
        elif family:
            version = model.split("-", 2)[1]
            # Keep the original unversioned Astra label on historical cards.
            name = family.capitalize()
            if model != LEGACY_MODELS[ASTRA_INVESTIGATE]:
                name += f" {version}"
        else:
            name = model if known_id else "Codex"
    elif provider == "worker" or (recorded_target and recorded_target[0] == "worker"):
        return tr("checks", "проверки")
    else:
        return tr("executor", "исполнитель")
    # Older status snapshots can carry the provider and lane without a target.
    if not host and lane:
        candidate = lane.removesuffix(f"-{provider}")
        if candidate != lane and NAME_RE.fullmatch(candidate):
            host = candidate
    return tr("{name} on {host}", "{name} на {host}", name=name, host=host) if host else name


def source_label(task: dict[str, Any]) -> str | None:
    identity = _route_identity(task.get("source"), SOURCE_AGENTS)
    if identity is None or identity[0] == "grok":
        return None
    agent, host = identity
    if agent == "owner":
        return tr("Submitted by the owner on {host}", "Поставлена владельцем на узле {host}", host=host)
    names = {"codex": "Codex", "claude": "Claude"}
    return tr("Submitted by {name} on {host}", "Поставлена из {name} на {host}",
              name=names[agent], host=host)


def open_questions(task: dict[str, Any]) -> list[dict[str, Any]]:
    if task.get("status") in {"cancelling", "cancelled"}:
        return []
    return [item for item in task.get("questions") or [] if not item.get("answer")]


def queued_ahead(task: dict[str, Any], tasks: list[dict[str, Any]]) -> int:
    if task.get("status") != "queued":
        return 0
    count = 0
    for item in visible_tasks(tasks):
        if item.get("task_id") == task.get("task_id"):
            break
        if item.get("status") == "queued":
            count += 1
    return count


def human_status(task: dict[str, Any], *, ahead: int = 0) -> str:
    status = str(task.get("status") or "")
    detail = str(task.get("target_preflight_defer_detail") or task.get("provider_start_detail") or "")
    busy = re.fullmatch(r"(?:[^\n]+ )?CPU busy: load1=([0-9]+(?:\.[0-9]+)?), threshold=([0-9]+(?:\.[0-9]+)?); waiting", detail)
    if (status in {"prepared", "preflighting", "queued"}
            or task.get("execution_phase") == "waiting_capacity") and busy:
        target = target_identity(task)
        wait = tr("⏳ Waiting for CPU", "⏳ Ждёт CPU")
        if target:
            wait = tr("{wait} on {host}", "{wait} на {host}", wait=wait, host=target[1])
        return tr("{wait} · load {load}, threshold {threshold}", "{wait} · нагрузка {load}, порог {threshold}",
                  wait=wait, load=busy[1], threshold=busy[2])
    if needs_decision(task):
        return tr("⚠️ Decision needed", "⚠️ Нужно решение")
    if status == "prepared" or status == "preflighting":
        return tr("🔍 Checking readiness", "🔍 Проверяю готовность")
    if status == "queued":
        if ahead:
            return tr("⏳ Queued · {ahead} ahead", "⏳ В очереди · перед ней {ahead}", ahead=ahead)
        return tr("⏳ Queued", "⏳ В очереди")
    if status in {"running", "claimed"}:
        phase = task.get("execution_phase")
        if phase == "starting":
            return tr("🚀 Starting · executor has yet to accept the task",
                      "🚀 Запускается · исполнитель ещё не принял задачу")
        if phase == "delivering":
            return tr("📨 Sending the task to the executor", "📨 Передаю задание исполнителю")
        if phase == "finalizing":
            return tr("📦 Model turn complete · processing the result", "📦 Ход модели закончен · обрабатываю результат")
        return tr("🟣 Running", "🟣 Работает")
    if status == "needs_finalize":
        return tr("🧾 Finalizing and saving the result", "🧾 Завершает и сохраняет результат")
    if status == "REMOTE_TERMINAL_TRANSFER_PENDING":
        return tr("📦 Work complete · delivering the result", "📦 Работа закончена · доставляю результат")
    if status == "cancelling":
        return tr("⏹ Stop requested · waiting for confirmation", "⏹ Остановка запрошена · жду подтверждения")
    if status == "waiting" or open_questions(task):
        return tr("❓ Waiting for an answer", "❓ Ждёт ответа")
    if status == "completed":
        return tr("✅ Done", "✅ Готово")
    if status == "failed":
        return tr("🔴 Failed", "🔴 Не получилось")
    if status == "cancelled":
        return tr("⛔ Stopped", "⛔ Остановлено")
    if task.get("cooldown_until") or task.get("fallback_reason"):
        return tr("🕓 Waiting for availability", "🕓 Ждёт доступности")
    return tr("⏳ In progress", "⏳ В работе")


def elapsed_phrase(start: str | None) -> str | None:
    if not start:
        return None
    try:
        moment = datetime.fromisoformat(start.replace("Z", "+00:00"))
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    seconds = max(0, int((datetime.now(timezone.utc) - moment.astimezone(timezone.utc)).total_seconds()))
    minutes = seconds // 60
    if minutes < 1:
        return tr("less than a minute", "меньше минуты")
    if minutes < 60:
        return tr("{minutes} min", "{minutes} мин", minutes=minutes)
    hours, rest = divmod(minutes, 60)
    return tr("{hours} h {rest} min", "{hours} ч {rest} мин", hours=hours, rest=rest)


def scope_line(task: dict[str, Any]) -> str:
    paths = [inline_text(str(path)) for path in task.get("scope") or []]
    if task.get("mode") in WRITE_MODES:
        access = tr("Can modify", "Может изменять")
        if not paths:
            return tr("Can modify the whole repository", "Может изменять весь репозиторий")
    elif task.get("mode") in READ_ONLY_MODES:
        access = tr("Read-only", "Только чтение")
    elif task.get("mode") == "build":
        access = tr("Build command", "Команда сборки")
    else:
        access = tr("Scope", "Область задачи")
    if not paths:
        return access
    return f"{access} ({len(paths)})" + "".join(f"\n• {path}" for path in paths)


def matches_filter(item: dict[str, Any], category: str) -> bool:
    status = item.get("status")
    capacity = item.get("execution_phase") == "waiting_capacity"
    if category == "decision":
        return needs_decision(item) or status == "waiting" or bool(open_questions(item))
    if category == "working":
        return status in WORKING and not capacity
    if category == "queued":
        return status == "queued" or capacity
    return category == "done" and status in TERMINAL


def counts(tasks: list[dict[str, Any]]) -> dict[str, int]:
    items = visible_tasks(tasks)
    return {category: sum(matches_filter(item, category) for item in items)
            for category in ("decision", "working", "queued")}


def home_text(tasks: list[dict[str, Any]]) -> str:
    return tr(
        "Fleet Marshal · Tasks\n\n⚠️ Awaiting your decision: {decision}\n🟣 Running: {working}\n⏳ Queued: {queued}",
        "Маршал · задачи\n\n⚠️ Ждёт твоего решения: {decision}\n🟣 Работают: {working}\n⏳ В очереди: {queued}",
        **counts(tasks),
    )


def card_text(task: dict[str, Any], *, ahead: int = 0) -> str:
    status = str(task.get("status") or "")
    title = display_title(task)
    repo = str(task.get("repo") or "")
    who = executor_label(task)
    lines = [human_status(task, ahead=ahead), "", title]
    if notice := task.get("cancellation_notice"):
        lines.append(inline_text(notice)[:1000])
    if repo:
        lines.append(f"{repo} · {who}")
    else:
        lines.append(who)
    session = task.get("session") or {}
    started = elapsed_phrase(str(session.get("started_at") or task.get("enqueued_at") or task.get("created_at") or "") or None)
    if started and status == "running" and task.get("execution_phase") not in {"starting", "delivering", "finalizing", "waiting_capacity"}:
        lines.append(tr("Running for {time}", "Работает {time}", time=started))
    elif started and status not in TERMINAL:
        if session.get("started_at"):
            lines.append(tr("Current run: {time}", "В текущем запуске {time}", time=started))
        else:
            lines.append(tr("Since submission: {time}", "С постановки {time}", time=started))
    elif started and status in TERMINAL:
        lines.append(started)
    origin = source_label(task)
    if origin:
        lines.append(origin)
    identifier = str(task.get("task_id") or "").removeprefix("task-")[:8]
    if identifier:
        lines.append(tr("Task {id}", "Задача {id}", id=identifier))
    updated = elapsed_phrase(task.get("updated_at"))
    if updated and status not in TERMINAL:
        lines.append(tr("Last system event: {age} ago", "Последнее событие системы: {age} назад", age=updated))
    counts = task.get("input_counts") or {}
    if sum(counts.values()):
        lines.append(tr("Clarifications/instructions: {accepted} accepted, {rejected} rejected",
                        "Уточнения/команды: принято {accepted}, отказано {rejected}",
                        accepted=counts.get("accepted", 0), rejected=counts.get("rejected", 0)))
        saved = counts.get("saved", 0)
        unknown = counts.get("unknown", 0)
        if saved:
            if status in TERMINAL:
                lines.append(tr("Delivery unconfirmed: {count}", "Без подтверждения доставки: {count}", count=saved))
            else:
                lines.append(tr("Awaiting delivery: {count}", "Ожидают доставки: {count}", count=saved))
        if unknown:
            lines.append(tr("Delivery unknown: {count}. Check before resending.",
                            "Доставка неизвестна: {count}. Проверь перед повторной отправкой.", count=unknown))
    live = task.get("live") or {}
    if live:
        phases = {
            "running": tr("Model turn in progress", "Ход модели выполняется"),
            "completed": tr("Model turn complete. Waiting for the task result.",
                            "Ход модели завершён. Пока ожидается итог задачи."),
            "interrupted": tr("Model turn interrupted", "Ход модели прерван"),
            "failed": tr("Model turn failed", "Ход модели завершился ошибкой"),
        }
        lines.append(phases.get(live.get("phase"), ""))
        activities = {
            "commandExecution": tr("Command executed", "Выполнена команда"),
            "fileChange": tr("Files changed", "Изменены файлы"),
            "agentMessage": tr("Model message received", "Получено сообщение модели"),
            "Starting": tr("Starting the model", "Запуск модели"),
        }
        activity = activities.get(live.get("activity"), live.get("activity"))
        if activity:
            lines.append(tr("Last activity: {activity}", "Последняя активность: {activity}",
                            activity=str(activity)[:250]))
        plan = live.get("plan") or []
        if plan:
            done = sum(item.get("status") == "completed" for item in plan)
            lines.append(tr("Executor plan (first 16 steps): {done}/{total} complete",
                            "План исполнителя (первые 16 шагов): {done}/{total} завершено",
                            done=done, total=len(plan)))
            current = [item for item in plan if item.get("status") == "inProgress"]
            for item in current[:2]:
                lines.append(tr("Current step: {step}", "Сейчас: {step}", step=str(item.get("step", ""))[:220]))
        age = elapsed_phrase(live.get("updated_at"))
        if age:
            lines.append(tr("Last executor update: {age} ago", "Последнее изменение у исполнителя: {age} назад", age=age))
    return "\n".join(lines)


def approval_text(task: dict[str, Any]) -> str:
    if error := approval_route_error(task):
        return error
    if task.get("mode") == "dot":
        category = inline_text(str(task.get("dot_category") or "—"))
        return tr(
            "Send this message to Dot?\nCategory: {category}\n\n{body}\n\n────────",
            "Отправить это сообщение Dot?\nКатегория: {category}\n\n{body}\n\n────────",
            category=category, body=task["dot_message"],
        )
    return tr(
        "⚠️ Start this task?\n\n{title}\nProject: {repo}\nExecutor: {executor}\n{scope}",
        "⚠️ Запустить задачу?\n\n{title}\nПроект: {repo}\nИсполнитель: {executor}\n{scope}",
        title=inline_text(display_title(task)), repo=inline_text(str(task.get("repo") or "—")),
        executor=executor_label(task), scope=scope_line(task),
    )


def question_text(task: dict[str, Any], question: dict[str, Any]) -> str:
    body = str(question.get("text") or "").strip() or tr("An answer is needed", "Нужен ответ")
    return tr("❓ {executor} is waiting for an answer\n\n{title}\n\n{body}",
              "❓ {executor} ждёт ответа\n\n{title}\n\n{body}",
              executor=executor_label(task), title=display_title(task), body=body[:3300])


def confirm_answer_text(answer: str) -> str:
    clipped = answer.strip()
    if len(clipped) > 800:
        clipped = clipped[:799] + "…"
    return tr("Send this reply?\n“{reply}”", "Передать ответ:\n«{reply}»?", reply=clipped)


def result_text(task: dict[str, Any]) -> str:
    duration = elapsed_phrase(str(task.get("created_at") or "") or None)
    tail = f" · {duration}" if duration else ""
    return tr("✅ {executor} finished\n\n{title}\n{repo}{tail}",
              "✅ {executor} закончил\n\n{title}\n{repo}{tail}",
              executor=executor_label(task), title=display_title(task), repo=task.get("repo") or "", tail=tail).rstrip()


def failure_text(task: dict[str, Any]) -> str:
    detail = ""
    failure = task.get("failure") or {}
    if isinstance(failure, dict):
        detail = str(failure.get("detail") or failure.get("reason") or "").strip()
    lines = [tr("🔴 Failed", "🔴 Не получилось"), "", display_title(task), str(task.get("repo") or "")]
    if detail:
        lines.extend(["", detail[:800]])
    return "\n".join(line for line in lines if line is not None).strip()


def details_text(task: dict[str, Any]) -> str:
    task_id = str(task.get("task_id") or "")
    commit = str(task.get("base_sha") or "")[:7]
    packet = str(task.get("packet_sha256") or "")[:8]
    return tr(
        "ID: {id}\nCommit: {commit}…\nLane: {lane}\nAttempt: {attempt} of {max_attempts}\nPacket: {packet}…",
        "ID: {id}\nCommit: {commit}…\nПолоса: {lane}\nПопытка: {attempt} из {max_attempts}\nПакет: {packet}…",
        id=task_id, commit=commit or "—", lane=lane_name(task.get("lane")) or "—", attempt=task.get("attempt") or 0,
        max_attempts=task.get("max_attempts") or "?", packet=packet,
    )


def stop_confirm_text(task: dict[str, Any]) -> str:
    return tr(
        "Stop this running task?\n{executor} will stop working. The coordinator will reject any unfinished result.",
        "Остановить работающую задачу?\n{executor} прекратит работу, а координатор отклонит незавершённый результат.",
        executor=executor_label(task),
    )


def semantic_kind(previous_status: str | None, task: dict[str, Any]) -> str | None:
    status = str(task.get("status") or "")
    if open_questions(task) or status == "waiting":
        return "question"
    if needs_decision(task):
        return "needs_approval"
    if status == "completed":
        return "completed"
    if status == "failed":
        return "failed"
    if status == "cancelled":
        return "cancelled"
    if status in WORKING and previous_status not in WORKING:
        return "started"
    if status == "queued" and previous_status != "queued":
        return "queued"
    return None


def notify_allowed(kind: str | None, *, quiet: bool) -> bool:
    if not kind:
        return False
    if kind in ALWAYS_NOTIFY:
        return True
    return not quiet
