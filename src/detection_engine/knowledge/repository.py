"""Data access for the knowledge layer.

One class per aggregate, each taking a Database. Keeping SQL confined here
means the API routers, the RAG retriever and the alert sink all go through
the same read/write paths -- in particular, the retriever cannot reach
content the repository doesn't expose, which is how "the AI only sees the
knowledge base" is enforced structurally rather than by convention.
"""

from __future__ import annotations

import sqlite3
import uuid
from datetime import UTC, datetime
from typing import Any

from detection_engine.knowledge.db import Database, dumps, loads
from detection_engine.knowledge.models import (
    ActionLogEntry,
    AlertStatus,
    Article,
    Contact,
    Incident,
    Playbook,
    PlaybookStep,
    Role,
    StoredAlert,
)
from detection_engine.knowledge.phases import IncidentPhase
from detection_engine.models.alert import Alert


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


class FtsIndex:
    """Maintains the single full-text table the RAG retriever searches.

    Written to explicitly on every upsert rather than via SQLite triggers:
    the indexed `body` is a *rendered* view of a record (a playbook's steps
    flattened into prose, for example), which SQL triggers cannot build.
    Doing it in Python keeps the indexed text identical to what a human
    would read, which is exactly what makes retrieval results explainable.
    """

    def __init__(self, db: Database) -> None:
        self._db = db

    def upsert(self, doc_type: str, doc_id: str, title: str, body: str, tags: list[str]) -> None:
        with self._db.write() as conn:
            conn.execute(
                "DELETE FROM knowledge_fts WHERE doc_type = ? AND doc_id = ?", (doc_type, doc_id)
            )
            conn.execute(
                "INSERT INTO knowledge_fts (doc_type, doc_id, title, body, tags) "
                "VALUES (?, ?, ?, ?, ?)",
                (doc_type, doc_id, title, body, " ".join(tags)),
            )

    def delete(self, doc_type: str, doc_id: str) -> None:
        with self._db.write() as conn:
            conn.execute(
                "DELETE FROM knowledge_fts WHERE doc_type = ? AND doc_id = ?", (doc_type, doc_id)
            )

    def search(self, query: str, limit: int = 5, doc_type: str | None = None) -> list[dict[str, Any]]:
        """Rank documents against a free-text query.

        The query is sanitized into a bare OR-of-terms rather than passed
        through: FTS5's MATCH syntax has operators ("NEAR", quotes, `*`,
        column filters) and a malformed or hostile query string would
        otherwise raise or search somewhere unintended. Since callers are
        the alert pipeline and a search box, losing operator support costs
        nothing and removes an injection surface entirely.
        """
        terms = _fts_terms(query)
        if not terms:
            return []
        match = " OR ".join(terms)

        sql = (
            "SELECT doc_type, doc_id, title, body, bm25(knowledge_fts) AS score "
            "FROM knowledge_fts WHERE knowledge_fts MATCH ?"
        )
        params: list[Any] = [match]
        if doc_type is not None:
            sql += " AND doc_type = ?"
            params.append(doc_type)
        # bm25() returns *lower is better*, so ascending order is best-first.
        sql += " ORDER BY score LIMIT ?"
        params.append(limit)

        return [dict(row) for row in self._db.query(sql, tuple(params))]


def _fts_terms(query: str) -> list[str]:
    """Reduce arbitrary text to safe, quoted FTS5 terms."""
    terms = []
    for raw in query.replace("|", " ").replace(":", " ").split():
        cleaned = "".join(ch for ch in raw if ch.isalnum() or ch in "_-")
        if len(cleaned) > 2:
            # Quoting makes each term a literal string, not an operator.
            terms.append(f'"{cleaned}"')
    return terms[:20]


class AlertRepository:
    def __init__(self, db: Database) -> None:
        self._db = db

    def save(self, alert: Alert) -> StoredAlert:
        """Persist an engine alert. Idempotent on alert_id."""
        stored = StoredAlert(
            alert_id=alert.alert_id,
            rule_id=alert.rule_id,
            rule_title=alert.rule_title,
            severity=alert.severity,
            description=alert.description,
            mitre_techniques=list(alert.mitre_techniques),
            tags=list(alert.tags),
            matched_event=alert.matched_event.model_dump(mode="json"),
            context=alert.context,
            created_at=alert.created_at,
        )
        with self._db.write() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO alerts (alert_id, rule_id, rule_title, severity, "
                "description, mitre_techniques, tags, matched_event, context, created_at, "
                "phase, status) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    stored.alert_id,
                    stored.rule_id,
                    stored.rule_title,
                    stored.severity.value,
                    stored.description,
                    dumps(stored.mitre_techniques),
                    dumps(stored.tags),
                    dumps(stored.matched_event),
                    dumps(stored.context),
                    stored.created_at.isoformat(),
                    stored.phase.value,
                    stored.status.value,
                ),
            )
        return stored

    def get(self, alert_id: str) -> StoredAlert | None:
        row = self._db.query_one("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,))
        return _row_to_alert(row) if row else None

    def list(
        self,
        limit: int = 100,
        offset: int = 0,
        status: AlertStatus | None = None,
        severity: str | None = None,
        rule_id: str | None = None,
    ) -> list[StoredAlert]:
        sql = "SELECT * FROM alerts WHERE 1=1"
        params: list[Any] = []
        if status is not None:
            sql += " AND status = ?"
            params.append(status.value)
        if severity is not None:
            sql += " AND severity = ?"
            params.append(severity)
        if rule_id is not None:
            sql += " AND rule_id = ?"
            params.append(rule_id)
        sql += " ORDER BY created_at DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])
        return [_row_to_alert(row) for row in self._db.query(sql, tuple(params))]

    def count_by_status(self) -> dict[str, int]:
        rows = self._db.query("SELECT status, COUNT(*) AS n FROM alerts GROUP BY status")
        return {row["status"]: row["n"] for row in rows}

    def count_by_severity(self) -> dict[str, int]:
        rows = self._db.query("SELECT severity, COUNT(*) AS n FROM alerts GROUP BY severity")
        return {row["severity"]: row["n"] for row in rows}

    def count_by_phase(self) -> dict[str, int]:
        rows = self._db.query("SELECT phase, COUNT(*) AS n FROM alerts GROUP BY phase")
        return {row["phase"]: row["n"] for row in rows}

    def update_triage(
        self,
        alert_id: str,
        status: AlertStatus | None = None,
        phase: IncidentPhase | None = None,
    ) -> StoredAlert | None:
        """Move an alert through triage.

        Only `status` and `phase` are writable -- never the engine's own
        output fields. An alert's verdict is a machine fact and stays
        immutable; the human narrative lives on the Incident record.
        """
        existing = self.get(alert_id)
        if existing is None:
            return None
        new_status = status or existing.status
        new_phase = phase or existing.phase
        with self._db.write() as conn:
            conn.execute(
                "UPDATE alerts SET status = ?, phase = ? WHERE alert_id = ?",
                (new_status.value, new_phase.value, alert_id),
            )
        return self.get(alert_id)


def _row_to_alert(row: sqlite3.Row) -> StoredAlert:
    return StoredAlert(
        alert_id=row["alert_id"],
        rule_id=row["rule_id"],
        rule_title=row["rule_title"],
        severity=row["severity"],
        description=row["description"],
        mitre_techniques=loads(row["mitre_techniques"], []),
        tags=loads(row["tags"], []),
        matched_event=loads(row["matched_event"], {}),
        context=loads(row["context"], {}),
        created_at=datetime.fromisoformat(row["created_at"]),
        phase=IncidentPhase(row["phase"]),
        status=AlertStatus(row["status"]),
    )


class PlaybookRepository:
    def __init__(self, db: Database, fts: FtsIndex) -> None:
        self._db = db
        self._fts = fts

    def upsert(self, playbook: Playbook) -> Playbook:
        playbook = playbook.model_copy(update={"updated_at": datetime.now(UTC)})
        with self._db.write() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO playbooks (id, rule_id, title, summary, phase, steps, "
                "contact_roles, report_template, tags, author, created_at, updated_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    playbook.id,
                    playbook.rule_id,
                    playbook.title,
                    playbook.summary,
                    playbook.phase.value,
                    dumps([s.model_dump(mode="json") for s in playbook.steps]),
                    dumps(playbook.contact_roles),
                    playbook.report_template,
                    dumps(playbook.tags),
                    playbook.author,
                    playbook.created_at.isoformat(),
                    playbook.updated_at.isoformat(),
                ),
            )
        self._fts.upsert("playbook", playbook.id, playbook.title, _playbook_text(playbook),
                         playbook.tags)
        return playbook

    def get(self, playbook_id: str) -> Playbook | None:
        row = self._db.query_one("SELECT * FROM playbooks WHERE id = ?", (playbook_id,))
        return _row_to_playbook(row) if row else None

    def for_rule(self, rule_id: str) -> Playbook | None:
        """The exact-match lookup that makes retrieval deterministic.

        This, not full-text search, is the primary path from alert to
        playbook: the alert knows which rule fired, and the playbook
        declares which rule it covers. No ranking, no similarity, no
        model involved.
        """
        row = self._db.query_one(
            "SELECT * FROM playbooks WHERE rule_id = ? ORDER BY updated_at DESC LIMIT 1",
            (rule_id,),
        )
        return _row_to_playbook(row) if row else None

    def list(self) -> list[Playbook]:
        return [_row_to_playbook(r) for r in self._db.query(
            "SELECT * FROM playbooks ORDER BY title")]

    def delete(self, playbook_id: str) -> bool:
        with self._db.write() as conn:
            changed = conn.execute("DELETE FROM playbooks WHERE id = ?", (playbook_id,)).rowcount
        self._fts.delete("playbook", playbook_id)
        return changed > 0


def _playbook_text(playbook: Playbook) -> str:
    """Flatten a playbook into the prose the retriever indexes and the AI reads."""
    lines = [playbook.summary]
    for step in sorted(playbook.steps, key=lambda s: s.order):
        suffix = f" [action: {step.action_name}]" if step.action_name else ""
        lines.append(f"{step.order}. ({step.phase.value}) {step.instruction}{suffix}")
    return "\n".join(lines)


def _row_to_playbook(row: sqlite3.Row) -> Playbook:
    return Playbook(
        id=row["id"],
        rule_id=row["rule_id"],
        title=row["title"],
        summary=row["summary"],
        phase=IncidentPhase(row["phase"]),
        steps=[PlaybookStep.model_validate(s) for s in loads(row["steps"], [])],
        contact_roles=loads(row["contact_roles"], []),
        report_template=row["report_template"],
        tags=loads(row["tags"], []),
        author=row["author"],
        created_at=datetime.fromisoformat(row["created_at"]),
        updated_at=datetime.fromisoformat(row["updated_at"]),
    )


class ContactRepository:
    def __init__(self, db: Database) -> None:
        self._db = db

    def upsert(self, contact: Contact) -> Contact:
        with self._db.write() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO contacts (id, role_name, display_name, channel, "
                "escalation_order, threat_tags) VALUES (?,?,?,?,?,?)",
                (
                    contact.id,
                    contact.role_name,
                    contact.display_name,
                    contact.channel,
                    contact.escalation_order,
                    dumps(contact.threat_tags),
                ),
            )
        return contact

    # NB: `for_tags` is defined before `list` deliberately. Inside a class
    # body, a method named `list` shadows the builtin for every annotation
    # that follows it, so `-> list[Contact]` after that point no longer
    # means what it reads as. Ordering fixes it without renaming a method
    # that reads correctly at every call site.
    def for_tags(self, tags: list[str]) -> list[Contact]:
        """The contact matrix lookup: who to call for this threat class.

        A contact with no `threat_tags` is a catch-all and always matches,
        so an alert with an unrecognized tag still routes to someone rather
        than to nobody -- failing open on *notification* is the safe
        direction.
        """
        wanted = {t.lower() for t in tags}
        matches = [
            c for c in self.list()
            if not c.threat_tags or wanted & {t.lower() for t in c.threat_tags}
        ]
        return sorted(matches, key=lambda c: c.escalation_order)

    def list(self) -> list[Contact]:
        return [_row_to_contact(r) for r in self._db.query(
            "SELECT * FROM contacts ORDER BY escalation_order, role_name")]


def _row_to_contact(row: sqlite3.Row) -> Contact:
    return Contact(
        id=row["id"],
        role_name=row["role_name"],
        display_name=row["display_name"],
        channel=row["channel"],
        escalation_order=row["escalation_order"],
        threat_tags=loads(row["threat_tags"], []),
    )


class ArticleRepository:
    def __init__(self, db: Database, fts: FtsIndex) -> None:
        self._db = db
        self._fts = fts

    def upsert(self, article: Article) -> Article:
        article = article.model_copy(update={"updated_at": datetime.now(UTC)})
        with self._db.write() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO articles (id, title, body, phase, tags, author, "
                "author_role, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    article.id,
                    article.title,
                    article.body,
                    article.phase.value if article.phase else None,
                    dumps(article.tags),
                    article.author,
                    article.author_role.value,
                    article.created_at.isoformat(),
                    article.updated_at.isoformat(),
                ),
            )
        self._fts.upsert("article", article.id, article.title, article.body, article.tags)
        return article

    def get(self, article_id: str) -> Article | None:
        row = self._db.query_one("SELECT * FROM articles WHERE id = ?", (article_id,))
        return _row_to_article(row) if row else None

    def list(self, limit: int = 100) -> list[Article]:
        return [_row_to_article(r) for r in self._db.query(
            "SELECT * FROM articles ORDER BY updated_at DESC LIMIT ?", (limit,))]

    def delete(self, article_id: str) -> bool:
        with self._db.write() as conn:
            changed = conn.execute("DELETE FROM articles WHERE id = ?", (article_id,)).rowcount
        self._fts.delete("article", article_id)
        return changed > 0

    @staticmethod
    def new_id() -> str:
        return _new_id("art")


def _row_to_article(row: sqlite3.Row) -> Article:
    return Article(
        id=row["id"],
        title=row["title"],
        body=row["body"],
        phase=IncidentPhase(row["phase"]) if row["phase"] else None,
        tags=loads(row["tags"], []),
        author=row["author"],
        author_role=Role(row["author_role"]),
        created_at=datetime.fromisoformat(row["created_at"]),
        updated_at=datetime.fromisoformat(row["updated_at"]),
    )


class IncidentRepository:
    def __init__(self, db: Database, fts: FtsIndex) -> None:
        self._db = db
        self._fts = fts

    def upsert(self, incident: Incident) -> Incident:
        incident = incident.model_copy(update={"updated_at": datetime.now(UTC)})
        with self._db.write() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO incidents (id, alert_id, rule_id, title, phase, status, "
                "assigned_to, notes, report, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (
                    incident.id,
                    incident.alert_id,
                    incident.rule_id,
                    incident.title,
                    incident.phase.value,
                    incident.status.value,
                    incident.assigned_to,
                    incident.notes,
                    incident.report,
                    incident.created_at.isoformat(),
                    incident.updated_at.isoformat(),
                ),
            )
        # Closed incidents become retrievable history -- this is the
        # feedback loop: today's write-up is tomorrow's retrieved context.
        self._fts.upsert(
            "incident",
            incident.id,
            incident.title,
            f"{incident.notes}\n{incident.report}",
            [incident.rule_id, incident.phase.value],
        )
        return incident

    def get(self, incident_id: str) -> Incident | None:
        row = self._db.query_one("SELECT * FROM incidents WHERE id = ?", (incident_id,))
        return _row_to_incident(row) if row else None

    def for_alert(self, alert_id: str) -> Incident | None:
        row = self._db.query_one(
            "SELECT * FROM incidents WHERE alert_id = ? ORDER BY updated_at DESC LIMIT 1",
            (alert_id,),
        )
        return _row_to_incident(row) if row else None

    def for_rule(self, rule_id: str, limit: int = 5, exclude_alert: str | None = None) -> list[Incident]:
        """Past incidents from the same rule -- the "have we seen this
        before?" lookup the AI layer uses for historical context."""
        sql = "SELECT * FROM incidents WHERE rule_id = ?"
        params: list[Any] = [rule_id]
        if exclude_alert:
            sql += " AND alert_id != ?"
            params.append(exclude_alert)
        sql += " ORDER BY updated_at DESC LIMIT ?"
        params.append(limit)
        return [_row_to_incident(r) for r in self._db.query(sql, tuple(params))]

    def list(self, limit: int = 100) -> list[Incident]:
        return [_row_to_incident(r) for r in self._db.query(
            "SELECT * FROM incidents ORDER BY updated_at DESC LIMIT ?", (limit,))]

    @staticmethod
    def new_id() -> str:
        return _new_id("inc")


def _row_to_incident(row: sqlite3.Row) -> Incident:
    return Incident(
        id=row["id"],
        alert_id=row["alert_id"],
        rule_id=row["rule_id"],
        title=row["title"],
        phase=IncidentPhase(row["phase"]),
        status=AlertStatus(row["status"]),
        assigned_to=row["assigned_to"],
        notes=row["notes"],
        report=row["report"],
        created_at=datetime.fromisoformat(row["created_at"]),
        updated_at=datetime.fromisoformat(row["updated_at"]),
    )


class ActionLogRepository:
    """Append-only. There is intentionally no update or delete: this table
    is the evidence that a human, not the AI, executed each action."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def record(self, entry: ActionLogEntry) -> ActionLogEntry:
        with self._db.write() as conn:
            conn.execute(
                "INSERT INTO action_log (id, action_name, alert_id, executed_by, "
                "executed_by_role, parameters, result, succeeded, executed_at) "
                "VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    entry.id,
                    entry.action_name,
                    entry.alert_id,
                    entry.executed_by,
                    entry.executed_by_role.value,
                    dumps(entry.parameters),
                    entry.result,
                    int(entry.succeeded),
                    entry.executed_at.isoformat(),
                ),
            )
        return entry

    def list(self, alert_id: str | None = None, limit: int = 100) -> list[ActionLogEntry]:
        sql = "SELECT * FROM action_log"
        params: list[Any] = []
        if alert_id:
            sql += " WHERE alert_id = ?"
            params.append(alert_id)
        sql += " ORDER BY executed_at DESC LIMIT ?"
        params.append(limit)
        return [
            ActionLogEntry(
                id=r["id"],
                action_name=r["action_name"],
                alert_id=r["alert_id"],
                executed_by=r["executed_by"],
                executed_by_role=Role(r["executed_by_role"]),
                parameters=loads(r["parameters"], {}),
                result=r["result"],
                succeeded=bool(r["succeeded"]),
                executed_at=datetime.fromisoformat(r["executed_at"]),
            )
            for r in self._db.query(sql, tuple(params))
        ]

    @staticmethod
    def new_id() -> str:
        return _new_id("act")


class KnowledgeStore:
    """Facade bundling every repository over one Database.

    Single object to construct, inject and hand to the API layer -- and the
    only object the RAG retriever is ever given, which keeps "what the AI
    can see" to one reviewable surface.
    """

    def __init__(self, db: Database) -> None:
        self.db = db
        self.fts = FtsIndex(db)
        self.alerts = AlertRepository(db)
        self.playbooks = PlaybookRepository(db, self.fts)
        self.contacts = ContactRepository(db)
        self.articles = ArticleRepository(db, self.fts)
        self.incidents = IncidentRepository(db, self.fts)
        self.action_log = ActionLogRepository(db)

    def search(self, query: str, limit: int = 5, doc_type: str | None = None) -> list[dict[str, Any]]:
        return self.fts.search(query, limit=limit, doc_type=doc_type)
