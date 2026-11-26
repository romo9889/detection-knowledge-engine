"""Knowledge Hub endpoints: playbooks, articles, contacts, phases, search.

The role split is visible in the decorators: playbooks and contacts are
canon and require a Knowledge Giver; articles are experience and any role
may write them. That asymmetry is the knowledge-transfer model expressed
as authorization rather than as documentation.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

from detection_engine.api.deps import AppState, get_state
from detection_engine.api.security import User, current_user, require_giver
from detection_engine.knowledge.models import Article, Contact, Playbook
from detection_engine.knowledge.phases import PHASES, IncidentPhase, PhaseInfo
from detection_engine.knowledge.repository import ArticleRepository

router = APIRouter(prefix="/api/knowledge", tags=["knowledge"])


class ArticleDraft(BaseModel):
    title: str
    body: str
    phase: IncidentPhase | None = None
    tags: list[str] = []


@router.get("/phases", response_model=list[PhaseInfo])
def list_phases() -> list[PhaseInfo]:
    """The incident-response lifecycle as data.

    Served from the API rather than hard-coded in the frontend so the
    phase model has exactly one definition in the system."""
    return list(PHASES)


@router.get("/playbooks", response_model=list[Playbook])
def list_playbooks(state: AppState = Depends(get_state)) -> list[Playbook]:
    return state.store.playbooks.list()


@router.get("/playbooks/{playbook_id}", response_model=Playbook)
def get_playbook(playbook_id: str, state: AppState = Depends(get_state)) -> Playbook:
    playbook = state.store.playbooks.get(playbook_id)
    if playbook is None:
        raise HTTPException(status_code=404, detail=f"no playbook {playbook_id!r}")
    return playbook


@router.put("/playbooks/{playbook_id}", response_model=Playbook)
def upsert_playbook(
    playbook_id: str,
    playbook: Playbook,
    state: AppState = Depends(get_state),
    user: User = Depends(require_giver),
) -> Playbook:
    if playbook.id != playbook_id:
        raise HTTPException(status_code=400, detail="playbook id in body must match the URL")
    return state.store.playbooks.upsert(
        playbook.model_copy(update={"author": playbook.author or user.name})
    )


@router.delete("/playbooks/{playbook_id}")
def delete_playbook(
    playbook_id: str,
    state: AppState = Depends(get_state),
    user: User = Depends(require_giver),
) -> dict[str, bool]:
    return {"deleted": state.store.playbooks.delete(playbook_id)}


@router.get("/articles", response_model=list[Article])
def list_articles(state: AppState = Depends(get_state)) -> list[Article]:
    return state.store.articles.list()


@router.get("/articles/{article_id}", response_model=Article)
def get_article(article_id: str, state: AppState = Depends(get_state)) -> Article:
    article = state.store.articles.get(article_id)
    if article is None:
        raise HTTPException(status_code=404, detail=f"no article {article_id!r}")
    return article


@router.post("/articles", response_model=Article)
def create_article(
    draft: ArticleDraft,
    state: AppState = Depends(get_state),
    user: User = Depends(current_user),
) -> Article:
    """Any role may contribute. This is the Knowledge Winner's return
    path: the junior who just worked an incident writes down what they
    learned, and it becomes retrievable for the next person."""
    return state.store.articles.upsert(
        Article(
            id=ArticleRepository.new_id(),
            title=draft.title,
            body=draft.body,
            phase=draft.phase,
            tags=draft.tags,
            author=user.name,
            author_role=user.role,
        )
    )


@router.put("/articles/{article_id}", response_model=Article)
def update_article(
    article_id: str,
    draft: ArticleDraft,
    state: AppState = Depends(get_state),
    user: User = Depends(current_user),
) -> Article:
    existing = state.store.articles.get(article_id)
    if existing is None:
        raise HTTPException(status_code=404, detail=f"no article {article_id!r}")
    return state.store.articles.upsert(
        existing.model_copy(
            update={
                "title": draft.title,
                "body": draft.body,
                "phase": draft.phase,
                "tags": draft.tags,
            }
        )
    )


@router.delete("/articles/{article_id}")
def delete_article(
    article_id: str,
    state: AppState = Depends(get_state),
    user: User = Depends(require_giver),
) -> dict[str, bool]:
    """Deleting is a Giver action even though creating is not: removing
    someone else's documented experience is a curation decision."""
    return {"deleted": state.store.articles.delete(article_id)}


@router.get("/contacts", response_model=list[Contact])
def list_contacts(state: AppState = Depends(get_state)) -> list[Contact]:
    return state.store.contacts.list()


@router.put("/contacts/{contact_id}", response_model=Contact)
def upsert_contact(
    contact_id: str,
    contact: Contact,
    state: AppState = Depends(get_state),
    user: User = Depends(require_giver),
) -> Contact:
    if contact.id != contact_id:
        raise HTTPException(status_code=400, detail="contact id in body must match the URL")
    return state.store.contacts.upsert(contact)


@router.get("/search")
def search_knowledge(
    q: str = Query(min_length=2),
    limit: int = Query(default=10, le=50),
    doc_type: str | None = None,
    state: AppState = Depends(get_state),
) -> dict[str, Any]:
    """Full-text search over the whole knowledge base.

    The same index the RAG retriever uses -- so what a human can find
    here is exactly what the assistant can retrieve, which makes the AI's
    possible inputs directly inspectable by anyone with a browser.
    """
    return {"query": q, "results": state.store.search(q, limit=limit, doc_type=doc_type)}


@router.get("/incidents")
def list_incidents(state: AppState = Depends(get_state)) -> list[dict[str, Any]]:
    return [i.model_dump(mode="json") for i in state.store.incidents.list()]
