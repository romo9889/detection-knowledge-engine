"""Role-based access control for the API.

Implements the two-role model from the knowledge-transfer paper:
Knowledge Givers author canon, Knowledge Winners consume it and contribute
their own experience.

**Scope of this mechanism, stated plainly.** The caller's identity comes
from request headers (`X-User-Name`, `X-User-Role`) with no authentication
behind them. That is sufficient for a locally-run single-operator tool and
is *not* an access-control system for a shared deployment -- anyone who can
reach the port can claim any role. It is implemented this way rather than
omitted because the authorization *model* (who may write canon, who may
press a destructive button) is the part the architecture is making a claim
about, and that model needs to be visible and testable. Putting real
authentication in front of it is an identity-provider integration, not a
redesign: `current_user` is the single function that would change.
"""

from __future__ import annotations

from dataclasses import dataclass

from fastapi import Depends, Header, HTTPException, status

from detection_engine.knowledge.models import Role


@dataclass(frozen=True)
class User:
    name: str
    role: Role

    @property
    def is_giver(self) -> bool:
        return self.role is Role.KNOWLEDGE_GIVER


def current_user(
    x_user_name: str = Header(default="anonymous"),
    x_user_role: str = Header(default=Role.KNOWLEDGE_WINNER.value),
) -> User:
    """Resolve the caller.

    Defaults to Knowledge Winner, the *lower*-privileged role: a request
    that forgets the header gets read access and triage, never authoring
    rights. Defaulting the other way would make the whole distinction
    decorative.
    """
    try:
        role = Role(x_user_role)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"unknown role {x_user_role!r}; expected one of {[r.value for r in Role]}",
        ) from None
    return User(name=x_user_name.strip() or "anonymous", role=role)


def require_giver(user: User = Depends(current_user)) -> User:
    """Gate for authoring canonical content: detection rules, playbooks,
    the contact matrix, and destructive actions.

    The reasoning is the paper's, not merely conventional security
    practice: a Knowledge Winner's contribution is their *experience*
    (articles, incident notes), and promoting that to canon is a review
    step a senior performs. Letting anyone rewrite a playbook would remove
    the distinction the knowledge model is built on.
    """
    if not user.is_giver:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"this operation requires the {Role.KNOWLEDGE_GIVER.value} role; "
                f"you are {user.role.value}. Send X-User-Role: knowledge_giver."
            ),
        )
    return user
