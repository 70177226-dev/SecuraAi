"""AI Security Chatbot API routes with rate limiting and IP-block confirmation."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.auth import get_current_user, require_admin
from app.chatbot import check_rate_limit, consume_pending_block, handle_chat_message
from app.db import get_db
from app.models import User
from app.schemas import ChatConfirmBlockRequest, ChatRequest, ChatResponse

router = APIRouter(prefix="/chat", tags=["Chatbot"])


@router.post("", response_model=ChatResponse)
def chat_with_soc_assistant(
    payload: ChatRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ChatResponse:
    """Ask the SecuraAI security assistant questions backed by live DB tools."""
    if not check_rate_limit(current_user.username):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Chat rate limit exceeded. Please wait a moment before sending more messages.",
        )
    return handle_chat_message(
        db=db,
        current_user=current_user,
        message=payload.message,
        history=payload.history,
    )


@router.post("/confirm-block")
def confirm_chatbot_block(
    payload: ChatConfirmBlockRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
) -> dict:
    """Execute or cancel a staged simulated IP block requested via the chatbot (admin only)."""
    try:
        return consume_pending_block(
            db=db,
            current_user=current_user,
            confirmation_token=payload.confirmation_token,
            confirm=payload.confirm,
        )
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc
