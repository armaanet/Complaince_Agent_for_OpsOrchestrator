from sqlalchemy.ext.asyncio import AsyncSession
from app.data.db import engine, AuditLog
from datetime import datetime, timezone


async def write_audit_log(mr_iid: int, action: str, payload: dict, actor: str = "compliance-agent"):
    """
    Append-only audit log writer.
    NEVER update or delete from this table.
    """
    async with AsyncSession(engine) as session:
        entry = AuditLog(
            mr_iid=mr_iid,
            action=action,
            actor=actor,
            payload=payload,
            timestamp=datetime.now(timezone.utc)
        )
        session.add(entry)
        await session.commit()


async def get_audit_trail(mr_iid: int) -> list:
    """Fetch full audit trail for a given MR — used by the frontend panel."""
    from sqlalchemy import select
    async with AsyncSession(engine) as session:
        result = await session.execute(
            select(AuditLog)
            .where(AuditLog.mr_iid == mr_iid)
            .order_by(AuditLog.timestamp.asc())
        )
        rows = result.scalars().all()
        return [
            {
                "id": r.id,
                "timestamp": r.timestamp.isoformat(),
                "action": r.action,
                "actor": r.actor,
                "payload": r.payload,
            }
            for r in rows
        ]
